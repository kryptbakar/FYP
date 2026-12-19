"""Storage fan-out: write raw telemetry to TimescaleDB and OpenSearch.

- TimescaleDB holds the structured, queryable record (a hypertable on
  ingested_at) for trends/dashboards.
- OpenSearch holds the full envelope for free-text/log search, keyed by
  event_id so re-delivery is idempotent.

Reliability (review fix D2) — each reproduced live before the fix:
- **Idempotent TimescaleDB writes.** There was no unique key, so a redelivered batch was
  inserted again: one event delivered twice became 2 rows (OpenSearch, keyed by _id, kept 1),
  and a poison batch retried 12 times turned 4 events into 48 rows. Now a unique index on
  (event_id, ingested_at) + ON CONFLICT DO NOTHING; existing duplicates are removed once,
  before the index is built.
- **Per-item results.** A failure used to fail the whole batch. Writes now report which items
  were rejected PERMANENTLY (bad data: dead-letter them) versus TRANSIENTLY (retry them),
  so one bad document can no longer hold every good one hostage.
- **Reconnect.** The single Postgres connection was opened once and never re-opened, so a
  Timescale restart left the worker failing until someone restarted it.
"""
from __future__ import annotations

import json
import logging
from typing import Any

import httpx
import psycopg
from psycopg.types.json import Jsonb

log = logging.getLogger("workers.storage")

# --- TimescaleDB DDL (idempotent; runs on worker startup) -------------------
_DDL = """
CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;
CREATE TABLE IF NOT EXISTS telemetry_raw (
    ingested_at   timestamptz NOT NULL,
    collected_at  timestamptz NOT NULL,
    event_id      uuid        NOT NULL,
    agent_id      text        NOT NULL,
    host_id       text        NOT NULL,
    hostname      text,
    kind          text        NOT NULL,
    stream_seq    bigint,
    payload       jsonb       NOT NULL
);
SELECT create_hypertable('telemetry_raw', 'ingested_at', if_not_exists => TRUE);
CREATE INDEX IF NOT EXISTS telemetry_raw_kind_time  ON telemetry_raw (kind, ingested_at DESC);
CREATE INDEX IF NOT EXISTS telemetry_raw_agent_time ON telemetry_raw (agent_id, ingested_at DESC);
-- Idempotency key (review fix D2). A hypertable's unique index must include its partition
-- column, which is why it is (event_id, ingested_at); ingested_at is fixed at the edge (or,
-- for direct broker publishers, taken from the broker timestamp), so a redelivery repeats it.
-- One-time cleanup of pre-existing duplicates, only while the index does not exist yet.
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = 'telemetry_raw_event_uq') THEN
        DELETE FROM telemetry_raw a USING telemetry_raw b
         WHERE a.ctid < b.ctid AND a.event_id = b.event_id AND a.ingested_at = b.ingested_at;
        CREATE UNIQUE INDEX telemetry_raw_event_uq ON telemetry_raw (event_id, ingested_at);
    END IF;
END $$;
"""

_INSERT = """
INSERT INTO telemetry_raw
    (ingested_at, collected_at, event_id, agent_id, host_id, hostname, kind, stream_seq, payload)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT DO NOTHING
"""


class TransientStorageError(RuntimeError):
    """A store is unreachable or overloaded: retry the whole batch later, do not dead-letter."""

# --- OpenSearch index mapping ----------------------------------------------
_KEYWORD = {"type": "keyword", "ignore_above": 8191, "fields": {"text": {"type": "text"}}}
_IP = {"type": "ip", "ignore_malformed": True, "fields": {"keyword": {"type": "keyword"}}}
_KEYWORD_FIELDS = ("cmdline", "exe", "cwd", "name", "parent_name", "parent_exe", "parent_cmdline",
                   "user", "path", "change", "mode",
                   # D-073: the kernel audit source (audit_event, and more on process_event)
                   "lineage", "argv", "login_user", "tty", "action", "type", "syscall", "account",
                   "operation", "unit", "terminal", "device", "table")
_OS_INDEX_BODY = {
    "settings": {"number_of_shards": 1, "number_of_replicas": 0},
    "mappings": {
        "properties": {
            "event_id": {"type": "keyword"},
            "agent_id": {"type": "keyword"},
            "kind": {"type": "keyword"},
            "collected_at": {"type": "date"},
            "ingested_at": {"type": "date"},
            "host": {
                "properties": {
                    "host_id": {"type": "keyword"},
                    "hostname": {"type": "keyword"},
                    "os": {"type": "keyword"},
                    "ip": {"type": "ip"},
                }
            },
            "labels": {"type": "object"},
            "payload": {"type": "object", "enabled": True, "properties": {
                # Detection fields (item 49): whole values as keywords, so Sigma's contains /
                # startswith / endswith wildcards match the full command line or path. Dynamic
                # mapping made them analysed text, which a Sigma rule cannot match reliably;
                # `.text` keeps full-text log search working. Addresses are `ip`, so Sigma CIDR
                # filters work (.keyword kept for the existing peer aggregations).
                **{f: _KEYWORD for f in _KEYWORD_FIELDS},
                **{f: _IP for f in ("remote_ip", "local_ip")},
            }},
        }
    },
}


class Storage:
    def __init__(self, pg_dsn: str, os_url: str, os_index: str, ca_file: str = "",
                 auth: tuple[str, str] | None = None):
        self._pg_dsn = pg_dsn
        self._os_url = os_url.rstrip("/")
        # Never off: an SSL context trusting the cluster CA, else the system store. (httpx 0.28
        # deprecates a CA path string for verify=, hence the context.)
        if ca_file:
            import ssl
            self._verify = ssl.create_default_context(cafile=ca_file)
            self._verify.minimum_version = ssl.TLSVersion.TLSv1_2
        else:
            self._verify = True
        self._auth = auth
        self._os_index = os_index
        self._conn: psycopg.AsyncConnection | None = None
        self._http: httpx.AsyncClient | None = None

    async def _pg(self) -> psycopg.AsyncConnection:
        """A live connection, reconnecting if the previous one was closed or broken."""
        if self._conn is None or self._conn.closed or self._conn.broken:
            self._conn = await psycopg.AsyncConnection.connect(self._pg_dsn, autocommit=True)
        return self._conn

    async def _drop_pg(self) -> None:
        if self._conn is not None:
            try:
                await self._conn.close()
            except Exception:
                pass
        self._conn = None

    async def init(self) -> None:
        # TimescaleDB: connect (autocommit) and ensure the hypertable + idempotency key.
        conn = await self._pg()
        async with conn.cursor() as cur:
            await cur.execute(_DDL)
        log.info("timescaledb ready (telemetry_raw hypertable, idempotent on event_id)")

        # OpenSearch: ensure the index exists.
        self._http = httpx.AsyncClient(timeout=10.0, verify=self._verify, auth=self._auth)
        resp = await self._http.put(f"{self._os_url}/{self._os_index}", json=_OS_INDEX_BODY)
        if resp.status_code in (200, 201):
            log.info("opensearch index %s created", self._os_index)
        elif resp.status_code == 400 and "resource_already_exists" in resp.text:
            log.info("opensearch index %s already exists", self._os_index)
            await self._extend_mapping()
        else:
            resp.raise_for_status()

    async def _extend_mapping(self) -> None:
        """Add detection fields this version knows and an older index lacks. Fields that are
        already mapped are left as they are: a mapping cannot be changed in place."""
        url = f"{self._os_url}/{self._os_index}/_mapping"
        r = await self._http.get(url)
        if r.status_code != 200:
            return
        have = next(iter(r.json().values()), {}).get("mappings", {}).get("properties", {}) \
            .get("payload", {}).get("properties", {})
        new = {k: v for k, v in _OS_INDEX_BODY["mappings"]["properties"]["payload"]["properties"].items()
               if k not in have}
        if new:
            r = await self._http.put(url, json={"properties": {"payload": {"properties": new}}})
            log.info("opensearch index %s: %d new field mappings (HTTP %s)", self._os_index, len(new), r.status_code)

    async def write_timescale(self, rows: list[tuple]) -> dict[int, str]:
        """Insert rows idempotently. Returns {row index: reason} for rows rejected as bad data.

        Connection-level failures raise TransientStorageError (retry everything later). A
        data error fails the whole executemany, so the batch is then retried row by row to
        isolate exactly which rows are bad, instead of failing the good ones with them.
        """
        if not rows:
            return {}
        try:
            conn = await self._pg()
            async with conn.cursor() as cur:
                await cur.executemany(_INSERT, rows)
            return {}
        except psycopg.OperationalError as e:
            await self._drop_pg()                       # reconnect on the next attempt
            raise TransientStorageError(f"timescaledb unavailable: {e}") from e
        except psycopg.Error:
            pass                                        # some row is bad: find which
        bad: dict[int, str] = {}
        try:
            conn = await self._pg()
            for i, row in enumerate(rows):
                try:
                    async with conn.cursor() as cur:
                        await cur.execute(_INSERT, row)
                except psycopg.OperationalError:
                    raise
                except psycopg.Error as e:
                    bad[i] = f"timescaledb rejected the row: {str(e).splitlines()[0]}"
        except psycopg.OperationalError as e:
            await self._drop_pg()
            raise TransientStorageError(f"timescaledb unavailable: {e}") from e
        return bad

    async def write_opensearch(self, docs: list[dict[str, Any]]) -> tuple[dict[int, str], set[int]]:
        """Bulk-index docs (_id = event_id, so re-indexing is idempotent).

        Returns ({index: reason} for documents rejected as bad data, {indices to retry}).
        It used to raise on the first item error, which failed — and endlessly redelivered —
        the whole batch, including every document OpenSearch had accepted.
        """
        if not docs or self._http is None:
            return {}, set()
        lines: list[str] = []
        for d in docs:
            lines.append(json.dumps({"index": {"_index": self._os_index, "_id": d.get("event_id")}}))
            lines.append(json.dumps(d))
        body = "\n".join(lines) + "\n"
        try:
            resp = await self._http.post(
                f"{self._os_url}/_bulk",
                content=body,
                headers={"Content-Type": "application/x-ndjson"},
            )
        except httpx.HTTPError as e:
            raise TransientStorageError(f"opensearch unreachable: {e}") from e
        if resp.status_code == 429 or resp.status_code >= 500:
            raise TransientStorageError(f"opensearch returned HTTP {resp.status_code}")
        resp.raise_for_status()
        result = resp.json()
        bad: dict[int, str] = {}
        retry: set[int] = set()
        if result.get("errors"):
            for i, item in enumerate(result.get("items", [])):
                idx = item.get("index", {})
                if not idx.get("error"):
                    continue
                status = int(idx.get("status") or 0)
                if status == 429 or status >= 500:
                    retry.add(i)                         # overloaded / shard trouble: transient
                else:
                    err = idx["error"]
                    bad[i] = f"opensearch rejected the document: {err.get('type')}: {err.get('reason')}"
        return bad, retry

    @staticmethod
    def to_row(env: dict[str, Any], stream_seq: int | None) -> tuple:
        host = env.get("host", {})
        return (
            env.get("ingested_at"),
            env.get("collected_at"),
            env.get("event_id"),
            env.get("agent_id"),
            host.get("host_id"),
            host.get("hostname"),
            env.get("kind"),
            stream_seq,
            Jsonb(env.get("payload", {})),
        )

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
        if self._http is not None:
            await self._http.aclose()
