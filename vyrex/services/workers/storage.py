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
import re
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


def _set_aside(doc: dict[str, Any], why: str, whole: bool = False) -> dict[str, Any] | None:
    """The document without the field OpenSearch named, its value kept as text in `<field>_raw`.
    With `whole`, or when no field is named, the whole payload becomes text. None when there is
    nothing left to set aside."""
    named = re.search(r"\[(payload|host|labels)\.([^\]]+)\]", why)
    if named and not whole:
        root, path = named.groups()
        part = doc.get(root)
        # A key may itself contain dots ("id.orig_h"), which the index reads as a path.
        for key in sorted(part, key=len, reverse=True) if isinstance(part, dict) else ():
            if path == key or path.startswith(key + ".") or key.startswith(path + "."):
                rest = {k: v for k, v in part.items() if k != key}
                rest[key.replace(".", "_") + "_raw"] = part[key] if isinstance(part[key], str) else json.dumps(part[key])
                return {**doc, root: rest}
    payload = doc.get("payload")
    if not isinstance(payload, dict) or not payload or set(payload) == {"raw"}:
        return None
    return {**doc, "payload": {"raw": json.dumps(payload)[:30000]}}


class TransientStorageError(RuntimeError):
    """A store is away or overloaded. That is never the event's fault: the batch is held until the
    store is back, however long it takes (worker.py), and nothing is dead-lettered for it."""


def _whose_fault(e: psycopg.Error) -> str:
    """'row': Postgres refuses this row and always will. 'store': the server is away, full, restarting,
    or has no table yet. 'unclear': neither is sure, so it is tried again a limited number of times.

    The base class does not decide it: "string too long for jsonb" is an OperationalError, and held
    as an outage one such event would have stopped every event after it."""
    state = getattr(e, "sqlstate", None) or ""
    if state[:2] in ("22", "23", "54") or (not state and isinstance(e, psycopg.DataError)):
        return "row"
    if not state and isinstance(e, (psycopg.OperationalError, psycopg.InterfaceError)):
        return "store"                                   # no answer from the server at all
    return "store" if state[:2] in ("08", "25", "28", "3D", "3F", "40", "42", "53", "55", "57", "58") else "unclear"


# --- OpenSearch index mapping ----------------------------------------------
_KEYWORD = {"type": "keyword", "ignore_above": 8191, "fields": {"text": {"type": "text"}}}
_IP = {"type": "ip", "ignore_malformed": True, "fields": {"keyword": {"type": "keyword"}}}
_KEYWORD_FIELDS = ("cmdline", "exe", "cwd", "name", "parent_name", "parent_exe", "parent_cmdline",
                   "user", "path", "change", "mode",
                   # D-073: the kernel audit source (audit_event, and more on process_event)
                   "lineage", "argv", "login_user", "tty", "action", "type", "syscall", "account",
                   "operation", "unit", "terminal", "device", "table",
                   # A process has a numeric uid and a Zeek connection has a text one ("CHhAvV..."),
                   # so whichever arrived first used to decide which of the two was refused.
                   "uid")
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
            self._conn = await psycopg.AsyncConnection.connect(self._pg_dsn, autocommit=True, connect_timeout=5,
                                                               keepalives_idle=20, keepalives_interval=5, keepalives_count=3)
        return self._conn

    async def _drop_pg(self) -> None:
        if self._conn is not None:
            try:
                await self._conn.close()
            except Exception:
                pass
        self._conn = None

    async def open_timescale(self) -> None:
        """Connect and make sure the hypertable and its idempotency key are there. Run before the
        first write and after every outage: the server may have come back empty."""
        try:
            conn = await self._pg()
            async with conn.cursor() as cur:
                await cur.execute(_DDL)
        except psycopg.Error as e:
            await self._drop_pg()
            raise TransientStorageError(f"timescaledb unavailable: {e}") from e
        log.info("timescaledb ready (telemetry_raw hypertable, idempotent on event_id)")

    async def open_opensearch(self) -> None:
        """Make sure the index exists with our mapping, before the first write and after every
        outage. Without it a server that came back empty would guess the field types."""
        if self._http is None:
            self._http = httpx.AsyncClient(timeout=10.0, verify=self._verify, auth=self._auth)
        try:
            resp = await self._http.put(f"{self._os_url}/{self._os_index}", json=_OS_INDEX_BODY)
            if resp.status_code in (200, 201):
                log.info("opensearch index %s created", self._os_index)
            elif resp.status_code == 400 and "resource_already_exists" in resp.text:
                log.info("opensearch index %s already exists", self._os_index)
                await self._extend_mapping()
            else:
                resp.raise_for_status()
        except httpx.HTTPError as e:
            raise TransientStorageError(f"opensearch unavailable: {e}") from e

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

    async def write_timescale(self, rows: list[tuple]) -> tuple[dict[int, str], set[int]]:
        """Insert rows idempotently. Returns ({row index: reason} rejected as bad data, {rows to retry}).

        A store that is away raises TransientStorageError (hold everything). A data error fails
        the whole executemany, so the batch is then retried row by row to isolate exactly which
        rows are bad, instead of failing the good ones with them.
        """
        if not rows:
            return {}, set()
        try:
            conn = await self._pg()
            async with conn.cursor() as cur:
                await cur.executemany(_INSERT, rows)
            return {}, set()
        except psycopg.Error as e:
            if _whose_fault(e) == "store":
                await self._drop_pg()                   # reconnect on the next attempt
                raise TransientStorageError(f"timescaledb unavailable: {e}") from e
        bad: dict[int, str] = {}                        # some row is bad: find which
        retry: set[int] = set()
        for i, row in enumerate(rows):
            try:
                conn = await self._pg()
                async with conn.cursor() as cur:
                    await cur.execute(_INSERT, row)
            except psycopg.Error as e:
                fault = _whose_fault(e)
                if fault == "store":
                    await self._drop_pg()
                    raise TransientStorageError(f"timescaledb unavailable: {e}") from e
                if fault == "row":
                    bad[i] = f"timescaledb rejected the row: {str(e).splitlines()[0]}"
                else:
                    log.warning("timescaledb: unclear error for one row, trying it again later: %s", str(e).splitlines()[0])
                    retry.add(i)
        return bad, retry

    async def write_opensearch(self, docs: list[dict[str, Any]]) -> tuple[dict[int, str], set[int]]:
        """Bulk-index docs (_id = event_id, so re-indexing is idempotent).

        Returns ({index: reason} for documents rejected as bad data, {indices to retry}).
        It used to raise on the first item error, which failed — and endlessly redelivered —
        the whole batch, including every document OpenSearch had accepted.
        """
        if not docs or self._http is None:
            return {}, set()
        bad, retry = await self._bulk(docs, range(len(docs)))
        # A document is refused as a whole when one field has another type than the index
        # already gave that name (a Zeek uid after a process uid, an x509 `id` after a flow's
        # `id.orig_h`). Each such field is set aside as text and the document sent again, so
        # one odd field cannot take the event out of log search. TimescaleDB has the original.
        docs = list(docs)
        for last in (False, False, False, True):
            if not bad:
                break
            again = {i: _set_aside(docs[i], why, whole=last) for i, why in bad.items()}
            again = {i: d for i, d in again.items() if d is not None}
            if not again:
                break
            for i, d in again.items():
                docs[i] = d
                del bad[i]
            b, r = await self._bulk(docs, again)
            bad.update(b)
            retry |= r
        return bad, retry

    async def _bulk(self, docs: list[dict[str, Any]], which) -> tuple[dict[int, str], set[int]]:
        which = list(which)
        lines: list[str] = []
        for i in which:
            lines.append(json.dumps({"index": {"_index": self._os_index, "_id": docs[i].get("event_id")}}))
            lines.append(json.dumps(docs[i]))
        body = "\n".join(lines) + "\n"
        try:
            resp = await self._http.post(
                f"{self._os_url}/_bulk",
                content=body,
                headers={"Content-Type": "application/x-ndjson"},
            )
        except httpx.HTTPError as e:
            raise TransientStorageError(f"opensearch unreachable: {e}") from e
        # 401 and 403 are a changed password or a closed cluster: ours to repair, not the events' fault.
        if resp.status_code in (401, 403, 429) or resp.status_code >= 500:
            raise TransientStorageError(f"opensearch returned HTTP {resp.status_code}")
        resp.raise_for_status()
        result = resp.json()
        bad: dict[int, str] = {}
        retry: set[int] = set()
        if result.get("errors"):
            for i, item in zip(which, result.get("items", [])):
                idx = item.get("index", {})
                if not idx.get("error"):
                    continue
                status = int(idx.get("status") or 0)
                if idx["error"].get("type") in ("cluster_block_exception", "index_not_found_exception"):
                    # A nearly full disk makes the index read-only: every document would be refused.
                    raise TransientStorageError(f"opensearch takes no documents: {idx['error'].get('reason')}")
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
