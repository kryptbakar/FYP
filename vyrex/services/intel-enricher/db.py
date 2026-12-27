"""DB access for the threat-intel enricher (Postgres soc_central + Timescale read).

Adds two columns to findings: `attack` (MITRE ATT&CK technique, from OpenCTI) and
`threat_intel` (IOC-match context, from MISP). IOC and Sigma matches also create new
findings tagged by source_tool.
"""
from __future__ import annotations

import hashlib
import logging

from datetime import timedelta

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

log = logging.getLogger("intel.db")

MIGRATION = """
ALTER TABLE findings ADD COLUMN IF NOT EXISTS attack       text;   -- MITRE ATT&CK technique (OpenCTI)
ALTER TABLE findings ADD COLUMN IF NOT EXISTS threat_intel jsonb;  -- IOC match context (MISP)
CREATE INDEX IF NOT EXISTS findings_attack ON findings (attack);
"""


def connect(dsn: str) -> psycopg.Connection:
    return psycopg.connect(dsn, autocommit=True, row_factory=dict_row)


def ensure(pg: psycopg.Connection) -> None:
    with pg.cursor() as cur:
        cur.execute(MIGRATION)
    log.info("intel schema ready (findings.attack, findings.threat_intel)")


def fp(*parts) -> str:
    return hashlib.sha1("|".join(str(p) for p in parts).encode(), usedforsecurity=False).hexdigest()


def observable_key(asset: str, remote_ip: str | None, remote_port: int | None) -> str | None:
    """Identity of the THING OBSERVED, not the rule that fired.

    Every producer that sees the same connection must derive the same key, so the recipe
    is duplicated verbatim in services/enrichment/domains.py — the two services are
    packaged separately and share no library. Change one, change the other, or fusion
    silently stops clustering across them.

    Returns None when there is no concrete observable; the caller then leaves
    observable_key NULL and fusion falls back to dedup_key.
    """
    if not remote_ip:
        return None
    return fp(asset, "flow", remote_ip, remote_port if remote_port is not None else "")


NETWORK_KINDS = ("network_flow", "ids_alert", "traffic_metadata", "runtime_alert", "scan_finding")


def network_rows(ts: psycopg.Connection, window: str = "30 days", limit: int = 20000, hashes: bool = False) -> list[dict]:
    """Telemetry rows that may carry indicators (addresses, domains; with `hashes` also file hashes), newest first."""
    with ts.cursor() as cur:
        cur.execute(
            """
            SELECT host_id, agent_id, kind, payload, collected_at, ingested_at FROM telemetry_raw
            WHERE (kind = ANY(%s) OR (kind = 'audit_event' AND payload ? 'remote_ip') OR (%s AND payload ? 'sha256'))
              AND ingested_at > now() - %s::interval
            ORDER BY ingested_at DESC LIMIT %s
            """,
            (list(NETWORK_KINDS), hashes, window, limit),
        )
        return cur.fetchall()


def rows_naming(ts: psycopg.Connection, values: list[str], window: str = "30 days", limit: int = 5000) -> list[dict]:
    """Events that name one of these addresses, domains (or a name under them) or hashes."""
    under = ["%." + v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") for v in values if not v.replace(".", "").isdigit()]
    with ts.cursor() as cur:
        cur.execute(
            """
            SELECT host_id, agent_id, kind, payload, collected_at, ingested_at FROM telemetry_raw
            WHERE ingested_at > now() - %(w)s::interval AND (payload->>'remote_ip' = ANY(%(v)s) OR payload->>'dest_ip' = ANY(%(v)s)
               OR payload->>'src_ip' = ANY(%(v)s) OR payload->>'id.resp_h' = ANY(%(v)s) OR payload->>'id.orig_h' = ANY(%(v)s)
               OR payload->'fields'->>'fd.sip' = ANY(%(v)s) OR payload->>'sha256' = ANY(%(v)s)
               OR lower(payload->>'query') = ANY(%(v)s) OR lower(payload->>'server_name') = ANY(%(v)s) OR lower(payload->>'host') = ANY(%(v)s)
               OR lower(payload->>'query') LIKE ANY(%(u)s) OR lower(payload->>'server_name') LIKE ANY(%(u)s) OR lower(payload->>'host') LIKE ANY(%(u)s))
            ORDER BY ingested_at DESC LIMIT %(l)s
            """,
            {"w": window, "v": values, "u": under, "l": limit},
        )
        return cur.fetchall()


SHARED_FOR = timedelta(minutes=15)


def hosts_by_address(ts: psycopg.Connection) -> dict[str, str]:
    """{address: host_id} as the agents report their own side of a connection, the latest used last.
    An address belongs to the host that used it last (a lease moves on); one that two hosts use
    at the same time (a container bridge) names neither."""
    with ts.cursor() as cur:
        cur.execute("""
            SELECT payload->>'local_ip' AS ip, host_id AS host, max(ingested_at) AS at FROM telemetry_raw
             WHERE kind = 'network_flow' AND payload ? 'local_ip' AND ingested_at > now() - interval '1 day'
             GROUP BY 1, 2 ORDER BY 3""")
        return owners(cur.fetchall())


def owners(rows: list[dict]) -> dict[str, str]:
    """`rows`: {ip, host, at}, oldest use first."""
    last: dict[str, dict] = {}
    shared = set()
    for r in rows:
        ip = r["ip"] or ""
        if not ip or ip.startswith("127.") or ip == "::1":
            continue
        was = last.pop(ip, None)
        if was and was["host"] != r["host"]:
            (shared.add if r["at"] - was["at"] < SHARED_FOR else shared.discard)(ip)
        last[ip] = r
    return {ip: r["host"] for ip, r in last.items() if ip not in shared}


def new_events(ts: psycopg.Connection, lookback: str | None, seen: dict):
    """Telemetry ingested within `lookback` ("15m"; None for all) that is not in `seen`, oldest
    first. `seen` maps event id -> ingest time; it is updated here and forgets what left the window."""
    where = "WHERE ingested_at > now() - %s::interval" if lookback else ""
    with ts.cursor() as cur:
        cur.execute(f"SELECT event_id, ingested_at FROM telemetry_raw {where} ORDER BY ingested_at",  # noqa: S608
                    (lookback,) if lookback else None)
        window = {r["event_id"]: r["ingested_at"] for r in cur}
    fresh = [(i, t) for i, t in window.items() if i not in seen]
    for k in seen.keys() - window.keys():
        del seen[k]
    for at in range(0, len(fresh), 2000):
        page = fresh[at:at + 2000]
        with ts.cursor() as cur:
            # ingested_at is the hypertable's partition key: without the bounds every chunk is read.
            cur.execute("""SELECT event_id, kind, host_id, agent_id, collected_at, ingested_at, payload FROM telemetry_raw
                           WHERE event_id = ANY(%s) AND ingested_at BETWEEN %s AND %s ORDER BY ingested_at, event_id""",
                        ([i for i, _ in page], page[0][1], page[-1][1]))
            yield from cur.fetchall()
        seen.update(page)


def upsert_finding(pg: psycopg.Connection, f: dict) -> None:
    with pg.cursor() as cur:
        cur.execute(
            """
            INSERT INTO findings (asset_id, domain, rule_id, title, description, severity,
                cve_id, port, proto, source_tool, raw_ref, dedup_key, observable_key, attack,
                threat_intel, evidence, fingerprint, last_seen)
            VALUES (%(asset_id)s, %(domain)s, %(rule_id)s, %(title)s, %(description)s, %(severity)s,
                %(cve_id)s, %(port)s, %(proto)s, %(source_tool)s, %(raw_ref)s, %(dedup_key)s,
                %(observable_key)s, %(attack)s, %(threat_intel)s, %(evidence)s, %(fingerprint)s, now())
            ON CONFLICT (fingerprint) DO UPDATE SET
                severity = EXCLUDED.severity, description = EXCLUDED.description,
                attack = COALESCE(EXCLUDED.attack, findings.attack),
                observable_key = COALESCE(EXCLUDED.observable_key, findings.observable_key),
                threat_intel = EXCLUDED.threat_intel, last_seen = now(),
                -- keep the earliest matching event time across runs (Sigma's lookback window
                -- slides past it); time-to-detect is measured from it (item 49)
                evidence = CASE WHEN EXCLUDED.evidence ? 'first_event_at'
                                 AND findings.evidence ? 'first_event_at'
                    THEN EXCLUDED.evidence || jsonb_build_object('first_event_at',
                         LEAST(findings.evidence->>'first_event_at', EXCLUDED.evidence->>'first_event_at'))
                    ELSE EXCLUDED.evidence END
            """,
            {**{k: f.get(k) for k in ("asset_id", "domain", "rule_id", "title", "description",
                                      "severity", "cve_id", "port", "proto", "source_tool",
                                      "raw_ref", "dedup_key", "observable_key", "attack",
                                      "fingerprint")},
             "threat_intel": Jsonb(f["threat_intel"]) if f.get("threat_intel") else None,
             "evidence": Jsonb(f.get("evidence", {}))},
        )


def ensure_asset(pg: psycopg.Connection, host_id: str) -> None:
    with pg.cursor() as cur:
        cur.execute(
            "INSERT INTO assets (host_id, hostname, last_seen) VALUES (%s, %s, now()) "
            "ON CONFLICT (host_id) DO NOTHING",
            (host_id, host_id),
        )


def tag_attack(pg: psycopg.Connection, where_sql: str, params: dict, technique: str) -> int:
    # Escape LIKE wildcards: psycopg parses '%' as a placeholder marker, so '%' in
    # `LIKE 'net.%'` must be doubled. Predicates carry no params; technique is positional.
    safe = where_sql.replace("%", "%%")
    with pg.cursor() as cur:
        cur.execute(
            f"UPDATE findings SET attack = %s WHERE attack IS NULL AND ({safe})",
            (technique,),
        )
        return cur.rowcount
