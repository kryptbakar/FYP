"""Data access for enrichment.

Two stores, both read-only-or-write as appropriate:
  - TimescaleDB (soc_telemetry): READ raw telemetry the agent shipped.
  - PostgreSQL (soc_central):     READ the feed mirror; WRITE assets + findings.

No internet — enrichment consumes only the local mirror (air-gapped).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

import evidence

log = logging.getLogger("enrichment.db")

FINDINGS_DDL = """
CREATE TABLE IF NOT EXISTS assets (
    host_id     text PRIMARY KEY,
    hostname    text,
    os          text,
    ip          text,
    first_seen  timestamptz DEFAULT now(),
    last_seen   timestamptz
);

-- Business context. Added because the labelling rubric ranks REACHABILITY third and ASSET
-- CRITICALITY fourth in its signal precedence (docs/LABELLING-RUBRIC.md §9) — and without
-- these columns neither signal can discriminate between two cases. Every asset carried
-- criticality 0.5 and there was no exposure field at all, so a labeller comparing a
-- domain controller with a scratch VM had literally the same information about both.
--
-- `internet_exposed` is deliberately a nullable boolean, not a default of false: "we do
-- not know whether this is reachable" and "we know it is not" are different facts, and
-- collapsing them would silently downgrade every unassessed asset. NULL means unknown,
-- and the rubric treats unknown reachability as a reason to abstain.
ALTER TABLE assets ADD COLUMN IF NOT EXISTS owner_team            text;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS environment           text;   -- prod|staging|dev|lab
ALTER TABLE assets ADD COLUMN IF NOT EXISTS business_service      text;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS data_sensitivity      text;   -- public|internal|confidential|restricted
ALTER TABLE assets ADD COLUMN IF NOT EXISTS internet_exposed      boolean;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS criticality_rationale text;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS context_changed_at    timestamptz;

CREATE TABLE IF NOT EXISTS findings (
    id              bigserial PRIMARY KEY,
    asset_id        text REFERENCES assets(host_id),
    domain          text NOT NULL,             -- application | system | network
    rule_id         text,                      -- CVE id or rule key
    title           text NOT NULL,
    description     text,
    severity        text,                      -- preliminary; composite risk = Phase 5
    cve_id          text,
    package_name    text,
    package_version text,
    port            integer,
    proto           text,
    cvss_score      numeric,
    cvss_severity   text,
    epss            numeric,
    epss_percentile numeric,
    kev             boolean DEFAULT false,
    kev_due_date    date,
    risk_score      numeric,                   -- filled by the Phase 5 risk engine
    status          text DEFAULT 'open',       -- analyst-owned; never overwritten by re-runs
    evidence        jsonb,
    first_seen      timestamptz DEFAULT now(),
    last_seen       timestamptz DEFAULT now(),
    fingerprint     text UNIQUE
);
CREATE INDEX IF NOT EXISTS findings_asset  ON findings (asset_id);
CREATE INDEX IF NOT EXISTS findings_domain ON findings (domain);
CREATE INDEX IF NOT EXISTS findings_kev    ON findings (kev) WHERE kev;
-- The analyst's queue state (the API owns it; declared here too so enrichment can close what
-- it no longer detects, see auto_resolve). Same definition as services/api/app/schema.py.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS triage_status text DEFAULT 'open';

-- Tool-integration expansion (Phase A): provenance + fusion dedup fields.
-- Every finding carries which tool produced it, a pointer to the raw record, and a
-- deterministic dedup_key so the AI Fusion Engine (Phase F) can merge findings that
-- describe the same issue on the same asset and weight by tool consensus.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS source_tool text NOT NULL DEFAULT 'agent';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS raw_ref     text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS dedup_key   text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS consensus   jsonb;   -- [{tool, ...}] populated in Phase F
-- Exploit availability (Exploit-DB / Metasploit / PoC), from the feed-sync mirror.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS exploit_available boolean DEFAULT false;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS exploit_refs jsonb;
-- CWE weakness class + a flag when severity was predicted from text (CVSS missing).
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cwe text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_predicted boolean DEFAULT false;
-- The OBSERVABLE this finding is about, as opposed to the rule that fired.
--
-- dedup_key identifies "agent rule net.suspicious_egress on port 4444"; observable_key
-- identifies "this host talked to 203.0.113.45:4444". Different tools inspecting the
-- same connection produce different rule identities but the SAME observable, which is
-- what lets fusion cluster a MISP IOC hit, a Sigma detection and an agent rule into one
-- corroborated issue. Without it they were three singleton clusters and consensus never
-- fired - see ml/FUSION.md section 1.
--
-- Nullable on purpose: only detections with a concrete observable set it (network flows
-- today). Vulnerability findings keep clustering on dedup_key, which is correct for them
-- - the same CVE on the same asset IS one issue regardless of which scanner saw it.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS observable_key text;
-- A2: installed | loaded | listening (from the agent's runtime snapshot); NULL = not observed.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS runtime_tier text;
CREATE INDEX IF NOT EXISTS findings_observable ON findings (observable_key)
  WHERE observable_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS findings_dedup  ON findings (dedup_key);
CREATE INDEX IF NOT EXISTS findings_source ON findings (source_tool);
CREATE INDEX IF NOT EXISTS findings_exploit ON findings (exploit_available) WHERE exploit_available;
"""

COMPLIANCE_DDL = """
CREATE TABLE IF NOT EXISTS compliance_results (
    id            bigserial PRIMARY KEY,
    asset_id      text REFERENCES assets(host_id),
    rule_id       text NOT NULL,
    benchmark     text,
    title         text NOT NULL,
    severity      text,
    status        text NOT NULL,           -- pass | fail | partial | not_applicable
    rationale     text,
    remediation   text,
    evidence      jsonb,
    evidence_hash text,                     -- hash of the appended evidence record
    run_id        text,
    evaluated_at  timestamptz DEFAULT now(),
    fingerprint   text UNIQUE               -- asset+rule -> latest result upserts
);
CREATE INDEX IF NOT EXISTS compliance_asset  ON compliance_results (asset_id);
CREATE INDEX IF NOT EXISTS compliance_status ON compliance_results (status);

-- Append-only, hash-chained audit log (see evidence.py). Never updated/deleted.
CREATE TABLE IF NOT EXISTS compliance_evidence (
    seq        bigserial PRIMARY KEY,
    run_id     text,
    asset_id   text,
    rule_id    text,
    record     jsonb NOT NULL,
    prev_hash  text NOT NULL,
    hash       text NOT NULL,
    created_at timestamptz DEFAULT now()
);
-- Review fix (same as the action-audit chain, D1.6). Before this, a past record could
-- simply be UPDATEd, and two overlapping runs forked the chain.
ALTER TABLE compliance_evidence ADD COLUMN IF NOT EXISTS alg text DEFAULT 'sha256';
-- Exactly one successor per record; a second child of the same parent is a fork. Wrapped so
-- a database that already holds a fork still starts (verify reports it) instead of failing.
-- the latest attestation for one asset + rule (append-on-change, record_compliance)
CREATE INDEX IF NOT EXISTS compliance_evidence_asset_rule ON compliance_evidence (asset_id, rule_id, seq DESC);
DO $$ BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS compliance_evidence_one_child ON compliance_evidence (prev_hash);
EXCEPTION WHEN unique_violation THEN
    RAISE WARNING 'compliance_evidence already contains a fork: unique-parent index not created';
END $$;
CREATE OR REPLACE FUNCTION vyrex_evidence_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'compliance_evidence is append-only: % is not allowed', TG_OP;
END $$;
-- Created only when missing: this DDL runs every assessment cycle, and DROP TRIGGER would
-- take an exclusive lock on the table each time.
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'compliance_evidence_append_only') THEN
        CREATE TRIGGER compliance_evidence_append_only BEFORE UPDATE OR DELETE ON compliance_evidence
            FOR EACH ROW EXECUTE FUNCTION vyrex_evidence_append_only();
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'compliance_evidence_no_truncate') THEN
        CREATE TRIGGER compliance_evidence_no_truncate BEFORE TRUNCATE ON compliance_evidence
            FOR EACH STATEMENT EXECUTE FUNCTION vyrex_evidence_append_only();
    END IF;
END $$;
"""

# One fixed advisory-lock id for the compliance-evidence chain ("VXCE"); the action-audit
# chain uses "VXAU", so the two never wait on each other.
EVIDENCE_LOCK_ID = 0x56584345


def connect(dsn: str) -> psycopg.Connection:
    return psycopg.connect(dsn, autocommit=True)


def ensure_schema(pg: psycopg.Connection) -> None:
    with pg.cursor() as cur:
        cur.execute(FINDINGS_DDL)
        cur.execute(COMPLIANCE_DDL)
    log.info("findings + compliance schema ready")


# ----------------------------------------------------- telemetry (read) ------
def list_assets(ts: psycopg.Connection) -> list[dict]:
    with ts.cursor() as cur:
        cur.execute(
            """
            SELECT host_id, max(hostname) AS hostname, max(ingested_at) AS last_seen
            FROM telemetry_raw WHERE ingested_at > now() - interval '7 days' GROUP BY host_id
            """
        )
        return [{"host_id": h, "hostname": hn, "last_seen": ls} for (h, hn, ls) in cur.fetchall()]


def hosts_heard(ts: psycopg.Connection, minutes: int = 5) -> set[str]:
    with ts.cursor() as cur:
        cur.execute("SELECT DISTINCT host_id FROM telemetry_raw WHERE kind = 'osquery_result' "
                    "AND ingested_at > now() - make_interval(mins => %s)", (minutes,))
        return {h for (h,) in cur.fetchall()}


def os_for(ts: psycopg.Connection, host_id: str) -> dict | None:
    with ts.cursor() as cur:
        cur.execute(
            """
            SELECT payload->'columns' FROM telemetry_raw
            WHERE host_id=%s AND kind='osquery_result' AND payload->>'query_name'='os_version'
            ORDER BY ingested_at DESC LIMIT 1
            """,
            (host_id,),
        )
        row = cur.fetchone()
        return row[0] if row else None


def packages_for(ts: psycopg.Connection, host_id: str, window: str = "2 days") -> list[dict]:
    return inventory_for(ts, host_id, window)[0]


def inventory_for(ts: psycopg.Connection, host_id: str, window: str = "2 days") -> tuple[list[dict], bool]:
    """(the host's CURRENT package list, whether that list is COMPLETE).

    Complete means a whole agent inventory snapshot arrived; only then may anything be
    called absent (domains.assess_system, compliance). Legacy rows are not complete.

    Before, this returned every (name, version) seen in the window, so a package upgraded
    today was still assessed at its old version for two more days: the patched host kept
    its findings. Agents now ship the inventory as numbered snapshots that state their own
    size; the newest COMPLETE snapshot is the current list (a partially delivered one is
    skipped rather than read as "packages removed"). Telemetry from older agents, without
    snapshots, falls back to the newest version seen per package.
    """
    base = f"""FROM telemetry_raw WHERE host_id=%(h)s AND kind='osquery_result'
               AND payload->>'query_name'='deb_packages'
               AND ingested_at > now() - interval '{window}'"""
    with ts.cursor() as cur:
        cur.execute(
            f"""SELECT payload->>'snapshot' {base} AND payload ? 'snapshot'
                GROUP BY 1
                HAVING count(DISTINCT payload->'columns') >= max((payload->>'snapshot_rows')::int)
                ORDER BY max(ingested_at) DESC LIMIT 1""", {"h": host_id})
        snap = cur.fetchone()
        complete = bool(snap)
        if snap:
            cur.execute(
                f"""SELECT DISTINCT payload->'columns'->>'name', payload->'columns'->>'version',
                           payload->'columns'->>'source'
                    {base} AND payload->>'snapshot' = %(s)s""", {"h": host_id, "s": snap[0]})
        else:
            cur.execute(
                f"""SELECT DISTINCT ON (payload->'columns'->>'name')
                           payload->'columns'->>'name', payload->'columns'->>'version',
                           payload->'columns'->>'source'
                    {base}
                    ORDER BY payload->'columns'->>'name', ingested_at DESC""", {"h": host_id})
        return [{"name": n, "version": v, "source": src} for (n, v, src) in cur.fetchall() if n], complete


def runtime_for(ts: psycopg.Connection, host_id: str, window: str = "2 days") -> list[dict] | None:
    """The newest COMPLETE runtime snapshot (agent col_runtime.go): one row per package in use,
    with its processes, listening ports and replaced ("ghost") libraries. None when the host
    has sent none (an older agent, or the collector is off): then nothing may be called
    "not loaded", and the runtime tier stays unknown."""
    base = f"""FROM telemetry_raw WHERE host_id=%(h)s AND kind='runtime_package'
               AND ingested_at > now() - interval '{window}'"""
    with ts.cursor() as cur:
        cur.execute(f"""SELECT payload->>'snapshot' {base}
                        GROUP BY 1 HAVING count(DISTINCT payload->>'package' || '|' || (payload->'libs')::text)
                                          >= max((payload->>'snapshot_rows')::int)
                        ORDER BY max(ingested_at) DESC LIMIT 1""", {"h": host_id})
        snap = cur.fetchone()
        if not snap:
            return None
        cur.execute(f"SELECT DISTINCT ON (payload->>'package', payload->'libs') payload {base} "
                    "AND payload->>'snapshot' = %(s)s", {"h": host_id, "s": snap[0]})
        return [r[0] for r in cur.fetchall()]


def runtime_window(ts: psycopg.Connection, host_id: str, days: int = 7) -> dict:
    """A2's observation window: how many runtime snapshots arrived in the last `days`, since
    when, and in how many of them each package was loaded. A VEX "not affected" claim needs
    this: one snapshot that did not see a library loaded proves nothing."""
    with ts.cursor() as cur:
        cur.execute("""SELECT payload->>'snapshot', payload->>'package', min(ingested_at)
                       FROM telemetry_raw WHERE host_id=%s AND kind='runtime_package'
                         AND ingested_at > now() - make_interval(days => %s)
                       GROUP BY 1, 2""", (host_id, days))
        rows = cur.fetchall()
    snaps = {r[0] for r in rows}
    loaded: dict[str, int] = {}
    for _, pkg, _ in rows:
        if pkg:
            loaded[pkg] = loaded.get(pkg, 0) + 1
    since = min((r[2] for r in rows), default=None)
    return {"days": days, "snapshots": len(snaps), "since": since.isoformat() if since else None,
            "loaded_in": loaded}


def answered(ts: psycopg.Connection, host_id: str, window: str = "2 days") -> bool:
    """Did this host answer any inventory question lately? If not, no row means nothing."""
    with ts.cursor() as cur:
        cur.execute("SELECT EXISTS (SELECT 1 FROM telemetry_raw WHERE host_id = %s AND kind = 'osquery_result' AND ingested_at > now() - %s::interval)", (host_id, window))
        return bool(cur.fetchone()[0])


def osquery_latest(ts: psycopg.Connection, host_id: str, query_name: str, window: str = "2 days") -> list[dict]:
    """The rows of the newest run of a named query on this host. The rows of one run are collected
    together; a run is every 30 s. (It used to return every row of two days: a port that was closed
    yesterday still failed compliance, and a busy host meant hundreds of thousands of rows.)"""
    with ts.cursor() as cur:
        cur.execute(
            """
            SELECT DISTINCT payload->'columns' FROM telemetry_raw
            WHERE host_id=%(h)s AND kind='osquery_result' AND payload->>'query_name'=%(q)s
              AND ingested_at > now() - %(w)s::interval
              AND collected_at > (SELECT max(collected_at) FROM telemetry_raw
                                   WHERE host_id=%(h)s AND kind='osquery_result' AND payload->>'query_name'=%(q)s
                                     AND ingested_at > now() - %(w)s::interval) - interval '15 seconds'
            """,
            {"h": host_id, "q": query_name, "w": window},
        )
        return [row[0] for row in cur.fetchall() if row[0]]


def flows_for(ts: psycopg.Connection, host_id: str, window: str = "2 days", limit: int = 5000) -> list[dict]:
    with ts.cursor() as cur:
        cur.execute(
            """
            SELECT payload FROM telemetry_raw
            WHERE host_id=%s AND kind='network_flow' AND ingested_at > now() - %s::interval
            LIMIT %s
            """,
            (host_id, window, limit),
        )
        return [row[0] for row in cur.fetchall()]


# ------------------------------------------------------- findings (write) ----
def upsert_asset(pg: psycopg.Connection, host_id: str, hostname: str | None,
                 os_name: str | None, ip: str | None, last_seen) -> None:
    with pg.cursor() as cur:
        cur.execute(
            """
            INSERT INTO assets (host_id, hostname, os, ip, last_seen)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (host_id) DO UPDATE SET
                hostname = EXCLUDED.hostname, os = EXCLUDED.os,
                ip = COALESCE(EXCLUDED.ip, assets.ip), last_seen = EXCLUDED.last_seen
            """,
            (host_id, hostname, os_name, ip, last_seen),
        )


def upsert_findings(pg: psycopg.Connection, findings: list[dict]) -> int:
    if not findings:
        return 0
    with pg.cursor() as cur:
        for f in findings:
            cur.execute(
                """
                INSERT INTO findings (asset_id, domain, rule_id, title, description, severity,
                    cve_id, package_name, package_version, port, proto,
                    cvss_score, cvss_severity, epss, epss_percentile, kev, kev_due_date,
                    source_tool, raw_ref, dedup_key, observable_key, exploit_available, exploit_refs,
                    cwe, cvss_predicted, runtime_tier, evidence, fingerprint, last_seen)
                VALUES (%(asset_id)s, %(domain)s, %(rule_id)s, %(title)s, %(description)s, %(severity)s,
                    %(cve_id)s, %(package_name)s, %(package_version)s, %(port)s, %(proto)s,
                    %(cvss_score)s, %(cvss_severity)s, %(epss)s, %(epss_percentile)s, %(kev)s, %(kev_due_date)s,
                    %(source_tool)s, %(raw_ref)s, %(dedup_key)s, %(observable_key)s,
                    %(exploit_available)s, %(exploit_refs)s,
                    %(cwe)s, %(cvss_predicted)s, %(runtime_tier)s, %(evidence)s, %(fingerprint)s, now())
                ON CONFLICT (fingerprint) DO UPDATE SET
                    severity = EXCLUDED.severity, description = EXCLUDED.description,
                    cvss_score = EXCLUDED.cvss_score, cvss_severity = EXCLUDED.cvss_severity,
                    epss = EXCLUDED.epss, epss_percentile = EXCLUDED.epss_percentile,
                    kev = EXCLUDED.kev, kev_due_date = EXCLUDED.kev_due_date,
                    source_tool = EXCLUDED.source_tool, raw_ref = EXCLUDED.raw_ref,
                    dedup_key = EXCLUDED.dedup_key,
                    observable_key = COALESCE(EXCLUDED.observable_key, findings.observable_key),
                    exploit_available = EXCLUDED.exploit_available, exploit_refs = EXCLUDED.exploit_refs,
                    cwe = EXCLUDED.cwe, cvss_predicted = EXCLUDED.cvss_predicted,
                    runtime_tier = EXCLUDED.runtime_tier,
                    -- detected again after auto_resolve closed it: a regression, so reopen it
                    -- (only what enrichment itself closed; an analyst's status is never touched)
                    triage_status = CASE WHEN findings.evidence ? 'auto_resolved'
                                          AND findings.triage_status = 'resolved'
                                         THEN 'open' ELSE findings.triage_status END,
                    evidence = EXCLUDED.evidence, last_seen = now()
                """,
                {**f, "evidence": Jsonb(f.get("evidence", {})),
                 "source_tool": f.get("source_tool", "agent"),
                 "raw_ref": f.get("raw_ref"), "dedup_key": f.get("dedup_key"),
                 # .get so producers that never set it (scanners) still bind the param.
                 "observable_key": f.get("observable_key"),
                 "exploit_available": f.get("exploit_available", False),
                 "exploit_refs": Jsonb(f.get("exploit_refs") or []),
                 "cwe": f.get("cwe"), "cvss_predicted": f.get("cvss_predicted", False),
                 "runtime_tier": f.get("runtime_tier")},
            )
    return len(findings)


def auto_resolve(pg: psycopg.Connection, asset_id: str, seen: set[str], run_id: str,
                 runtime_observed: bool = True) -> int:
    """Close agent findings this assessment no longer produces: the package was upgraded or
    removed, or a better match ruled it out. Before this nothing ever closed: a finding about
    a package the host no longer had stayed open forever, and after the full-NVD/distro-first
    upgrade hundreds of earlier matches would have, too.

    Called ONLY for hosts whose package inventory is complete (absence means something only
    then). Touches only findings still 'open' (never a status an analyst set), only the
    agent's package and system findings, never the constructed eval-missing cases. A finding
    that comes back is reopened by upsert_findings.

    Ghost findings (rule runtime/...) close only when a runtime snapshot WAS observed: a
    cycle without one (agent restarting, collector off) says nothing about whether the
    process restarted."""
    keep_runtime = "" if runtime_observed else "AND coalesce(rule_id, '') NOT LIKE 'runtime/%%'"
    with pg.cursor() as cur:
        cur.execute(
            """UPDATE findings SET triage_status = 'resolved',
                   evidence = coalesce(evidence, '{}'::jsonb) || jsonb_build_object('auto_resolved',
                       jsonb_build_object('run_id', %(run)s::text, 'at', now(),
                                          'why', 'not detected in the latest complete-inventory assessment'))
               WHERE asset_id = %(a)s AND source_tool = 'agent' AND domain IN ('application', 'system')
                 AND coalesce(triage_status, 'open') = 'open'
                 AND coalesce(rule_id, '') NOT LIKE 'eval-missing-%%'
                 AND NOT (fingerprint = ANY(%(seen)s::text[])) """ + keep_runtime,
            {"a": asset_id, "seen": list(seen), "run": run_id})
        return cur.rowcount


def mark_distro_fixed(pg: psycopg.Connection, suppressed: list[dict]) -> int:
    """A finding raised before the distro verdict was known is not re-produced any more,
    so it would sit open forever looking current. Record the verdict in its evidence
    (where the console shows it); the status stays analyst-owned, as everywhere else."""
    n = 0
    with pg.cursor() as cur:
        for x in suppressed:
            cur.execute(
                """UPDATE findings SET evidence = coalesce(evidence, '{}'::jsonb) || jsonb_build_object(
                       'distro', %(v)s::jsonb, 'superseded_by_distro', true)
                   WHERE fingerprint = %(fp)s
                     AND NOT coalesce(evidence->>'superseded_by_distro', 'false')::boolean""",
                {"fp": x["fingerprint"],
                 "v": Jsonb({k: x.get(k) for k in ("verdict", "release", "source_package",
                                                   "installed", "fixed_version", "why")})})
            n += cur.rowcount
    return n


def summary(pg: psycopg.Connection) -> list[tuple]:
    with pg.cursor() as cur:
        cur.execute("SELECT domain, severity, count(*) FROM findings GROUP BY domain, severity ORDER BY 1,2")
        return cur.fetchall()


# ----------------------------------------------------- compliance (write) ----
def _append_evidence_locked(cur, run_id: str, asset_id: str, rule_id: str, record: dict) -> str:
    """Caller must hold an open transaction; the advisory lock is held until it commits."""
    cur.execute("SELECT pg_advisory_xact_lock(%s)", (EVIDENCE_LOCK_ID,))
    cur.execute("SELECT hash FROM compliance_evidence ORDER BY seq DESC LIMIT 1")
    row = cur.fetchone()
    prev = row[0] if row else evidence.GENESIS
    alg = evidence.current_alg()
    h = evidence.record_hash(prev, record, alg)
    cur.execute(
        """
        INSERT INTO compliance_evidence (run_id, asset_id, rule_id, record, prev_hash, hash, alg)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (run_id, asset_id, rule_id, Jsonb(record), prev, h, alg),
    )
    return h


def append_evidence(pg: psycopg.Connection, run_id: str, asset_id: str, rule_id: str, record: dict) -> str:
    """Append one immutable, hash-chained evidence record; return its hash.

    Before: read-the-head-then-insert on an autocommit connection, so two overlapping runs
    (the service loop plus a manual ``docker compose run enrichment``) read the same head:
    40 concurrent appends left 4 parents with two children each and verify failed. Now the
    read and the insert happen in one transaction under an advisory lock, serialised across
    processes and replicas.
    """
    with pg.transaction(), pg.cursor() as cur:
        return _append_evidence_locked(cur, run_id, asset_id, rule_id, record)


# Re-attest an UNCHANGED result at least this often (hours); 0 = append every run.
EVIDENCE_HEARTBEAT_HOURS = float(os.getenv("EVIDENCE_HEARTBEAT_HOURS", "24"))


def _attested_content(record: dict) -> str:
    """What an evidence record attests: the result and what was observed. Run ids and
    timestamps change every run and are not part of it."""
    return json.dumps({"status": record.get("status"), "evidence": record.get("evidence")},
                      sort_keys=True, default=str)


def record_compliance(pg: psycopg.Connection, run_id: str, asset_id: str, result: dict,
                      record: dict) -> tuple[str, bool]:
    """Evidence record AND the result it backs, committed together or not at all.
    Returns (evidence hash, whether a new record was appended).

    Before, they were two autocommit statements, so a crash between them left a
    result whose ``evidence_hash`` pointed at nothing, or evidence with no result.

    Append on change: enrichment re-evaluates every rule on every host every 2 minutes,
    and used to append a record each time even when nothing had changed (about 24,000
    records a day on the demo stack, burying the records that matter). Now a record is
    appended when the result or its observed evidence differs from the LATEST record
    already in the chain for this asset and rule, or when that record is older than
    EVIDENCE_HEARTBEAT_HOURS (so an unchanged result is still re-attested daily). The
    comparison reads the append-only, keyed chain itself, not the editable results table,
    so tampering with compliance_results cannot suppress a record. The result row's
    ``evaluated_at`` still moves every run: it says when the result was last confirmed.
    """
    with pg.transaction():
        with pg.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (EVIDENCE_LOCK_ID,))
            cur.execute(
                """SELECT record, hash, now() - created_at < make_interval(secs => %s)
                     FROM compliance_evidence WHERE asset_id = %s AND rule_id = %s
                    ORDER BY seq DESC LIMIT 1""",
                (EVIDENCE_HEARTBEAT_HOURS * 3600, asset_id, result["rule_id"]))
            last = cur.fetchone()
            if (EVIDENCE_HEARTBEAT_HOURS > 0 and last is not None and last[2]
                    and _attested_content(last[0]) == _attested_content(record)):
                h, appended = last[1], False
            else:
                h, appended = _append_evidence_locked(cur, run_id, asset_id, result["rule_id"], record), True
        upsert_compliance_result(pg, asset_id, run_id, result, h)
    return h, appended


def upsert_compliance_result(pg: psycopg.Connection, asset_id: str, run_id: str,
                             result: dict, evidence_hash: str) -> None:
    fp = hashlib.sha1(f"{asset_id}|{result['rule_id']}".encode(), usedforsecurity=False).hexdigest()
    with pg.cursor() as cur:
        cur.execute(
            """
            INSERT INTO compliance_results (asset_id, rule_id, benchmark, title, severity, status,
                rationale, remediation, evidence, evidence_hash, run_id, fingerprint, evaluated_at)
            VALUES (%(asset_id)s, %(rule_id)s, %(benchmark)s, %(title)s, %(severity)s, %(status)s,
                %(rationale)s, %(remediation)s, %(evidence)s, %(evidence_hash)s, %(run_id)s, %(fp)s, now())
            ON CONFLICT (fingerprint) DO UPDATE SET
                status = EXCLUDED.status, rationale = EXCLUDED.rationale,
                evidence = EXCLUDED.evidence, evidence_hash = EXCLUDED.evidence_hash,
                run_id = EXCLUDED.run_id, evaluated_at = now()
            """,
            {"asset_id": asset_id, "run_id": run_id, "fp": fp,
             "evidence": Jsonb(result.get("evidence", {})), "evidence_hash": evidence_hash,
             **{k: result.get(k) for k in ("rule_id", "benchmark", "title", "severity",
                                           "status", "rationale", "remediation")}},
        )


def evidence_rows(pg: psycopg.Connection) -> list[dict]:
    with pg.cursor() as cur:
        cur.execute("SELECT seq, record, prev_hash, hash, COALESCE(alg, 'sha256') "
                    "FROM compliance_evidence ORDER BY seq")
        return [{"seq": s, "record": rec, "prev_hash": p, "hash": h, "alg": a}
                for (s, rec, p, h, a) in cur.fetchall()]


def compliance_summary(pg: psycopg.Connection) -> list[tuple]:
    with pg.cursor() as cur:
        cur.execute("SELECT status, count(*) FROM compliance_results GROUP BY status ORDER BY 1")
        return cur.fetchall()
