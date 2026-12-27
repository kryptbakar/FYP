"""Read the scanner reports people hand in (POST /scans) into findings."""
from __future__ import annotations

import logging
from datetime import datetime, timezone

import psycopg

import db
import scanners

log = logging.getLogger("enrichment.scans")


def waiting(pg: psycopg.Connection) -> list[dict]:
    with pg.cursor(row_factory=psycopg.rows.dict_row) as cur:
        cur.execute("SELECT to_regclass('scan_imports') AS t")
        if cur.fetchone()["t"] is None:
            return []
        cur.execute("SELECT id FROM scan_imports WHERE status = 'waiting' ORDER BY id")
        return cur.fetchall()


def host_names(pg: psycopg.Connection) -> dict[str, str]:
    """Every name and address a known machine goes by -> its id."""
    with pg.cursor() as cur:
        cur.execute("SELECT host_id, hostname, ip FROM assets")
        out = {}
        for host, name, ip in cur.fetchall():
            for k in (ip, name, host):
                if k:
                    out[str(k).split("/")[0].lower()] = host
        return out


def read(pg: psycopg.Connection, matcher, scan_id: int) -> tuple[int, int]:
    """(findings written, findings closed). Marks the import done, or failed with the reason."""
    with pg.cursor(row_factory=psycopg.rows.dict_row) as cur:
        cur.execute("SELECT * FROM scan_imports WHERE id = %s AND status = 'waiting'", (scan_id,))
        job = cur.fetchone()
    if not job:
        return 0, 0
    try:
        known = host_names(pg)
        asset = known.get(job["asset_id"].lower(), job["asset_id"])
        report = job["report"]
        if job["tool"] == "trivy":
            findings = scanners.parse_trivy(report, asset, matcher)
            scope = str(report.get("ArtifactName") or "")
        else:
            findings = scanners.parse_nuclei(report, asset, matcher, known)
            scope = None
        hosts = sorted({f["asset_id"] for f in findings} | ({asset} if job["complete"] else set()))
        with pg.transaction():
            for h in hosts:
                with pg.cursor() as cur:          # a machine with an agent keeps what the agent said about it
                    cur.execute("""INSERT INTO assets (host_id, hostname, os, last_seen) VALUES (%s, %s, 'scanned', %s)
                                   ON CONFLICT (host_id) DO NOTHING""", (h, h, datetime.now(timezone.utc)))
            unique = {f["fingerprint"]: f for f in findings}
            db.upsert_findings(pg, list(unique.values()))
            closed = close_gone(pg, job, hosts, set(unique), scope) if job["complete"] else 0
            with pg.cursor() as cur:
                cur.execute("""UPDATE scan_imports SET status = 'done', found = %s, closed = %s, hosts = %s, report = NULL,
                                      done_at = now() WHERE id = %s""", (len(unique), closed, hosts, scan_id))
        log.info("scan %s (%s): %d finding(s) on %s, %d closed", scan_id, job["tool"], len(unique), ", ".join(hosts) or "-", closed)
        return len(unique), closed
    except Exception as e:  # noqa: BLE001 - one unreadable report must not stop the next, and its owner must see why
        log.exception("scan %s could not be read", scan_id)
        with pg.cursor() as cur:
            cur.execute("UPDATE scan_imports SET status = 'failed', note = %s, done_at = now() WHERE id = %s",
                        (f"could not be read: {type(e).__name__}: {e}"[:400], scan_id))
        return 0, 0


def close_gone(pg: psycopg.Connection, job: dict, hosts: list[str], seen: set[str], scope: str | None) -> int:
    """Close what an earlier scan of the same thing found and this one no longer names. A status
    a person set stays; upsert_findings reopens a finding that comes back."""
    with pg.cursor() as cur:
        cur.execute(
            """UPDATE findings SET triage_status = 'resolved',
                      evidence = coalesce(evidence, '{}'::jsonb) || jsonb_build_object('auto_resolved', jsonb_build_object(
                          'run_id', %(run)s::text, 'at', now(), 'why', 'not found by the latest scan'))
                WHERE asset_id = ANY(%(hosts)s) AND source_tool = %(tool)s
                  AND coalesce(triage_status, 'open') = 'open'
                  AND (%(scope)s::text IS NULL OR evidence->>'artifact' = %(scope)s::text)
                  AND NOT (fingerprint = ANY(%(seen)s::text[]))""",
            {"run": f"scan-{job['id']}", "hosts": hosts, "tool": job["tool"], "scope": scope, "seen": list(seen)})
        return cur.rowcount
