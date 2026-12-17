"""NFR-SEC-04: raw telemetry is kept for TELEMETRY_RETENTION_DAYS (default 90), then purged.

What is purged, and only this:
  * TimescaleDB `telemetry_raw` rows with ingested_at older than the cut-off: whole chunks
    are dropped (drop_chunks, cheap), then the old rows left in the chunk that straddles the
    cut-off are deleted, so nothing older than the cut-off survives;
  * OpenSearch documents in the telemetry index with ingested_at older than the cut-off
    (delete_by_query; the index is one index, not one per day, so there is nothing to drop).

Findings, investigations, the audit chains and compliance evidence are not telemetry and are
never touched: they are the record of what was decided, and NFR-SEC-04 keeps them.

Every run appends one record to the action-audit chain (app/audit.py): the cut-off, the
rows/chunks/documents removed, and any error, so a purge, or a failed one, is part of the
same tamper-evident history as the actions themselves. `--dry-run` counts without deleting
and is audited too.

Run as a CronJob in the API image (chart: retention.*):  python -m app.retention
Encryption at rest is a volume property, not this job's: see PRODUCTION-DEPLOYMENT.md.
"""
from __future__ import annotations

import argparse
import json
import logging
from datetime import datetime, timedelta, timezone

import httpx
import psycopg

from . import audit
from .config import settings

log = logging.getLogger("api.retention")

TABLE = "telemetry_raw"
EVENT = "retention_purge"
ACTOR = "retention-job"


def cutoff_for(days: int, now: datetime | None = None) -> datetime:
    if days < 1:
        raise ValueError("TELEMETRY_RETENTION_DAYS must be at least 1")
    return (now or datetime.now(timezone.utc)) - timedelta(days=days)


def purge_timescale(dsn: str, cutoff: datetime, dry_run: bool = False) -> dict:
    with psycopg.connect(dsn, autocommit=True) as conn:
        exists = conn.execute("SELECT to_regclass(%s) IS NOT NULL", (TABLE,)).fetchone()[0]
        if not exists:
            return {"rows": 0, "chunks": [], "note": f"{TABLE} does not exist"}
        rows = conn.execute(f"SELECT count(*) FROM {TABLE} WHERE ingested_at < %s",
                            (cutoff,)).fetchone()[0]
        if dry_run:
            return {"rows": rows, "chunks": []}
        chunks = [r[0] for r in conn.execute(
            "SELECT drop_chunks(%s::regclass, older_than => %s)", (TABLE, cutoff)).fetchall()]
        conn.execute(f"DELETE FROM {TABLE} WHERE ingested_at < %s", (cutoff,))
        left = conn.execute(f"SELECT count(*) FROM {TABLE} WHERE ingested_at < %s",
                            (cutoff,)).fetchone()[0]
    return {"rows": rows, "chunks": chunks, "left": left}


def purge_opensearch(url: str, index: str, cutoff: datetime, dry_run: bool = False,
                     client: httpx.Client | None = None) -> dict:
    q = {"query": {"range": {"ingested_at": {"lt": cutoff.isoformat()}}}}
    c = client or httpx.Client(timeout=120, verify=settings.opensearch_verify,
                               auth=settings.opensearch_auth)
    try:
        if c.head(f"{url}/{index}").status_code == 404:
            return {"docs": 0, "note": f"index {index} does not exist"}
        if dry_run:
            r = c.post(f"{url}/{index}/_count", json=q)
            r.raise_for_status()
            return {"docs": r.json()["count"]}
        r = c.post(f"{url}/{index}/_delete_by_query",
                   params={"refresh": "true", "conflicts": "proceed"}, json=q)
        r.raise_for_status()
        body = r.json()
        return {"docs": body.get("deleted", 0), "failures": len(body.get("failures") or [])}
    finally:
        if client is None:
            c.close()


def run(days: int | None = None, dry_run: bool = False, ts_dsn: str | None = None,
        os_url: str | None = None, index: str | None = None, now: datetime | None = None) -> dict:
    days = days or settings.telemetry_retention_days
    cut = cutoff_for(days, now)
    summary = {"retention_days": days, "cutoff": cut.isoformat(), "dry_run": dry_run,
               "kept": "findings, investigations, audit chains, compliance evidence"}
    errors = []
    try:
        summary["timescale"] = purge_timescale(ts_dsn or settings.timescale_dsn, cut, dry_run)
    except Exception as e:  # noqa: BLE001 - recorded in the audit record, then re-raised below
        errors.append(f"timescale: {type(e).__name__}: {e}")
    try:
        summary["opensearch"] = purge_opensearch(os_url or settings.opensearch_url,
                                                 index or settings.telemetry_index, cut, dry_run)
    except Exception as e:  # noqa: BLE001
        errors.append(f"opensearch: {type(e).__name__}: {e}")
    if errors:
        summary["errors"] = errors
    summary["audit_hash"] = audit.append(None, EVENT if not errors else EVENT + "_failed",
                                         ACTOR, summary)
    log.info("retention: %s", json.dumps(summary, default=str))
    return summary


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--days", type=int, default=None)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    s = run(a.days, a.dry_run)
    print(json.dumps(s, indent=2, default=str))
    return 1 if s.get("errors") else 0


if __name__ == "__main__":
    raise SystemExit(main())
