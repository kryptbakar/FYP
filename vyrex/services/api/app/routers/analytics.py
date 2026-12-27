"""Security analytics — MITRE ATT&CK coverage and risk-posture trends.

Two things buyers and managers expect: a Navigator-style picture of *which techniques the running
rules watch for, which were seen, and which weaknesses nobody watches* (app/attack.py), and a *trend* line that answers
"is our posture getting better?" — not just a single point in time.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Query

from .. import attack, db
from . import detrules

router = APIRouter(tags=["analytics"])

@router.get("/attack/coverage", summary="Per ATT&CK technique: rules that watch for it, what was seen, which weaknesses could be used that way")
async def attack_coverage() -> dict:
    worker = await detrules._worker()
    return {**await attack.coverage(worker["alive"]), "why_not": worker["why_not"]}


@router.get("/attack/techniques", summary="The name and tactics of every ATT&CK technique, from the copy that ships with VYREX")
async def attack_techniques() -> dict:
    return {"version": attack.VERSION, "notice": attack.NOTICE, "tactics": attack.TACTICS, "techniques": attack.TECHNIQUES, "replaced": attack.REPLACED}


# ---------------------------------------------------------------- posture trend ---
async def _take_snapshot() -> dict:
    agg = await db.fetch_one(
        # Open findings: closed ones used to be counted, so the trend could only go up.
        """SELECT count(*) FILTER (WHERE risk_score IS NOT NULL) AS open_findings,
                  count(*) FILTER (WHERE kev) AS kev,
                  count(*) FILTER (WHERE risk_score>=80) AS critical,
                  count(*) FILTER (WHERE risk_score>=60 AND risk_score<80) AS high,
                  count(*) FILTER (WHERE COALESCE(exploit_available,false)) AS exploit_available,
                  round(avg(risk_score),1) AS avg_risk
           FROM findings WHERE COALESCE(triage_status, 'open') NOT IN ('false_positive', 'risk_accepted', 'mitigated', 'resolved')""")
    comp = await db.fetch("SELECT status, count(*) AS n FROM compliance_results GROUP BY status")
    bs = {r["status"]: r["n"] for r in comp}
    graded = (bs.get("pass", 0) + bs.get("fail", 0) + bs.get("partial", 0)) or 1
    cpct = round(bs.get("pass", 0) / graded * 100, 1)
    a = agg or {}
    await db.execute(
        """INSERT INTO posture_snapshots (snap_date, open_findings, kev, critical, high,
               exploit_available, avg_risk, compliance_pct)
           VALUES (current_date, %(of)s,%(kev)s,%(crit)s,%(high)s,%(expl)s,%(avg)s,%(cpct)s)
           ON CONFLICT (snap_date) DO UPDATE SET open_findings=EXCLUDED.open_findings, kev=EXCLUDED.kev,
               critical=EXCLUDED.critical, high=EXCLUDED.high, exploit_available=EXCLUDED.exploit_available,
               avg_risk=EXCLUDED.avg_risk, compliance_pct=EXCLUDED.compliance_pct""",
        {"of": a.get("open_findings", 0), "kev": a.get("kev", 0), "crit": a.get("critical", 0),
         "high": a.get("high", 0), "expl": a.get("exploit_available", 0),
         "avg": float(a.get("avg_risk") or 0), "cpct": cpct},
    )
    return {"snapshotted": True}


@router.post("/posture/snapshot", summary="Capture today's posture snapshot (idempotent per day)")
async def snapshot() -> dict:
    return await _take_snapshot()


@router.get("/posture/trends", summary="Posture trend over time (daily snapshots)")
async def trends(days: Annotated[int, Query(ge=1, le=365)] = 90) -> list[dict]:
    sel = ("SELECT snap_date, open_findings, kev, critical, high, exploit_available, "
           "avg_risk, compliance_pct FROM posture_snapshots")
    rows = await db.fetch(
        f"{sel} WHERE snap_date >= current_date - %(d)s ORDER BY snap_date", {"d": days})

    # Snapshot today if today is missing — NOT merely when the table is empty.
    #
    # The empty-table version left this feature silently dead. A single all-zero row
    # written on 2026-08-20 (correctly: nothing was scored yet) satisfied `if not rows`
    # forever after, so no snapshot was taken for the next ten days and the trend was a
    # flat line at zero that looked like "posture never changed" rather than "posture was
    # never measured". Nothing else in the stack calls /posture/snapshot on a schedule,
    # so this endpoint is the only thing that can keep the series alive.
    #
    # A GET with a write is deliberate and was already the pattern here: the insert is
    # idempotent per day (ON CONFLICT on snap_date), so concurrent readers converge on one
    # row and re-reads are free.
    if not any(r["snap_date"] == date.today() for r in rows):
        await _take_snapshot()
        rows = await db.fetch(
            f"{sel} WHERE snap_date >= current_date - %(d)s ORDER BY snap_date", {"d": days})
    return rows
