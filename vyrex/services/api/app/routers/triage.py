"""Finding lifecycle & risk acceptance (DefectDojo pattern) + alert correlation
(agentic-soc-platform pattern).

Two capabilities the references have that a raw findings list lacks:

1. **Lifecycle / risk acceptance** — a finding isn't just open/closed; an analyst triages it
   to false-positive / risk-accepted (with an expiry) / mitigated / resolved, and those leave
   the active queue. This is the core value of a vuln-management platform over a scanner dump.

2. **Correlation -> auto-incident** — what belongs together on one host becomes one case
   (app/cases.py), instead of an analyst hand-creating it.

The duty loop (app/duty.py) opens a finding again when its acceptance runs out, and when an attack
that was marked dealt with happens again.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .. import cases, db
from ..auth_guard import current_actor

router = APIRouter(tags=["triage"])

# Active (in-queue) vs closed (triaged-away) lifecycle states.
CLOSED_STATES = {"false_positive", "risk_accepted", "mitigated", "resolved"}
VALID_STATES = {"open", "triaged", "investigating"} | CLOSED_STATES


class TriageIn(BaseModel):
    status: str
    note: str | None = None
    risk_accepted_until: date | None = None


@router.post("/findings/{finding_id}/triage", summary="Set finding lifecycle state / accept risk")
async def triage(finding_id: int, t: TriageIn,
                 who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    if t.status not in VALID_STATES:
        raise HTTPException(400, f"invalid status; allowed: {sorted(VALID_STATES)}")
    if t.status == "risk_accepted" and not t.risk_accepted_until:
        raise HTTPException(400, "risk_accepted requires risk_accepted_until (an expiry date)")
    if t.risk_accepted_until and t.risk_accepted_until < datetime.now(timezone.utc).date():
        raise HTTPException(400, "risk_accepted_until is in the past")
    row = await db.execute(
        """UPDATE findings
           SET triage_status=%(s)s, triage_note=%(n)s, triaged_by=%(by)s, triaged_at=now(),
               risk_accepted_until=%(rau)s
           WHERE id=%(id)s
           RETURNING id, triage_status, risk_accepted_until, triaged_by, triaged_at""",
        {"s": t.status, "n": t.note, "by": who or "analyst",
         "rau": t.risk_accepted_until, "id": finding_id},
    )
    if not row:
        raise HTTPException(404, "finding not found")
    return row


# ----------------------------------------------------------------- correlation ---
class CorrelateIn(BaseModel):
    min_score: float = Field(60.0, ge=0, le=100)
    window_hours: int = Field(24, ge=1, le=720)


@router.post("/incidents/correlate", summary="Turn findings into cases now (this also happens by itself every few seconds)")
async def correlate(c: CorrelateIn,
                    who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    """See app/cases.py for what becomes a case. Safe to call at any time: a finding that is already
    in a case is left alone, and a new sign on a host joins the case that is open for it."""
    return await cases.build(who or cases.AUTO, c.min_score, c.window_hours)
