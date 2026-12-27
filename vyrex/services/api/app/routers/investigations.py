"""Investigation orchestration — the async job API.

Replaces the fire-and-forget `/agent/*` pattern, which could not work: nginx caps a
proxied response at 30s (`web/console/nginx.conf`) while an LLM investigation runs
180-240s, so the console's own reverse proxy would kill the request before the answer
existed. Every endpoint here returns immediately; work happens out of band.

    POST /investigations            -> 202 {investigation_id, status}
    GET  /investigations/{id}       -> status + timings
    GET  /investigations/{id}/steps -> per-node execution trace
    GET  /investigations/{id}/report-> the verdict, once there is one

Creation writes the investigation row AND its outbox row in ONE transaction
(`db.transaction`). That is what makes an automatic trigger exactly-once: an event can
never announce work that rolled back, and work can never commit without its event.

The taxonomy (ESCALATE | MONITOR | DISMISS | INSUFFICIENT_EVIDENCE) is owned by
services/investigation-orchestrator/orchestrator/models/contracts.py. It is mirrored as
literals here rather than imported because the two services are packaged separately;
if you change it there, change it here.
"""
from __future__ import annotations

import json
import uuid
from typing import Annotated, Literal

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field

from .. import analyst, db, ratelimit
from ..auth_guard import current_actor, current_actor_source
from ..config import settings

router = APIRouter(tags=["investigations"])

DISPOSITIONS = ("ESCALATE", "MONITOR", "DISMISS", "INSUFFICIENT_EVIDENCE")
ACTIVE = ("queued", "running")


class InvestigationIn(BaseModel):
    subject_type: Literal["finding", "incident"] = "finding"
    subject_id: int
    # Lets a caller retry safely: the same key returns the same investigation instead of
    # starting a second one. Automatic triggers reuse the outbox event_key here.
    idempotency_key: str | None = None


class TriageIn(BaseModel):
    limit: int = Field(default=8, ge=1, le=20)
    # A finding with a report younger than this is not investigated again.
    fresh_hours: int = Field(default=24, ge=0, le=720)


class ReviewIn(BaseModel):
    action: Literal["accept", "reject", "override"]
    note: str | None = None
    # Only meaningful for 'override' — what the analyst decided instead. Captured as
    # training signal: these become the real labels the ML layer currently lacks.
    severity: str | None = None
    disposition: str | None = Field(default=None, description="|".join(DISPOSITIONS))


async def _get(inv_id: str) -> dict:
    row = await db.fetch_one(
        "SELECT * FROM investigations WHERE investigation_id = %s", (inv_id,)
    )
    if not row:
        raise HTTPException(status_code=404, detail="investigation not found")
    return row


async def _active_for(subject_type: str, subject_id: int) -> dict | None:
    return await db.fetch_one(
        "SELECT * FROM investigations WHERE subject_type=%s AND subject_id=%s "
        "AND status = ANY(%s) ORDER BY created_at DESC LIMIT 1",
        (subject_type, subject_id, list(ACTIVE)),
    )


@router.post("/investigations", status_code=202,
             summary="Request an investigation (returns immediately; poll for the result)")
async def create_investigation(
    body: InvestigationIn,
    response: Response,
    # Resolved from the AUTHENTICATED principal; the x-analyst header is honoured only in
    # the dev/demo path where no identity exists to contradict it. See auth_guard.actor.
    who: Annotated[str, Depends(current_actor)] = "anonymous",
    who_src: Annotated[str, Depends(current_actor_source)] = "none",
) -> dict:
    """202 Accepted, always fast. The graph runs out of band.

    Idempotent by design. Asking twice for the same subject returns the run already in
    flight rather than starting a competing one — enforced by a partial unique index, so
    two concurrent callers cannot both win the race.
    """
    subject = await db.fetch_one(
        "SELECT id FROM findings WHERE id=%s" if body.subject_type == "finding"
        else "SELECT id FROM incidents WHERE id=%s",
        (body.subject_id,),
    )
    if not subject:
        raise HTTPException(status_code=404, detail=f"{body.subject_type} {body.subject_id} not found")

    existing = await _active_for(body.subject_type, body.subject_id)
    if existing is None:
        # Admission control, only on genuinely NEW work. A caller polling an in-flight
        # subject gets the existing run below without spending any allowance — otherwise
        # the idempotent path would punish the well-behaved client.
        #
        # This endpoint returns in milliseconds but commits the orchestrator to ~2 minutes
        # of serial inference, so the cost is invisible at the edge. See app/ratelimit.py.
        depth = await db.fetch_one(
            "SELECT count(*) AS n FROM investigation_outbox WHERE status <> 'sent'")
        try:
            ratelimit.check_queue_depth(int((depth or {}).get("n", 0)),
                                        settings.investigation_max_queue)
            # Rate-limit the AUTHENTICATED identity. Keying on the client-supplied header
            # would let one caller reset their own allowance by changing a string, which
            # is not a rate limit at all.
            ratelimit.check_window(who,
                                   settings.investigation_rate_limit,
                                   settings.investigation_rate_window_s)
        except ratelimit.RateLimited as e:
            raise HTTPException(status_code=429, detail=e.detail,
                                headers={"Retry-After": str(e.retry_after)}) from e

    if existing:
        response.status_code = 200
        return {"investigation_id": existing["investigation_id"], "status": existing["status"],
                "existing": True, "detail": "an investigation for this subject is already in flight"}

    out = await open_investigation(body.subject_type, body.subject_id, who, who_src, key=body.idempotency_key)
    if out.get("existing"):
        response.status_code = 200
    return out


async def open_investigation(subject_type: str, subject_id: int, who: str, who_src: str = "none",
                             trigger: str = "manual", key: str | None = None) -> dict:
    """The row and its outbox entry, in one transaction."""
    inv_id = str(uuid.uuid4())
    key = key or f"{trigger}:{subject_type}:{subject_id}:{inv_id}"
    payload = {"subject_type": subject_type, "subject_id": subject_id,
               "trigger_type": trigger, "requested_by": who, "identity_source": who_src}
    try:
        async with db.transaction() as conn:
            await db.tx_execute(
                conn,
                """INSERT INTO investigations
                     (investigation_id, subject_type, subject_id, trigger_type,
                      status, idempotency_key, requested_by)
                   VALUES (%s,%s,%s,%s,'queued',%s,%s)""",
                (inv_id, subject_type, subject_id, trigger, key, who),
            )
            # Same transaction: the orchestrator can never see a request whose
            # investigation row did not commit.
            await db.tx_execute(
                conn,
                """INSERT INTO investigation_outbox
                     (event_key, subject_type, subject_id, trigger_type, payload)
                   VALUES (%s,%s,%s,%s,%s)
                   ON CONFLICT (event_key) DO NOTHING""",
                (key, subject_type, subject_id, trigger, json.dumps(payload)),
            )
    except psycopg.errors.UniqueViolation:
        # Lost a race against a concurrent request; hand back the winner.
        existing = await _active_for(subject_type, subject_id)
        if existing:
            return {"investigation_id": existing["investigation_id"], "status": existing["status"],
                    "existing": True, "detail": "raced with a concurrent request"}
        raise
    return {"investigation_id": inv_id, "status": "queued"}


async def notify_escalations() -> int:
    """One notification per finding or incident a finished investigation says to escalate.

    Written here and not by the orchestrator, whose database role may not write
    notifications. The dedup key makes it safe to call as often as anyone likes.
    """
    rows = await db.fetch(
        """INSERT INTO notifications (dedup_key, kind, severity, title, body, ref_type, ref_id)
           SELECT DISTINCT ON (i.subject_type, i.subject_id)
                  'agent:escalate:' || CASE i.subject_type WHEN 'finding' THEN '' ELSE i.subject_type || ':' END
                    || i.subject_id,
                  -- Escalate means "somebody must act now", so it is never less than high: a small
                  -- model that wrote ESCALATE and LOW made an alert that no channel sent on.
                  'agent', CASE lower(r.recommended_severity) WHEN 'critical' THEN 'critical' ELSE 'high' END,
                  'Investigation says escalate: ' || left(COALESCE(f.title, n.title, i.subject_type || ' ' || i.subject_id), 80),
                  -- the facts and the first step, not the model's paragraph
                  COALESCE(NULLIF(r.brief->>'in_one_line', '') || E'\nNext: ' || COALESCE(r.brief->'next_steps'->>0, 'read the report'), r.summary),
                  i.subject_type, i.subject_id::text
           FROM investigations i
           JOIN triage_reports r USING (investigation_id)
           LEFT JOIN findings f ON i.subject_type = 'finding' AND f.id = i.subject_id
           LEFT JOIN incidents n ON i.subject_type = 'incident' AND n.id = i.subject_id
           WHERE COALESCE(r.analyst_disposition, r.recommended_disposition) = 'ESCALATE'
             AND COALESCE(r.analyst_action, '') <> 'reject'
             AND i.finished_at > now() - interval '7 days'
           ORDER BY i.subject_type, i.subject_id, i.finished_at DESC
           ON CONFLICT (dedup_key) DO NOTHING RETURNING id""")
    return len(rows)


@router.post("/investigations/triage", status_code=202,
             summary="Investigate the highest-risk open findings that have no recent report")
async def triage(
    body: TriageIn,
    who: Annotated[str, Depends(current_actor)] = "anonymous",
    who_src: Annotated[str, Depends(current_actor_source)] = "none",
) -> dict:
    """The queue version of the old one-shot AI triage: every verdict now comes from a full
    investigation, with frozen evidence, checked citations and the rule check. Stops at the
    queue limits and says what it left, so a schedule can call it and pick up the rest later."""
    notified = await notify_escalations()
    rows = await db.fetch(
        """SELECT f.id, f.title, f.asset_id, f.severity, f.risk_score FROM findings f
           WHERE f.risk_score IS NOT NULL AND COALESCE(f.triage_status, 'open') = 'open'
             AND NOT EXISTS (SELECT 1 FROM investigations i
                             WHERE i.subject_type = 'finding' AND i.subject_id = f.id
                               AND (i.status = ANY(%s) OR (i.status IN ('completed', 'partial')
                                    AND i.finished_at > now() - make_interval(hours => %s))))
           ORDER BY f.risk_score DESC, f.id LIMIT %s""",
        (list(ACTIVE), body.fresh_hours, body.limit))
    queued, stopped = [], None
    for f in rows:
        try:
            out = await create_investigation(
                InvestigationIn(subject_type="finding", subject_id=f["id"]), Response(), who, who_src)
        except HTTPException as e:
            if e.status_code == 429:
                stopped = str(e.detail)
                break
            if e.status_code == 404:        # deleted since the query
                continue
            raise
        queued.append(dict(f) | {"investigation_id": out["investigation_id"], "status": out["status"]})
    return {"queued": queued, "considered": len(rows), "left_for_later": len(rows) - len(queued),
            "stopped_by": stopped, "escalations_notified": notified}


# The disagreement queue (survey: validation as a system property). Each condition reads the
# rubric_check the validator stores on every report (orchestrator graph.guard_rubric).
REVIEW = {
    "disagree": "(r.rubric_check->>'agrees')::boolean IS FALSE",
    "floor": "COALESCE((r.rubric_check->>'floor_applied')::boolean, false)",
    "withheld": "COALESCE((r.rubric_check->>'dismissal_withheld')::boolean, false)",
    "single": "COALESCE((r.rubric_check->'stability'->>'single_point')::boolean, false)",
}
REVIEW["any"] = "(" + " OR ".join(REVIEW[k] for k in ("disagree", "floor", "withheld")) + ")"


@router.get("/investigations", summary="List investigations (newest first)")
async def list_investigations(status: str | None = None, limit: int = 50,
                              review: Literal["disagree", "floor", "withheld", "single", "any"] | None = None,
                              pending: bool = True) -> list[dict]:
    """`review` lists only reports an analyst should look at: the model and the rubric rules
    disagree, the rules' floor raised the verdict, a model DISMISS was withheld, or the rules'
    verdict rests on a single evidence item. `pending` (default) hides ones already reviewed."""
    where, args = [], []
    if review:
        where.append(REVIEW[review])
        if pending:
            where.append("r.analyst_action IS NULL")
    if status:
        where.append("i.status = %s")
        args.append(status)
    return await db.fetch(
        f"""SELECT i.*, r.recommended_disposition, r.analyst_action,
                   r.rubric_check->>'disposition' AS rules_disposition,
                   r.rubric_check->>'model_disposition' AS model_disposition,
                   r.rubric_check->>'rule' AS rules_rule,
                   COALESCE(f.title, n.title) AS subject_title, COALESCE(f.asset_id, n.host) AS subject_host
              FROM investigations i {"" if review else "LEFT "}JOIN triage_reports r USING (investigation_id)
              LEFT JOIN findings f ON i.subject_type = 'finding' AND f.id = i.subject_id
              LEFT JOIN incidents n ON i.subject_type = 'incident' AND n.id = i.subject_id
             {"WHERE " + " AND ".join(where) if where else ""} ORDER BY i.created_at DESC LIMIT %s""",
        (*args, limit))


@router.get("/investigations/review-counts", summary="Size of the disagreement queue")
async def review_counts() -> dict:
    """Per condition: reports awaiting an analyst (pending) and all reports (total)."""
    cols = ", ".join(f"count(*) FILTER (WHERE {c}) AS {k}_total, "
                     f"count(*) FILTER (WHERE {c} AND r.analyst_action IS NULL) AS {k}_pending"
                     for k, c in REVIEW.items())
    row = await db.fetch_one(f"SELECT count(*) AS reports, {cols} FROM triage_reports r") or {}
    return {"reports": row.get("reports", 0),
            **{k: {"pending": row.get(f"{k}_pending", 0), "total": row.get(f"{k}_total", 0)} for k in REVIEW}}


@router.get("/investigations/{investigation_id}", summary="One investigation's status")
async def get_investigation(investigation_id: str) -> dict:
    return await _get(investigation_id)


@router.get("/investigations/{investigation_id}/steps",
            summary="Per-node execution trace (what ran, what was skipped, and why)")
async def get_steps(investigation_id: str) -> list[dict]:
    await _get(investigation_id)
    return await db.fetch(
        "SELECT * FROM investigation_steps WHERE investigation_id=%s "
        "ORDER BY started_at NULLS LAST, id", (investigation_id,))


@router.get("/investigations/{investigation_id}/evidence",
            summary="The frozen facts the report is allowed to cite")
async def get_evidence(investigation_id: str) -> list[dict]:
    await _get(investigation_id)
    return await db.fetch(
        "SELECT * FROM investigation_evidence WHERE investigation_id=%s ORDER BY citation_id",
        (investigation_id,))


@router.get("/investigations/{investigation_id}/report", summary="The verdict, once there is one")
async def get_report(investigation_id: str) -> dict:
    inv = await _get(investigation_id)
    row = await db.fetch_one(
        "SELECT * FROM triage_reports WHERE investigation_id=%s", (investigation_id,))
    if not row:
        # Not an error — the caller is polling and the answer isn't ready. Saying so
        # explicitly beats a 404, which reads as "wrong id".
        raise HTTPException(status_code=409,
                            detail=f"no report yet; investigation is '{inv['status']}'")
    return row


@router.post("/investigations/{investigation_id}/cancel", summary="Cancel a queued/running run")
async def cancel(investigation_id: str, who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    inv = await _get(investigation_id)
    if inv["status"] not in ACTIVE:
        raise HTTPException(status_code=409,
                            detail=f"cannot cancel an investigation that is '{inv['status']}'")
    await db.execute(
        "UPDATE investigations SET status='cancelled', finished_at=now() WHERE investigation_id=%s",
        (investigation_id,))
    return {"investigation_id": investigation_id, "status": "cancelled"}


@router.post("/investigations/{investigation_id}/retry",
             summary="Re-run a finished investigation (creates a new one)")
async def retry(investigation_id: str, response: Response,
                who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    inv = await _get(investigation_id)
    if inv["status"] in ACTIVE:
        raise HTTPException(status_code=409, detail="that investigation is still in flight")
    return await create_investigation(
        InvestigationIn(subject_type=inv["subject_type"], subject_id=inv["subject_id"]),
        response, who)


@router.post("/investigations/{investigation_id}/review",
             summary="Analyst accepts, rejects or overrides the verdict")
async def review(investigation_id: str, body: ReviewIn,
                 who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    """Analyst judgement on a report.

    Deliberately recorded even when the analyst simply accepts: an accepted verdict is
    as much a label as a corrected one, and the evaluation needs both.

    `reviewed_by` is the AUTHENTICATED principal. These rows are the closest thing the
    project has to analyst ground truth and they feed the retraining loop, so an identity
    a caller could set with a header would let anyone attribute a judgement to a
    colleague — and the resulting label would be worse than no label.
    """
    await _get(investigation_id)
    if body.disposition and body.disposition not in DISPOSITIONS:
        raise HTTPException(status_code=422,
                            detail=f"disposition must be one of {DISPOSITIONS}")
    row = await db.execute(
        """UPDATE triage_reports
              SET analyst_action=%s, analyst_note=%s, analyst_severity=%s,
                  analyst_disposition=%s, reviewed_by=%s, reviewed_at=now()
            WHERE investigation_id=%s
        RETURNING investigation_id, analyst_action, reviewed_by, reviewed_at""",
        (body.action, body.note, body.severity, body.disposition, who, investigation_id))
    if not row:
        raise HTTPException(status_code=409, detail="there is no report to review yet")
    return row


@router.get("/findings/{finding_id}/investigations", summary="Investigations for one finding")
async def for_finding(finding_id: int) -> list[dict]:
    return await db.fetch(
        "SELECT * FROM investigations WHERE subject_type='finding' AND subject_id=%s "
        "ORDER BY created_at DESC", (finding_id,))


@router.get("/incidents/{incident_id}/investigations", summary="Investigations for one incident")
async def for_incident(incident_id: int) -> list[dict]:
    return await db.fetch(
        "SELECT * FROM investigations WHERE subject_type='incident' AND subject_id=%s "
        "ORDER BY created_at DESC", (incident_id,))


@router.get("/orchestrator/status", summary="Is the orchestration pipeline healthy?")
async def orchestrator_status() -> dict:
    """Queue depth and outcome counts.

    `pending_outbox` is the number that matters operationally: if it grows without
    bound the relay or the orchestrator has stopped consuming, and investigations are
    being requested but never run — a failure that is otherwise silent.
    """
    by_status = await db.fetch(
        "SELECT status, count(*) AS n FROM investigations GROUP BY status")
    outbox = await db.fetch(
        "SELECT status, count(*) AS n FROM investigation_outbox GROUP BY status")
    oldest = await db.fetch_one(
        "SELECT min(created_at) AS oldest FROM investigation_outbox WHERE status='pending'")
    return {
        "investigations": {r["status"]: r["n"] for r in by_status},
        "outbox": {r["status"]: r["n"] for r in outbox},
        "pending_outbox": next((r["n"] for r in outbox if r["status"] == "pending"), 0),
        "oldest_pending": (oldest or {}).get("oldest"),
        "analyst": await analyst.state(),
    }
