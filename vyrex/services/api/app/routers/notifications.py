"""The alert inbox. What becomes an alert is decided in app/attention.py and raised, each once, by
the duty loop (app/duty.py)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .. import auth_guard, db, duty, selfcheck

router = APIRouter(tags=["notifications"])

@router.post("/notifications/refresh", summary="Raise new alerts now (this also happens by itself every few seconds)")
async def refresh() -> dict:
    return {"created": await duty.alerts()}


@router.get("/notifications", summary="List alerts (unacknowledged first)")
async def list_notifications(
    unacked: Annotated[bool, Query(description="only unacknowledged")] = False,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[dict]:
    where = "WHERE NOT acknowledged" if unacked else ""
    return await db.fetch(
        f"SELECT id, kind, severity, title, body, ref_type, ref_id, acknowledged, created_at "
        f"FROM notifications {where} ORDER BY acknowledged, created_at DESC LIMIT %(l)s",
        {"l": limit},
    )


class Message(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    body: str = Field(default="", max_length=1000)
    severity: str = Field(default="info", pattern="^(info|low|medium|high|critical)$")
    key: str = Field(default="", max_length=120, description="the same key says it once a day")
    repeat: str = Field(default="daily", pattern="^(daily|never)$", description="never: the same key says it once, ever")


@router.post("/notifications", summary="Leave a message for the SOC (used by the automation engine)")
async def leave_message(m: Message, who: Annotated[str, Depends(auth_guard.current_actor)]) -> dict:
    """It appears with the alerts and leaves through the same channels by the same rules. The same
    key is said once a day, so a workflow that runs every five minutes does not repeat itself."""
    key = f"msg:{m.key or m.title}:{duty._today() if m.repeat == 'daily' else 'once'}"
    new = await duty._note(key, "automation" if who == "n8n" else "message", m.severity, m.title, m.body, "message", who)
    return {"new": new, "title": m.title, "severity": m.severity}


@router.get("/self-check", summary="Is VYREX itself all right: agents, detector, stores, logs, certificates, disk")
async def self_check() -> dict:
    return await selfcheck.status()


@router.post("/notifications/{notification_id}/ack", summary="Acknowledge an alert")
async def ack(notification_id: int) -> dict:
    row = await db.execute(
        "UPDATE notifications SET acknowledged = true WHERE id = %(id)s RETURNING id, acknowledged",
        {"id": notification_id},
    )
    if not row:
        raise HTTPException(404, "alert not found")
    return row
