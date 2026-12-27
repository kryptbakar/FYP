"""Alert channels, the rules that say which alert goes where, and the delivery log.

The sending itself is app/delivery.py; the duty loop (app/duty.py) calls it every few seconds, so
nobody has to press "dispatch".
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from .. import db, delivery, slack

router = APIRouter(tags=["alerting"])

SEVERITIES = ("critical", "high", "medium", "low", "info")


# ------------------------------------------------------------------ channels ---
class ChannelIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    type: str = "webhook"
    target: str = Field(min_length=1, max_length=500)
    # A channel receives nothing until a rule points to it. One is made with it, for alerts of this
    # severity and above; null = none, when the rules are written by hand.
    min_severity: str | None = "high"


@router.get("/alert-channels", summary="List alert channels")
async def list_channels() -> list[dict]:
    off = await delivery.absent()
    rows = await db.fetch("""SELECT c.id, c.name, c.type, c.target, c.enabled, c.created_at, d.status AS last_status, d.detail AS last_detail, d.at AS last_at,
               (SELECT count(*) FROM alert_rules r WHERE r.channel_id = c.id AND r.enabled) AS rules
        FROM alert_channels c LEFT JOIN LATERAL (SELECT status, detail, COALESCE(delivered_at, created_at) AS at FROM alert_deliveries
            WHERE channel_id = c.id AND attempts > 0 ORDER BY id DESC LIMIT 1) d ON true ORDER BY c.id""")
    return [{**r, "waiting": None if r["id"] not in off else "Slack is not set up on this server" if r["type"] == slack.TYPE else
             "n8n is not installed here; alerts start to go to it when it is"} for r in rows]


@router.get("/alert-channels/setup", summary="Is mail set up on this server?")
async def setup() -> dict:
    return delivery.describe()


@router.post("/alert-channels", summary="Add an alert channel")
async def add_channel(c: ChannelIn) -> dict:
    if c.type not in delivery.CHANNEL_TYPES:
        raise HTTPException(400, f"unknown type; allowed: {sorted(delivery.CHANNEL_TYPES)}")
    if why := delivery.target_problem(c.type, c.target):
        raise HTTPException(400, why)
    if c.min_severity is not None and c.min_severity.lower() not in SEVERITIES:
        raise HTTPException(400, f"unknown severity; allowed: {', '.join(SEVERITIES)}")
    row = await db.execute(
        "INSERT INTO alert_channels (name, type, target) VALUES (%(n)s,%(t)s,%(tg)s) "
        "RETURNING id, name, type, target, enabled",
        {"n": c.name.strip(), "t": c.type, "tg": c.target.strip()}) or {}
    if row and c.min_severity is not None:
        await db.execute("INSERT INTO alert_rules (name, min_severity, channel_id) VALUES (%(n)s, %(s)s, %(c)s)",
                         {"n": f"{c.min_severity.lower()} and above to {c.name.strip()}"[:120], "s": c.min_severity.lower(), "c": row["id"]})
    return row


class ChannelPatch(BaseModel):
    enabled: bool


@router.patch("/alert-channels/{channel_id}", summary="Enable/disable a channel")
async def patch_channel(channel_id: int, p: ChannelPatch) -> dict:
    row = await db.execute(
        "UPDATE alert_channels SET enabled=%(e)s WHERE id=%(id)s RETURNING id, name, enabled",
        {"e": p.enabled, "id": channel_id})
    if not row:
        raise HTTPException(404, "channel not found")
    return row


@router.post("/alert-channels/{channel_id}/test", summary="Send a test alert to a channel")
async def test_channel(channel_id: int) -> dict:
    ch = await db.fetch_one("SELECT id, name, type, target FROM alert_channels WHERE id=%(id)s", {"id": channel_id})
    if not ch:
        raise HTTPException(404, "channel not found")
    return await delivery.test(ch)


# --------------------------------------------------------------------- rules ---
class RuleIn(BaseModel):
    name: str
    min_severity: str = "high"
    kind: str | None = None
    channel_id: int


@router.get("/alert-rules", summary="List routing rules")
async def list_rules() -> list[dict]:
    return await db.fetch(
        """SELECT r.id, r.name, r.min_severity, r.kind, r.channel_id, r.enabled, c.name AS channel_name
           FROM alert_rules r LEFT JOIN alert_channels c ON c.id = r.channel_id ORDER BY r.id""")


@router.post("/alert-rules", summary="Add a routing rule")
async def add_rule(r: RuleIn) -> dict:
    if r.min_severity.lower() not in SEVERITIES:
        raise HTTPException(400, f"unknown severity; allowed: {', '.join(SEVERITIES)}")
    if not await db.fetch_one("SELECT 1 AS x FROM alert_channels WHERE id=%(i)s", {"i": r.channel_id}):
        raise HTTPException(404, "channel not found")
    return await db.execute(
        "INSERT INTO alert_rules (name, min_severity, kind, channel_id) VALUES (%(n)s,%(s)s,%(k)s,%(c)s) "
        "RETURNING id, name, min_severity, kind, channel_id, enabled",
        {"n": r.name, "s": r.min_severity.lower(), "k": r.kind, "c": r.channel_id}) or {}


class RulePatch(BaseModel):
    enabled: bool


@router.patch("/alert-rules/{rule_id}", summary="Enable/disable a routing rule")
async def patch_rule(rule_id: int, p: RulePatch) -> dict:
    row = await db.execute("UPDATE alert_rules SET enabled=%(e)s WHERE id=%(i)s RETURNING id, name, enabled", {"e": p.enabled, "i": rule_id})
    if not row:
        raise HTTPException(404, "rule not found")
    return row


# ----------------------------------------------------------------- dispatch ---
@router.post("/alerts/dispatch", summary="Send what is waiting now (this also happens by itself every few seconds)")
async def dispatch() -> dict:
    return await delivery.run()


@router.get("/alert-deliveries", summary="Delivery log")
async def deliveries(limit: Annotated[int, Query(ge=1, le=500)] = 50) -> list[dict]:
    return await db.fetch(
        "SELECT id, channel_name, subject, status, detail, attempts, next_try_at, delivered_at, notification_id, created_at "
        "FROM alert_deliveries ORDER BY id DESC LIMIT %(l)s", {"l": limit})
