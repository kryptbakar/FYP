"""The console's side of VYREX in Slack (app/slack.py): is it set up, how will it look, who is who."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request

from .. import db, slack
from .. import slackmsg as M
from ..attention import LEVELS
from ..auth_guard import current_actor
from ..config import settings

router = APIRouter(tags=["alerting"])
MANIFEST = json.loads((Path(__file__).resolve().parents[1] / "data" / "slack-manifest.json").read_text())      # pasted at api.slack.com/apps


def examples(now: datetime) -> list[dict]:
    """One message of each kind, with a machine that does not exist. Made by the code that makes the real ones."""
    t = lambda m: now - timedelta(minutes=m)  # noqa: E731
    url = (settings.console_url.rstrip("/") or "http://vyrex.example") + "/#"
    sign = lambda i, title, sev, m: {"id": i, "title": title, "severity": sev, "at": t(m)}  # noqa: E731
    c = {"id": 12, "title": "Suspected attack on lab-pc-2: Reverse Shell Started and 2 other signs", "severity": "critical", "status": "open", "assignee": None, "uid": "attack:x",
         "sla_due": now + timedelta(hours=4), "created_at": t(1), "resolved_at": None, "host": "lab-pc-2", "owner": "Computer lab", "first_at": t(3), "verdict": None, "actions": [],
         "signs": [sign(1, "Reverse Shell Started", "critical", 3), sign(2, "New Cron File Created", "medium", 2), sign(3, "New Cron File Created", "medium", 2), sign(4, "System Users Were Listed", "low", 1)],
         "first_step": "Decide whether this was a real attack"}
    ask = {"id": 5, "agent_id": "lab-pc-2", "action_type": "network_isolate", "status": "pending_approval", "approvals": [], "origin": "person"}
    later = {**c, "assignee": "ayesha", "status": "in_progress", "verdict": {"id": 9, "disposition": "ESCALATE", "line": "A shell on lab-pc-2 connected to an outside address and then installed a scheduled job.",
                                                                            "next": "Cut lab-pc-2 off from the network"}, "actions": [ask]}
    high = {"id": 40, "kind": "self_check", "severity": "high", "title": "lab-pc-3 has stopped sending", "body": "Its last event came 14 minutes ago. Until it is back, VYREX does not see what happens on it.", "at": now}
    mid = [{"title": "Outdated OpenSSL", "host": h, "level": "medium", "at": now} for h in ("lab-pc-1", "lab-pc-2")] + [{"title": "Someone looked for passwords in files", "host": "lab-pc-4", "level": "medium", "at": now}]
    day = {"counts": {"critical": 1, "high": 1, "medium": 3, "low": 10}, "low_on": [("lab-pc-2", 8), ("lab-pc-1", 2)], "open": [{**c, "assignee": "ayesha", "url": url + "case/12"}], "open_total": 1, "waiting": 1, "agents": 4, "silent": ["lab-pc-3"]}
    show, both = slack.names(), slack.two_way() or not slack.ready()
    return [{"level": "critical", "message": M.case(c, now, url + "case/12", both, show, slack.mention()), "thread": [x for x, _ in M.news(M.facts_told(c), later, now, show)]},
            {"level": "high", "message": M.single(high, url + "overview", both, show)},
            {"level": "medium", "message": M.digest(mid, 1, url + "triage", show)},
            {"level": "low", "message": M.morning(day, now, url + "overview", show)}]


@router.get("/slack", summary="Is VYREX in the SOC's Slack channel, what does it say there and when")
async def status(request: Request, who: Annotated[str, Depends(current_actor)]) -> dict:
    mine = await db.fetch_one("SELECT member, linked_at FROM slack_people WHERE username = %(u)s ORDER BY linked_at DESC LIMIT 1", {"u": who})
    n = await db.fetch_one("SELECT count(*) AS n FROM slack_people")
    return {"ready": slack.ready(), "two_way": slack.two_way(), "channel": settings.slack_channel or None, "details": "full" if slack.names() else "short",
            "morning_at": settings.slack_daily_at or None, "timezone": settings.site_timezone, "links": bool(settings.console_url), "through": settings.slack_proxy or None,
            "missing": [k for k, v in (("SLACK_BOT_TOKEN", settings.slack_bot_token), ("SLACK_CHANNEL", settings.slack_channel)) if not v],
            "ok": slack.state["ok"], "error": slack.state["error"], "at": slack.state["at"], "listening": slack.state["listening"], "team": slack.state["team"],
            "people": int((n or {}).get("n") or 0), "linked": (mine or {}).get("linked_at"), "manifest": MANIFEST, "levels": LEVELS, "examples": examples(datetime.now(timezone.utc))}


@router.post("/slack/link", summary="A code that connects my Slack account with my VYREX account")
async def link(request: Request, who: Annotated[str, Depends(current_actor)]) -> dict:
    if not slack.two_way():
        raise HTTPException(409, "VYREX does not listen in Slack here (no SLACK_APP_TOKEN)")
    # Only for whoever is really signed in: a name in a header proves nothing.
    st = request.state
    if not (getattr(st, "principal", None) or getattr(st, "signed_in", None)) or not await db.fetch_one("SELECT 1 AS x FROM users WHERE username = %(u)s", {"u": who}):
        raise HTTPException(403, "sign in with your own VYREX account first")
    return await slack.new_code(who)


@router.delete("/slack/link", summary="Take the connection with my Slack account away")
async def unlink(who: Annotated[str, Depends(current_actor)]) -> dict:
    return {"removed": bool(await db.execute("DELETE FROM slack_people WHERE username = %(u)s RETURNING member", {"u": who}))}
