"""E-mails that people at the site reported (app/mailbox.py): the list, one message, and a person's decision."""
from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .. import db, mailbox
from ..auth_guard import current_actor
from ..config import settings

router = APIRouter(prefix="/mail-reports", tags=["reported e-mail"])
_LIST = """SELECT m.id, m.subject, m.sender, m.found, m.decision, m.decided_by, m.decided_at, m.complete, m.met, m.incident_id, m.first_at, m.last_at,
        (SELECT count(DISTINCT p.reporter) FROM mail_reports p WHERE p.mail_id = m.id)::int AS people FROM reported_mails m"""


class Decision(BaseModel):
    decision: Literal["phishing", "harmless"]
    note: str | None = Field(None, max_length=500)
    watch: list[Annotated[str, Field(max_length=300)]] | None = Field(None, max_length=40)       # which of `watchable`; none given = all


@router.get("", summary="Reported e-mails, the undecided ones first, and whether the mailbox is read")
async def reported(limit: Annotated[int, Query(ge=1, le=500)] = 100) -> dict:
    state = await mailbox._state() if mailbox.ready() else {}
    rows = await db.fetch(f"{_LIST} ORDER BY (m.decision IS NULL AND m.found <> 'nothing') DESC, (m.decision IS NULL AND m.found = 'dangerous') DESC, m.last_at DESC LIMIT %(l)s", {"l": limit})
    n = await db.fetch_one("""SELECT count(*) FILTER (WHERE mail_id IS NOT NULL)::int AS reports, count(DISTINCT reporter) FILTER (WHERE mail_id IS NOT NULL)::int AS people,
            percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM told_at - arrived_at)) FILTER (WHERE mail_id IS NOT NULL AND told_at IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM reported_mails m WHERE m.id = mail_id AND m.decided_at < told_at)) AS answer_s,
            count(*) FILTER (WHERE tries >= %(t)s)::int AS unanswered FROM mail_reports WHERE read_at > now() - interval '30 days'""", {"t": mailbox.MAX_TRIES}) or {}
    aside = {r["problem"]: r["n"] for r in await db.fetch("SELECT problem, count(*)::int AS n FROM mail_reports WHERE problem IS NOT NULL AND read_at > now() - interval '30 days' GROUP BY 1")}
    waiting = await db.fetch_one("SELECT count(*)::int AS n FROM reported_mails WHERE decision IS NULL AND found <> 'nothing'") or {"n": 0}
    return {"ready": mailbox.ready(), "missing": mailbox.missing(), "address": mailbox.address() or None, "answers": settings.report_answer and bool(settings.smtp_host),
            "why_no_answers": None if settings.report_answer and settings.smtp_host else "switched off (REPORT_ANSWER)" if not settings.report_answer else "no mail server to send with is set (SMTP_HOST)",
            "error": state.get("error"), "read_at": state.get("ok_at"), "own_domains": settings.own_domains, "keep_days": settings.report_keep_days,
            "last_30_days": {**n, "aside": aside}, "waiting": waiting["n"], "mails": rows}


@router.get("/{mail_id}", summary="One reported e-mail: what is wrong with it, who reported it, what they were told, which machines met it")
async def one(mail_id: int) -> dict:
    m = await db.fetch_one("SELECT * FROM reported_mails WHERE id = %(i)s", {"i": mail_id})
    if not m:
        raise HTTPException(404, "no such e-mail")
    m.pop("keys")
    m["reports"] = await db.fetch("SELECT reporter, arrived_at, told, told_at, why_not FROM mail_reports WHERE mail_id = %(i)s ORDER BY id LIMIT 200", {"i": mail_id})
    m["watchable"] = [i["value"] for i in mailbox.watchable(m)]
    m["watching"] = [r["value"] for r in await db.fetch("SELECT value FROM case_observables WHERE incident_id = %(c)s AND is_ioc", {"c": m["incident_id"]})] if m["incident_id"] else []
    return m


@router.post("/{mail_id}/decision", summary="A person says what it is; everybody who was told something else is told again")
async def decide(mail_id: int, d: Decision, who: Annotated[str, Depends(current_actor)]) -> dict:
    if not (r := await mailbox.decide(mail_id, d.decision, who, (d.note or "").strip() or None, d.watch)):
        raise HTTPException(404, "no such e-mail")
    return r


@router.post("/read-now", summary="Look into the mailbox now")
async def read_now() -> dict:
    if not mailbox.ready():
        raise HTTPException(409, "the mailbox is not set up: " + ", ".join(mailbox.missing()))
    return await mailbox.run_round()
