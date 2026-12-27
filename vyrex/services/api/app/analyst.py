"""The AI analyst looks into new attacks by itself.

Until 2026-12-27 an investigation only ever started when a person pressed a button or an n8n
schedule called /investigations/triage, although the tables had an "automatic" trigger from the
start and the notes said the risk engine used it. Nothing did.

One at a time, most urgent first, and only while the orchestrator says that it is up and that its
model answers. An investigation reads and writes a report: it changes nothing on any machine and
closes nothing, so it needs nobody's approval.
"""
from __future__ import annotations

from . import db
from .attention import OPEN_SQL, RANK_SQL, WHEN_SQL, WHY_SQL
from .config import settings

FRESH_S = 60
DDL = """
CREATE TABLE IF NOT EXISTS analyst_beat (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one), at timestamptz NOT NULL DEFAULT now(), detail jsonb NOT NULL DEFAULT '{}');
"""


async def state() -> dict:
    """Is it there, can its model answer, and what does it do by itself."""
    row = await db.fetch_one("SELECT at, detail, extract(epoch FROM now() - at) AS age FROM analyst_beat")
    d = (row or {}).get("detail") or {}
    up = bool(row) and float(row["age"]) < FRESH_S
    n = await db.fetch_one("SELECT count(*) AS n FROM investigations WHERE trigger_type = 'automatic' AND created_at > now() - interval '1 hour'")
    return {"up": up, "seen_at": (row or {}).get("at"), "model": d.get("model"), "ready": up and bool(d.get("ready")),
            "why_not": (d.get("why_not") if up else "the investigation service is not running"), "working_on": d.get("investigation_id") if up else None,
            "by_itself_per_hour": settings.investigate_per_hour, "by_itself_last_hour": int((n or {}).get("n") or 0)}


async def pick() -> dict | None:
    """The most urgent open finding that nobody has looked into. The same sign on the same machine
    counts as looked into for a day: twenty commands of one intruder are one question. A report that had
    to be written while the model was down does not count: it is done again once the model answers."""
    return await db.fetch_one(f"""
        SELECT f.id, f.asset_id, f.title, {WHY_SQL} AS why FROM findings f
         WHERE {OPEN_SQL} AND ({WHY_SQL}) IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM investigations i JOIN findings g ON g.id = i.subject_id
                            WHERE i.subject_type = 'finding' AND i.created_at > now() - interval '24 hours'
                              AND (g.id = f.id OR (g.asset_id = f.asset_id AND g.rule_id = f.rule_id))
                              AND NOT (i.status = 'partial' AND i.finished_at < now() - interval '3 minutes' AND EXISTS (SELECT 1 FROM investigation_steps s
                                        WHERE s.investigation_id = i.investigation_id AND s.node = 'synthesize' AND s.status = 'failed' AND s.reason LIKE 'model unavailable%%')
                                       AND NOT EXISTS (SELECT 1 FROM triage_reports r WHERE r.investigation_id = i.investigation_id AND r.analyst_action IS NOT NULL)))
         ORDER BY ({WHY_SQL} = 'attack_seen') DESC, {RANK_SQL} DESC, {WHEN_SQL} DESC, f.id LIMIT 1""")


async def run() -> int:
    from .routers import investigations as inv
    told = await inv.notify_escalations()
    if settings.investigate_per_hour <= 0:
        return told
    s = await state()
    if not s["ready"] or s["by_itself_last_hour"] >= settings.investigate_per_hour:
        return told
    if await db.fetch_one("SELECT 1 AS x FROM investigations WHERE status = ANY(%s) LIMIT 1", (list(inv.ACTIVE),)):
        return told
    f = await pick()
    if not f:
        return told
    return told + ("investigation_id" in await inv.open_investigation("finding", f["id"], "vyrex", trigger="automatic"))
