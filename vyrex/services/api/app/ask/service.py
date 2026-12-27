"""One question, one read-only transaction, one answer in which every line has a citation."""
from __future__ import annotations

from datetime import datetime, timezone

from .. import cve_facts, db
from ..auth_guard import Principal, authorize
from . import lexicon, match, terms
from .intents import INTENTS, Intent

MAX_QUESTION = 300
MAX_ROWS = 50
PARAMS = ("cve", "host", "severity", "finding", "incident", "action")
FLAGS = ("UNASSIGNED", "OVERDUE")


def render(it: Intent, rows: list[dict], given: dict) -> tuple[str, list[dict]]:
    """Only templates and values from rows. A line without a citation is a bug and raises."""
    if not rows:
        return it.none.format(**given), []
    lines = []
    for r in rows:
        text, kind, ident = it.row(r)
        if ident is None or ident == "":
            raise ValueError(f"{it.name}: a row without a citation")
        lines.append({"text": text, "cite": {"type": kind, "id": ident}})
    return it.answer.format(n=int(rows[0]["total"]), **given), lines


def examples(intents=INTENTS) -> list[str]:
    return [i.example for i in intents]


async def _catalogue(cve: str, here: str, scores: bool) -> tuple[str, list[dict]]:
    """What the vulnerability lists on this server say about a number, also when no machine has it."""
    from ..routers.search import entity_cve
    d = await entity_cve(cve)
    if not d["known"]:
        return f"{here} No list on this server mentions it either ({d['catalogue']:,} vulnerabilities are stored here).", []
    return here, [{"text": t, "cite": {"type": "cve", "id": cve}} for t in cve_facts.told(d, scores)]


async def ask(question: str, principal: Principal | None) -> dict:
    q = lexicon.clean_question(question, MAX_QUESTION)
    base = {"question": q, "as_of": datetime.now(timezone.utc).isoformat(timespec="seconds"), "lines": []}
    if not q:
        return base | {"status": "refused", "answer": "Ask a question first.", "try": examples()[:6]}
    if t := terms.lookup(q):
        return base | {"status": "answered", "intent": "term", "answer": t["answer"], "term": t["term"], "total": 1, "shown": 1, "source": "the glossary"}
    async with db.transaction() as conn:
        await db.tx_execute(conn, "SET TRANSACTION READ ONLY")
        await db.tx_execute(conn, "SET LOCAL statement_timeout = '5s'")
        names = {}
        for a in await db.tx_fetch(conn, "SELECT host_id, hostname FROM assets"):
            for n in (a["hostname"], a["host_id"]):
                if n:
                    names[n.lower()] = a["host_id"]
        p = match.parse(q, names)
        base["read_as"] = p.corrected
        if p.command:
            return base | {"status": "refused", "answer": f"Ask VYREX only reads. It cannot {p.command} anything.", "try": []}
        m = match.choose(p, INTENTS)
        if m.intent is None:
            if m.unused:
                why = "I did not use these words, so I will not guess: " + ", ".join(dict.fromkeys(m.unused)) + "."
            elif m.near:
                why = "This can mean more than one thing. Did you mean one of these?"
            else:
                why = "I cannot answer that from the data VYREX holds."
            return base | {"status": "refused", "answer": why, "try": examples(m.near) or examples()[:6]}
        it: Intent = m.intent
        if principal is not None:
            ok, _, _reason = authorize(principal, "GET", it.endpoint)
            if not ok:
                return base | {"status": "refused", "intent": it.name, "answer": "Your role may not see this data.", "try": []}
        for t in it.tables:
            if not (await db.tx_fetch(conn, "SELECT to_regclass(%s) IS NOT NULL AS ok", ("public." + t,)))[0]["ok"]:
                return base | {"status": "no_data", "intent": it.name, "source": it.endpoint,
                               "answer": "This data has not been imported on this site yet."}
        limit = min(int(p.slots.get("limit", 10)) or 10, MAX_ROWS)
        days = p.slots.get("days", it.days)
        given = {k: p.slots.get(k) for k in PARAMS} | {"days": f"{days:.2g}" if days < 1 else int(days)}
        params = {k: p.slots.get(k) for k in PARAMS} | {"limit": limit, "days": days} \
            | {f"c_{c}": c in p.concepts for c in FLAGS} | {"days_given": "days" in p.slots}
        rows = await db.tx_fetch(conn, it.sql, params)
    answer, lines = render(it, rows, given)
    total = int(rows[0]["total"]) if rows else 0
    if it.name == "cve_info" or (not rows and it.name in ("hosts_for_cve", "fix_cve", "why_ranked")):
        answer, more = await _catalogue(given["cve"], answer, not rows)
        lines += more
        if more:
            return base | {"status": "answered", "intent": it.name, "answer": answer, "lines": lines,
                           "total": len(lines), "shown": len(lines), "source": "/entity/cve/{cve_id}"}
    return base | {"status": "answered" if rows else "none_found", "intent": it.name, "answer": answer, "lines": lines,
                   "total": total, "shown": sum(ln["cite"]["type"] != "check" for ln in lines) or len(lines), "source": it.endpoint}
