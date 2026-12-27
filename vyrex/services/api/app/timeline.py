"""What happened, in time order, from rows VYREX already keeps. Two readers:

  - "What changed" for the whole site since a moment (the shift hand-over question);
  - one incident's timeline, and its signed report (see `incident_report`).

Each source names the tables it reads. A source whose table does not exist yet is listed in
`not_collected`, so an empty timeline is never mistaken for a quiet night. Nothing is inferred:
an event is one row's own timestamp.
"""
from __future__ import annotations

import asyncio
import html
import json
from dataclasses import dataclass
from datetime import datetime, timezone

from . import audit, db, receipts

PER_SOURCE = 200
FILE_PREFIX = b"vyrex-incident-report-v1\n"
MARK = "\n<!-- vyrex-signature "
_LINKED = "f.id IN (SELECT finding_id FROM incident_findings WHERE incident_id = %(inc)s)"
# The machine of a case is the machine of its findings.
_INC_HOST = ("(SELECT min(f.asset_id) || CASE WHEN count(DISTINCT f.asset_id) > 1 THEN ' and ' || (count(DISTINCT f.asset_id) - 1) || ' more' ELSE '' END "
             "FROM incident_findings l JOIN findings f ON f.id = l.finding_id WHERE l.incident_id = i.id)")
_SEV = "lower(COALESCE(f.severity, '')) IN ('critical', 'high')"


@dataclass(frozen=True)
class Source:
    kind: str
    tables: tuple[str, ...]
    at: str                      # the row's own time
    text: str                    # SQL expression: one plain sentence
    ref: str                     # 'type', id expression
    source: str                  # FROM ... [WHERE ...]
    host: str = "NULL"
    who: str = "NULL"
    important: str = "false"
    incident: str | None = None  # extra condition for one incident; None = not an incident event


SOURCES = [
    Source("finding_new", ("findings",), "f.first_seen", "'New finding: ' || f.title", "'finding', f.id::text",
           "findings f WHERE true", "f.asset_id", important=f"COALESCE(f.kev, false) OR {_SEV}", incident=_LINKED),
    Source("finding_gone", ("findings",), "(f.evidence->'auto_resolved'->>'at')::timestamptz",
           "'No longer detected: ' || f.title", "'finding', f.id::text",
           "findings f WHERE f.evidence ? 'auto_resolved'", "f.asset_id", incident=_LINKED),
    Source("triage", ("findings",), "f.triaged_at", "'Marked ' || replace(COALESCE(f.triage_status, 'open'), '_', ' ') || ': ' || f.title",
           "'finding', f.id::text", "findings f WHERE true", "f.asset_id", "f.triaged_by", incident=_LINKED),
    Source("host_new", ("assets",), "a.first_seen", "'New host: ' || COALESCE(a.hostname, a.host_id)", "'host', a.host_id",
           "assets a WHERE true", "a.host_id"),
    Source("host_silent", ("assets",), "a.last_seen", "'Last heard from ' || COALESCE(a.hostname, a.host_id) || ', nothing since'",
           "'host', a.host_id", "assets a WHERE a.last_seen < now() - interval '1 day'", "a.host_id", important="true"),
    Source("incident_opened", ("incidents",), "i.created_at", "'Incident opened: ' || i.title", "'incident', i.id::text",
           "incidents i WHERE true", _INC_HOST, who="i.created_by", important="true", incident="i.id = %(inc)s"),
    Source("incident_resolved", ("incidents",), "i.resolved_at", "'Incident resolved: ' || i.title", "'incident', i.id::text",
           "incidents i WHERE true", _INC_HOST, incident="i.id = %(inc)s"),
    Source("response", ("action_audit", "response_actions"), "u.created_at",
           "initcap(replace(r.action_type, '_', ' ')) || ' on ' || r.agent_id || ': ' || replace(u.event, '_', ' ')", "'action', r.id::text",
           "action_audit u JOIN response_actions r ON r.id = u.action_id WHERE true", "r.agent_id", "u.actor",
           "u.event ILIKE '%%fail%%' OR u.event IN ('requested', 'completed', 'rejected')", "r.incident_id = %(inc)s"),
    Source("decoy", ("honeytokens",), "t.tripped_at", "'Decoy touched: ' || t.name", "'decoy', t.id::text",
           "honeytokens t WHERE t.confirmed_at IS NOT NULL", "t.host_id", important="true"),
    Source("investigation", ("investigations", "triage_reports"), "v.finished_at",
           "'AI investigation finished: ' || lower(replace(COALESCE(r.recommended_disposition, v.status), '_', ' '))",
           "'investigation', v.investigation_id", "investigations v LEFT JOIN triage_reports r USING (investigation_id) WHERE true",
           important="r.recommended_disposition = 'ESCALATE'",
           incident="((v.subject_type = 'incident' AND v.subject_id = %(inc)s) OR (v.subject_type = 'finding' AND v.subject_id IN "
                    "(SELECT finding_id FROM incident_findings WHERE incident_id = %(inc)s)))"),
    Source("review", ("triage_reports", "investigations"), "r.reviewed_at", "'Analyst review of the AI verdict: ' || r.analyst_action",
           "'investigation', r.investigation_id", "triage_reports r JOIN investigations v USING (investigation_id) WHERE true",
           who="r.reviewed_by", incident="v.subject_type = 'incident' AND v.subject_id = %(inc)s"),
    Source("task", ("case_tasks",), "k.completed_at", "'Task done: ' || k.title", "'incident', k.incident_id::text",
           "case_tasks k WHERE true", who="k.assignee", incident="k.incident_id = %(inc)s"),
    Source("feed", ("feed_sync_log",), "s.synced_at", "'Feed updated: ' || s.feed || ' (' || COALESCE(s.rows, 0) || ' rows)'", "'feed', s.feed",
           "feed_sync_log s WHERE true"),
]


async def events(since: datetime | None = None, incident_id: int | None = None) -> dict:
    """Newest first. `counts` is the true number of rows per kind; `events` is capped per kind."""
    have = {r["t"] for r in await db.fetch("SELECT table_name AS t FROM information_schema.tables WHERE table_schema = current_schema()")}
    out, counts, missing, capped = [], {}, [], []
    for s in SOURCES:
        if incident_id is not None and s.incident is None:
            continue
        if not set(s.tables) <= have:
            missing.append(s.kind)
            continue
        extra = f" AND {s.incident}" if incident_id is not None else ""
        rows = await db.fetch(
            f"SELECT {s.at} AS at, {s.text} AS text, ARRAY[{s.ref}] AS ref, {s.host} AS host, {s.who} AS who, "
            f"COALESCE({s.important}, false) AS important, count(*) OVER () AS n FROM {s.source}{extra} "
            f"AND {s.at} IS NOT NULL AND {s.at} >= COALESCE(%(since)s, '-infinity'::timestamptz) AND {s.at} <= now() "
            f"ORDER BY important DESC, at DESC LIMIT {PER_SOURCE}", {"since": since, "inc": incident_id})
        counts[s.kind] = rows[0]["n"] if rows else 0
        if counts[s.kind] > len(rows):
            capped.append(s.kind)
        out += [{"at": r["at"], "kind": s.kind, "text": r["text"], "ref": {"type": r["ref"][0], "id": r["ref"][1]},
                 "host": r["host"], "who": r["who"], "important": r["important"]} for r in rows]
    out.sort(key=lambda e: e["at"], reverse=True)
    return {"since": since, "events": out, "counts": counts, "not_collected": missing, "capped": capped}


# ----------------------------------------------------------------------- the incident report --
def _e(v) -> str:
    if v is None or v == "":
        return "not recorded"
    if isinstance(v, datetime):
        v = v.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return html.escape(str(v))


def _table(heads: list[str], rows: list[list]) -> str:
    if not rows:
        return "<p>None recorded.</p>"
    return ("<table><tr>" + "".join(f"<th>{_e(x)}</th>" for x in heads) + "</tr>"
            + "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in r) + "</tr>" for r in rows) + "</table>")


def _span(a: datetime | None, b: datetime | None) -> str:
    if not a or not b or b < a:
        return "not known"
    m = int((b - a).total_seconds() // 60)
    return f"{m // 1440} d {m % 1440 // 60} h" if m >= 1440 else f"{m // 60} h {m % 60} min" if m >= 60 else f"{m} min"


async def incident_report(incident_id: int, by: str) -> str | None:
    """One self-contained HTML page. Its last line is an Ed25519 signature over every byte before
    it, made with the receipt key, so the page a reader sees is the page that is checked."""
    inc = await db.fetch_one("SELECT * FROM incidents WHERE id = %(id)s", {"id": incident_id})
    if not inc:
        return None
    p = {"id": incident_id}
    finds = await db.fetch("SELECT f.id, f.asset_id, f.title, f.severity, f.cve_id, f.kev, f.risk_score, f.source_tool, f.first_seen, "
                           "COALESCE(f.triage_status, 'open') AS triage FROM incident_findings l JOIN findings f ON f.id = l.finding_id "
                           "WHERE l.incident_id = %(id)s ORDER BY f.risk_score DESC NULLS LAST, f.id", p)
    acts = await db.fetch("SELECT id, action_type, agent_id, status, requested_by, approvals, created_at, completed_at FROM response_actions "
                          "WHERE incident_id = %(id)s ORDER BY id", p)
    ai = await db.fetch("SELECT r.*, v.finished_at FROM triage_reports r JOIN investigations v USING (investigation_id) "
                        "WHERE v.subject_type = 'incident' AND v.subject_id = %(id)s ORDER BY r.created_at DESC LIMIT 1", p)
    obs = await db.fetch("SELECT type, value, is_ioc, tlp FROM case_observables WHERE incident_id = %(id)s ORDER BY type, value", p)
    tasks = await db.fetch("SELECT title, status, assignee FROM case_tasks WHERE incident_id = %(id)s ORDER BY id", p)
    line = await events(incident_id=incident_id)
    try:
        chain = await asyncio.to_thread(audit.verify)
    except Exception:
        chain = {"ok": None}         # the report then says it could not be checked
    first = min((f["first_seen"] for f in finds if f["first_seen"]), default=None)
    issued = receipts.now()

    if ai:
        a = ai[0]
        claims = "".join(f"<li>{_e(c.get('text'))} <small>[{_e(', '.join(map(str, c.get('citation_ids') or [])) or 'no citation')}]</small></li>"
                         for c in (a["rationale_claims"] or []))
        said = (f"<p><b>{_e((a['recommended_disposition'] or '').replace('_', ' ').lower())}</b>, written by the AI model "
                f"{_e(a['model_name'])}, not by a person. {_e(a['summary'])}</p><ul>{claims}</ul><p>Analyst review: "
                + (f"{_e(a['analyst_action'])} by {_e(a['reviewed_by'])}" if a["analyst_action"] else "not reviewed yet") + ".</p>")
    else:
        said = "<p>No AI investigation of this incident has finished.</p>"
    chain_said = (f"intact, {chain.get('length', 0)} records checked" if chain.get("ok") is True
                  else "NOT intact: treat the response history below with care" if chain.get("ok") is False else "could not be checked")
    more = f"<p>Not every row is listed: {_e(', '.join(line['capped']))}.</p>" if line["capped"] else ""
    gone = f"<p>Not collected on this system: {_e(', '.join(line['not_collected']))}.</p>" if line["not_collected"] else ""
    page = f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>Incident {incident_id}</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;max-width:960px;margin:32px auto;padding:0 16px;color:#1a1a1a}}h1{{font-size:22px}}h2{{font-size:16px;margin-top:28px}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccc;padding:5px 8px;text-align:left;vertical-align:top;overflow-wrap:break-word}}th{{background:#f3f3f3}}</style>
<h1>Incident {incident_id}: {_e(inc['title'])}</h1><p>{_e(inc['description']) if inc['description'] else ''}</p>
{_table(['Severity', 'Status', 'Owner', 'Opened', 'Resolved', 'Due'], [[inc['severity'], inc['status'], inc['assignee'] or inc['created_by'], inc['created_at'], inc['resolved_at'], inc['sla_due']]])}
<p>First evidence to incident opened: {_span(first, inc['created_at'])}. Opened to resolved: {_span(inc['created_at'], inc['resolved_at'])}.
Hosts involved: {_e(', '.join(sorted({f['asset_id'] for f in finds if f['asset_id']})) or None)}.</p>
<h2>Evidence</h2>{_table(['Finding', 'Host', 'What', 'CVE', 'Known exploited', 'Severity', 'Risk', 'Tool', 'First seen', 'State'], [[f['id'], f['asset_id'], f['title'], f['cve_id'] or '-', 'yes' if f['kev'] else 'no', f['severity'], f['risk_score'], f['source_tool'], f['first_seen'], f['triage'].replace('_', ' ')] for f in finds])}
<h2>Response</h2>{_table(['Action', 'What', 'Host', 'Status', 'Asked by', 'Approved by', 'Asked', 'Done'], [[a['id'], a['action_type'].replace('_', ' '), a['agent_id'], a['status'].replace('_', ' '), a['requested_by'], ', '.join(x.get('approver', '?') for x in (a['approvals'] or [])), a['created_at'], a['completed_at']] for a in acts])}
<p>Response audit chain: {chain_said}.</p>
<h2>AI investigation</h2>{said}
<h2>Indicators</h2>{_table(['Type', 'Value', 'Malicious', 'Sharing'], [[o['type'], o['value'], 'yes' if o['is_ioc'] else 'not marked', o['tlp']] for o in obs])}
<h2>Tasks</h2>{_table(['Task', 'State', 'Owner'], [[t['title'], t['status'].replace('_', ' '), t['assignee']] for t in tasks])}
<h2>Timeline</h2>{_table(['Time', 'Event', 'Host', 'By'], [[e['at'], e['text'], e['host'] or '-', e['who'] or '-'] for e in reversed(line['events'])])}{more}{gone}
<p>Made by VYREX for {_e(by)} at {_e(issued)}. To check that this file is unchanged:
<code>python verify_receipts.py FILE --keys keys.json</code></p></html>"""
    signed = receipts.sign_file(FILE_PREFIX, page.encode(), {"incident": incident_id, "issued_at": issued})
    return page + MARK + json.dumps(signed).replace("--", "\\u002d\\u002d") + " -->\n"
