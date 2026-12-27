"""Carrying out a playbook: a named list of steps, started by a person or by its trigger.

No step contains anything by itself. "Propose containment" asks for it, and two people decide.
"""
from __future__ import annotations

import json
import logging
import uuid

import httpx

from . import attention, cases, db, reach
from .config import settings

log = logging.getLogger("api.playbooks")

# What can start a playbook by itself -> the alerts that do.
TRIGGERS = {
    "manual": None,
    "critical_finding": "n.ref_type = 'finding' AND n.severity = 'critical' AND n.kind IN ('critical_finding', 'known_exploited', 'attack_seen', 'came_back')",
    "attack_seen": "n.ref_type = 'finding' AND n.kind IN ('attack_seen', 'came_back')",
    "sla_breach": "n.ref_type = 'incident' AND n.kind = 'sla_breach'",
}
STEPS = ("notify", "open_incident", "propose_containment", "webhook")
_PER_ROUND = 20


async def _finding(fid: int) -> dict | None:
    return await db.fetch_one(f"""SELECT f.id, f.asset_id, f.title, f.severity, f.cve_id, f.threat_intel, f.evidence, f.rule_id,
            f.source_tool, {attention.ATTACK_SQL} AS attack FROM findings f WHERE f.id = %(id)s""", {"id": fid})


async def _open_case(finding: dict | None, incident_id: int | None, name: str, actor: str) -> tuple[int | None, str]:
    if incident_id:
        return incident_id, f"case #{incident_id}, already open"
    if finding:
        old = await db.fetch_one("""SELECT i.id FROM incidents i JOIN incident_findings l ON l.incident_id = i.id
                WHERE l.finding_id = %(f)s AND i.status IN ('open', 'in_progress') ORDER BY i.id DESC LIMIT 1""", {"f": finding["id"]})
        if old:
            return old["id"], f"case #{old['id']}, already open for this finding"
    sev = (finding or {}).get("severity") or "high"
    sev = sev.lower() if sev.lower() in cases.SLA_HOURS else "medium"
    title = f"{attention.plain(finding['title'])} on {finding['asset_id']}" if finding else f"Playbook: {name}"
    async with db.transaction() as conn:
        inc = await db.tx_execute(conn, """INSERT INTO incidents (title, severity, status, created_by, auto_created, host, sla_due)
                VALUES (%(t)s, %(s)s, 'open', %(by)s, true, %(h)s, now() + make_interval(hours => %(sla)s)) RETURNING id""",
            {"t": title[:200], "s": sev, "by": actor, "h": (finding or {}).get("asset_id"), "sla": cases.SLA_HOURS[sev]})
        if finding:
            await cases._attach(conn, inc["id"], [finding])
    return inc["id"], f"case #{inc['id']} opened"


async def _propose(finding: dict | None, incident_id: int | None, action: str, playbook_id: str, actor: str, auto: bool) -> tuple[bool, str]:
    from .routers import response          # it imports half the API; not needed to list playbooks
    if not finding or not finding.get("asset_id"):
        return False, "no host to contain: run this playbook on a finding"
    if action not in response.allowed_actions():
        return False, f"'{action}' is not allowed on this site"
    if finding["cve_id"] and not finding["attack"]:
        # Nobody has attacked: cutting a host off because it needs a patch does more harm than good.
        return True, "not proposed: this is a weakness, not an attack. Install the fix"
    agent = await reach.agent_for(finding)
    if agent is None:
        return False, f"no VYREX agent runs on {finding['asset_id']}, so nothing can be carried out there"
    async with db.transaction() as conn:
        open_one = await db.tx_execute(conn, """SELECT id FROM response_actions WHERE agent_id = %(a)s AND action_type = %(t)s
                AND status IN ('pending_approval', 'approved') ORDER BY id DESC LIMIT 1""", {"a": agent, "t": action})
        if open_one:
            return True, f"already asked for (action #{open_one['id']})"
        row = await response.request_two_person(conn, agent, action, {"reason": f"{attention.plain(finding['title'])} was seen on {finding['asset_id']} (finding #{finding['id']}, playbook {playbook_id})"}, actor,
                                                incident_id=incident_id, origin="asked" if auto else "person")
    blocked = reach.obstacle(agent, await reach.agents(), action)
    return True, f"action #{row['id']} on agent {agent} waits for two people" + (f". It cannot be carried out now: {blocked}" if blocked else "")


async def run(pb: dict, *, finding_id: int | None = None, incident_id: int | None = None, actor: str = "soc-auto", alert_id: int | None = None) -> dict:
    """Carry out one playbook and record what each step did. `alert_id`: the alert that triggered it."""
    finding = await _finding(finding_id) if finding_id else None
    trigger_ref = f"finding:{finding_id}" if finding_id else f"incident:{incident_id}" if incident_id else "manual"
    steps: list[dict] = []

    def done(kind, ok, detail):
        steps.append({"action": kind, "ok": ok, "detail": detail})

    for action in pb.get("actions") or []:
        kind, params = action.get("type"), action.get("params") or {}
        try:
            if kind == "notify":
                if alert_id:
                    done(kind, True, f"alert #{alert_id} already says so")
                    continue
                about = f"{attention.plain(finding['title'])} on {finding['asset_id']}" if finding else f"case #{incident_id}" if incident_id else ""
                await db.execute("""INSERT INTO notifications (dedup_key, kind, severity, title, body, ref_type, ref_id)
                        VALUES (%(k)s, 'playbook', %(s)s, %(t)s, %(b)s, %(rt)s, %(r)s)""",
                    {"k": f"pb:{pb['id']}:{trigger_ref}:{uuid.uuid4().hex[:12]}", "s": params.get("severity", "high"),
                     "t": (f"{pb['name']}: {about}" if about else pb["name"])[:200], "b": pb.get("description"),
                     "rt": "finding" if finding_id else "incident", "r": str(finding_id or incident_id or "")})
                done(kind, True, params.get("severity", "high"))
            elif kind == "open_incident":
                incident_id, what = await _open_case(finding, incident_id, pb["name"], actor)
                done(kind, True, what)
            elif kind == "propose_containment":
                done(kind, *await _propose(finding, incident_id, params.get("action", "network_isolate"), pb["id"], actor, alert_id is not None))
            elif kind == "webhook":
                url = params.get("url") or settings.n8n_webhook_url
                slim = {k: v for k, v in finding.items() if k != "evidence"} if finding else None
                async with httpx.AsyncClient(timeout=5) as client:
                    r = await client.post(url, json={"event": "vyrex.playbook.webhook", "playbook": pb["id"], "trigger_ref": trigger_ref,
                                                     "incident_id": incident_id, "finding": slim})
                done(kind, r.status_code < 400, f"HTTP {r.status_code}")
            else:
                done(kind, False, "unknown step")
        except Exception as e:  # noqa: BLE001 - one step that fails must not hide what the others did
            done(kind, False, (str(e) or type(e).__name__)[:200])
    row = await db.execute("""INSERT INTO playbook_runs (playbook_id, trigger_ref, status, steps, run_by)
            VALUES (%(p)s, %(tr)s, %(st)s, %(steps)s, %(by)s) RETURNING id, created_at""",
        {"p": pb["id"], "tr": trigger_ref, "st": "completed" if all(s["ok"] for s in steps) else "failed", "steps": json.dumps(steps), "by": actor})
    return {"run_id": (row or {}).get("id"), "playbook": pb["id"], "trigger_ref": trigger_ref, "incident_id": incident_id, "steps": steps}


async def triggered() -> int:
    """Start each enabled playbook once for every new alert its trigger names."""
    n = 0
    for pb in await db.fetch("SELECT * FROM playbooks WHERE enabled AND COALESCE(trigger, 'manual') <> 'manual' ORDER BY id"):
        which = TRIGGERS.get(pb["trigger"])
        if not which:
            continue
        for note in await db.fetch(f"""SELECT n.id, n.ref_type, n.ref_id FROM notifications n
                WHERE {which} AND n.created_at > now() - interval '1 day' AND n.created_at >= %(since)s AND NOT EXISTS (
                    SELECT 1 FROM playbook_runs r WHERE r.playbook_id = %(p)s AND r.trigger_ref = n.ref_type || ':' || n.ref_id
                       AND r.created_at >= n.created_at) ORDER BY n.id LIMIT {_PER_ROUND}""", {"p": pb["id"], "since": pb["since"]}):
            ref = int(note["ref_id"])
            await run(pb, actor="soc-auto", alert_id=note["id"], **({"finding_id": ref} if note["ref_type"] == "finding" else {"incident_id": ref}))
            n += 1
    return n


