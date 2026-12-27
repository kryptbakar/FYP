#!/usr/bin/env python3
"""Builds workflows/vyrex-complete-automation.json: 27 small automations, one row each.

    python3 deploy/n8n/build_catalog.py

Every row is: a start, one or two questions to VYREX, "Decide", and a message. "Decide" writes the
message from what VYREX answered, and returns nothing when there is nothing to tell: the row then
ends there. Messages go to VYREX (POST /notifications), which shows them with the alerts and sends
them on through the alert channels, so nothing here needs an address or a password of its own.

The version before 2026-12-27 posted fixed sentences ("breached incidents escalated to on-call")
whether or not anything had happened, to a chat address that is empty by default. Checked by
tests/test_catalog.py: no fixed messages, no approvals, only local addresses.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path

OUT = Path(__file__).parent / "workflows" / "vyrex-complete-automation.json"
WF = "vyrexCompleteAutomation"
COL, ROW, LEFT = 260, 200, 80
WHO = {"sendHeaders": True, "headerParameters": {"parameters": [{"name": "Authorization", "value": "=Bearer {{ $env.VYREX_TOKEN || '' }}"}]}}
nodes, wires = [], {}

# What every "Decide" starts with. An answer other than 200 is an error here, not an empty list:
# "VYREX refused" must never look like "nothing to report".
HEAD = r"""
const ask = name => {
  const r = $(name).first().json;
  if (!(r.statusCode >= 200 && r.statusCode < 300)) throw new Error(`VYREX answered ${r.statusCode || 'nothing'} to "${name}": ${JSON.stringify(r.body || r.error || '').slice(0, 160)}`);
  return r.body;
};
const say = (title, body, severity, key, repeat = 'daily') => ({ json: { title: title.slice(0, 200), body: (body || '').slice(0, 1000), severity, key: String(key).slice(0, 120), repeat } });
const some = (list, n = 5) => list.slice(0, n).join('; ') + (list.length > n ? `; and ${list.length - n} more` : '');
const many = (n, one, more = one + 's') => `${n} ${n === 1 ? one : more}`;
const minutes = t => (Date.now() - new Date(t)) / 60000;
"""


def uid(name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "vyrex-catalog/" + name))


def node(name: str, kind: str, version: float, x: int, y: int, params: dict, **extra) -> str:
    nodes.append({"parameters": params, "id": uid(name), "name": name, "type": "n8n-nodes-base." + kind, "typeVersion": version, "position": [x, y], **extra})
    return name


def wire(a: str, b: str) -> None:
    wires.setdefault(a, {"main": [[]]})["main"][0].append({"node": b, "type": "main", "index": 0})


def call(name: str, what: str, x: int, y: int) -> str:
    """'GET /actions' or 'POST /reports {"type":"posture"}'"""
    method, rest = what.split(" ", 1)
    path, brace, body = rest.partition(' {"')
    body = '{"' + body if brace else ""
    p = {"method": method, "url": "={{ $env.VYREX_API }}" + path, "options": {"timeout": 60000, "response": {"response": {"fullResponse": True, "neverError": True}}}, **WHO}
    if body:
        p |= {"sendBody": True, "specifyBody": "json", "jsonBody": "=" + body}
    return node(name, "httpRequest", 4.2, x, y, p, executeOnce=True, onError="continueRegularOutput")


def start(name: str, when: str, x: int, y: int) -> str:
    if when.startswith("/"):
        return node(name, "webhook", 2, x, y, {"httpMethod": "POST", "path": when[1:], "responseMode": "lastNode", "options": {}}, webhookId=uid(name))
    kind, _, v = when.partition(" ")
    rule = {"cron": {"field": "cronExpression", "expression": v}, "minutes": {"field": "minutes", "minutesInterval": int(v) if v.isdigit() else 0},
            "hours": {"field": "hours", "hoursInterval": int(v) if v.isdigit() else 0}}[kind]
    return node(name, "scheduleTrigger", 1.2, x, y, {"rule": {"interval": [rule]}})


def row(no: int, title: str, when: str, asks: list[tuple[str, str]], decide: str, x: int, y: int, answer: str = "", tell: bool = True) -> None:
    n = f"{no:02d} · "
    last = start(n + title, when, x, y)
    for i, (name, what) in enumerate(asks, 1):
        c = call(n + name, what, x + COL * i, y)
        wire(last, c)
        last = c
    x += COL * (len(asks) + 1)
    js = HEAD + "\n".join(line for line in decide.strip().replace("§", n).splitlines())
    d = node(n + "Decide", "code", 2, x, y, {"jsCode": js.strip()})
    wire(last, d)
    last = d
    if tell:
        t = node(n + "Tell the SOC", "httpRequest", 4.2, x + COL, y, {
            "method": "POST", "url": "={{ $env.VYREX_API }}/notifications", "sendBody": True, "specifyBody": "json",
            "jsonBody": "={{ JSON.stringify({ title: $json.title, body: $json.body, severity: $json.severity, key: $json.key, repeat: $json.repeat }) }}",
            "options": {"timeout": 30000}, **WHO})
        wire(last, t)
        last, x = t, x + COL
    if answer:
        a = node(n + "Answer", "set", 3.4, x + COL, y, {"mode": "raw", "jsonOutput": "={{ " + answer.replace("§", n) + " }}", "options": {}}, executeOnce=True)
        wire(last, a)


ZONES: list[tuple[str, int, list]] = [
("Find and group", 5, [
 (1, "Every 15 min", "minutes 15", [("Group into cases", 'POST /incidents/correlate {"min_score":70,"window_hours":24}'), ("Open cases", "GET /incidents?limit=200")], """
const made = ask('§Group into cases').created || [];
if (!made.length) return [];
const ids = made.map(m => m.id ?? m.incident_id ?? m), cases = ask('§Open cases').filter(c => ids.includes(c.id));
return cases.map(c => say(`New case #${c.id}: ${c.title}`, `${c.severity}, ${many(c.finding_count, 'finding')}. To be solved by ${c.sla_due.slice(0, 16)} UTC.`, 'medium', `case:${c.id}`, 'never'));""", "", True),
 (2, "Explain a finding", "/vyrex-finding", [("Finding", "GET /findings/{{ encodeURIComponent($json.body.id) }}"), ("Why this score", "GET /findings/{{ encodeURIComponent($('02 · Explain a finding').first().json.body.id) }}/explain")], """
const f = ask('§Finding'), e = ask('§Why this score');
return [{ json: { id: f.id, title: f.title, host: f.asset_id, risk: Number(f.risk_score), reasons: Object.entries((e.finding || {}).risk_components || {}).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, v]) => `${k.replaceAll('_', ' ')} +${v}`) } }];""",
  "$json", False),
 (3, "Every 30 min", "minutes 30", [("What several tools saw", "GET /fusion/clusters")], """
return ask('§What several tools saw').filter(c => c.n_tools >= 3).slice(0, 10).map(c =>
  say(`${c.n_tools} tools agree about ${c.asset_id}`, `${c.title}. Seen by ${c.tools.join(', ')}.`, 'medium', `agree:${c.dedup_key}:${c.n_tools}`, 'never'));""", "", True),
 (4, "Monday 08:00", "cron 0 8 * * 1", [("Clusters", "GET /fusion/clusters")], """
const c = ask('§Clusters'), folded = c.reduce((n, x) => n + x.n_tools - 1, 0);
if (!folded) return [];
return [say(`${many(folded, 'double report was', 'double reports were')} folded away`, `${many(c.length, 'problem')} on your machines ${c.length === 1 ? 'was' : 'were'} reported by more than one tool. Each is on the list once.`, 'info', 'folded')];""", "", True),
 (5, "A critical finding", "/vyrex-critical", [("Group it", 'POST /incidents/correlate {"min_score":60,"window_hours":24}'), ("The finding", "GET /findings/{{ encodeURIComponent($('05 · A critical finding').first().json.body.id) }}"), ("Cases", "GET /incidents?limit=200")], """
ask('§Group it');
const f = ask('§The finding'), open = ask('§Cases').filter(c => !['resolved', 'closed'].includes(c.status) && (c.title || '').includes(f.asset_id));
return [say(`${f.severity} on ${f.asset_id}: ${f.title}`, open.length ? `Open case${open.length > 1 ? 's' : ''} about this machine: ${some(open.map(c => '#' + c.id + ' ' + c.title), 3)}.` : 'No case is open about this machine. Open one if this is real.', (f.severity || 'high').toLowerCase(), `handed:${f.id}`)];""",
  "{ told: $json.new, title: $json.title }", True),
 (6, "Every 20 min", "minutes 20", [("Known-bad contacts", "GET /intel/sightings")], """
const by = {};
for (const s of ask('§Known-bad contacts')) if (minutes(s.seen_at) < 1440) (by[s.indicator] ??= new Set()).add(s.asset_id);
return Object.entries(by).filter(([, h]) => h.size > 1).map(([i, h]) =>
  say(`${h.size} machines contacted the same known-bad address`, `${i}: ${some([...h])}. One intruder on several machines looks like this.`, 'critical', `shared:${i}:${h.size}`, 'never'));""", "", True),
 (7, "Every 10 min", "minutes 10", [("Open findings", "GET /risk/ranking?limit=500")], """
const by = {}, seen = ['sigma', 'misp', 'watchlist', 'falco', 'suricata'];      // tools that see something happen
for (const f of ask('§Open findings')) if (seen.includes(f.source_tool) && f.rule_id !== 'vyrex.drill' && f.triage_status === 'open') (by[f.rule_id || f.title] ??= { title: f.title, hosts: new Set() }).hosts.add(f.asset_id);
return Object.entries(by).filter(([, g]) => g.hosts.size > 2).map(([k, g]) =>
  say(`The same attack sign on ${g.hosts.size} machines`, `${g.title.split(' [')[0]}: ${some([...g.hosts])}. It may be spreading.`, 'high', `spread:${k}:${g.hosts.size}`, 'never'));""", "", True),
]),
("Follow what was asked", 4, [
 (8, "Every 5 min", "minutes 5", [("Actions", "GET /actions")], """
const out = [];
for (const a of ask('§Actions')) {
  const what = a.action_type.replaceAll('_', ' '), on = a.agent_id;
  if (a.status === 'failed' && minutes(a.completed_at || a.created_at) < 60) out.push(say(`"${what}" on ${on} did not work`, `Action ${a.id}: ${(a.result || {}).output || 'the agent gave no reason'}`, 'high', `act:${a.id}:failed`, 'never'));
  if (a.status === 'pending_approval' && minutes(a.created_at) > 10) out.push(say(`"${what}" on ${on} waits for ${2 - Math.min(1, (a.approvals || []).length) === 1 ? 'a second person' : 'two people'}`, `Action ${a.id}, asked by ${a.requested_by} ${Math.round(minutes(a.created_at))} minutes ago: ${(a.params || {}).reason || 'no reason given'}. Nothing happens until two people agree.`, 'high', `act:${a.id}:waits`, 'never'));
}
return out.slice(0, 10);""", "", True),
 (9, "Alert channel", "/vyrex-alert", [("Group", 'POST /incidents/correlate {"min_score":60,"window_hours":24}')], """
const c = ask('§Group'), b = $('§Alert channel').first().json.body || {};
return [{ json: { received: b.subject || null, severity: b.severity || null, new_cases: (c.created || []).length, joined_cases: (c.joined || []).length } }];""", "$json", False),
 (10, "Every hour", "hours 1", [("Cases", "GET /incidents?limit=200")], """
const soon = ask('§Cases').filter(c => !['resolved', 'closed'].includes(c.status) && !c.sla_breached && minutes(c.sla_due) > -120);
return soon.map(c => say(`Case #${c.id} must be solved within ${Math.max(1, Math.round(-minutes(c.sla_due)))} minutes`, `${c.title}. ${c.assignee ? 'With ' + c.assignee : 'Nobody has taken it'}.`, c.assignee ? 'medium' : 'high', `due:${c.id}`, 'never'));""", "", True),
 (11, "Daily 08:00", "cron 0 8 * * *", [("Last 24 hours", "GET /changes"), ("Ranking", "GET /risk/ranking?limit=1")], """
const c = ask('§Last 24 hours').counts || {}, top = ask('§Ranking')[0];
return [say(`Last 24 hours: ${many(c.finding_new || 0, 'new finding')}, ${many(c.incident_opened || 0, 'new case')}`, `${c.finding_gone || 0} findings gone, ${c.incident_resolved || 0} cases solved, ${c.response || 0} response steps, ${c.investigation || 0} investigations.` + (top ? ` First on the list: ${top.title} on ${top.asset_id} (${Number(top.risk_score).toFixed(0)}).` : ''), 'info', 'morning')];""", "", True),
 (12, "Every half hour", "minutes 30", [("Alerts", "GET /notifications?unacked=true&limit=200")], """
const late = ask('§Alerts').filter(n => ['critical', 'high'].includes(n.severity) && !['automation', 'self_check'].includes(n.kind) && minutes(n.created_at) > 30 && minutes(n.created_at) < 1440);
if (!late.length) return [];
return [say(`Nobody has taken ${many(late.length, 'alert')} for half an hour or more`, some(late.map(n => n.title), 4), late.some(n => n.severity === 'critical') ? 'critical' : 'high', `untaken:${Math.floor(new Date().getUTCHours() / 4)}`)];""", "", True),
]),
("Reports", 4, [
 (13, "Daily 07:30", "cron 30 7 * * *", [("Posture report", 'POST /reports {"type":"posture"}')], """
const r = ask('§Posture report');
return [say('The daily posture report is ready', `${r.title}, report ${r.id} under Reports.`, 'info', 'posture')];""", "", True),
 (14, "Monday 07:00", "cron 0 7 * * 1", [("Trend", "GET /posture/trends"), ("Compliance report", 'POST /reports {"type":"compliance"}')], """
const t = ask('§Trend').filter(p => p.compliance_pct != null), r = ask('§Compliance report');
if (!t.length) return [];
const now = Number(t.at(-1).compliance_pct), then = t.length > 1 ? Number(t.at(Math.max(-8, -t.length)).compliance_pct) : null, d = then === null ? 0 : now - then;
return [say(`Security settings: ${now.toFixed(0)}% passed${then === null ? '' : d === 0 ? ', the same as before' : d > 0 ? `, up ${d.toFixed(1)} points` : `, down ${(-d).toFixed(1)} points`}`, `Report ${r.id} under Reports names the machines.`, d <= -5 ? 'high' : 'info', 'settings')];""", "", True),
 (15, "Daily 06:00", "cron 0 6 * * *", [("Action log", "GET /response/audit/verify"), ("Evidence log", "GET /compliance/evidence/verify")], """
const bad = [['action log', ask('§Action log')], ['evidence log', ask('§Evidence log')]].filter(([, r]) => r.ok !== true);
return bad.map(([n, r]) => say(`The ${n} does not verify: treat it as tampering`, `${r.reason || 'The chain is broken'}. ${r.length} records.`, 'critical', `chain:${n}`));""", "", True),
 (16, "Monthly, 1st 07:00", "cron 0 7 1 * *", [("Management summary", 'POST /reports {"type":"executive"}')], """
const r = ask('§Management summary');
return [say('The monthly summary for the management is ready', `${r.title}, report ${r.id} under Reports.`, 'info', 'monthly')];""", "", True),
]),
("What the world knows", 2, [
 (17, "Every 6 hours", "hours 6", [("Weaknesses", "GET /risk/ranking?limit=500")], """
const by = {};
for (const f of ask('§Weaknesses')) if (f.kev && f.cve_id && f.triage_status === 'open') (by[f.cve_id] ??= new Set()).add(f.asset_id);
return Object.entries(by).map(([c, h]) => say(`${c} is used by attackers and open on ${many(h.size, 'machine')}`, `${some([...h])}. Fix this before anything with a higher CVSS that nobody uses.`, 'high', `kev:${c}:${h.size}`, 'never'));""", "", True),
 (18, "Seen this before?", "/vyrex-ioc", [("Search the events", "GET /logs/search?q={{ encodeURIComponent($json.body.indicator) }}"), ("Known contacts", "GET /intel/sightings")], """
const i = String($('§Seen this before?').first().json.body.indicator || ''), logs = ask('§Search the events'), seen = ask('§Known contacts').filter(s => s.indicator === i);
if (!i) throw new Error('send {"indicator": "..."}');
const hosts = [...new Set([...seen.map(s => s.asset_id), ...(logs.hits || []).map(h => h.host_id || h.host).filter(Boolean)])];
const where = logs.available === false ? 'The event search is down, so only known contacts were checked.' : `${many(logs.total, 'event')} in the stored telemetry.`;
return [say(hosts.length ? `${i} was contacted by ${many(hosts.length, 'machine')}` : `${i}: not seen here`, `${hosts.length ? some(hosts) + '. ' : ''}${where} Put it on the watch list to be told next time.`, hosts.length ? 'high' : 'info', `asked:${i}`)];""",
  "{ title: $('§Decide').first().json.title, detail: $('§Decide').first().json.body }", True),
]),
("The models", 3, [
 (19, "Monthly, 1st 02:00", "cron 0 2 1 * *", [("Verdicts", "GET /analysts/feedback-stats")], """
const v = ask('§Verdicts');
return [say(v.total ? `The model has ${many(v.total, 'verdict')} of yours to learn from` : 'Nobody has judged a finding yet', v.total ? `${(v.by_action || []).map(a => `${a.action || a.name}: ${a.count ?? a.n}`).join(', ')}. It trains again by itself when enough are new.` : 'The ranking learns from verdicts (confirm, false positive) on the findings page. Without them it only knows the public data.', 'info', 'verdicts')];""", "", True),
 (20, "Daily 05:00", "cron 0 5 * * *", [("Drift", "GET /risk/model/drift")], """
const d = ask('§Drift');
if (!d.available || d.status === 'stable') return [];
const f = (d.features || []).filter(x => x.status !== 'stable').sort((a, b) => b.psi - a.psi);
return [say('The data no longer looks like what the exploit model learned from', `${d.status}: ${some(f.map(x => `${x.feature} (PSI ${Number(x.psi).toFixed(2)})`))}. Check its forecasts before you rely on them.`, 'medium', `drift:${d.status}`)];""", "", True),
 (21, "Every 2 hours", "hours 2", [("AI analyst", "GET /orchestrator/status"), ("What it found", "GET /investigations?limit=50")], """
const a = ask('§AI analyst').analyst || {}, w = ask('§What it found').filter(i => (i.rules_disposition || i.recommended_disposition) === 'ESCALATE' && !i.analyst_action && minutes(i.created_at) > 60 && minutes(i.created_at) < 2880);
if (!w.length) return [];
return [say(`${many(w.length, 'investigation')} of the AI analyst wait for a person`, `${some(w.map(i => i.subject_title || i.investigation_id), 4)}. It proposes, a person decides.${a.ready ? '' : ' The analyst itself cannot work now: ' + (a.why_not || 'no reason given') + '.'}`, 'high', `review:${Math.floor(new Date().getUTCHours() / 8)}`)];""", "", True),
]),
("VYREX itself", 4, [
 (22, "Every 5 minutes", "minutes 5", [("Is VYREX there", "GET /health")], "", "MAIL", False),
 (23, "Each hour", "hours 1", [("Self-check", "GET /self-check")], """
return ask('§Self-check').problems.filter(p => minutes(p.since) > 60).map(p =>
  say(`Still not fixed: ${p.title}`, `Since ${p.since.slice(0, 16)} UTC. ${p.detail}`, p.severity, `still:${p.name}:${Math.floor(new Date().getUTCHours() / 6)}`));""", "", True),
 (24, "Something called out", "/vyrex-egress", [("Self-check now", "GET /self-check")], """
const b = $('§Something called out').first().json.body || {};
return [say(`${b.service || b.host || 'A service'} tried to reach ${b.destination || b.address || 'the internet'}`, `This site has no way out on purpose, so nothing should try. Reported ${new Date().toISOString().slice(0, 16)} UTC by ${b.source || 'an unnamed sender'}.`, 'critical', `egress:${b.service || b.host}:${b.destination || b.address}`)];""",
  "{ told: $json.new, title: $json.title }", True),
 (25, "Monday 09:00", "cron 0 9 * * 1", [("Dates", "GET /self-check")], """
const c = ask('§Dates').checks.filter(x => x.name.startsWith('cert:'));
if (!c.length) return [say('No certificate date could be read', 'VYREX could not reach the agents\\' door (CERT_WATCH) and no agent has told its date.', 'medium', 'certs')];
return [say(c.every(x => x.ok) ? `${many(c.length, 'certificate')} checked, none ends soon` : 'A certificate ends soon', some(c.map(x => `${x.what.replace('The certificate of ', '').replace(' is valid', '')} ${x.detail}`), 6), c.every(x => x.ok) ? 'info' : 'high', 'certs')];""", "", True),
]),
("People", 3, [
 (26, "Shift change", "cron 0 6,14,22 * * *", [("Cases now", "GET /incidents?limit=200"), ("Actions now", "GET /actions"), ("Alerts now", "GET /notifications?unacked=true&limit=200")], """
const open = ask('§Cases now').filter(c => !['resolved', 'closed'].includes(c.status)), late = open.filter(c => c.sla_breached), wait = ask('§Actions now').filter(a => a.status === 'pending_approval'), al = ask('§Alerts now');
const next = open.filter(c => !c.sla_breached).sort((a, b) => a.sla_due.localeCompare(b.sla_due))[0];
return [say(`Handover: ${many(open.length, 'open case')}, ${late.length} late, ${many(wait.length, 'action')} waiting for approval`, `${many(al.length, 'alert')} not taken (${al.filter(n => n.severity === 'critical').length} critical). ` + (next ? `Next to be solved: #${next.id} ${next.title}, by ${next.sla_due.slice(0, 16)} UTC${next.assignee ? ', with ' + next.assignee : ', nobody has it'}.` : 'No case has a time running.'), late.length || wait.length ? 'medium' : 'info', `shift:${new Date().getUTCHours()}`)];""", "", True),
 (27, "A new analyst", "/vyrex-onboard", [("Findings to practise on", "GET /risk/ranking?limit=100")], """
const who = String(($('§A new analyst').first().json.body || {}).name || 'New analyst').replace(/[^\\p{L}\\p{N} .'-]/gu, '').slice(0, 60);
const f = ask('§Findings to practise on').filter(x => x.severity === 'MEDIUM' && x.triage_status === 'open').slice(0, 3);
return [say(`Welcome ${who}: ${many(f.length, 'finding')} to start with`, f.length ? some(f.map(x => `#${x.id} ${x.title} on ${x.asset_id}`)) + '. Read why each has its score, then say whether it is real.' : 'No medium finding is open to practise on.', 'info', `welcome:${who}`)];""",
  "{ title: $('§Decide').first().json.title, start_with: $('§Decide').first().json.body }", True),
]),
]


def sticky(text: str, x: int, y: int, w: int, h: int, color: int) -> None:
    nodes.append({"parameters": {"content": text, "width": w, "height": h, "color": color}, "id": uid(f"note{x},{y}"), "name": f"Note {x},{y}",
                  "type": "n8n-nodes-base.stickyNote", "typeVersion": 1, "position": [x, y]})


def build() -> dict:
    nodes.clear()
    wires.clear()
    sticky("# VYREX · 27 automations\nEach row asks VYREX something, decides, and tells the SOC only what it found. A row that has nothing to tell ends at \"Decide\".\n\n"
           "Nothing here can approve an action: VYREX refuses it. Built by `deploy/n8n/build_catalog.py`.", 0, -230, 1720, 190, 7)
    width = LEFT * 2 + COL * 6 + 60
    ys = [0, 0]
    for k, (title, color, rows) in enumerate(ZONES):
        side = 0 if ys[0] <= ys[1] else 1
        x0, y0 = side * (width + 60), ys[side]
        h = 90 + ROW * len(rows)
        sticky(f"## {title}", x0, y0, width, h, color)
        for i, (no, name, when, asks, decide, answer, tell) in enumerate(rows):
            x, y = x0 + LEFT, y0 + 90 + ROW * i
            if answer == "MAIL":         # the one thing VYREX cannot tell itself
                n = f"{no:02d} · "
                a, b = start(n + name, when, x, y), call(n + asks[0][0], asks[0][1], x + COL, y)
                d = node(n + "No answer?", "code", 2, x + 2 * COL, y, {"jsCode": (
                    f"const r = $('{n}{asks[0][0]}').first().json, memory = $getWorkflowStaticData('global');\n"
                    "const up = r.statusCode === 200, was = memory.down === true;\nmemory.down = !up;\n"
                    "if (up === !was) return [];          // the same as five minutes ago: said already\n"
                    "return [{ json: { subject: up ? 'VYREX answers again' : 'VYREX DOES NOT ANSWER', text: up ? 'It is back.' : `No alert can leave VYREX while it is down. It answered: ${JSON.stringify(r.error || r.statusCode || 'nothing').slice(0, 200)}` } }];")})
                m = node(n + "Mail the operator", "emailSend", 2.1, x + 3 * COL, y, {"fromEmail": "vyrex@soc.local", "toEmail": "={{ $env.OPERATOR_MAIL || 'operator@soc.local' }}",
                         "subject": "={{ $json.subject }}", "emailFormat": "text", "text": "={{ $json.text }}", "options": {"appendAttribution": False}},
                         credentials={"smtp": {"id": "vyrexMailpitSmtp", "name": "Mailpit SMTP"}})
                wire(a, b), wire(b, d), wire(d, m)
            else:
                row(no, name, when, asks, decide, x, y, answer, tell)
        ys[side] += h + 60
    side = 0 if ys[0] <= ys[1] else 1
    x0, y0 = side * (width + 60), ys[side]
    sticky("## When a row itself fails", x0, y0, width, 90 + ROW, 3)
    e = node("A row failed", "errorTrigger", 1, x0 + LEFT, y0 + 90, {})
    s = node("Which one", "code", 2, x0 + LEFT + COL, y0 + 90, {"jsCode": (
        "const j = $input.first().json, e = j.execution || {}, at = e.lastNodeExecuted || 'unknown step';\n"
        "return [{ json: { title: `An automation failed at \"${at}\"`.slice(0, 200), body: String((e.error || {}).message || (j.trigger || {}).error?.message || 'no message').slice(0, 900), severity: 'medium', key: `failed:${at}`.slice(0, 120), repeat: 'daily' } }];")})
    t = node("Tell the SOC what failed", "httpRequest", 4.2, x0 + LEFT + 2 * COL, y0 + 90, {
        "method": "POST", "url": "={{ $env.VYREX_API }}/notifications", "sendBody": True, "specifyBody": "json", "jsonBody": "={{ JSON.stringify($json) }}", "options": {"timeout": 30000}, **WHO})
    wire(e, s), wire(s, t)
    return {"id": WF, "name": "VYREX — Complete Automation Catalog", "active": False, "nodes": nodes, "connections": wires, "pinData": {},
            "settings": {"executionOrder": "v1", "errorWorkflow": WF}, "meta": {"description": "Built by deploy/n8n/build_catalog.py. Edit that file, not this one."}}


if __name__ == "__main__":
    wf = build()
    OUT.write_text(json.dumps(wf, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{OUT.name}: {sum(not n['type'].endswith('stickyNote') for n in nodes)} nodes")
