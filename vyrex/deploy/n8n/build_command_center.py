#!/usr/bin/env python3
"""Builds workflows/00-vyrex-command-center.json, the one n8n canvas that runs VYREX.

    python3 deploy/n8n/build_command_center.py

The layout is code, so it stays aligned: zones, boxes and nodes are placed on one grid and the
script refuses to write a canvas with a loose wire, an overlap or a node outside its zone.

Three rules hold on this canvas and are checked by tests/test_command_center.py:
  * n8n never approves containment. It can only ask VYREX for an action, which then waits for
    two VYREX approvers and a signature.
  * AI text reaches a person only after "Fact Guard" finds every CVE, address, host and number of
    it in the facts. Otherwise a plain summary made from the facts is used.
  * Every address is local: the VYREX API, Ollama, Mailpit, or a chat server the site sets itself.
"""
from __future__ import annotations

import json
import re
import uuid
from pathlib import Path

OUT = Path(__file__).parent / "workflows" / "00-vyrex-command-center.json"
WF_ID = "vyrexCommandCenter"
GREY, YELLOW, RED, GREEN, BLUE, PURPLE = 7, 1, 3, 4, 5, 6     # n8n's own sticky colours
SMTP = {"smtp": {"id": "vyrexMailpitSmtp", "name": "Mailpit SMTP"}}
OLLAMA = {"ollamaApi": {"id": "vyrexOllamaApi", "name": "VYREX Ollama"}}
ROW = 184                                                     # one row: node, two label lines, note

nodes: list[dict] = []
wires: dict[str, dict[str, list]] = {}


# ------------------------------------------------------------------------------ building blocks --
def note(text: str, x: int, y: int, w: int, h: int, color: int) -> None:
    title = re.sub(r"[^\w ]", "", text.splitlines()[0]).strip()
    nodes.append({"parameters": {"content": text, "width": w, "height": h, "color": color},
                  "id": uid("note" + title + str((x, y))), "name": f"Note: {title} {x},{y}", "type": "n8n-nodes-base.stickyNote",
                  "typeVersion": 1, "position": [x, y]})


def uid(name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "vyrex-command-center/" + name))


def node(name: str, kind: str, version: float, x: int, y: int, params: dict, caption: str = "", **extra) -> str:
    n = {"parameters": params, "id": uid(name), "name": name,
         "type": kind if "." in kind else "n8n-nodes-base." + kind, "typeVersion": version, "position": [x, y]}
    if caption:
        n |= {"notes": caption, "notesInFlow": True}
    nodes.append(n | extra)
    return name


def wire(a: str, b: str, out: int = 0, into: int = 0, kind: str = "main") -> None:
    outs = wires.setdefault(a, {}).setdefault(kind, [])
    while len(outs) <= out:
        outs.append([])
    outs[out].append({"node": b, "type": kind, "index": into})


def chain(*names: str) -> None:
    for a, b in zip(names, names[1:]):
        wire(a, b)


# n8n's own identity at VYREX (role "automation": it reads and asks, it can never approve).
WHO = {"sendHeaders": True, "headerParameters": {"parameters": [{"name": "Authorization", "value": "=Bearer {{ $env.VYREX_TOKEN || '' }}"}]}}


def api(name: str, path: str, x: int, y: int, body: str | None = None, caption: str = "") -> str:
    """One VYREX call. `path` may hold {{ }}. The answer is {statusCode, body}; a refusal (409, 404)
    is an answer, not a crash, and the next node decides what it means."""
    p: dict = {"url": "={{ $env.VYREX_API }}" + path,
               "options": {"timeout": 60000, "response": {"response": {"fullResponse": True, "neverError": True}}}} | WHO
    if body is not None:
        p |= {"method": "POST", "sendBody": True, "specifyBody": "json", "jsonBody": "={{ JSON.stringify(" + body + ") }}"}
    plain = re.sub(r"\{\{.*?\}\}", "…", path).split("?")[0]
    return node(name, "httpRequest", 4.2, x, y, p, caption or f"{'POST' if body is not None else 'GET'} {plain}",
                onError="continueRegularOutput")


def code(name: str, js: str, x: int, y: int, caption: str = "", **extra) -> str:
    return node(name, "code", 2, x, y, {"jsCode": js.strip()}, caption, **extra)


def setter(name: str, value: str, x: int, y: int, caption: str = "", keep: bool = False) -> str:
    return node(name, "set", 3.4, x, y, {"mode": "raw", "jsonOutput": "={{ " + value + " }}", "includeOtherFields": keep,
                                         "options": {}}, caption)


def when(name: str, test: str, x: int, y: int, caption: str = "") -> str:
    cond = {"id": uid(name + "?"), "leftValue": "={{ " + test + " }}", "rightValue": "",
            "operator": {"type": "boolean", "operation": "true", "singleValue": True}}
    return node(name, "if", 2.2, x, y, {"conditions": {"options": {"caseSensitive": True, "leftValue": "", "typeValidation": "loose",
                "version": 2}, "conditions": [cond], "combinator": "and"}, "looseTypeValidation": True, "options": {}}, caption)


def merge(name: str, inputs: int, x: int, y: int, caption: str = "") -> str:
    return node(name, "merge", 3.1, x, y, {"mode": "append", "numberInputs": inputs}, caption)


def email(name: str, to: str, subject: str, html: str, x: int, y: int, attach: str = "", caption: str = "") -> str:
    opts = {"appendAttribution": False} | ({"attachments": attach} if attach else {})
    return node(name, "emailSend", 2.1, x, y, {"fromEmail": "vyrex@soc.local", "toEmail": to, "subject": subject, "html": html,
                                               "options": opts}, caption, credentials=SMTP, onError="continueRegularOutput")


def model(name: str, x: int, y: int, feeds: str, predict: int) -> None:
    node(name, "@n8n/n8n-nodes-langchain.lmChatOllama", 1, x, y,
         {"model": "={{ $env.OLLAMA_MODEL || 'llama3.2:3b' }}",
          "options": {"temperature": 0, "numCtx": 4096, "numPredict": predict, "keepAlive": "10m",
                      "numThread": "={{ +($env.LLM_THREADS ?? 4) }}"}}, credentials=OLLAMA)
    wire(name, feeds, kind="ai_languageModel")


def tool(name: str, what: str, path: str, x: int, y: int, feeds: str, body: str | None = None) -> None:
    p = {"toolDescription": what, "url": "={{ $env.VYREX_API }}" + path, "options": {"timeout": 30000}} | WHO
    if body is not None:
        p |= {"method": "POST", "sendBody": True, "specifyBody": "json", "jsonBody": "={{ JSON.stringify(" + body + ") }}"}
    node(name, "httpRequestTool", 4.2, x, y, p)
    wire(name, feeds, kind="ai_tool")


def ai(key: str, what: str) -> str:
    return "{{ encodeURIComponent($fromAI('" + key + "', '" + what + "', 'string')) }}"


S = "$('Command Settings').first().json"
CASE = "$('Score The Case').first().json"
INC = "$('Incident Ready').first().json"

# The same small guard is used three times: AI text may only repeat what the facts say.
# What VYREX knows about a fix. "None released" is a statement by the distribution; silence is not.
FIX_JS = r"""
function releasedFix(finding, plan) {
  const ev = finding?.evidence || {}, d = ev.distro || {};
  const version = d.verdict === 'vulnerable' && d.fixed_version ? d.fixed_version : ev.fixed_version;
  if (version) {
    const job = (plan?.commands || []).find(k => finding.package_name && (k.packages || []).includes(finding.package_name));
    return job?.command ? `${job.command} (fixed in ${version})` : `version ${version}`;
  }
  return d.verdict === 'no_fix_yet' ? `none: ${d.release || 'the distribution'} has not released a fix` : null;
}
"""
GUARD_JS = r"""
// Everything a reader could act on must be in the facts: CVEs, IP addresses, host names, numbers.
function unproven(text, facts, hosts) {
  const f = facts.toLowerCase(), bad = new Set();
  // Whole values only: 203.0.113.4 is not proven by 203.0.113.45.
  const has = t => new RegExp('(?<![\\w.-])' + t.toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(?![\\w-]|\\.\\d)').test(f);
  for (const m of text.match(/CVE-\d{4}-\d{4,}/gi) || []) if (!has(m)) bad.add(m);
  for (const m of text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || []) if (!has(m)) bad.add(m);
  for (const m of text.match(/\b[a-z][a-z0-9]*(?:-[a-z0-9]+)*-\d+\b/gi) || []) if (!/^cve-/i.test(m) && !has(m)) bad.add(m);
  const bare = text.replace(/CVE-[\d-]+/gi, ' ').replace(/\b[a-z][\w.-]*-\d+\b/gi, ' ').replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, ' ');
  for (const m of bare.match(/\d+(?:\.\d+)?/g) || []) if (!new RegExp('(^|[^\\d.])' + m.replace('.', '\\.') + '(?![\\d])').test(f)) bad.add(m);
  return [...bad];
}
// Advice has to match the fix plan: with no released fix, "update it" is wrong however sure it sounds,
// and with one released, "there is no fix" is just as wrong.
function badAdvice(text, fix) {
  const released = fix && !/^none/.test(fix);
  if (released) return /\b(?:no|not have an?|lacks an?)\s+(?:\w+\s+){0,2}(?:fix|patch|update)\b/i.test(text) ? ['says there is no fix, but one is released'] : [];
  const m = text.match(/\b(?:updat|upgrad|patch)(?:e|ing|es)?\b[^.]*/i);
  return m && !/\b(?:no|not|without|until|when|once|cannot|unavailable)\b/i.test(m.input.slice(Math.max(0, m.index - 60), m.index + m[0].length)) ? ['advice to update, but no released fix is known'] : [];
}
"""

# ------------------------------------------------------------------------------------- canvas --
W1, GAP, TOP = 4760, 72, 0
RX, RW = W1 + GAP, 1560                      # the right-hand column
H1, H2, H3 = 1190, 1400, 1190
Y1, Y2, Y3 = TOP, TOP + H1 + GAP, TOP + H1 + H2 + 2 * GAP
ALL_W = RX + RW

HEAD = 330                                   # the banner above the zones
note("# 🏰 VYREX Command Center\n"
     "### One signal comes in. It is investigated, decided, approved by a person, contained, fixed, proved and reported, with no internet.\n"
     "🟢 **People and triggers**\n\n🔵 **VYREX engine**\n\n🟣 **Local AI**\n\n🔴 **Containment and failures**\n\n🟡 **Notes and settings**",
     0, -HEAD - GAP, 1560, HEAD, GREY)
note("## 📊 The canvas in numbers\n%STATS%", 1560 + GAP, -HEAD - GAP, 1000, HEAD, BLUE)
note("## 🧭 How to read this canvas\n- Follow the numbers **1 to 5**: that is one case, from signal to report.\n"
     "- **6** checks every hour that VYREX itself can be trusted.\n- **7** answers questions at any time.\n"
     "- Grey is a step. Colour is who does the work.\n\n**To show it:** run *Start Demo Run*, open Mailpit on port 8025 and answer the duty lead's email.",
     2560 + 2 * GAP, -HEAD - GAP, W1 - 2560 - 2 * GAP, HEAD, YELLOW)
note("## 🔐 What stays outside n8n\n- Approving or signing containment\n- Changing a risk score or closing a case\n- Editing the audit log\n- Any address on the internet\n\n"
     "These belong to VYREX, where a role, a second person and a signature are needed.", RX, -HEAD - GAP, RW, HEAD, RED)

# ==================================================================== STEP 1: sense
note("# Step 1️⃣ : Sense, every way a signal can enter", 0, Y1, 1560, H1, GREY)
note("## 🚨 Ways in\nFive doors, one path.", 40, Y1 + 84, 480, 1060, GREEN)
y = [Y1 + 190 + ROW * i for i in range(5)]
hook = {"httpMethod": "POST", "responseMode": "onReceived", "options": {"responseData": "Received by the VYREX Command Center"}}
node("Finding Hand-Off", "webhook", 2, 90, y[0], {"path": "vyrex", **hook}, "from a VYREX playbook", webhookId=uid("w1"))
node("Alert Channel", "webhook", 2, 90, y[1], {"path": "vyrex-alert", **hook}, "from VYREX alert rules", webhookId=uid("w2"))
node("Patrol", "scheduleTrigger", 1.2, 90, y[2], {"rule": {"interval": [{"field": "minutes", "minutesInterval": 15}]}}, "every 15 minutes")
node("Staff Report Form", "formTrigger", 2.2, 90, y[3], {
    "formTitle": "Report something suspicious", "formDescription": "Tell the SOC what you saw. It is checked against live VYREX data.",
    "formFields": {"values": [{"fieldLabel": "Host name", "placeholder": "lab-vm-01"},
                              {"fieldLabel": "What did you see?", "fieldType": "textarea", "requiredField": True},
                              {"fieldLabel": "Your name"}]}, "options": {}}, "any employee", webhookId=uid("w3"))
node("Start Demo Run", "manualTrigger", 1, 90, y[4], {}, "press to show it")
setter("Tag Hand-Off", "{ source: 'playbook', finding_id: $json.body?.finding?.id ?? $json.body?.finding_id ?? null, host: null, note: '' }", 350, y[0], "source: playbook")
code("Tag Alert", """
// VYREX sends every serious alert here. Only an alert about a finding can become a case. The others
// (a silent machine, a full disk, n8n's own messages) are already in the console and in the mailboxes.
const b = $json.body || {}, id = b.ref_type === 'finding' ? b.ref_id : b.finding_id;
if (id == null || ['automation', 'message', 'self_check', 'channel_down'].includes(b.kind)) return [];
return [{ json: { source: 'alert', finding_id: id, host: null, note: b.subject ? `Alert: "${String(b.subject).replace(/[<>]/g, ' ').slice(0, 300)}"` : '' } }];
""", 350, y[1], "only what can be a case")
setter("Tag Patrol", "{ source: 'patrol', finding_id: null, host: null, note: '' }", 350, y[2], "source: patrol")
setter("Tag Staff Report", "{ source: 'staff', finding_id: null, host: ($json['Host name'] || '').trim() || null, note: `Staff report, not checked: \"${String($json['What did you see?'] || '').replace(/[<>]/g, ' ').slice(0, 500)}\"`"
       " + ($json['Your name'] ? ` From: ${String($json['Your name']).replace(/[<>]/g, ' ').slice(0, 80)}.` : '') }", 350, y[3], "source: staff")
setter("Tag Demo", "{ source: 'demo', finding_id: null, host: null, note: '' }", 350, y[4], "source: demo")
note("## ⚙️ Settings\nOne place to change how the whole canvas behaves.", 552, Y1 + 420, 236, 330, YELLOW)
setter("Command Settings", """{
  soc_email: 'soc-team@soc.local', duty_lead: 'duty-lead@soc.local', management: 'management@soc.local',
  critical_risk: 80, high_risk: 60, patrol_min_risk: 40,
  ai_checks: 20, ai_queue_checks: 5, verdict_hours: 24 }""", 622, y[2], "addresses and limits", keep=True)
note("## 💡 Notes\n- The addresses land in **Mailpit** (port 8025), not on the internet.\n- A finding is patrolled again after 24 hours.\n"
     "- If VYREX does not answer, the run stops and the 🧯 safety net tells the operator.", 552, Y1 + 774, 236, 370, YELLOW)
note("## 🛰️ Live picture of the site\nSix questions to VYREX at once.", 820, Y1 + 84, 700, 1060, BLUE)
READ = (("Ranked Cases", "/risk/ranking?limit=500"), ("Open Cases", "/incidents?limit=500"), ("What Changed", "/changes?hours=24"),
        ("Attack Paths", "/exposure/paths"), ("Intel Age", "/intel/freshness"), ("Site Health", "/health/ready"))
for i, (name, path) in enumerate(READ):
    api(name, path, 880, Y1 + 176 + 160 * i)            # n8n snaps to a grid of 16
merge("Join Readings", 6, 1130, y[2], "six readings")
code("Situation Picture", """
const read = n => { try { return $(n).first().json.body ?? {}; } catch { return {}; } };
const ranked = read('Ranked Cases'), feeds = read('Intel Age').feeds || [], cases = read('Open Cases');
// Which findings already have an open incident of this canvas: { finding number: incident number }
const known = {};
for (const i of Array.isArray(cases) ? cases : []) {
  const m = /\\(finding (\\d+)\\)$/.exec(i.title || '');
  if (m && !['resolved', 'closed'].includes(i.status)) known[m[1]] = i.id;
}
return [{ json: {
  ...$('Command Settings').first().json,
  api_ok: Array.isArray(ranked) && Array.isArray(cases), known, ranked: Array.isArray(ranked) ? ranked : [],
  changes: read('What Changed').counts || null,
  attack_paths: (read('Attack Paths').paths || []).length,
  oldest_feed_days: feeds.length ? Math.max(...feeds.map(f => f.age_days ?? 0)) : null,
  site: read('Site Health').status || 'not known',
} }];
""", 1360, y[2], "one picture")
for a, b in (("Finding Hand-Off", "Tag Hand-Off"), ("Alert Channel", "Tag Alert"), ("Patrol", "Tag Patrol"),
             ("Staff Report Form", "Tag Staff Report"), ("Start Demo Run", "Tag Demo")):
    chain(a, b, "Command Settings")
for i, (a, _) in enumerate(READ):
    wire("Command Settings", a)
    wire(a, "Join Readings", into=i)
chain("Join Readings", "Situation Picture")

# ==================================================================== STEP 2: understand
X = 1560 + GAP
note("# Step 2️⃣ : Understand, investigate the most serious case", X, Y1, W1 - X, H1, GREY)
r0, r1 = Y1 + 250, Y1 + 770
code("Choose Lead Case", """
const s = $input.first().json;
if (!s.api_ok) throw new Error('The VYREX API did not answer, so no case was judged.');
const open = s.ranked.filter(r => (r.triage_status || 'open') === 'open'), fresh = open.filter(r => !s.known[r.id]);
let lead = null, why = '', repeat = false;
if (s.finding_id != null) { lead = s.ranked.find(r => String(r.id) === String(s.finding_id)); why = 'named by the ' + s.source;
  // The same finding raises several alerts (seen, urgent, late). One case is enough.
  if (s.source === 'alert' && lead) {
    if (s.known[lead.id]) { lead = null; repeat = true; }
    else { const mem = $getWorkflowStaticData('global'); (mem.handled = mem.handled || {})[lead.id] = Date.now(); }   // the patrol leaves it alone
  } }
else if (s.host) { const on = r => String(r.asset_id ?? '').toLowerCase() === s.host.toLowerCase(); lead = fresh.find(on) || open.find(on); why = 'highest risk on the reported host'; }
else if (s.source === 'patrol') {
  // Remember what was handled, so the patrol works down the queue. n8n keeps this for active runs only.
  const mem = $getWorkflowStaticData('global'); mem.handled = mem.handled || {};
  const now = Date.now();
  for (const k of Object.keys(mem.handled)) if (now - mem.handled[k] > 86400000) delete mem.handled[k];
  lead = fresh.find(r => +r.risk_score >= s.patrol_min_risk && !mem.handled[r.id]); why = 'highest risk not handled today';
  if (lead) mem.handled[lead.id] = now;
} else { lead = fresh[0]; why = 'highest risk without an open incident'; }
// Titles come from scanners and hosts. They are shown in emails, so they may not carry markup.
if (lead) lead = { ...lead, title: String(lead.title).replace(/[<>]/g, ' ') };
// A person or a tool reported something, but there is no open finding for it: a person has to look.
const report = !lead && !repeat && !['patrol', 'demo'].includes(s.source);
const { ranked, known, ...rest } = s;
return [{ json: { ...rest, open_cases: open.length, found: !!lead, next: lead ? 'case' : report ? 'report' : 'quiet', chosen_because: why, open_incident: known[lead?.id] ?? null, lead: lead || null } }];
""", X + 40, r0 + 190, "one case at a time")
node("Case Found?", "switch", 3.2, X + 250, r0 + 190, {"rules": {"values": [
    {"conditions": {"options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict", "version": 2}, "combinator": "and",
                    "conditions": [{"id": uid("found" + k), "leftValue": "={{ $json.next }}", "rightValue": k,
                                    "operator": {"type": "string", "operation": "equals"}}]},
     "renameOutput": True, "outputKey": k.capitalize()} for k in ("case", "report", "quiet")]}, "options": {}}, "case, report or quiet")
email("Pass On Report", "={{ " + S + ".soc_email }}", "=A report needs a person: {{ $json.host || 'finding ' + $json.finding_id }}",
      "=<div style=\"font-family:system-ui;max-width:640px\"><h2>A report without a matching finding</h2>"
      "<p>{{ $json.note || ('The ' + $json.source + ' named finding ' + $json.finding_id + '.') }}</p>"
      "<p>{{ $json.source === 'staff' ? 'VYREX has no open finding for ' + String($json.host || 'any host').replace(/[<>]/g, ' ') + '. That is not an all-clear: "
      "the host may be unknown to VYREX. Please ask the person and look at the machine.' : 'It is not in the open list: it may be resolved already, or the number is wrong. Please check it in VYREX.' }}</p></div>", X + 250, r1 - 60, caption="nothing is lost")
node("All Quiet", "noOp", 1, X + 250, r1 + 130, {}, "nothing to do")
bx = X + 440
note("## 🧠 VYREX investigation engine\nFive specialists collect evidence, the local model writes a verdict, and a validator removes any claim without proof.",
     bx, Y1 + 84, 1090, 470, PURPLE)
ra, rb = Y1 + 172, Y1 + 350
PAST = ("(Array.isArray($('Past Verdicts').first().json.body) ? $('Past Verdicts').first().json.body : []).find(i => i.subject_type === 'finding' && "
        "i.subject_id === $('Choose Lead Case').first().json.lead.id && ['completed', 'partial'].includes(i.status) && "
        "Date.now() - new Date(i.finished_at) < " + S + ".verdict_hours * 3600000)")
RUN = "($('Start Investigation').isExecuted ? $('Start Investigation').first().json.body : " + PAST + ")?.investigation_id ?? 'none'"
api("Past Verdicts", "/investigations?limit=200", bx + 40, ra)
when("Fresh Verdict?", "!!" + PAST, bx + 200, ra, "from the last day")
api("Start Investigation", "/investigations", bx + 385, rb, "{ subject_type: 'finding', subject_id: $('Choose Lead Case').first().json.lead.id }")
node("Let It Work", "wait", 1.1, bx + 540, rb, {"amount": 15, "unit": "seconds"}, "15 seconds", webhookId=uid("w4"))
api("Check Progress", "/investigations/{{ $('Start Investigation').first().json.body?.investigation_id ?? 'none' }}", bx + 695, rb)
when("Finished?", "!['queued', 'running'].includes($json.body?.status) || $runIndex + 1 >= " + S + ".ai_checks"
     " || ($json.body?.status === 'queued' && $runIndex + 1 >= " + S + ".ai_queue_checks)", bx + 850, rb, "or out of time")
api("Collect Verdict", "/investigations/{{ " + RUN + " }}/report", bx + 975, ra, caption="with its evidence")
note("## 📚 Case file\nThe facts any claim must match.", bx, Y1 + 594, 1090, 420, BLUE)
api("Why This Score", "/findings/{{ $json.lead.id }}/explain", bx + 40, r1)
api("Host Facts", "/assets/{{ encodeURIComponent($('Choose Lead Case').first().json.lead.asset_id) }}", bx + 215, r1)
api("Paths Through Host", "/exposure/hosts/{{ encodeURIComponent($('Choose Lead Case').first().json.lead.asset_id) }}/paths", bx + 410, r1)
api("Who Needs This Host", "/assets/{{ encodeURIComponent($('Choose Lead Case').first().json.lead.asset_id) }}/dependents", bx + 605, r1)
api("Full Finding", "/findings/{{ $('Choose Lead Case').first().json.lead.id }}", bx + 790, r1)
api("Is There A Fix?", "/assets/{{ encodeURIComponent($('Choose Lead Case').first().json.lead.asset_id) }}/fix-plan", bx + 965, r1)
cx = bx + 1130
merge("Join Case File", 2, cx, r0 + 190, "verdict and facts")
code("Build Case File", FIX_JS + """
const read = n => { try { const j = $(n).first().json; return j.statusCode < 400 ? j.body : null; } catch { return null; } };
const c = $('Choose Lead Case').first().json, l = c.lead;
const host = read('Host Facts')?.asset || {}, why = read('Why This Score')?.finding?.risk_components || {};
const v = read('Collect Verdict'), paths = read('Paths Through Host'), need = read('Who Needs This Host'), plan = read('Is There A Fix?');
const facts = {
  finding: { id: l.id, title: l.title, cve: l.cve_id, severity: l.severity, risk: +(+l.risk_score).toFixed(1),
             known_exploited: !!l.kev, cvss: l.cvss_score == null ? null : +l.cvss_score, tools: l.consensus?.tools || [l.source_tool] },
  host: { name: l.asset_id ?? 'an unidentified host', os: host.os ?? null, criticality: host.criticality == null ? null : +host.criticality,
          internet_exposed: host.internet_exposed ?? null, service: host.business_service ?? null, owner: host.owner_team ?? null },
  main_reasons: Object.entries(why).filter(([, n]) => +n > 0).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, n]) => ({ factor: k, points: +n })),
  attack_paths_through_host: paths?.available ? (paths.paths || []).length : null,
  hosts_that_use_it: need?.available ? (need.used_by || []).length : null,
  released_fix: releasedFix(read('Full Finding'), plan),
};
const verdict = v ? { says: v.recommended_disposition, summary: v.summary, claims: (v.rationale_claims || []).length, model: v.model_name } : null;
return [{ json: { source: c.source, note: c.note, chosen_because: c.chosen_because, open_incident: c.open_incident, open_cases: c.open_cases, lead: l, facts, verdict } }];
""", cx + 200, r0 + 190, "compact facts")
ax = cx + 370
note("## 🤖 AI case analyst\nWrites three sentences for the duty lead. It may look things up, but only in VYREX.", ax, Y1 + 84, 700, 620, PURPLE)
node("Case Analyst", "@n8n/n8n-nodes-langchain.agent", 2.2, ax + 60, r0, {
    "promptType": "define",
    "text": "=Facts (JSON):\n{{ JSON.stringify($json.facts) }}\n\nWrite exactly three short sentences for the duty lead: what is wrong, why it matters on this host, what to do first.",
    "options": {"maxIterations": 4, "returnIntermediateSteps": True, "systemMessage":
                "You are a SOC analyst. Use only the facts given and what your tools return. Never add a number, CVE, host or address "
                "that is not there. If something is null, it is not known. If released_fix starts with none, do not say update or patch: say isolate the host or use a workaround. Plain English, no lists, no headings."}},
     "local model, no internet", onError="continueErrorOutput")
model("Ollama: Analyst", ax + 30, r0 + 260, "Case Analyst", 220)
tool("Ask VYREX", "Ask the VYREX database one plain question, for example: which hosts have CVE-2021-44228", "/ask", ax + 170, r0 + 260, "Case Analyst",
     "{ question: $fromAI('question', 'one short question', 'string') }")
tool("Look Up Host", "Details of one host by its name", "/assets/" + ai("host", "host name") + "/fix-plan", ax + 310, r0 + 260, "Case Analyst")
tool("Look Up CVE", "Everything VYREX knows about one CVE", "/entity/cve/" + ai("cve", "CVE id"), ax + 450, r0 + 260, "Case Analyst")
code("Fact Guard", GUARD_JS + """
const c = $('Build Case File').first().json, text = String($json.output || '').trim();
const looked = JSON.stringify(($json.intermediateSteps || []).map(s => s.observation));
const bad = [...unproven(text, JSON.stringify(c.facts) + looked), ...badAdvice(text, c.facts.released_fix)];
return [{ json: { trusted: text.length > 40 && !bad.length, unproven: bad, text } }];
""", ax + 500, r0 - 60, "no fact, no claim")
gx = ax + 740
when("All Proven?", "$json.trusted", gx, r0 - 60)
note("## ✅ Safe text\nAI words if they pass the guard, plain facts if not.", gx + 170, Y1 + 84, 230, 620, GREEN)
setter("AI Summary", "{ written_by: 'AI, names and numbers checked', text: $json.text, unproven: [] }", gx + 236, Y1 + 200, "checked")
setter("Plain Summary", """(() => { const f = $('Build Case File').first().json.facts; return {
  written_by: 'VYREX template', unproven: $json.unproven || [],
  text: `${f.finding.title} on ${f.host.name} has a risk of ${f.finding.risk} out of 100.`
    + (f.finding.known_exploited ? ' Attackers are known to use this flaw.' : '')
    + (f.host.internet_exposed ? ' The host can be reached from the internet.' : '')
    + (f.host.service ? ` It runs: ${f.host.service}.` : '')
    + (/^none/.test(f.released_fix || '') ? ' No fixed version has been released, so isolate the host or use a workaround.' : f.released_fix ? ` First step: ${f.released_fix}.`
      : f.finding.cve ? ' VYREX has no word of a released fix, so check with the vendor.' : ' This is not a missing update: open the finding in VYREX and check its evidence first.') }; })()""",
       gx + 236, Y1 + 470, "from the facts")
node("Case Ready", "noOp", 1, gx + 236, Y1 + H1 - 210, {}, "to the decision")
note("## 💡 Why two AI steps?\nThe **engine** decides with evidence and is the one that counts. The **analyst** only writes for people, so a small model is enough.\n\n"
     "If the model is off, busy or wrong, the canvas still finishes with the plain text.", ax, Y1 + 744, 700, 270, YELLOW)
chain("Situation Picture", "Choose Lead Case", "Case Found?")
wire("Case Found?", "Past Verdicts")
chain("Past Verdicts", "Fresh Verdict?", "Collect Verdict")
wire("Fresh Verdict?", "Start Investigation", out=1)
wire("Case Found?", "Why This Score")
wire("Case Found?", "Pass On Report", out=1)
wire("Case Found?", "All Quiet", out=2)
chain("Start Investigation", "Let It Work", "Check Progress", "Finished?")
wire("Finished?", "Collect Verdict")
wire("Finished?", "Let It Work", out=1)
chain("Why This Score", "Host Facts", "Paths Through Host", "Who Needs This Host", "Full Finding", "Is There A Fix?")
wire("Collect Verdict", "Join Case File")
wire("Is There A Fix?", "Join Case File", into=1)
chain("Join Case File", "Build Case File", "Case Analyst", "Fact Guard", "All Proven?", "AI Summary", "Case Ready")
wire("Case Analyst", "Plain Summary", out=1)
wire("All Proven?", "Plain Summary", out=1)
wire("Plain Summary", "Case Ready")

# ==================================================================== STEP 3: decide
note("# &emsp;&emsp;Step 3️⃣ : Decide, rules choose and a person approves", 0, Y2, 1500, H2, GREY)
y = [Y2 + 190 + 226 * i for i in range(5)]
code("Score The Case", """
// Fixed rules, so the same case always gets the same route. The AI verdict can raise a case, never lower it.
const c = $('Build Case File').first().json, f = c.facts, s = $('Command Settings').first().json, why = [];
const said = c.verdict?.says || null, exposed = f.host.internet_exposed === true, vital = (f.host.criticality ?? 0) >= 0.8;
if (f.finding.known_exploited) why.push('attackers are known to use it');
if (exposed) why.push('the host can be reached from the internet');
if (vital) why.push('the host is critical');
let route = 'routine';
if (f.finding.risk >= s.high_risk || f.finding.known_exploited || said === 'ESCALATE') route = 'high';
if ((f.finding.known_exploited && (exposed || vital)) || f.finding.risk >= s.critical_risk) route = 'critical';
if (route === 'routine' && said === 'INSUFFICIENT_EVIDENCE') route = 'unclear';
if (route === 'unclear') why.push('the evidence is not enough for a verdict');
if (f.finding.risk >= s.high_risk) why.push(`the risk score is ${f.finding.risk} out of 100`);
if (said === 'ESCALATE') why.push('the investigation says escalate');
if (c.open_incident) route = 'known';
return [{ json: { ...c, summary: $input.first().json, route, reasons: why } }];
""", 50, y[2], "same case, same route")
rules = [{"conditions": {"options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict", "version": 2}, "combinator": "and",
                         "conditions": [{"id": uid("route" + k), "leftValue": "={{ $json.route }}", "rightValue": k,
                                         "operator": {"type": "string", "operation": "equals"}}]},
          "renameOutput": True, "outputKey": k.capitalize()} for k in ("critical", "known", "high", "routine", "unclear")]
node("Route By Priority", "switch", 3.2, 260, y[2], {"rules": {"values": rules}, "options": {}}, "five routes")
note("## 👍 Duty lead approval\nThe run **stops here** until a person clicks yes or no in the email.", 480, Y2 + 84, 560, 420, GREEN)
node("Ask Duty Lead", "emailSend", 2.1, 550, y[0] + 30, {
    "operation": "sendAndWait", "fromEmail": "vyrex@soc.local", "toEmail": "={{ " + S + ".duty_lead }}",
    "subject": "=Decision needed: isolate {{ $json.facts.host.name }}?",
    "message": "={{ $json.summary.text }}\n\n{{ $json.note ? $json.note + '\\n\\n' : '' }}Why you are asked: {{ $json.reasons.join(', ') || 'risk score' }}.\n\n"
               "Yes asks VYREX to isolate the host. Two VYREX approvers must still sign it before anything happens.",
    "responseType": "approval",
    "approvalOptions": {"values": {"approvalType": "double", "approveLabel": "Yes, ask for isolation", "disapproveLabel": "No, fix only"}},
    "options": {"appendAttribution": False, "limitWaitTime": {"values": {"limitType": "afterTimeInterval", "resumeAmount": 30, "resumeUnit": "minutes"}}}},
     "waits up to 30 minutes", credentials=SMTP, webhookId=uid("w5"))
when("Approved?", "$json.data?.approved === true", 830, y[0] + 30, "no answer means no")
note("## 🗺️ Plan\nWhat the next step may do.", 1090, Y2 + 84, 370, H2 - 130, BLUE)
for i, (name, plan, cap) in enumerate((
        ("Contain And Fix", "{ plan: 'contain and fix', contain: true, hunt: true }", "approved"),
        ("Fix Only", "{ plan: 'fix only', contain: false, hunt: true }", "refused"),
        ("Fix And Hunt", "{ plan: 'fix and hunt', contain: false, hunt: true }", "high"),
        ("Keep Watching", "{ plan: 'keep watching', contain: false, hunt: false }", "routine, no incident"),
        ("Human Review", "{ plan: 'human review', contain: false, hunt: false }", "not enough evidence"))):
    setter(name, plan, 1226, y[i] + 30, cap)
note("## 💡 The AI cannot lower a case\nIt can only raise one. A missing verdict never blocks the route.", 40, Y2 + 1010, 400, 200, YELLOW)
chain("Case Ready", "Score The Case", "Route By Priority", "Ask Duty Lead", "Approved?", "Contain And Fix")
wire("Approved?", "Fix Only", out=1)
wire("Route By Priority", "Already Handled", out=1)
wire("Route By Priority", "Fix And Hunt", out=2)
wire("Route By Priority", "Keep Watching", out=3)
wire("Route By Priority", "Human Review", out=4)

# ==================================================================== STEP 4: respond
X = 1500 + GAP
note("# Step 4️⃣ : Respond, five teams at once", X, Y2, W1 - X, H2, GREY)
ID = CASE + ".lead.id"
note("## 📁 One incident per case\nThe same case is never opened twice. It is checked again here, because the duty lead may have taken a while.", X + 36, Y2 + 84, 880, H2 - 130, GREEN)
api("Find Open Incident", "/incidents?limit=500", X + 80, y[2])
MATCH = ("(Array.isArray($json.body) ? $json.body : []).find(i => !['resolved', 'closed'].includes(i.status) && i.title.endsWith('(finding ' + "
         + ID + " + ')'))")
when("Already Open?", "!!" + MATCH, X + 290, y[2])
setter("Already Handled", "{ incident_id: " + CASE + ".open_incident ?? " + MATCH.replace("$json", "$('Find Open Incident').first().json") + "?.id, reused: true, plan: 'already being handled' }",
       X + 510, y[1] + 48, "do not repeat the work")
api("Open Incident", "/incidents", X + 510, y[3], "{ title: `${" + CASE + ".lead.title} on ${" + CASE + ".lead.asset_id} (finding ${" + ID + "})`, "
    "description: " + CASE + ".summary.text + (" + CASE + ".note ? ' ' + " + CASE + ".note : ''), severity: " + CASE + ".route === 'critical' ? 'critical' : 'high', finding_ids: [" + ID + "] }")
code("Incident Ready", """
const made = $('Open Incident').first().json;
if (!made.body?.id) throw new Error('VYREX did not open an incident: HTTP ' + (made.statusCode ?? 'no answer'));
let plan = {};
for (const n of ['Contain And Fix', 'Fix Only', 'Fix And Hunt', 'Human Review']) if ($(n).isExecuted) plan = $(n).first().json;
const c = $('Score The Case').first().json;
return [{ json: { incident_id: made.body.id, reused: false, ...plan, host: c.lead.asset_id, cve: c.lead.cve_id } }];
""", X + 740, y[3], "incident number")
lx, ly = X + 956, [Y2 + 84 + 256 * i for i in range(5)]
LANES = [("## 🛡️ Contain: ask only, two people sign", RED), ("## 🔧 Fix: the fewest upgrades first", BLUE),
         ("## 🔎 Hunt: is it anywhere else?", PURPLE), ("## 🕳️ Detect: would we see an attack?", BLUE),
         ("## 🧾 Evidence: indicators, links and timeline", GREEN)]
for (text, colour), top in zip(LANES, ly):
    note(text, lx, top, 800, 246, colour)
n1, n2, n3 = lx + 90, lx + 350, lx + 610
off = 66
ADD = "/incidents/{{ " + INC + ".incident_id }}/tasks"
when("Contain?", INC + ".contain", n1, ly[0] + off, "only if approved")
api("Preview Impact", "/assets/{{ encodeURIComponent(" + INC + ".host) }}/blast-radius?action_type=network_isolate", n2, ly[0] + off)
api("Request Isolation", "/incidents/{{ " + INC + ".incident_id }}/actions", n3, ly[0] + off,
    "{ agent_id: " + INC + ".host, action_type: 'network_isolate', params: { reason: " + CASE + ".reasons.join(', ') } }", "waits for two approvers")
api("Host Fix Plan", "/assets/{{ encodeURIComponent(" + INC + ".host) }}/fix-plan", n1, ly[1] + off)
api("Write Patch Task", ADD, n2, ly[1] + off,
    # The task is about this case. The host's best upgrade is added only when the case itself has none.
    "{ title: ((fix, host, cve, top) => fix && !/^none/.test(fix) ? 'Patch ' + host + ': ' + fix"
    " : (/^none/.test(fix || '') ? 'No released fix for ' + cve + ' on ' + host + ': choose a workaround'"
    " : cve ? 'Ask the vendor about a fix for ' + cve + ' on ' + host : 'Check the evidence on ' + host + ' and remove or block the cause')"
    " + (top ? '. Best upgrade on this host meanwhile: ' + top : ''))"
    "($('Build Case File').first().json.facts.released_fix, " + INC + ".host, " + INC + ".cve, $json.body?.commands?.[0]?.command) }")
api("Write Recheck Task", ADD, n3, ly[1] + off, "{ title: 'Scan ' + " + INC + ".host + ' again after the fix and confirm the finding is gone' }", "trust, then verify")
when("Hunt?", INC + ".hunt", n1, ly[2] + off, "high and critical")
api("Other Hosts Hit?", "/ask", n2, ly[2] + off, "{ question: " + INC + ".cve ? 'which hosts have ' + " + INC + ".cve : 'which hosts have known exploited vulnerabilities' }")
api("Fleet Hunt", "/hunts", n3, ly[2] + off, "{ name: 'Case ' + " + INC + ".incident_id + ': listening ports', artifact: 'listening_ports', target: 'all' }", "agents answer, read-only")
api("Rule Coverage", "/blindspots?limit=500", n1, ly[3] + off)
api("Write Rule Task", ADD, n2, ly[3] + off,
    "{ title: (JSON.stringify($json.body?.blindspots ?? $json.body?.cves ?? $json.body ?? '').includes(" + INC + ".cve || '-') ? 'No deployed rule sees ' : 'Check that a rule sees ')"
    " + (" + INC + ".cve || 'this finding') }")
api("ATT&CK Coverage", "/attack/coverage", n3, ly[3] + off)
api("Save Indicators", "/incidents/{{ " + INC + ".incident_id }}/observables/auto", n1, ly[4] + off, "{}")
api("Link Intelligence", "/findings/{{ " + ID + " }}/intel-graph", n2, ly[4] + off)
api("Case Timeline", "/incidents/{{ " + INC + ".incident_id }}/timeline", n3, ly[4] + off)
mx = lx + 850
merge("Join Responses", 6, mx, y[2] - 10, "all teams back")
note("## 📜 Laws of the canvas\n1. n8n **asks**, it never approves containment.\n2. Two people sign, then the agent acts.\n3. Every step is in a tamper-evident log.\n"
     "4. Isolation can be undone.\n5. A refusal is reported, not hidden.", mx + 160, Y2 + 84, W1 - mx - 196, 260, YELLOW)
note("## 🔏 Prove it\nNothing is taken on trust: the case, its actions and the log are read back from VYREX.", mx + 160, Y2 + 380, W1 - mx - 196, 420, BLUE)
CASE_NO = "($('Already Handled').isExecuted ? $('Already Handled') : $('Incident Ready')).first().json.incident_id"
px, py = mx + 250, y[2] - 10
api("Read Case Back", "/incidents/{{ " + CASE_NO + " }}", px, py)
nodes[-1]["executeOnce"] = True                                # six teams come back, one read is enough
api("Read Action State", "/actions", px + 270, py)
api("Check Response Log", "/response/audit/verify", px + 540, py)
note("## ✅ Honest result\nOnly what VYREX confirms is listed, for example:\n- Incident opened\n- Isolation requested, waiting for two approvers\n- Fix task written\n- Read-only hunt queued for the agents\n- Response log checked and intact\n\nA refusal or a failed step is listed the same way.", mx + 160, Y2 + 836, W1 - mx - 196, H2 - 882, GREEN)
code("Response Result", """
const ran = n => { try { return $(n).isExecuted ? $(n).first().json : null; } catch { return null; } };
const ok = r => !!r && r.statusCode < 400, c = $('Score The Case').first().json;
const inc = ran('Already Handled') || ran('Incident Ready'), back = ran('Read Case Back'), log = ran('Check Response Log');
const iso = ran('Request Isolation'), hosts = ran('Other Hosts Hit?');
const acts = ran('Read Action State')?.body, state = Array.isArray(acts) && iso?.body?.id ? acts.find(a => a.id === iso.body.id)?.status : null;
const done = [];
if (inc.reused) done.push(`Incident ${inc.incident_id} is already open, so nothing was repeated`);
else {
  done.push(ok(back) ? `Incident ${inc.incident_id} opened` : `Incident ${inc.incident_id} could not be read back`);
  if (iso) done.push(ok(iso) ? `Isolation of ${inc.host} requested (action ${iso.body.id}), ${state === 'pending_approval' ? 'waiting for two approvers' : 'state: ' + (state ?? 'not known')}`
                             : `Isolation request refused by VYREX: ${iso.body?.detail ?? 'no answer'}`);
  const say = { 'Write Patch Task': 'Fix task written', 'Write Recheck Task': 'Recheck task written', 'Fleet Hunt': 'Read-only hunt queued for the agents',
                'Write Rule Task': 'Detection task written', 'Save Indicators': 'Indicators saved' };
  for (const [n, text] of Object.entries(say)) { const j = ran(n); if (j) done.push(ok(j) ? text : `${n} failed`); }
}
done.push(ok(log) ? (log.body.ok ? 'Response log checked and intact' : 'Response log is damaged') : 'Response log could not be checked');
return [{ json: { incident_id: inc.incident_id, plan: inc.plan, reused: inc.reused, route: c.route, reasons: c.reasons, facts: c.facts,
  verdict: c.verdict, summary: c.summary, other_hosts: hosts?.body?.answer ?? null, done } }];
""", W1 - 220, Y2 + H2 - 240, "what was really done")
for p in ("Contain And Fix", "Fix Only", "Fix And Hunt", "Human Review"):
    wire(p, "Find Open Incident")
chain("Find Open Incident", "Already Open?", "Already Handled")
wire("Already Open?", "Open Incident", out=1)
chain("Open Incident", "Incident Ready")
wire("Already Handled", "Join Responses")
for i, lane in enumerate((("Contain?", "Preview Impact", "Request Isolation"), ("Host Fix Plan", "Write Patch Task", "Write Recheck Task"),
                          ("Hunt?", "Other Hosts Hit?", "Fleet Hunt"), ("Rule Coverage", "Write Rule Task", "ATT&CK Coverage"),
                          ("Save Indicators", "Link Intelligence", "Case Timeline"))):
    wire("Incident Ready", lane[0])
    chain(*lane)
    wire(lane[-1], "Join Responses", into=i + 1)
chain("Join Responses", "Read Case Back", "Read Action State", "Check Response Log", "Response Result")

# ==================================================================== STEP 5: report
note("# &emsp;&emsp;&emsp;&emsp;&emsp;&emsp;Step 5️⃣ : Report, everyone gets the same checked facts", 0, Y3, W1, H3, GREY)
y = [Y3 + 200 + ROW * i for i in range(5)]
note("## 🧾 Signed evidence\nOne HTML file with an Ed25519 signature. Any change to it can be found offline.", 96, Y3 + 84, 364, 330, BLUE)
node("Signed Incident Report", "httpRequest", 4.2, 144, Y3 + 230, {
    "url": "={{ $env.VYREX_API }}/incidents/{{ $json.incident_id }}/report",
    "options": {"timeout": 60000, "response": {"response": {"responseFormat": "file", "outputPropertyName": "report"}}}} | WHO,
     "GET /incidents/…/report", onError="continueRegularOutput")
note("## ✍️ AI briefing writer\nWrites what happened. What was done and what comes next is taken from the record.", 96, Y3 + 450, 704, 580, PURPLE)
node("Write Briefing", "@n8n/n8n-nodes-langchain.chainLlm", 1.7, 144, Y3 + 580, {
    "promptType": "define", "hasOutputParser": True,
    "text": "=Facts (JSON):\n{{ JSON.stringify({ incident: $json.incident_id, finding: $json.facts.finding, host: $json.facts.host, released_fix: $json.facts.released_fix, reasons: $json.reasons }) }}\n\n"
            "Write a briefing for managers. The headline names the host. Use only these facts and add no number that is not there.",
    "batching": {}}, "local model", onError="continueRegularOutput")
model("Ollama: Writer", 128, Y3 + 820, "Write Briefing", 300)
node("Four Lines", "@n8n/n8n-nodes-langchain.outputParserStructured", 1.2, 304, Y3 + 820, {
    "jsonSchemaExample": json.dumps({"headline": "short title", "what_happened": "one sentence", "what_we_did": "one sentence", "next_step": "one sentence"})})
wire("Four Lines", "Write Briefing", kind="ai_outputParser")
code("Briefing Guard", GUARD_JS + """
const r = $('Response Result').first().json, o = $json.output || {}, keys = ['headline', 'what_happened', 'what_we_did', 'next_step'];
const text = keys.map(k => typeof o[k] === 'string' ? o[k].trim() : '').join('\\n');
const bad = [...unproven(text, JSON.stringify({ i: r.incident_id, f: r.facts, d: r.done, r: r.reasons })), ...badAdvice(text, r.facts.released_fix)];
const whole = keys.every(k => typeof o[k] === 'string' && o[k].trim().length > 5);
const f = r.facts, plain = {
  headline: `${f.finding.title} on ${f.host.name}`, what_happened: r.summary.text, what_we_did: r.done.join('. ') + '.',
  next_step: r.done.some(d => d.includes('waiting for two approvers')) ? 'Two approvers must decide on the isolation in VYREX.' : 'Work through the tasks of the incident in VYREX.' };
// What was done is never the model's to tell: it always comes from the record.
// Nor is the next step, and a headline that names neither the host nor the CVE says nothing.
const named = [f.host.name, f.finding.cve].some(x => x && String(o.headline).toLowerCase().includes(String(x).toLowerCase()));
const b = whole && !bad.length ? { ...plain, what_happened: o.what_happened, headline: named ? o.headline : plain.headline } : plain;
return [{ json: { ...r, briefing: b, written_by: whole && !bad.length ? 'AI, names and numbers checked' : 'VYREX template', unproven: bad } }];
""", 570, Y3 + 580, "no fact, no claim")
node("Build Package", "merge", 3.1, 880, y[2] - 60, {"mode": "combine", "combineBy": "combineByPosition", "options": {}}, "text and signed file")
note("## 📣 Tell people\nEach reader gets what they need.", 1070, Y3 + 84, 600, 1000, GREEN)
yy = [Y3 + 190 + 222 * i for i in range(4)]
CARD = ("=<div style=\"font-family:system-ui;max-width:640px\"><h2>{{ $json.briefing.headline }}</h2><p>{{ $json.briefing.what_happened }}</p>"
        "<p><b>Done:</b> {{ $json.briefing.what_we_did }}</p><p><b>Next:</b> {{ $json.briefing.next_step }}</p>")
email("Email SOC Team", "={{ " + S + ".soc_email }}", "=[{{ $json.route.toUpperCase() }}] Incident {{ $json.incident_id }}: {{ $json.facts.host.name }}",
      CARD + "{{ $('Score The Case').first().json.note ? '<p>' + $('Score The Case').first().json.note + '</p>' : '' }}<p>Why this route: {{ $json.reasons.join(', ') || 'risk score' }}. Text by: {{ $json.written_by }}.</p>"
      "<p>The signed report is attached. Check it with tools/receipts/verify_receipts.py.</p></div>", 1140, yy[0], "report", "with the signed report")
when("For Management?", "$json.route === 'critical' && !$json.reused", 1140, yy[1], "critical and new")
email("Email Management", "={{ " + S + ".management }}", "=Security update: {{ $json.briefing.headline }}", CARD + "</div>", 1430, yy[1] - 40, caption="four lines only")
when("Chat Connected?", "!!$env.CHAT_WEBHOOK_URL", 1140, yy[2], "the site's own chat server")
node("Team Chat", "httpRequest", 4.2, 1430, yy[2] - 40, {
    "method": "POST", "url": "={{ $env.CHAT_WEBHOOK_URL }}", "sendBody": True, "specifyBody": "json",
    "jsonBody": "={{ JSON.stringify({ username: 'VYREX', text: `*${$json.briefing.headline}*\\n${$json.briefing.what_we_did}` }) }}",
    "options": {"timeout": 10000}}, "Mattermost or Slack format", onError="continueRegularOutput")
api("Console Alert", "/notifications/refresh", 1140, yy[3], "{}")
note("## 🗂️ Results\nWhat really went out.", 1710, Y3 + 84, 260, 1000, BLUE)
for i, (name, val) in enumerate((
        ("SOC Email Result", "{ channel: 'soc email', ok: !!$json.messageId, detail: $json.error?.message ?? $json.error ?? 'sent' }"),
        ("Management Result", "{ channel: 'management email', ok: !!$json.messageId, detail: $json.error?.message ?? $json.error ?? ($json.messageId ? 'sent' : 'not critical and new, so not sent') }"),
        ("Chat Result", "{ channel: 'chat', ok: !!$env.CHAT_WEBHOOK_URL && !$json.error, detail: $env.CHAT_WEBHOOK_URL ? 'posted' : 'no chat server set' }"),
        ("Console Result", "{ channel: 'console', ok: $json.statusCode < 400, detail: 'HTTP ' + $json.statusCode }"))):
    setter(name, val, 1790, yy[i], "sent or not")
merge("Merge Results", 4, 2060, y[2] - 60, "four channels")
api("Posture Snapshot", "/posture/snapshot", 2270, y[2] - 60, "{}", "one per day")
nodes[-1]["executeOnce"] = True
code("Mission Log", """
const r = $('Briefing Guard').first().json;
return [{ json: { incident: r.incident_id, route: r.route, plan: r.plan, steps: r.done, verdict: r.verdict?.says ?? 'no AI verdict',
  summary_by: r.summary.written_by, briefing_by: r.written_by, claims_blocked: [...(r.summary.unproven || []), ...(r.unproven || [])],
  told: $('Merge Results').all().map(i => i.json), finished_at: new Date().toISOString() } }];
""", 2480, y[2] - 60, "the whole run on one card")
note("## 🏁 End of a case\nThe card in **Mission Log** says what was done, who was told and which AI claims were blocked.", 2230, Y3 + 84, 420, 300, YELLOW)
note("## 🌅 Morning report\nA second small line that runs once a day.", 2720, Y3 + 84, W1 - 2760, 470, GREEN)
mxs = [2800 + 285 * i for i in range(7)]
node("Every Morning", "scheduleTrigger", 1.2, mxs[0], Y3 + 270, {"rule": {"interval": [{"field": "days", "triggerAtHour": 8}]}}, "08:00")
api("Daily Snapshot", "/posture/snapshot", mxs[1], Y3 + 270, "{}")
api("Last 24 Hours", "/changes?hours=24", mxs[2], Y3 + 270)
api("Site Fix Plan", "/fix-plan?limit=5", mxs[3], Y3 + 270)
api("Executive Report", "/reports", mxs[4], Y3 + 270, "{ type: 'executive' }")
code("Build Morning Page", """
const read = n => { const j = $(n).first().json; return j.statusCode < 400 ? j.body : null; };
const esc = s => String(s ?? 'not known').replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
const names = { finding_new: 'new findings', finding_gone: 'no longer detected', incident_opened: 'incidents opened', incident_resolved: 'incidents resolved', host_new: 'new hosts', host_silent: 'hosts gone silent', decoy: 'decoys touched' };
const counts = read('Last 24 Hours')?.counts, plan = read('Site Fix Plan'), rep = read('Executive Report');
const rows = counts ? Object.entries(names).map(([k, v]) => `<li>${esc(counts[k] ?? 0)} ${v}</li>`).join('') : '<li>not known: VYREX did not answer</li>';
const jobs = (plan?.jobs || []).slice(0, 5).map(j => `<li>${esc(j.source_package)} on ${j.hosts.length} host(s)</li>`).join('') || '<li>no released fix is waiting</li>';
return [{ json: { report_id: rep?.id ?? null, html: `<div style="font-family:system-ui;max-width:640px"><h2>Good morning, SOC</h2><h3>Last 24 hours</h3><ul>${rows}</ul><h3>Patch these first</h3><ol>${jobs}</ol><p>Full report: number ${esc(rep?.id)} in VYREX.</p></div>` } }];
""", mxs[5], Y3 + 270, "one page")
email("Send Morning Page", "soc-team@soc.local, management@soc.local", "=VYREX morning report {{ $now.toFormat('yyyy-MM-dd') }}", "={{ $json.html }}", mxs[6], Y3 + 270, caption="to both teams")
note("## ⏰ Follow-up desk\nEvery four hours: no late incident and no waiting approval is forgotten.", 2720, Y3 + 590, W1 - 2760, 494, BLUE)
fy = Y3 + 760
node("Every 4 Hours", "scheduleTrigger", 1.2, mxs[0], fy, {"rule": {"interval": [{"field": "hours", "hoursInterval": 4}]}}, "day and night")
api("Open Incidents", "/incidents?limit=500", mxs[1], fy)
api("Waiting Approvals", "/actions?status=pending_approval", mxs[2], fy)
code("Find What Is Late", """
const read = n => { const j = $(n).first().json; return j.statusCode < 400 && Array.isArray(j.body) ? j.body : null; };
const all = read('Open Incidents'), acts = read('Waiting Approvals');
if (!all || !acts) throw new Error('VYREX did not answer, so late work could not be checked.');
const late = all.filter(i => !['resolved', 'closed'].includes(i.status) && i.sla_breached).map(i => `Incident ${i.id} (${i.severity}) is past its deadline: ${i.title}`);
const waiting = acts.map(a => `Action ${a.id} on ${a.agent_id} has ${(a.approvals || []).length} of 2 approvals`);
return [{ json: { late: late.length, waiting: waiting.length, lines: [...late, ...waiting].slice(0, 20) } }];
""", mxs[3], fy, "late and waiting")
when("Anything Late?", "$json.lines.length > 0", mxs[4], fy)
email("Remind Duty Lead", "duty-lead@soc.local", "=Reminder: {{ $json.late }} late incident(s), {{ $json.waiting }} approval(s) waiting",
      "=<div style=\"font-family:system-ui\"><h2>Work that is waiting for a person</h2><ul>{{ $json.lines.map(l => '<li>' + l.replace(/&/g, '&amp;').replace(/</g, '&lt;') + '</li>').join('') }}</ul></div>",
      mxs[5] + 60, fy - 60, caption="one email, all items")
node("Nothing Late", "noOp", 1, mxs[5] + 60, fy + 150, {}, "no email")
chain("Every 4 Hours", "Open Incidents", "Waiting Approvals", "Find What Is Late", "Anything Late?", "Remind Duty Lead")
wire("Anything Late?", "Nothing Late", out=1)
chain("Response Result", "Signed Incident Report")
wire("Response Result", "Write Briefing")
wire("Signed Incident Report", "Build Package")
chain("Write Briefing", "Briefing Guard")
wire("Briefing Guard", "Build Package", into=1)
for i, a in enumerate(("Email SOC Team", "For Management?", "Chat Connected?", "Console Alert")):
    wire("Build Package", a)
chain("Email SOC Team", "SOC Email Result")
chain("For Management?", "Email Management", "Management Result")
wire("For Management?", "Management Result", out=1)
chain("Chat Connected?", "Team Chat", "Chat Result")
wire("Chat Connected?", "Chat Result", out=1)
chain("Console Alert", "Console Result")
for i, a in enumerate(("SOC Email Result", "Management Result", "Chat Result", "Console Result")):
    wire(a, "Merge Results", into=i)
chain("Merge Results", "Posture Snapshot", "Mission Log")
chain("Every Morning", "Daily Snapshot", "Last 24 Hours", "Site Fix Plan", "Executive Report", "Build Morning Page", "Send Morning Page")

# ==================================================================== STEP 6: guard the guards
note("# Step 6️⃣ : Guard the guards", RX, Y1, RW, H1, GREY)
note("## 🏯 Watchtower\nEight checks, every hour: is VYREX itself still telling the truth?", RX + 36, Y1 + 84, 800, 1060, BLUE)
y = [Y1 + 230 + 222 * i for i in range(4)]
node("Every Hour", "scheduleTrigger", 1.2, RX + 80, y[1] + 110, {"rule": {"interval": [{"field": "hours", "hoursInterval": 1}]}}, "on the hour")
CHECKS = [(("Response Log Intact", "/response/audit/verify"), ("Evidence Log Intact", "/compliance/evidence/verify")),
          (("Intel Fresh", "/intel/freshness"), ("Forecast Drift", "/risk/model/drift")),
          (("Agent Clocks", "/fleet/clock"), ("Silent And Stopped", "/self-check")),
          (("Decoys Untouched", "/defense/decoys"), ("AI Pipeline", "/orchestrator/status"))]
for i, (a, b) in enumerate(CHECKS):
    api(a[0], a[1], RX + 340, y[i])
    api(b[0], b[1], RX + 590, y[i])
    wire("Every Hour", a[0])
    chain(a[0], b[0])
merge("Join Checks", 4, RX + 866, y[1] + 110, "eight answers")
for i, (_, b) in enumerate(CHECKS):
    wire(b[0], "Join Checks", into=i)
code("Judge Health", """
const read = n => { const j = $(n).first().json; return j.statusCode < 400 ? j.body : null; };
const out = [], add = (check, bad, detail) => out.push({ check, state: bad === null ? 'not known' : bad ? 'problem' : 'ok', detail });
const chain = n => { const c = read(n); return [c ? !c.ok : null, c ? `${c.length} records` : 'no answer']; };
add('Response log', ...chain('Response Log Intact'));
add('Evidence log', ...chain('Evidence Log Intact'));
const feeds = read('Intel Fresh')?.feeds, old = (feeds || []).filter(f => f.age_days > 30).map(f => f.feed);
add('Intelligence', feeds ? old.length > 0 : null, old.length ? 'older than 30 days: ' + old.join(', ') : 'all feeds under 30 days');
const d = read('Forecast Drift');
add('Forecast input', d?.available ? d.status === 'alert' : null, d?.available ? d.status : d?.reason ?? 'no answer');
const ck = read('Agent Clocks');
add('Agent clocks', ck ? ck.flagged.length > 0 : null, ck ? (ck.flagged.join(', ') || 'in step') : 'no answer');
// VYREX looks at itself every 20 seconds: agents that went silent, a detector or a store that stopped, a full
// disk, certificates that end. One line per problem. (This once asked for 30 days of changes and said "healthy"
// while the detector was off.)
const self = read('Silent And Stopped');
if (!self) add('VYREX itself', null, 'no answer');
else if (!self.problems.length) add('VYREX itself', self.looked_at ? false : null, `${self.looked_at} parts and machines looked at`);
else for (const x of self.problems) add(x.title, true, x.detail);
const decoys = read('Decoys Untouched'), hit = (decoys || []).filter(x => x.tripped_at && x.confirmed_at).map(x => x.name);
add('Decoys', decoys ? hit.length > 0 : null, hit.length ? 'touched: ' + hit.join(', ') : 'none touched');
const o = read('AI Pipeline');
add('AI pipeline', o ? o.pending_outbox > 20 : null, o ? `${o.pending_outbox} waiting` : 'no answer');
// "Not known" is not healthy: a check that cannot answer is reported too.
return [{ json: { healthy: out.every(c => c.state === 'ok'), problems: out.filter(c => c.state !== 'ok'), checks: out } }];
""", RX + 1040, y[1] + 110, "ok, problem, not known")
when("All Healthy?", "$json.healthy", RX + 1200, y[1] + 110)
node("Walls Hold", "noOp", 1, RX + 1370, y[0] + 110, {}, "nothing to report")
email("Warn Operators", "soc-team@soc.local", "=VYREX self-check: {{ $json.problems.length }} item(s) need a look",
      "=<div style=\"font-family:system-ui\"><h2>VYREX self-check</h2><ul>{{ $json.problems.map(p => '<li><b>' + p.check + '</b>: ' + String(p.state + ', ' + p.detail).replace(/&/g, '&amp;').replace(/</g, '&lt;') + '</li>').join('') }}</ul></div>",
      RX + 1370, y[2] + 110, caption="names each problem")
note("## 💡 Not known is not healthy\nA check that gives no answer is reported, not skipped.", RX + 880, Y1 + 84, 480, 220, YELLOW)
chain("Join Checks", "Judge Health", "All Healthy?", "Walls Hold")
wire("All Healthy?", "Warn Operators", out=1)

# ==================================================================== STEP 7: ask
note("# Step 7️⃣ : Ask the SOC anything", RX, Y2, RW, H2, GREY)
note("## 💬 SOC assistant\nChat in plain English. VYREX answers first, straight from its database. Only what it cannot read goes to the local model, which must look things up, and the guard holds back what it cannot prove.",
     RX + 36, Y2 + 84, RW - 72, 800, PURPLE)
cy = Y2 + 300
node("Chat With The SOC", "@n8n/n8n-nodes-langchain.chatTrigger", 1.1, RX + 90, cy, {"options": {"responseMode": "lastNode"}}, "open the chat below", webhookId=uid("w6"))
api("Ask VYREX First", "/ask", RX + 250, cy, "{ question: String($json.chatInput ?? '').slice(0, 300) || 'what should I fix first' }", "no AI, exact")
when("Answered?", "$json.statusCode < 400 && $json.body?.status !== 'refused'", RX + 410, cy, "from the database")
setter("Straight Answer", "{ output: [$json.body.answer, ...($json.body.lines || []).map(l => '- ' + l.text), $json.body.total > $json.body.shown ? `(${$json.body.shown} of ${$json.body.total} shown)` : ''].filter(Boolean).join('\\n'), blocked: [] }",
       RX + 1380, cy - 60, "rows, not opinions")
node("SOC Assistant", "@n8n/n8n-nodes-langchain.agent", 2.2, RX + 620, cy + 60, {
    "promptType": "define", "text": "={{ $('Chat With The SOC').first().json.chatInput }}",
    "options": {"maxIterations": 5, "returnIntermediateSteps": True, "systemMessage":
                "You are the VYREX SOC assistant on a closed network. A question about this site (its hosts, findings, incidents): call one tool, then answer "
                "in at most four sentences, only with what the tool returned. A general question (what a term means, how an attack works): call no tool "
                "and explain it in two or three plain sentences."}},
     "local model, no internet", onError="continueRegularOutput")
sy = cy + 280
model("Ollama: Assistant", RX + 90, sy, "SOC Assistant", 300)
node("Last 6 Messages", "@n8n/n8n-nodes-langchain.memoryBufferWindow", 1.3, RX + 290, sy, {"contextWindowLength": 6})
wire("Last 6 Messages", "SOC Assistant", kind="ai_memory")
T = [("Tool: Question", "Answers one plain question from the VYREX database. Examples: 'what should I fix first', 'which hosts have CVE-2021-44228', 'which hosts have known exploited vulnerabilities'", "/ask",
      "{ question: $fromAI('question', 'the question in plain English', 'string') }"),
     ("Tool: News", "What changed on the site in the last hours", "/changes?hours={{ $fromAI('hours', 'how many hours back, 1 to 720', 'number') }}", None),
     ("Tool: Fix Plan", "The patch jobs for the whole site, most risk removed first", "/fix-plan?limit=3", None),
     ("Tool: Host", "Fewest upgrades for one host", "/assets/" + ai("host", "host name") + "/fix-plan", None),
     ("Tool: CVE", "Everything VYREX knows about one CVE", "/entity/cve/" + ai("cve", "CVE id"), None)]
for i, (name, what, path, body) in enumerate(T):
    tool(name, what, path, RX + 490 + 190 * i, sy, "SOC Assistant", body)
code("Answer Guard", GUARD_JS + """
const text = String($json.output || '').trim(), asked = $('Chat With The SOC').first().json.chatInput || '';
const steps = $json.intermediateSteps || [], seen = JSON.stringify(steps.map(s => s.observation)) + asked;
const bad = unproven(text, seen);
// A small model that picked the wrong tool once said "no host has CVE-2021-44228" when nine did. That nothing
// was found is VYREX's to say, never the model's.
if (/\\b(?:no|not|none|unable|cannot|could not|couldn't|without)\\b[^.]*\\b(?:find|found|have|has|any|hosts?|results?|affected|vulnerab\\w*)\\b/i.test(text)) bad.push('that something was not found');
let output = text || 'The local model did not answer. Try the Ask page in the VYREX console: it needs no AI.';
if (text && !steps.length) output += '\\n\\n⚠️ Not looked up in VYREX: treat this as general knowledge.';
else if (bad.length) output = 'I could not prove this answer against VYREX data (' + bad.join(', ') + '), so I will not repeat it. Please ask again in other words.';
return [{ json: { output, blocked: bad } }];
""", RX + 1080, cy + 60, "no proof, no answer")
note("## ⚡ Instant answers without AI\nAny tool on the site can ask a question and gets the answer at once, from the database.", RX + 36, Y2 + 920, 1010, 434, BLUE)
ay = Y2 + 1090
node("Question From A Tool", "webhook", 2, RX + 100, ay, {"path": "vyrex-ask", "httpMethod": "POST", "responseMode": "responseNode", "options": {}},
     "send { question }", webhookId=uid("w7"))
api("Ask The Engine", "/ask", RX + 350, ay, "{ question: String($json.body?.question ?? $json.body?.text ?? '').slice(0, 300) || 'what should I fix first' }")
setter("Short Reply", "{ text: $json.statusCode < 400 ? [$json.body?.answer, ...($json.body?.lines || []).map(l => l.text)].filter(Boolean).join('\\n') : 'VYREX refused the question: HTTP ' + $json.statusCode }", RX + 600, ay, "plain text")
node("Send Reply", "respondToWebhook", 1.1, RX + 850, ay, {"respondWith": "json", "responseBody": "={{ JSON.stringify({ text: $json.text }) }}", "options": {}}, "back to the tool")
chain("Question From A Tool", "Ask The Engine", "Short Reply", "Send Reply")
note("## 💡 Questions to try\n- *what should I fix first*\n- *which hosts have known exploited vulnerabilities*\n- *which hosts have CVE-2021-44228*\n- *are we under attack*\n- *is vyrex ok*\n\nThe local model is only needed for questions VYREX cannot read itself.",
     RX + 1082, Y2 + 920, RW - 1118, 434, YELLOW)
chain("Chat With The SOC", "Ask VYREX First", "Answered?", "Straight Answer")
wire("Answered?", "SOC Assistant", out=1)
chain("SOC Assistant", "Answer Guard")

# ==================================================================== safety net
note("# 🧯 Safety net", RX, Y3, RW, H3, GREY)
note("## If any step on this canvas fails\nThe run is not lost in silence: the operator learns which step stopped and why.", RX + 36, Y3 + 84, RW - 72, 480, RED)
node("Something Failed", "errorTrigger", 1, RX + 200, Y3 + 270, {}, "any crash on this canvas")
setter("Describe Failure", "{ step: $json.execution?.lastNodeExecuted ?? 'before the first step', message: $json.execution?.error?.message ?? $json.trigger?.error?.message ?? 'no message', run: $json.execution?.id ?? '-' }",
       RX + 640, Y3 + 270, "step and reason")
email("Email Operator", "soc-team@soc.local", "=Command Center stopped at: {{ $json.step }}",
      "=<div style=\"font-family:system-ui\"><h2>The run stopped</h2><p>Step: <b>{{ $json.step }}</b></p><p>Reason: {{ $json.message }}</p><p>Run number in n8n: {{ $json.run }}</p></div>",
      RX + 1080, Y3 + 270, caption="to the SOC team")
chain("Something Failed", "Describe Failure", "Email Operator")
note("## 🧑‍⚖️ Auditor's pack\nEvery Monday: signed numbers and the heads of both logs, so an outsider can check VYREX without trusting it.",
     RX + 36, Y3 + 600, RW - 72, 484, GREEN)
wx, wy = [RX + 90 + 245 * i for i in range(6)], Y3 + 790
node("Every Monday", "scheduleTrigger", 1.2, wx[0], wy, {"rule": {"interval": [{"field": "weeks", "triggerAtDay": [1], "triggerAtHour": 9}]}}, "09:00")
api("Compliance Report", "/reports", wx[1], wy, "{ type: 'compliance' }")
api("Signed Numbers", "/receipts/sets/dashboard", wx[2], wy)
api("Log Heads", "/audit/checkpoint", wx[3], wy)
code("Build Audit Page", """
const read = n => { const j = $(n).first().json; return j.statusCode < 400 ? j.body : null; };
const esc = s => String(s ?? 'not known').replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
const nums = read('Signed Numbers'), heads = read('Log Heads'), rep = read('Compliance Report');
const show = v => v && typeof v === 'object' ? Object.entries(v).map(([k, x]) => `${k} ${typeof x === 'object' ? JSON.stringify(x) : x}`).join(', ') : v;
const rows = (nums?.items || []).map(i => `<li>${esc(i.label)}: <b>${i.available ? esc(show(i.value)) : 'not available'}</b></li>`).join('') || '<li>not known: VYREX did not answer</li>';
const logs = Object.entries(heads?.chains || {}).map(([k, v]) => `<li>${esc(k)}: record ${esc(v.seq)}, <code>${esc(v.head_hash)}</code></li>`).join('') || '<li>not known: VYREX did not answer</li>';
return [{ json: {
  html: `<div style="font-family:system-ui;max-width:720px"><h2>Weekly audit pack</h2><h3>Signed numbers</h3><ul>${rows}</ul><h3>Heads of the logs</h3><ul>${logs}</ul><p>Sign the two heads with your own key. Compliance report: number ${esc(rep?.id)} in VYREX.</p></div>` },
  binary: { receipts: await this.helpers.prepareBinaryData(Buffer.from(JSON.stringify(nums, null, 1)), 'receipts.json', 'application/json'),
            checkpoint: await this.helpers.prepareBinaryData(Buffer.from(JSON.stringify(heads, null, 1)), 'checkpoint.json', 'application/json') } }];
""", wx[4], wy, "page and two files")
email("Email Auditor", "auditor@soc.local", "=VYREX audit pack {{ $now.toFormat('yyyy-MM-dd') }}", "={{ $json.html }}", wx[5], wy, "receipts,checkpoint", "with both files")
chain("Every Monday", "Compliance Report", "Signed Numbers", "Log Heads", "Build Audit Page", "Email Auditor")


# ------------------------------------------------------------------------------------- checks --
def check() -> list[str]:
    bad, real = [], [n for n in nodes if not n["type"].endswith("stickyNote")]
    names = [n["name"] for n in nodes]
    bad += [f"name used twice: {n}" for n in {n for n in names if names.count(n) > 1}]
    known = set(names)
    linked = set(wires) | {t["node"] for o in wires.values() for outs in o.values() for ts in outs for t in ts}
    bad += [f"wire to nowhere: {n}" for n in linked - known]
    bad += [f"no wire: {n['name']}" for n in real if n["name"] not in linked]
    text = json.dumps([n["parameters"] for n in real], ensure_ascii=False)
    bad += [f"expression names a missing node: {r}" for r in set(re.findall(r"\$\('([^']+)'\)", text)) - known]

    def box(n):
        x, y_ = n["position"]
        if n["type"].endswith("stickyNote"):
            return x, y_, x + n["parameters"]["width"], y_ + n["parameters"]["height"]
        wide = 256 if n["type"].endswith((".agent", ".chainLlm")) else 96
        return x, y_, x + wide, y_ + 96
    for i, a in enumerate(real):
        ax0, ay0, ax1, ay1 = box(a)
        for b in real[i + 1:]:
            bx0, by0, bx1, by1 = box(b)
            if ax0 < bx1 + 24 and bx0 < ax1 + 24 and ay0 < by1 + 44 and by0 < ay1 + 44:
                bad.append(f"too close: {a['name']} and {b['name']}")
        holds = [n for n in nodes if n["type"].endswith("stickyNote") and box(n)[0] <= ax0 and box(n)[1] <= ay0 and box(n)[2] >= ax1 and box(n)[3] >= ay1 + 30]
        if not holds:
            bad.append(f"outside every zone: {a['name']}")
        for n in nodes:                                # a node must not sit half on a box
            if n["type"].endswith("stickyNote") and n not in holds:
                sx0, sy0, sx1, sy1 = box(n)
                if ax0 < sx1 and sx0 < ax1 and ay0 < sy1 and sy0 < ay1:
                    bad.append(f"half on a box: {a['name']} / {n['name']}")
    return bad


def build() -> dict:
    real = [n for n in nodes if not n["type"].endswith("stickyNote")]
    calls = [n for n in real if n["type"].endswith(("httpRequest", "httpRequestTool"))]
    ais = [n for n in real if n["type"].endswith((".agent", ".chainLlm"))]
    stats = (f"- **{len(real)}** working nodes, **{sum(len(t) for o in wires.values() for outs in o.values() for t in outs)}** wires\n"
             f"- **{sum(n['type'].endswith('Trigger') or n['type'].endswith('.webhook') for n in real)}** ways to start it\n"
             f"- **{len(calls)}** calls to VYREX and local services\n"
             f"- **{len(ais)}** local AI writers, each behind a fact guard\n"
             f"- **1** human decision, then **2** approvers in VYREX\n- **0** internet addresses")
    for n in nodes:
        if "%STATS%" in str(n["parameters"].get("content", "")):
            n["parameters"]["content"] = n["parameters"]["content"].replace("%STATS%", stats)
    return {"id": WF_ID, "name": "VYREX Command Center", "active": False, "nodes": nodes, "connections": wires, "pinData": {},
            "settings": {"executionOrder": "v1", "errorWorkflow": WF_ID, "saveManualExecutions": True},
            "meta": {"description": "Built by deploy/n8n/build_command_center.py. Edit that file, not this one."}}


if __name__ == "__main__":
    wf, bad = build(), check()
    if bad:
        raise SystemExit("not written:\n  " + "\n  ".join(bad))
    OUT.write_text(json.dumps(wf, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{OUT.name}: {sum(not n['type'].endswith('stickyNote') for n in nodes)} nodes, {ALL_W} x {Y3 + H3 + HEAD + GAP}")
