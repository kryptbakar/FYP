"""What VYREX says in Slack: plain values in, Slack blocks out. No network and no database here.

Two rules hold for every message. Text that came from a machine (a file name, a command, an address)
can be written by an attacker, so it never becomes a mention, a link or a new line of its own. And with
`names` off (SLACK_DETAILS=short) no machine, person, address or hole is named: Slack's servers then
learn that there is an alert, not what is weak where.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from .attention import plain, rank

COLOUR = {"critical": "#c8102e", "high": "#e8710a", "medium": "#d9a300", "low": "#7a8699", "info": "#7a8699", "done": "#2e9e5b"}
DOT = {"critical": ":red_circle:", "high": ":large_orange_circle:", "medium": ":large_yellow_circle:", "low": ":white_circle:", "info": ":white_circle:"}
CLOSED = ("resolved", "closed")

# What an action does, in the words of somebody who has to say yes to it.
DOES = {"network_isolate": "cut {on} off from the network", "network_release": "connect {on} to the network again", "service_restart": "restart a service on {on}", "process_kill": "stop {t} on {on}",
        "file_quarantine": "lock away {t} on {on}", "file_restore": "put {t} back on {on}", "user_disable": "lock the account {t} on {on}",
        "user_enable": "unlock the account {t} on {on}", "ip_block": "block {t} on {on}", "ip_unblock": "lift the block of {t} on {on}",
        "session_pause": "freeze the session of {t} on {on}", "session_resume": "let the session of {t} on {on} go on", "file_rollback": "put back the good copy of {t} on {on}",
        "rollback_undo": "undo a file repair on {on}", "baseline_accept": "accept a changed file on {on}"}
SOME = {"process_kill": "a program", "ip_block": "an address", "ip_unblock": "an address", "user_disable": "of somebody", "user_enable": "of somebody", "session_pause": "somebody", "session_resume": "somebody"}
VERDICT = {"ESCALATE": "this needs a person now", "MONITOR": "keep an eye on it", "DISMISS": "it looks harmless",
           "INSUFFICIENT_EVIDENCE": "there is not enough evidence to say"}


# ------------------------------------------------------------------------------------- small parts ---
def esc(value, most: int = 160) -> str:
    """Somebody else's text, safe inside a Slack message: one line, no mention, no link, no formatting."""
    t = re.sub(r"\s+", " ", "".join(c for c in str(value if value is not None else "") if c.isprintable() or c.isspace())).strip()
    t = t[:most - 1] + "…" if len(t) > most else t
    t = re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1://", t)
    t = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([*_~`])", "\u200b\\1", t)          # a zero-width space in front: shown as typed


def ago(a: datetime | None, b: datetime | None) -> str:
    """'3 min', '2 h 5 min', '4 days' between two moments."""
    if not a or not b:
        return "?"
    m = max(0, round((b - a).total_seconds() / 60))
    if m < 60:
        return f"{m} min" if m else "less than a minute"
    if m < 48 * 60:
        return f"{m // 60} h" + (f" {m % 60} min" if m % 60 else "")
    return f"{m // 1440} days"


def when(t: datetime | None) -> str:
    """The reader's own clock; the text after the bar is for programs that cannot do that."""
    return f"<!date^{int(t.timestamp())}^{{date_short_pretty}} {{time}}|{t.astimezone(timezone.utc):%d %b %H:%M} UTC>" if t else "?"


def many(n: int, one: str, more: str | None = None) -> str:
    return f"{n} {one if n == 1 else more or one + 's'}"


def link(url: str | None, text: str) -> str:
    return f"<{url}|{text}>" if url else text


def _md(text: str) -> dict:
    return {"type": "mrkdwn", "text": text[:2990], "verbatim": True}


def section(text: str) -> dict:
    return {"type": "section", "text": _md(text)}


def small(text: str) -> dict:
    return {"type": "context", "elements": [_md(text)]}


def message(text: str, blocks: list[dict], colour: str | None = None) -> dict:
    """`text` is the headline and what a phone shows. The rest sits beside a coloured bar."""
    return {"text": text[:2990], "attachments": [{"color": COLOUR.get(colour or "", COLOUR["info"]), "blocks": blocks[:40], "fallback": text[:300]}],
            "unfurl_links": False, "unfurl_media": False}


# --------------------------------------------------------------------------------------- one case ---
def _title(c: dict, names: bool) -> str:
    if names:
        return esc(c["title"], 200)
    kind = "Suspected attack on a machine" if (c.get("uid") or "").startswith("attack:") else "A case"
    return f"{kind} (the details are in VYREX)"


def sign_lines(signs: list[dict], most: int = 4) -> list[str]:
    """The same sign several times is one line with a count."""
    seen: dict[str, dict] = {}
    for s in signs:
        e = seen.setdefault(plain(s["title"]), {"n": 0, "level": s["severity"] or "info", "at": s.get("at")})
        e["n"] += 1
        if rank(s["severity"]) > rank(e["level"]):
            e["level"] = s["severity"]
        if s.get("at") and (not e["at"] or s["at"] > e["at"]):
            e["at"] = s["at"]
    order = sorted(seen.items(), key=lambda x: (-rank(x[1]["level"]), -(x[1]["at"].timestamp() if x[1]["at"] else 0), -x[1]["n"]))
    out = [f"•  {esc(t, 120)}" + (f"  ×{e['n']}" if e["n"] > 1 else "") + (f"  ({when(e['at'])})" if e["at"] else "") for t, e in order[:most]]
    return out + ([f"•  and {many(len(order) - most, 'other kind')}"] if len(order) > most else [])


def action_line(a: dict, names: bool = True) -> str:
    """What was asked for or done to a machine, and never more than really happened."""
    what = DOES.get(a["action_type"], a["action_type"].replace("_", " ")).format(
        on=esc(a.get("host") or a["agent_id"], 60) if names else "the machine", t=esc(a["target"], 120) if names and a.get("target") else SOME.get(a["action_type"], "a file"))
    st, alone = a["status"], a.get("origin") in ("engine", "reflex")
    if st == "pending_approval":
        n = len(a.get("approvals") or [])
        return f":raised_hand: Asked for: {what}. {'One person has said yes, one more is needed' if n == 1 else 'Two people have to say yes'}, in VYREX. Nothing has happened to the machine yet."
    if st in ("approved", "dispatched"):
        return f":hourglass_flowing_sand: {'VYREX decided to' if alone else 'Approved:'} {what}. Waiting for the machine to answer."
    if st == "completed":
        end = f" It ends by itself at {when(a['ends_at'])}." if a.get("ends_at") and not a.get("ended_at") else " It has ended." if a.get("ended_at") else ""
        return f":white_check_mark: Done{' by VYREX itself' if alone else ''}: {what}.{end}"
    if st == "rejected":
        return f":no_entry_sign: Refused by {esc(a.get('rejected_by') or 'an approver', 60) if names else 'an approver'}: {what}. Nothing was done."
    if st == "expired":
        return f":hourglass: Nobody decided in time: {what}. Nothing was done."
    return f":warning: Did not work: {what}. Look at the machine by hand."


def verdict_line(v: dict, names: bool = True) -> str:
    t = f"*The AI analyst says:* {VERDICT.get(v['disposition'], esc(v['disposition'] or 'no verdict', 40))}."
    if names and v.get("line"):
        t += f" {esc(v['line'], 400)}"
    return t


def case(c: dict, now: datetime, url: str | None = None, buttons: bool = False, names: bool = True, mention: str = "") -> dict:
    """The one message of a case. It is written again whenever the case changes."""
    level = c["severity"] if c["severity"] in COLOUR else "medium"
    title, over = _title(c, names), c["status"] in CLOSED
    if over:
        who = f" by {esc(c['assignee'], 60)}" if c.get("assignee") and names else ""
        return message(f":white_check_mark: *Closed*  {title}",
                       [section(f"{link(url, f'Case #{c["id"]}')} was {c['status']}{who}, {ago(c['created_at'], c.get('resolved_at') or now)} after it was opened.")], "done")
    signs, late = c["signs"], c.get("sla_due") and c["sla_due"] < now
    head = f"{DOT[level]} *{level.upper()}*  {title}" + (f"  {mention}" if mention else "")
    facts = [f"*Case*\n{link(url, f'#{c["id"]}')}", f"*Since*\n{when(c.get('first_at') or c['created_at'])}"]
    if names and c.get("host"):
        facts.insert(0, f"*Machine*\n{esc(c['host'], 80)}" + (f" ({esc(c['owner'], 60)})" if c.get("owner") else ""))
    facts.append(f"*Resolve by*\n{when(c['sla_due'])}" + (" :alarm_clock: late" if late else "") if c.get("sla_due") else "*Resolve by*\nno date")
    blocks = [{"type": "section", "fields": [_md(f) for f in facts]}]
    if signs:
        blocks.append(section("*What I saw*\n" + "\n".join(sign_lines(signs))) if names else section(f"*What I saw*\n{many(len(signs), 'sign')}"))
    did = [action_line(a, names) for a in c["actions"][:4]]
    if c.get("verdict"):
        did.insert(0, verdict_line(c["verdict"], names))
    if did:
        blocks.append(section("\n".join(did)))
    if names and c.get("first_step"):
        blocks.append(section(f"*Do first*\n{esc(c['first_step'], 300)}"))
    press = []
    if buttons and not c.get("assignee"):
        press.append({"type": "button", "style": "primary", "action_id": "take", "value": f"case:{c['id']}", "text": {"type": "plain_text", "text": "I'm on it"}})
    if url:
        press.append({"type": "button", "action_id": "open", "url": url, "text": {"type": "plain_text", "text": "Open in VYREX"}})
    if press:
        blocks.append({"type": "actions", "elements": press})
    blocks.append(small(f":bust_in_silhouette: {esc(c['assignee'], 60) if names else 'Somebody'} is on it" if c.get("assignee") else ":question: Nobody has taken this yet"))
    return message(head, blocks, level)


def news(old: dict, c: dict, now: datetime, names: bool = True, mention: str = "") -> list[tuple[str, bool]]:
    """What to say in the thread since the last time: (text, also show it in the channel)."""
    out: list[tuple[str, bool]] = []
    if (more := len(c["signs"]) - old.get("signs", 0)) > 0:
        fresh = sorted(c["signs"], key=lambda s: s["id"])[-more:]
        out.append((f"{many(more, 'more sign')}" + (":\n" + "\n".join(sign_lines(fresh, 5)) if names else "."), False))
    if rank(c["severity"]) > rank(old.get("severity")):
        out.append((f"{DOT[c['severity']]} This is now *{c['severity']}*. {mention}".rstrip(), True))
    if c.get("assignee") and c["assignee"] != old.get("assignee"):
        out.append((f":bust_in_silhouette: {esc(c['assignee'], 60) if names else 'Somebody'} is on it, {ago(c['created_at'], now)} after the case was opened.", False))
    elif old.get("assignee") and not c.get("assignee"):
        out.append((":question: Nobody is on it any more.", False))
    if (v := c.get("verdict")) and v["id"] != old.get("verdict"):
        nxt = f"\n*Next:* {esc(v['next'], 300)}" if names and v.get("next") else ""
        out.append((verdict_line(v, names) + nxt + "\n_A model wrote this from the evidence. Check it before you act._", False))
    told = old.get("actions") or {}
    for a in c["actions"]:
        state = a["status"] + (f"+{len(a.get('approvals') or [])}" if a["status"] == "pending_approval" else "+over" if a.get("ended_at") else "")
        if told.get(str(a["id"])) != state and not (a["status"] == "dispatched" and str(told.get(str(a["id"]))).startswith("approved")):
            out.append((action_line(a, names), a["status"] == "pending_approval" and not str(told.get(str(a["id"]))).startswith("pending")))
    if c["status"] in CLOSED and old.get("status") not in CLOSED:
        out.append((f":white_check_mark: {c['status'].capitalize()}, {ago(c['created_at'], c.get('resolved_at') or now)} after it was opened.", False))
    elif c["status"] not in CLOSED and old.get("status") in CLOSED:
        out.append((":arrows_counterclockwise: Opened again.", True))
    return out


def facts_told(c: dict) -> dict:
    return {"signs": len(c["signs"]), "severity": c["severity"], "assignee": c.get("assignee"), "status": c["status"], "verdict": (c.get("verdict") or {}).get("id"),
            "actions": {str(a["id"]): a["status"] + (f"+{len(a.get('approvals') or [])}" if a["status"] == "pending_approval" else "+over" if a.get("ended_at") else "") for a in c["actions"]}}


# ------------------------------------------------------------------------------- everything else ---
def single(n: dict, url: str | None = None, buttons: bool = False, names: bool = True, mention: str = "", taken: str | None = None, over: bool = False) -> dict:
    """An alert that belongs to no case: a part of VYREX that failed, one critical weakness, a message."""
    level = (n["severity"] or "info").lower()
    title = esc(n["title"], 200) if names else "An alert (the details are in VYREX)"
    if over:
        return message(f":white_check_mark: *All right again*  {title}", [small("It took care of itself or somebody did. Nothing to do.")], "done")
    blocks = [section(esc(n["body"], 700))] if n.get("body") and names and plain(n["body"]) not in (n["title"] or "") else []
    press = []
    if buttons and not taken:
        press.append({"type": "button", "style": "primary", "action_id": "take", "value": f"alert:{n['id']}", "text": {"type": "plain_text", "text": "I'm on it"}})
    if url:
        press.append({"type": "button", "action_id": "open", "url": url, "text": {"type": "plain_text", "text": "Open in VYREX"}})
    if press:
        blocks.append({"type": "actions", "elements": press})
    blocks.append(small(f":bust_in_silhouette: {esc(taken, 60) if names else 'Somebody'} is on it" if taken else f"{when(n['at'])}  ·  VYREX alert {n['id']}"))
    return message(f"{DOT.get(level, DOT['info'])} *{level.upper()}*  {title}" + (f"  {mention}" if mention else ""), blocks, level)


def list_of(heads: list[tuple[str, str, str | None]], names: bool = True) -> dict:
    """More at once than a channel can take: one message with a line for each. (level, title, link)"""
    worst = max((h[0] for h in heads), key=rank)
    lines = [f"{DOT.get(lv, DOT['info'])}  {link(url, esc(t, 120) if names else 'An alert')}" for lv, t, url in heads]
    keep = lines[:15] + ([f"and {len(lines) - 15} more in VYREX"] if len(lines) > 15 else [])
    return message(f"{DOT[worst]} *{len(heads)} more alerts at the same time*", [section("\n".join(keep))], worst)


def digest(items: list[dict], hours: float, url: str | None = None, names: bool = True) -> dict | None:
    """The medium ones. `items`: title, host, level, at. The same thing on one machine is one line."""
    if not items:
        return None
    seen: dict[tuple, dict] = {}
    for i in items:
        e = seen.setdefault((i.get("host"), plain(i["title"])), {**i, "n": 0})
        e["n"] += 1
    order = sorted(seen.values(), key=lambda e: (-rank(e["level"]), -e["n"]))
    n = {lv: sum(i["level"] == lv for i in items) for lv in ("high", "medium")}
    count = " and ".join([f"{v} {k}" for k, v in n.items() if v]) or str(len(items))
    lines = [f"•  {'*' + esc(e['host'], 60) + '*: ' if e.get('host') else ''}{esc(plain(e['title']), 120)}" + (f"  ×{e['n']}" if e["n"] > 1 else "") for e in order[:8]]
    if len(order) > 8:
        lines.append(f"•  and {len(order) - 8} more")
    since = "in the last hour" if hours <= 1.05 else f"in the last {round(hours)} hours"
    where = f"  {link(url, 'See them in VYREX')}" if url else ""
    return message(f"{DOT['medium']} *{count} alert{'s' if len(items) != 1 else ''}* {since}. Worth a look, no hurry.",
                   [section("\n".join(lines))] * bool(names) + [small(f"No reaction is needed right now.{where}")], "medium")


def morning(d: dict, now: datetime, url: str | None = None, names: bool = True) -> dict:
    """Once a day: what the night brought, the low ones as a number, what is still open, is everybody there."""
    c = d["counts"]
    said = [f"{DOT[lv]} *{c.get(lv, 0)}* {lv}" for lv in ("critical", "high", "medium", "low")]
    blocks = [section("*Last 24 hours*\n" + "   ".join(said))]
    if c.get("low"):
        where = ", ".join(f"{n} on {esc(h, 60)}" for h, n in d["low_on"][:4]) if names else ""
        blocks.append(section(f"*{many(c['low'], 'low alert')}*" + (f": {where}." if where else ".") + " Good to know, nothing to do."))
    if d["open"]:
        lines = [f"{DOT.get(i['severity'], DOT['info'])}  {link(i.get('url'), '#' + str(i['id']))} {esc(i['title'], 110) if names else ''}  "
                 + (f"({esc(i['assignee'], 40) if names else 'taken'})" if i.get("assignee") else "*(nobody has it)*")
                 + ("  :alarm_clock: late" if i.get("sla_due") and i["sla_due"] < now else "") for i in d["open"][:6]]
        blocks.append(section(f"*{many(d['open_total'], 'open case')}*\n" + "\n".join(lines) + (f"\nand {d['open_total'] - 6} more" if d["open_total"] > 6 else "")))
    else:
        blocks.append(section("*No open case.*"))
    if d["waiting"]:
        blocks.append(section(f":raised_hand: {many(d['waiting'], 'action')} {'waits' if d['waiting'] == 1 else 'wait'} for a yes or no from two people in VYREX."))
    quiet = d["silent"]
    there = d["agents"] - len(quiet)
    blocks.append(section(f":satellite_antenna: {'The one machine with an agent is' if d['agents'] == there == 1 else ('All ' if not quiet else '') + many(there, 'machine') + (' is' if there == 1 else ' are')} sending."
                          + (f" *{len(quiet)} silent*" + (f": {', '.join(esc(q, 60) for q in quiet[:6])}" if names else "") + "." if quiet else "")) if d["agents"] else section(":satellite_antenna: No machine has an agent yet."))
    if url:
        blocks.append(small(link(url, "Open VYREX")))
    return message(f":sunny: *Good morning.* {_mood(d, now)}", blocks, "critical" if any(i["severity"] == "critical" for i in d["open"]) else "done" if not d["open"] else "low")


def _mood(d: dict, now: datetime) -> str:
    free = sum(not i.get("assignee") for i in d["open"])
    if any(i["severity"] == "critical" for i in d["open"]):
        return "A critical case is still open."
    if free:
        return f"{many(free, 'case')} still {'needs' if free == 1 else 'need'} somebody."
    return "Nothing is waiting for you." if not d["open"] else "Every open case has somebody."


def answer(a: dict, names: bool = True) -> dict:
    """An answer of Ask VYREX (app/ask): every line stands on a row in the database."""
    lines = [f"•  {esc(ln['text'], 220)}" for ln in a.get("lines", [])[:10]]
    text = esc(a["answer"], 900) + ("\n" + "\n".join(lines) if lines else "")
    if len(a.get("lines", [])) > 10:
        text += f"\n•  and {len(a['lines']) - 10} more in VYREX"
    if a.get("try"):
        text += "\n_You can ask, for example:_\n" + "\n".join(f"•  {esc(t, 120)}" for t in a["try"][:5])
    foot = {"answered": "From the data VYREX holds, not from a language model.", "none_found": "From the data VYREX holds, not from a language model."}.get(a.get("status"))
    return {"text": text[:2990], "blocks": [section(text)] + ([small(foot)] if foot else []), "unfurl_links": False, "unfurl_media": False}
