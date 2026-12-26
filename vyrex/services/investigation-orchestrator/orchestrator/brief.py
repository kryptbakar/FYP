"""What is known and what to do next, written by code from the collected evidence.

Why this exists (run on real detections, 2026-12-27): with llama3.2:3b on a laptop the rules reached
the right verdict every time, but the words around it were the model's, and those said "more
information is needed" about an alert that named the program, the user and the minute; when the
model timed out there were no words at all. An analyst needs the facts first.

So every report carries this brief. Each fact names the evidence it is read from, no model takes
part, and nothing is guessed: what is not recorded is listed as a gap. The next steps come from a
table, by what kind of event it is. They are proposals: nothing here acts.
"""
from __future__ import annotations

from .models import SourceType

# ATT&CK base technique -> what to do. {host}, {ip}, {user}, {file} are filled in when known.
CONNECTION = ("Find the program that holds the connection to {ip}: open {host} in Assets, or start a live hunt for its processes.",
              "Ask for a block of {ip} on {host} (Autonomous defense, two people decide).",
              "Search for {ip} on every other machine (Hunt), and put it on the watch list.")
STEPS = {
    "decoy": ("Find out who opened {file}: read the events on {host} around {when} (Hunt), and see who was signed in.",
              "Ask for the login session to be frozen if that person cannot explain it (two people decide).",
              "Change the real passwords and keys that are kept on {host}: whoever read the decoy looked for those."),
    "T1571": CONNECTION, "T1071": CONNECTION, "T1095": CONNECTION, "T1041": CONNECTION, "T1048": CONNECTION, "T1090": CONNECTION, "T1105": CONNECTION,
    "T1059": ("Read the whole command and what started it: open the events on {host} around {when} (Hunt).",
              "Ask {user} whether this was theirs. If nobody can explain it, ask for the program to be stopped (two people decide).",
              "Look for the same command on other machines."),
    "T1003": ("Treat every account that signed in to {host} as known to the attacker: change those passwords first.",
              "Look for sign-ins with those accounts on other machines since {when}."),
    "T1110": ("See whether one of the tries succeeded: look for a sign-in from {ip} after {when}.",
              "Ask for a block of {ip} on {host} (two people decide)."),
    "T1486": ("Ask for {host} to be cut off from the network now (two people decide), before looking further.",
              "Check that the last backup of {host} is readable and older than {when}."),
    "T1053": ("Read the new scheduled job on {host} and what it starts.", "Ask {user} whether this was theirs. If not, remove the job and look for what it already ran."),
    "T1136": ("Ask who made the new account on {host}. If nobody did, ask for it to be locked (two people decide).",
              "Look for sign-ins with the new account since {when}."),
    "T1548": ("Check who changed the rights of {file} on {host}, and put them back.", "Look for what was run with those rights since {when}."),
    "T1562": ("Find out why the protection on {host} was changed, and switch it back on.", "Treat what happened on {host} while it was off as not recorded."),
    "event": ("Read the events on {host} around {when} (Hunt) to see what came before and after.",
              "Ask {user} whether this was theirs."),
    "weakness": ("Install the version that fixes {cve} on {host}.",
                 "Until then: limit who can reach the service, and check the logs of {host} for signs that it was already used."),
}
RANK = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def _list(items, n=3) -> str:
    items = [str(i) for i in items if i]
    more = f" and {len(items) - n} more" if len(items) > n else ""
    return ", ".join(items[:n]) + more


def _yes(v) -> bool:
    return str(v).strip().lower() in ("true", "1", "yes")


def _when(s) -> str | None:
    s = str(s or "")
    return f"{s[:10]} {s[11:19]} UTC" if len(s) >= 19 and s[10] in "T " else None


def worst(a: str | None, b: str | None) -> str:
    a, b = str(a or "INFO").upper(), str(b or "INFO").upper()
    return max(a, b, key=lambda x: RANK.index(x) if x in RANK else 0)


def write(evidence: list, detail: dict | None = None) -> dict:
    """`detail` is the finding's own evidence record (findings.evidence): program, user, file, peers."""
    by: dict = {}
    for e in evidence:
        by.setdefault(e.source_type, []).append(e)
    first = lambda t: (by.get(t) or [None])[0]                       # noqa: E731
    f = first(SourceType.FINDING)
    if f is None:
        return {"facts": [], "next_steps": [], "gaps": ["the finding itself could not be read"], "in_one_line": ""}
    d, p = detail if isinstance(detail, dict) else {}, f.structured_payload or {}
    actor = d.get("actor") if isinstance(d.get("actor"), dict) else {}
    host, cve = p.get("asset_id") or "the machine", p.get("cve_id")
    title = str(p.get("title") or "A finding").removeprefix("Sigma: ")
    facts, gaps = [], []

    def fact(text: str, *cites) -> None:
        facts.append({"text": text, "citation_ids": [c.citation_id for c in cites if c is not None]})

    tool = {"agent": "the VYREX agent", "sigma": "a detection rule", "misp": "the threat list", "watchlist": "this site's watch list"}.get(
        str(p.get("source_tool")), str(p.get("source_tool") or "a tool"))
    one = f"{title} on {host}, {str(p.get('severity') or 'unrated').lower()}, reported by {tool}."
    fact(one, f)
    when = _when(d.get("last_event_at"))
    user, exe, file = actor.get("login_user") or actor.get("user"), actor.get("exe"), actor.get("path")
    if when or user or exe:
        n = d.get("matches") or d.get("events")
        fact((f"It happened at {when}" if when else "It was done") + (f", by {user}" if user else "") + (f", with {exe}" if exe else "")
             + (f", {n} times" if n and str(n) != "1" else "") + ".", f)
    peers = [x for x in ([d.get("remote_ip")] if d.get("remote_ip") else d.get("sample_remote_ips") or []) if x]
    if peers:
        fact(f"The other side: {_list(peers)}" + (f", port {d['remote_port']}" if d.get("remote_port") else "") + ".", f)
    if _yes(p.get("kev")):
        fact(f"{cve or 'This weakness'} is on CISA's list of weaknesses that attackers really use.", f)

    a = next((e for e in by.get(SourceType.ASSET, []) if (e.structured_payload or {}).get("host_id")), None)
    ap = (a.structured_payload or {}) if a else {}
    if a:
        role = ", ".join(x for x in (ap.get("business_service"), ap.get("environment"), ap.get("owner_team") and f"run by {ap['owner_team']}") if x)
        if role:
            fact(f"{host} is {role}.", a)
        if "internet_exposed" in ap:
            fact(f"{host} {'can' if _yes(ap['internet_exposed']) else 'cannot'} be reached from the internet.", a)
        else:
            gaps.append(f"whether {host} can be reached from the internet (set it under Assets)")
        if not ap.get("owner_team"):
            gaps.append(f"who looks after {host}")
    elif p.get("asset_id"):
        gaps.append(f"{host} is not in the list of machines")
    for e in by.get(SourceType.COMPLIANCE, []):
        c = e.structured_payload or {}
        if int(c.get("failed") or 0):
            fact(f"{host} fails {c['failed']} of {c.get('total')} security settings that were checked.", e)

    for e in by.get(SourceType.THREAT_INTEL, []):
        i = e.structured_payload or {}
        if i.get("indicator"):
            fact(f"{i['indicator']} is on the threat list" + (f" ({i['misp_event']})" if i.get("misp_event") else "") + ".", e)
        if i.get("other_intel_hits_on_this_asset"):
            fact(f"{host} had {i['other_intel_hits_on_this_asset']} other contact(s) with known-bad addresses or names: {_list(i.get('indicators') or [])}.", e)
    for e in by.get(SourceType.FUSION_CLUSTER, []):
        c = e.structured_payload or {}
        if int(c.get("distinct_tools") or 0) > 1:
            fact(f"{c['distinct_tools']} tools report the same thing: {_list(c.get('corroborating_tools') or [], 5)}.", e)
    for e in by.get(SourceType.HISTORICAL_FINDING, []):
        c = e.structured_payload or {}
        decided = [x.get("triage_status") for x in c.get("prior_decisions") or [] if x.get("triage_status") not in (None, "open")]
        if decided:
            fact(f"Similar findings were decided before: {_list(sorted(set(decided)))}.", e)
    t = first(SourceType.ATTACK_MAPPING)
    if t and int((t.structured_payload or {}).get("assets_affected") or 0) > 1:
        fact(f"The same technique ({t.structured_payload['technique']}) was seen on {t.structured_payload['assets_affected']} machines.", t)

    technique = str(p.get("attack") or "").split(".")[0]
    kind = ("decoy" if "decoy file touched" in title.lower() else "weakness" if cve else technique if technique in STEPS else "event")
    known = {"host": host, "ip": peers[0] if len(peers) == 1 else "those addresses" if peers else None, "user": user or "the person who works on this machine",
             "file": file, "when": when or "that time", "cve": cve}
    steps = []
    for s in STEPS[kind]:
        need = [k for k in ("ip", "file", "cve") if "{" + k + "}" in s]
        if all(known[k] for k in need):
            steps.append(s.format(**known))
    return {"facts": facts, "next_steps": steps or [s.format(**known) for s in STEPS["event"]], "gaps": gaps, "in_one_line": one}


def apply(report: dict, evidence: list, detail: dict | None = None) -> dict:
    """Attach the brief. The model's words stay where the model decided. Where it did not (it failed,
    or the rules had to raise the verdict) the summary and the severity are not its either."""
    b = write(evidence, detail)
    out = dict(report) | {"brief": b}
    steps = list(b["next_steps"])
    steps += [s for s in report.get("recommended_next_steps") or [] if s not in steps]
    out["recommended_next_steps"] = steps[:8]
    f = next((e for e in evidence if e.source_type == SourceType.FINDING), None)
    raised = (report.get("rubric_check") or {}).get("floor_applied")
    if f is not None and raised:
        out["recommended_severity"] = worst(report.get("recommended_severity"), (f.structured_payload or {}).get("severity"))
    return out
