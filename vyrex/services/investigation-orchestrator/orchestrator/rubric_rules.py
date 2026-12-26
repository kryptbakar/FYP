"""The labelling rubric's decision procedure as deterministic rules (hybrid adjudication).

docs/LABELLING-RUBRIC.md §3 is an ordered procedure: insufficient? dismiss? escalate? else
monitor. Most of its rules are checkable from the evidence the specialists already collect, so
they are written here as code. Every verdict names the rule that fired and the evidence ids it
rests on: it is proof-carrying by construction (compare FR-INV-05).

Why this exists (measured 2026-12-15, docs/AGENT-ORCHESTRATION.md): with the rubric in the
prompt, 3B-7B models stop abstaining but agree with each other on only 4/12 verdicts, and a 7B
model without it dismissed a Cobalt Strike C2 match. The model is good at reading and citing
evidence; deciding is where it is unreliable. So the investigator reports BOTH: the model's
grounded verdict and the rules' verdict. Where they agree the verdict stands; where they
disagree the case goes to an analyst with both explanations side by side, instead of either
being trusted alone.

What the rules cannot do: judge a false positive from the text of a detection, or weigh
context a person would. They are a floor and a cross-check, not the ground truth; that remains
the human labelling study.
"""
from __future__ import annotations

from .models import Disposition, SourceType

RUBRIC_VERSION = "labelling-rubric-v2"

# ATT&CK techniques whose DETECTION describes activity malicious by nature (rubric §4: "a
# detection describing activity that is malicious by nature rather than merely unusual, e.g.
# reverse shell, credential dumping, ransomware canary"). Base technique ids.
MALICIOUS_BY_NATURE = {
    "T1571": "non-standard port (reverse shell / C2 channel)",
    "T1071": "application-layer command and control",
    "T1095": "non-application-layer protocol (C2)",
    "T1219": "remote access software",
    "T1003": "OS credential dumping",
    "T1486": "data encrypted for impact (ransomware)",
    "T1059": "command and scripting interpreter (execution)",
    "T1105": "ingress tool transfer",
}
# Detections that are malicious by nature whatever technique they are mapped to: a decoy is a file
# that nobody has a reason to open (rubric §4 names the ransomware canary, which is the same
# thing). Matched on the rule's own title. Until 2026-12-27 a touched decoy went by its technique
# (T1552.001, credentials in files), which is not in the list above, so it was never escalated.
MALICIOUS_TITLES = ("decoy file touched",)
DETECTION_TOOLS = {"sigma", "suricata", "zeek", "falco", "wazuh", "agent", "yara", "osquery"}
# Tools that report something that HAPPENED on a machine, as opposed to a weakness that is there.
EVENT_TOOLS = DETECTION_TOOLS | {"misp", "watchlist"}
UNREACHABLE = {"decommissioned", "offline", "isolated"}
DISMISSED_STATES = {"false_positive", "risk_accepted", "accepted_risk", "known_good"}


def _truthy(v) -> bool:
    return v is True or str(v).strip().lower() in ("true", "1", "yes")


def _num(v, default=0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def decide(evidence: list) -> dict:
    """-> {"disposition", "rule", "reason", "citations"} following rubric §3, first rule wins."""
    by = {}
    for e in evidence:
        by.setdefault(e.source_type, []).append(e)
    f = (by.get(SourceType.FINDING) or [None])[0]
    # The asset record is the item that carries the exposure, or, when nobody has recorded whether
    # the machine can be reached from the internet, the one that carries its host_id. Reading only the
    # first form called every such machine "not in inventory" and gave up on it, a touched decoy
    # included (found 2026-12-27 by running a real investigation).
    assets = by.get(SourceType.ASSET, [])
    a = next((e for e in assets if "internet_exposed" in (e.structured_payload or {})), None) or \
        next((e for e in assets if (e.structured_payload or {}).get("host_id")), None)

    def out(disp: Disposition, rule: str, reason: str, *cites) -> dict:
        return {"disposition": disp.value, "rule": rule, "reason": reason,
                "citations": [c.citation_id for c in cites if c is not None], "rubric": RUBRIC_VERSION}

    # (1) Insufficient: §7. Only the mechanically checkable cases.
    if f is None:
        return out(Disposition.INSUFFICIENT_EVIDENCE, "§7 no finding", "the subject finding could not be loaded")
    fp = f.structured_payload or {}
    if fp.get("asset_id") and a is None:
        return out(Disposition.INSUFFICIENT_EVIDENCE, "§7 unknown asset",
                   f"asset {fp.get('asset_id')} is not in inventory: exposure and criticality are unknowable", f)
    ap = (a.structured_payload or {}) if a else {}
    # Whether a WEAKNESS can be reached decides between escalate and monitor, so an unrecorded
    # exposure is a real gap there (the corpus holds two such cases on purpose, web-prod-03). It
    # changes nothing about an attack that was seen: rubric §4 puts no reachability condition on it.
    if a is not None and "internet_exposed" not in ap and str(fp.get("source_tool") or "").lower() not in EVENT_TOOLS:
        return out(Disposition.INSUFFICIENT_EVIDENCE, "§7 exposure not recorded",
                   f"nobody has recorded whether {fp.get('asset_id')} can be reached from the internet", f, a)

    # (2) Dismiss: §6, only on an explicit record (a person or policy already decided it).
    if str(fp.get("triage_status") or "").lower() in DISMISSED_STATES:
        return out(Disposition.DISMISS, "§6 recorded decision",
                   f"the finding is recorded as {fp.get('triage_status')}", f)

    reachable = str(ap.get("environment") or "").lower() not in UNREACHABLE

    # (3) Escalate: §4, in the rubric's order.
    if _truthy(fp.get("kev")) and reachable:
        return out(Disposition.ESCALATE, "§4 known exploited",
                   f"{fp.get('cve_id') or 'the CVE'} is in CISA KEV on a reachable asset", f, a)
    for i in by.get(SourceType.THREAT_INTEL, []):
        ip = i.structured_payload or {}
        tags = [str(t).lower() for t in ip.get("tags") or []]
        if ip.get("indicator") and "confidence:low" not in tags:
            return out(Disposition.ESCALATE, "§4 confirmed malicious (indicator)",
                       f"matched indicator {ip.get('indicator')} ({ip.get('misp_event') or 'threat intel'})", f, i)
    if str(fp.get("source_tool") or "").lower() in DETECTION_TOOLS:
        title = str(fp.get("title") or "").lower()
        if any(m in title for m in MALICIOUS_TITLES):
            return out(Disposition.ESCALATE, "§4 malicious-by-nature detection",
                       "a decoy was opened: nobody has a legitimate reason to touch it", f)
        for t in by.get(SourceType.ATTACK_MAPPING, []):
            tech = str((t.structured_payload or {}).get("technique") or "").split(".")[0]
            if tech in MALICIOUS_BY_NATURE:
                return out(Disposition.ESCALATE, "§4 malicious-by-nature detection",
                           f"{fp.get('source_tool')} detection mapped to {tech} ({MALICIOUS_BY_NATURE[tech]})", f, t)
    if (_num(ap.get("criticality")) >= 0.8 and _truthy(ap.get("internet_exposed"))
            and _num(fp.get("cvss_score")) >= 7.0):
        return out(Disposition.ESCALATE, "§4 critical exposed asset",
                   "critical, internet-exposed asset with CVSS >= 7.0", f, a)

    # (4) Monitor: §5. Real but not urgent.
    why = []
    lows = [i for i in by.get(SourceType.THREAT_INTEL, []) if "confidence:low" in
            [str(t).lower() for t in (i.structured_payload or {}).get("tags") or []]]
    if lows:
        why.append("the only indicator is low-confidence")
    if not reachable:
        why.append(f"the asset is {ap.get('environment')}")
    return out(Disposition.MONITOR, "§5 real, not urgent",
               "; ".join(why) or "no exploitation or confirmed-malicious signal", f, a, *lows)


def adjudicate(model_disposition: str | None, rules: dict) -> dict:
    """Hybrid verdict: agreement stands; disagreement goes to an analyst with both reasons."""
    agrees = model_disposition == rules["disposition"]
    return {"agrees": agrees, "rules": rules,
            "verdict": model_disposition if agrees else "NEEDS_ANALYST",
            "note": None if agrees else (f"the model says {model_disposition}, the rubric rules say "
                                          f"{rules['disposition']} ({rules['rule']}: {rules['reason']})")}


def stability(evidence: list, rules: dict | None = None) -> dict:
    """Leave-one-out stability psi(I) (Group-29 survey, Eq. 13) of the rules' verdict.

    Each evidence item except the subject finding is removed in turn and the rules re-run.
      psi           share of removals that leave the disposition unchanged (1.0 = no single
                    item matters)
      needed        items whose removal changes the disposition in any way, including to
                    INSUFFICIENT_EVIDENCE (e.g. the asset record: without it exposure is unknown)
      flips         items whose removal changes the DECISION (ESCALATE/MONITOR/DISMISS to another
                    of those): the conclusion itself rests on them
      single_point  exactly one item flips the decision: the verdict rests on a single piece of
                    evidence, which an analyst should check before acting on it
    Deterministic and cheap (one rules pass per item); no model involved.
    """
    rules = rules or decide(evidence)
    base = rules["disposition"]
    decisions = {Disposition.ESCALATE.value, Disposition.MONITOR.value, Disposition.DISMISS.value}
    items = [e for e in evidence if e.source_type != SourceType.FINDING]
    needed, flips = [], []
    for e in items:
        d = decide([x for x in evidence if x is not e])["disposition"]
        if d != base:
            needed.append(e.citation_id)
            if base in decisions and d in decisions:
                flips.append({"citation_id": e.citation_id, "to": d})
    n = len(items)
    return {"psi": round(1 - len(needed) / n, 3) if n else 1.0, "n_items": n,
            "needed": needed, "flips": flips, "single_point": len(flips) == 1}
