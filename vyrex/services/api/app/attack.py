"""ATT&CK without the internet: the name and tactic of every technique (app/data/attack.json, made
from MITRE's own file by tools/attack/build_table.py), and what this site has for each of them.

Three different things used to be mixed into one number called "coverage":
  watched   a running rule names the technique,
  seen      a detector reported it here,
  possible  a weakness that is open here could be used that way. Nobody has seen it happen.
A package with a hole counted as "technique observed", and 376 running rules counted as nothing.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import db
from .attention import ATTACK_SQL, OPEN_SQL

_T = json.loads((Path(__file__).parent / "data" / "attack.json").read_text(encoding="utf-8"))
VERSION: str = _T["version"]
NOTICE: str = _T["notice"]
TACTICS: list[tuple[str, str]] = [tuple(t) for t in _T["tactics"]]
TECHNIQUES: dict[str, list] = _T["techniques"]
REPLACED: dict[str, str] = _T["replaced"]
PARENTS = sum("." not in t for t in TECHNIQUES)


def current(technique: str | None) -> str | None:
    """The number ATT&CK uses today: rules and old findings keep numbers MITRE has replaced."""
    t = (technique or "").strip().upper()
    if t in TECHNIQUES:
        return t
    if t in REPLACED:
        return REPLACED[t]
    p = t.split(".")[0]
    return p if p in TECHNIQUES else REPLACED.get(p)


def name(technique: str | None) -> str | None:
    t = current(technique)
    return TECHNIQUES[t][0] if t else None


def tactics(technique: str | None) -> list[str]:
    t = current(technique)
    return (TECHNIQUES[t][1] or TECHNIQUES[t.split(".")[0]][1]) if t else []


async def coverage(alive: bool) -> dict:
    """Per technique (sub-techniques under their parent). `alive`: is the detector running now?"""
    rules = await db.fetch("SELECT technique, title, file FROM sensor_rules WHERE running AND technique IS NOT NULL") if alive else []
    found = await db.fetch(f"""SELECT f.attack, COALESCE(f.source_tool, 'agent') AS tool, f.asset_id, {ATTACK_SQL} AS seen,
               count(*) AS n, max(f.risk_score) AS top FROM findings f
         WHERE f.attack IS NOT NULL AND f.rule_id IS DISTINCT FROM 'vyrex.drill'
           AND ({OPEN_SQL} OR ({ATTACK_SQL} AND COALESCE(f.triage_status, '') <> 'false_positive'))
         GROUP BY 1, 2, 3, 4""")
    out: dict[str, dict] = {}

    def cell(technique: str) -> dict | None:
        t = current(technique)
        if not t:
            return None
        p = t.split(".")[0]
        where = tactics(p)
        return out.setdefault(p, {"technique": p, "name": TECHNIQUES[p][0], "tactic": where[0] if where else "other", "tactics": where, "rules": 0,
                                  "rule_names": [], "subs": set(), "seen": 0, "possible": 0, "hosts": set(), "tools": set(), "filed_as": set(), "top_risk": 0.0})
    for r in rules:
        if c := cell(r["technique"]):
            c["rules"] += 1
            c["rule_names"].append(r["title"] or r["file"])
            c["subs"].add(current(r["technique"]))
    for r in found:
        if c := cell(r["attack"]):
            c["seen" if r["seen"] else "possible"] += r["n"]
            c["hosts"].add(r["asset_id"])
            c["tools"].add(r["tool"])
            c["filed_as"].add(r["attack"])       # the number on the finding itself, to search for
            c["top_risk"] = max(c["top_risk"], float(r["top"] or 0))
    order = [t[0] for t in TACTICS]
    techniques = []
    for c in out.values():
        state = "seen" if c["seen"] else "blind" if c["possible"] and not c["rules"] else "possible" if c["possible"] else "watched"
        c |= {"state": state, "findings": c["seen"] + c["possible"], "hosts": len(c["hosts"] - {None}), "tools": sorted(c["tools"]), "tool_count": len(c["tools"]), "filed_as": sorted(c["filed_as"]),
              "subs": sorted(c["subs"] - {c["technique"]}), "rule_names": sorted(set(c["rule_names"]))[:12]}
        techniques.append(c)
    rank = {"seen": 0, "blind": 1, "possible": 2, "watched": 3}
    techniques.sort(key=lambda x: (order.index(x["tactic"]) if x["tactic"] in order else 99, rank[x["state"]], -x["top_risk"], -x["rules"], x["technique"]))
    has = {x["tactic"] for x in techniques}
    count = lambda *s: sum(x["state"] in s for x in techniques)  # noqa: E731
    return {"tactics": [t for t in order if t in has], "tactic_names": dict(TACTICS), "techniques": techniques,
            "watched": sum(x["rules"] > 0 for x in techniques), "rules": len(rules), "seen": count("seen"),
            "possible": sum(x["possible"] > 0 for x in techniques), "blind": count("blind"), "of": PARENTS,
            "detector_running": alive, "attack_version": VERSION, "notice": NOTICE,
            "method": "A rule that names a technique watches for some ways of using it, not for all of them. "
                      "'Possible' comes from open weaknesses: it says how one could be used, not that somebody did."}
