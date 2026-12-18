"""FR-DET-03 verdict per generated rule, and the marker that carries it inside the rule itself.

    python3 -I robustness.py annotate --rules <verified.rules> --report <d3var report.json> --out <dir>
    python3 -I robustness.py stamp-missing < rules > rules        (deploy: no verdict -> untested)

`variants.py` replays equivalent rewrites of each verified rule's attack. Its verdict for a rule:

  untestable        the baseline request rebuilt from the rule's literals did not fire (no control)
  too-few-variants  fewer than MIN_VARIANTS rewrites apply to the rule's literals: not enough to judge
  unproven          >= MIN_VARIANTS rewrites tried and the rule fired on NONE of them
  partial           fired on some of them
  robust            fired on all of them
  untested          (marker only) the rule was never run through variants.py

Rules stay OFFERED whatever the verdict (D-070: a rule is offered because it fired on its own
template's traffic and stayed silent on benign captures; deployment is a two-analyst decision).
The verdict travels with the rule as Suricata metadata, `metadata: ... vyrex_robustness unproven;`,
so an approver, the API's rules file and the sensor's own alerts all see it. A rule with no
verdict is stamped `untested`, never left bare: a bare rule would look as good as a robust one.

Standard library only.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

MIN_VARIANTS = 3
STATUSES = ("robust", "partial", "unproven", "too-few-variants", "untestable")
UNTESTED = "untested"
# Verdicts under which a rule's robustness is NOT shown: an approver must see them flagged.
WEAK = ("unproven", "too-few-variants", "untestable", UNTESTED)
KEY = "vyrex_robustness"

_SID = re.compile(r"\bsid:\s*(\d+)\s*;")
_META = re.compile(r"\bmetadata:\s*((?:[^;\\]|\\.)*);")
_OURS = re.compile(r",?\s*" + KEY + r"\s+[\w-]+")


def status(baseline: bool | None, fired: dict[str, bool]) -> str:
    """The verdict from the baseline control and {family: fired} of the rewrites that applied."""
    if not baseline:
        return "untestable"
    if len(fired) < MIN_VARIANTS:
        return "too-few-variants"
    caught = sum(bool(v) for v in fired.values())
    return "unproven" if caught == 0 else "robust" if caught == len(fired) else "partial"


def marker_value(verdict: str) -> str:
    """Suricata metadata values are safest as one word of [A-Za-z0-9_]."""
    if verdict not in STATUSES and verdict != UNTESTED:
        raise ValueError(f"unknown robustness verdict {verdict!r}")
    return verdict.replace("-", "_")


def annotate(rule: str, verdict: str) -> str:
    """The rule with `vyrex_robustness <verdict>` in its metadata (an existing one is replaced)."""
    if not rule.lstrip().startswith("alert"):
        return rule
    pair = f"{KEY} {marker_value(verdict)}"
    m = _META.search(rule)
    if m:
        kept = _OURS.sub("", m.group(1)).strip().strip(",").strip()
        new = f"metadata:{kept}, {pair};" if kept else f"metadata:{pair};"
        return rule[:m.start()] + new + rule[m.end():]
    s = _SID.search(rule)
    if not s:
        raise ValueError("rule has no sid")
    return rule[:s.start()] + f"metadata:{pair}; " + rule[s.start():]


def verdict_of(rule: str) -> str | None:
    m = _META.search(rule)
    v = re.search(KEY + r"\s+([\w-]+)", m.group(1)) if m else None
    return v.group(1).replace("_", "-") if v else None


def stamp_missing(rule: str) -> str:
    """Deploy-time guard: a rule that carries no verdict is marked untested, not left bare."""
    return rule if verdict_of(rule) or not rule.lstrip().startswith("alert") else annotate(rule, UNTESTED)


def sid_of(rule: str) -> int | None:
    m = _SID.search(rule)
    return int(m.group(1)) if m else None


def verdicts(report: dict) -> dict[int, dict]:
    """sid -> {status, caught, tried, families} from a variants.py report.json."""
    out = {}
    for r in report.get("per_rule", []):
        st = r.get("status") or status(r.get("baseline"), r.get("variants") or {})
        out[int(r["sid"])] = {"status": st, "caught": r.get("caught"), "tried": r.get("tried"),
                              "families": sorted(r.get("variants") or {}),
                              "baseline": r.get("baseline"), "fired": dict(r.get("variants") or {})}
    return out


def recheck(by_sid: dict[int, dict], plan_rules: str, stamped_rules: str) -> dict[int, str]:
    """Re-judge each verdict against the rule it will be STAMPED on.

    A report made with --plan-rules replayed requests built from OTHER rules (same sids). Its
    'every literal intact -> drop' guard ran against those plan rules, so a rewrite could leave
    the stamped rule's own literals untouched and count as a pass (review finding 2026-12-19:
    5 of the 186 rules of d2-20261218). Rebuild each rule's rewrites from the plan rules, drop
    the families that leave the stamped rule's literals intact, and recompute the status from
    the stored outcomes. Updates by_sid in place; returns {sid: old -> new} for those that change.
    """
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))  # also under python -I
    import variants as V  # noqa: E402  (lazy: variants imports this module)

    def parsed(text):
        return {p["sid"]: p for p in map(V.parse_rule, (l for l in text.splitlines() if l.startswith("alert "))) if p}

    stamped, changed = parsed(stamped_rules), {}
    for sid, p in parsed(plan_rules).items():
        v = by_sid.get(sid)
        if v is None or sid not in stamped:
            continue
        moot = {f for f, var in V.variants(V.base_request(p), p["parts"]).items()
                if V.leaves_literals_intact(var, stamped[sid]["parts"])}
        fired = {f: ok for f, ok in v["fired"].items() if f not in moot}
        new = status(v["baseline"], fired)
        if new != v["status"]:
            changed[sid] = f"{v['status']} -> {new}"
        v.update(status=new, fired=fired, families=sorted(fired),
                 caught=sum(bool(x) for x in fired.values()), tried=len(fired))
    return changed


def annotate_file(rules_text: str, by_sid: dict[int, dict]) -> tuple[str, dict[int, str]]:
    """Every alert line gets its verdict; a sid missing from the report gets `untested`."""
    lines, got = [], {}
    for line in rules_text.splitlines():
        sid = sid_of(line) if line.startswith("alert") else None
        if sid is not None:
            got[sid] = by_sid.get(sid, {}).get("status", UNTESTED)
            line = annotate(line, got[sid])
        lines.append(line)
    return "\n".join(lines) + "\n", got


def summary(got: dict[int, str], by_sid: dict[int, dict], rules: str, report: str) -> str:
    counts = {s: sum(v == s for v in got.values()) for s in STATUSES + (UNTESTED,)}
    md = ["# FR-DET-03: robustness verdict per offered rule", "",
          f"Rules: `{rules}`. Verdicts: `{report}`. Each rule below carries "
          f"`metadata: {KEY} <verdict>` in `verified.rules` here.", "",
          f"A rule needs >= {MIN_VARIANTS} applicable rewrites to be judged; one that fires on none of "
          "them is `unproven`. Rules stay offered (D-070); the marker tells the approver.", "",
          "| verdict | rules |", "|---|---|"] + [f"| {k} | {v} |" for k, v in counts.items() if v or k in WEAK]
    for st, title in (("unproven", "Unproven: fired on none of its rewrites"),
                      ("too-few-variants", f"Too few variants: fewer than {MIN_VARIANTS} rewrites apply"),
                      ("untestable", "Untestable: the rebuilt baseline did not fire"),
                      (UNTESTED, "Untested: not in the variants report")):
        rows = [s for s, v in sorted(got.items()) if v == st]
        if rows:
            md += ["", f"## {title}", ""]
            for s in rows:
                v = by_sid.get(s, {})
                fams = ", ".join(v.get("families") or []) or "none"
                md.append(f"- sid {s}: {v.get('caught', 0) or 0}/{v.get('tried', 0) or 0} fired ({fams})"
                          if st != UNTESTED else f"- sid {s}")
    return "\n".join(md) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    an = sub.add_parser("annotate", help="write verified.rules with each rule's verdict marker")
    an.add_argument("--rules", type=pathlib.Path, required=True)
    an.add_argument("--report", type=pathlib.Path, required=True)
    an.add_argument("--out", type=pathlib.Path, required=True)
    an.add_argument("--plan-rules", type=pathlib.Path, default=None,
                    help="the rules the report's requests were BUILT from (variants.py --plan-rules): "
                         "re-judge each verdict against the stamped rule's own literals")
    sub.add_parser("stamp-missing", help="stdin rules -> stdout, a rule without a verdict marked untested")
    a = ap.parse_args()
    if a.cmd == "stamp-missing":
        for line in sys.stdin.read().splitlines():
            print(stamp_missing(line))
        return 0
    rep = json.loads(a.report.read_text())
    by_sid = verdicts(rep)
    plan = a.plan_rules or (pathlib.Path(rep["plan_rules"]) if rep.get("plan_rules") else None)
    changed = recheck(by_sid, plan.read_text(), a.rules.read_text()) if plan else {}
    for sid, how in sorted(changed.items()):
        print(f"sid {sid}: {how} (rewrites that leave this rule's literals intact dropped)", file=sys.stderr)
    text, got = annotate_file(a.rules.read_text(), by_sid)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "verified.rules").write_text(text)
    md = summary(got, by_sid, str(a.rules), str(a.report))
    if plan:
        md += (f"\n## Re-judged against these rules' own literals\n\nThe report's requests were built from "
               f"`{plan}`. Rewrites that leave the stamped rule's literals intact were dropped; "
               f"{len(changed)} verdict(s) changed:\n\n"
               + "".join(f"- sid {sid}: {how}\n" for sid, how in sorted(changed.items())))
    (a.out / "summary.md").write_text(md)
    print(json.dumps({s: sum(v == s for v in got.values()) for s in STATUSES + (UNTESTED,)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
