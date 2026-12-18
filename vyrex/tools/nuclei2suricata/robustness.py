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
                              "families": sorted(r.get("variants") or {})}
    return out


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
    sub.add_parser("stamp-missing", help="stdin rules -> stdout, a rule without a verdict marked untested")
    a = ap.parse_args()
    if a.cmd == "stamp-missing":
        for line in sys.stdin.read().splitlines():
            print(stamp_missing(line))
        return 0
    by_sid = verdicts(json.loads(a.report.read_text()))
    text, got = annotate_file(a.rules.read_text(), by_sid)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "verified.rules").write_text(text)
    (a.out / "summary.md").write_text(summary(got, by_sid, str(a.rules), str(a.report)))
    print(json.dumps({s: sum(v == s for v in got.values()) for s in STATUSES + (UNTESTED,)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
