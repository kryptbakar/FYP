"""Turn a harness result into SQL that OFFERS its verified rules (innovation D2).

    python3 offer.py --results eval/results/d2-<date> --compiled <compiled.json> \
        [--robustness eval/results/d3var-<date>/report.json] > offer.sql
    docker exec -i vyrex-postgres-1 psql -U soc -d soc_central -q < offer.sql

Only rules in verified.rules are offered (fired on their template's traffic, silent on benign).
An existing row keeps its status and approvals: re-running never re-opens a decision.

Every offered rule carries its FR-DET-03 verdict in its own metadata (`vyrex_robustness robust |
partial | unproven | too_few_variants | untestable`, robustness.py) and in `verification.robustness`.
Unproven and too-few-variants rules are still offered (D-070: offering is not deploying), but the
approver sees the verdict. Without a variants report, or for a sid the report lacks, the rule is
marked `untested`: no rule is offered looking proven when it was never tried.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import robustness  # noqa: E402


def q(text: str) -> str:
    tag = "r"
    while f"${tag}$" in text:
        tag += "r"
    return f"${tag}${text}${tag}$"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=pathlib.Path, required=True)
    ap.add_argument("--compiled", type=pathlib.Path, required=True)
    ap.add_argument("--robustness", type=pathlib.Path, default=None,
                    help="variants.py report.json for these rules (FR-DET-03 verdict per sid)")
    ap.add_argument("--plan-rules", type=pathlib.Path, default=None,
                    help="rules the report's requests were built from, if not these (re-judges each verdict)")
    a = ap.parse_args()
    report = json.loads((a.results / "report.json").read_text())
    rep = json.loads(a.robustness.read_text()) if a.robustness else {}
    rob = robustness.verdicts(rep)
    plan = a.plan_rules or (pathlib.Path(rep["plan_rules"]) if rep.get("plan_rules") else None)
    if rob and plan:
        for sid, how in sorted(robustness.recheck(rob, plan.read_text(),
                                                  (a.results / "verified.rules").read_text()).items()):
            print(f"sid {sid}: {how}", file=sys.stderr)
    verified = {}
    for line in (a.results / "verified.rules").read_text().splitlines():
        m = re.search(r"\bsid:(\d+);", line)
        if m and not line.startswith("#"):
            verified[int(m.group(1))] = line
    meta = {r["sid"]: (c["cve"], c["template"]) for c in json.loads(a.compiled.read_text())
            if c.get("status") == "compiled" for r in c["rules"]}
    print("BEGIN;")
    for sid, rule in sorted(verified.items()):
        cve, tpl = meta[sid]
        # harness.py reports per CVE; renormalize.py (recompiled rules, e.g. d2-20261218) re-ran
        # both tests on the recorded traffic and has no per-CVE block: say so instead of crashing.
        v = report.get("per_cve", {}).get(cve, {})
        fired_by = v.get("fired_by") or ("recorded traffic (renormalize)" if {"now_normalised", "now_tolerant"} & set(report) else None)
        ver = {"fired_by": fired_by, "benign_bytes": report.get("benign_bytes"),
               "benign_pcaps": report.get("benign_pcaps"), "benign_alerts": 0,
               "robustness": rob.get(sid, {"status": robustness.UNTESTED})}
        rule = robustness.annotate(rule, ver["robustness"]["status"])
        print("INSERT INTO generated_rules (sid, cve_id, template, rule, verification, status, offered_by) VALUES "
              f"({sid}, {q(cve)}, {q(tpl)}, {q(rule)}, {q(json.dumps(ver))}::jsonb, 'offered', 'nuclei2suricata-harness') "
              # Re-offering refreshes a rule still awaiting approval (new verdict marker, new
              # verification). Approvals given to a DIFFERENT text are void; an approved,
              # rejected or deployed rule is never touched (review 2026-12-19: DO NOTHING meant
              # 'until re-offered' never happened).
              "ON CONFLICT (sid) DO UPDATE SET rule = EXCLUDED.rule, verification = EXCLUDED.verification, "
              "approvals = CASE WHEN generated_rules.rule IS DISTINCT FROM EXCLUDED.rule "
              "THEN '[]'::jsonb ELSE generated_rules.approvals END "
              "WHERE generated_rules.status = 'offered';")
    print("COMMIT;")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
