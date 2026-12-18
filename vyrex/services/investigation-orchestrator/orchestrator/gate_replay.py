"""Re-apply the escalation-sufficiency gate (proofs.gate_escalation) to stored proof-mode runs.

The gate reads only the model's disposition and its surviving claims with their proof status,
both of which benchmark.py stores (`after_proof`, `claims_full`), so replaying it over a stored
run is exact: the model output does not change at temperature 0, only the step after it.

    python -m orchestrator.gate_replay RUN.json [RUN.json ...] --out gate.md
"""
from __future__ import annotations

import argparse
import json

from . import proofs

ESC = "ESCALATE"


def gated(rec: dict) -> dict:
    """The record's report after the gate: {'disposition', 'basis', 'withheld'}."""
    rep = {"recommended_disposition": rec["after_proof"], "proof": {"committed": rec.get("committed")},
           "rationale_claims": rec.get("claims_full") or []}
    out = proofs.gate_escalation(rep)
    p = out["proof"]
    return {"disposition": out["recommended_disposition"], "basis": p.get("escalation_basis"),
            "withheld": bool(p.get("escalation_withheld"))}


def tally(rows: list[dict]) -> dict:
    rows = [r for r in rows if "after_proof" in r]
    esc = [r for r in rows if r["after_proof"] == ESC]
    g = [(r, gated(r)) for r in esc]
    kept = [r for r, x in g if not x["withheld"]]
    held = [r for r, x in g if x["withheld"]]
    bases: dict[str, int] = {}
    for _, x in g:
        if not x["withheld"]:
            bases[x["basis"]] = bases.get(x["basis"], 0) + 1
    return {
        "cases": len(rows),
        "committed": sum(bool(r.get("committed", (r.get("proof") or {}).get("committed"))) for r in rows),
        "rules_esc": sum(r["rules"] == ESC for r in rows),
        "esc_before": len(esc),
        "esc_before_correct": sum(r["rules"] == ESC for r in esc),
        "esc_after": len(kept),
        "esc_after_correct": sum(r["rules"] == ESC for r in kept),
        "withheld": len(held),
        "withheld_rules_esc": sum(r["rules"] == ESC for r in held),
        "bases": bases,
    }


def render(results: dict[str, dict]) -> str:
    out = ["| model | cases | committed | model ESCALATE (rules agree) | after gate (rules agree) "
           "| withheld | of which the rules escalate (floor restores) | escalation basis kept |",
           "|---|---|---|---|---|---|---|---|"]
    for m, t in results.items():
        basis = ", ".join(f"{k} {v}" for k, v in sorted(t["bases"].items())) or "-"
        out.append(f"| {m} | {t['cases']} | {t['committed']} | {t['esc_before']} ({t['esc_before_correct']}) "
                   f"| {t['esc_after']} ({t['esc_after_correct']}) | {t['withheld']} "
                   f"| {t['withheld_rules_esc']} | {basis} |")
    out.append("")
    out.append("Rules escalate " + ", ".join(f"{t['rules_esc']}/{t['cases']} ({m})" for m, t in results.items())
               + ". A withheld ESCALATE the rules also reach is re-raised by the deterministic floor, "
               "so it is published as ESCALATE with the rules' basis instead of the model's.")
    return "\n".join(out) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--out")
    a = ap.parse_args()
    results: dict[str, dict] = {}
    for path in a.runs:
        data = json.load(open(path))
        if "models" in data:  # negative_controls.py output: rules stored apart from model rows
            rules = {(r["finding_id"], r["family"]): r["rules"] for r in data["rules"]}
            for model, rows in data["models"].items():
                rows = [r | {"rules": rules[(r["finding_id"], r["family"])]} for r in rows]
                results[f"{model} (negative controls)"] = tally(rows)
            continue
        for model, rows in data.items():
            if isinstance(rows, list):
                results[model] = tally(rows)
    text = render(results)
    print(text)
    if a.out:
        open(a.out, "w").write(text)
        json.dump(results, open(a.out.rsplit(".", 1)[0] + ".json", "w"), indent=1)


if __name__ == "__main__":
    main()
