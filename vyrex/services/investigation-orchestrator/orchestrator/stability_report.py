"""psi(I) distribution on a frozen corpus (Group-29 survey, Eq. 13); rules only, no model.

  python -m orchestrator.stability_report --evidence-file eval/llm-bench/corpus-67-....json
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone

from .benchmark import load_cases
from .rubric_rules import decide, stability


def report(cases: dict) -> str:
    rows = [(fid, decide(ev), stability(ev)) for fid, ev in sorted(cases.items())]
    n = len(rows)
    L = ["## Leave-one-out stability psi(I) of the rubric rules' verdict", "",
         f"_{n} cases, {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}, orchestrator/stability_report.py._", "",
         "| rule that fired | cases | median psi | rests on a single item | the item |", "|---|---|---|---|---|"]
    for rule in sorted({r["rule"] for _, r, _ in rows}):
        rs = [(r, s) for _, r, s in rows if r["rule"] == rule]
        psis = sorted(s["psi"] for _, s in rs)
        single = [s for _, s in rs if s["single_point"]]
        items = Counter(s["flips"][0]["citation_id"] for s in single)
        L.append(f"| {rule} | {len(rs)} | {psis[len(psis) // 2]:.2f} | {len(single)}/{len(rs)} | "
                 f"{', '.join(f'{k} ×{v}' for k, v in items.items()) or '-'} |")
    single = sum(s["single_point"] for _, _, s in rows)
    L += ["", f"Decisions resting on a single evidence item: **{single}/{n}**. psi distribution: "
          + ", ".join(f"{k:.2f} ×{v}" for k, v in sorted(Counter(s['psi'] for _, _, s in rows).items())) + "."]
    return "\n".join(L) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--evidence-file", required=True)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    md = report(load_cases(0, a.evidence_file))
    print(md)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(md)


if __name__ == "__main__":
    main()
