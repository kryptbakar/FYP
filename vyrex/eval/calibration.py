"""Calibration: does a stated probability mean what it says? (Group-29 survey, Eq. 15-16)

A score that ranks well can still be badly calibrated: "confidence 0.9" that is right half the
time misleads an analyst more than no number at all. Three measurements, stdlib only (same
reason as score_labels.py: a few lines of arithmetic do not justify a large dependency in an
air-gapped project), each pinned by hand-computed tests in eval/tests/test_calibration.py:

  ECE     expected calibration error: sum over bins of (n_b/N) * |mean p_b - observed rate_b|
  Brier   mean (p - y)^2, with Murphy's decomposition reliability - resolution + uncertainty
  table   the reliability diagram as rows, and as an SVG (diagonal = perfect calibration)

What it is applied to:
  investigator   report confidence vs "the verdict matched the human label"   (needs labels:
                 score_labels.py prints it the day eval/labels has rows)
  risk score     risk_score/100 vs "the human labelled it ESCALATE"            (needs labels)
  exploit model  ml/kev_forecast.py reports ECE next to Brier (real outcomes: KEV additions)

Until labels exist the CLI demonstrates the measurement on synthetic predictors with a known
answer, so the code that will produce the thesis's calibration numbers has already run:

  python eval/calibration.py --synthetic [--svg out.svg]
  python eval/calibration.py --pairs pairs.csv     # columns p,y (y in {0,1})
"""
from __future__ import annotations

import argparse
import csv
import random
import sys
from typing import Sequence


def _check(p: Sequence[float], y: Sequence[int]) -> None:
    if len(p) != len(y) or not p:
        raise ValueError("need equally many probabilities and outcomes, at least one")
    if any(not 0.0 <= x <= 1.0 for x in p) or any(v not in (0, 1) for v in y):
        raise ValueError("probabilities must lie in [0, 1] and outcomes in {0, 1}")


def brier(p: Sequence[float], y: Sequence[int]) -> float:
    _check(p, y)
    return sum((a - b) ** 2 for a, b in zip(p, y)) / len(p)


def bins_of(p: Sequence[float], n_bins: int = 10, strategy: str = "uniform") -> list[list[int]]:
    """Indices per bin. uniform: equal-width [0,1] bins, 1.0 in the last. quantile: equal
    counts, for scores that crowd near 0 (KEV probabilities) where uniform bins sit empty."""
    idx = list(range(len(p)))
    if strategy == "uniform":
        out = [[] for _ in range(n_bins)]
        for i in idx:
            out[min(int(p[i] * n_bins), n_bins - 1)].append(i)
        return out
    if strategy == "quantile":
        order = sorted(idx, key=lambda i: p[i])
        k = len(order)
        return [order[b * k // n_bins:(b + 1) * k // n_bins] for b in range(n_bins)]
    raise ValueError(f"unknown strategy {strategy}")


def reliability_table(p, y, n_bins: int = 10, strategy: str = "uniform") -> list[dict]:
    _check(p, y)
    rows = []
    for b in bins_of(p, n_bins, strategy):
        if not b:
            continue
        rows.append({"n": len(b), "mean_p": sum(p[i] for i in b) / len(b),
                     "rate": sum(y[i] for i in b) / len(b),
                     "lo": min(p[i] for i in b), "hi": max(p[i] for i in b)})
    return rows


def ece(p, y, n_bins: int = 10, strategy: str = "uniform") -> float:
    n = len(p)
    return sum(r["n"] / n * abs(r["mean_p"] - r["rate"]) for r in reliability_table(p, y, n_bins, strategy))


def murphy(p, y, n_bins: int = 10, strategy: str = "uniform") -> dict:
    """Brier = reliability - resolution + uncertainty (exact when p is constant in each bin;
    otherwise a within-bin term remains, reported so the identity can be checked)."""
    n, base = len(p), sum(y) / len(y)
    rows = reliability_table(p, y, n_bins, strategy)
    rel = sum(r["n"] * (r["mean_p"] - r["rate"]) ** 2 for r in rows) / n
    res = sum(r["n"] * (r["rate"] - base) ** 2 for r in rows) / n
    unc = base * (1 - base)
    b = brier(p, y)
    return {"brier": b, "reliability": rel, "resolution": res, "uncertainty": unc,
            "within_bin": b - (rel - res + unc)}


def report(p, y, name: str, n_bins: int = 10, strategy: str = "uniform") -> str:
    m = murphy(p, y, n_bins, strategy)
    L = [f"### Calibration: {name}", "",
         f"n {len(p)}, base rate {sum(y) / len(y):.3f}, ECE ({strategy}, {n_bins} bins) "
         f"**{ece(p, y, n_bins, strategy):.3f}**, Brier **{m['brier']:.4f}** = reliability "
         f"{m['reliability']:.4f} - resolution {m['resolution']:.4f} + uncertainty {m['uncertainty']:.4f}"
         f" (within-bin {m['within_bin']:+.4f}). A constant guess at the base rate scores Brier "
         f"{m['uncertainty']:.4f}.", "",
         "| bin | n | mean stated p | observed rate | gap |", "|---|---|---|---|---|"]
    for r in reliability_table(p, y, n_bins, strategy):
        L.append(f"| {r['lo']:.2f}-{r['hi']:.2f} | {r['n']} | {r['mean_p']:.3f} | {r['rate']:.3f} | "
                 f"{r['mean_p'] - r['rate']:+.3f} |")
    return "\n".join(L) + "\n"


def svg(rows: list[dict], title: str, size: int = 320) -> str:
    """Reliability diagram: stated p (x) vs observed rate (y), dot area ~ bin count."""
    pad, w = 40, size - 60
    X = lambda v: pad + v * w  # noqa: E731
    Y = lambda v: pad + (1 - v) * w  # noqa: E731
    nmax = max(r["n"] for r in rows)
    dots = "".join(f'<circle cx="{X(r["mean_p"]):.1f}" cy="{Y(r["rate"]):.1f}" r="{3 + 7 * (r["n"] / nmax) ** 0.5:.1f}" '
                   f'fill="#2563eb" fill-opacity="0.7"><title>n={r["n"]} p={r["mean_p"]:.2f} '
                   f'rate={r["rate"]:.2f}</title></circle>' for r in rows)
    line = " ".join(f"{X(r['mean_p']):.1f},{Y(r['rate']):.1f}" for r in rows)
    ticks = "".join(f'<text x="{X(t):.1f}" y="{pad + w + 16}" font-size="10" text-anchor="middle">{t:.1f}</text>'
                    f'<text x="{pad - 6}" y="{Y(t) + 3:.1f}" font-size="10" text-anchor="end">{t:.1f}</text>'
                    for t in (0, 0.5, 1))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" font-family="sans-serif">'
            f'<rect x="{pad}" y="{pad}" width="{w}" height="{w}" fill="none" stroke="#999"/>'
            f'<line x1="{X(0)}" y1="{Y(0)}" x2="{X(1)}" y2="{Y(1)}" stroke="#999" stroke-dasharray="4 3"/>'
            f'<polyline points="{line}" fill="none" stroke="#2563eb"/>{dots}{ticks}'
            f'<text x="{size / 2}" y="20" font-size="12" text-anchor="middle">{title}</text>'
            f'<text x="{size / 2}" y="{size - 4}" font-size="10" text-anchor="middle">stated probability</text>'
            f'<text x="12" y="{size / 2}" font-size="10" text-anchor="middle" '
            f'transform="rotate(-90 12 {size / 2})">observed rate</text></svg>')


def synthetic(n: int = 4000, seed: int = 7) -> dict[str, tuple[list[float], list[int]]]:
    """Predictors with a known answer: the truth is y ~ Bernoulli(q).
    calibrated      states q                         -> ECE near 0
    overconfident   pushes q away from 0.5 (x1.6)    -> stated 0.9 happens ~0.75 of the time
    uninformative   states the base rate for all     -> ECE near 0 but no resolution"""
    rnd = random.Random(seed)
    q = [rnd.random() for _ in range(n)]
    y = [1 if rnd.random() < v else 0 for v in q]
    base = sum(y) / n
    over = [min(1.0, max(0.0, 0.5 + 1.6 * (v - 0.5))) for v in q]
    return {"calibrated": (q, y), "overconfident": (over, y), "uninformative": ([base] * n, y)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--synthetic", action="store_true")
    ap.add_argument("--pairs", help="CSV with columns p,y")
    ap.add_argument("--bins", type=int, default=10)
    ap.add_argument("--strategy", default="uniform", choices=("uniform", "quantile"))
    ap.add_argument("--svg", help="write the reliability diagram (first predictor) here")
    a = ap.parse_args()
    if a.pairs:
        with open(a.pairs, encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        sets = {a.pairs: ([float(r["p"]) for r in rows], [int(r["y"]) for r in rows])}
    elif a.synthetic:
        sets = synthetic()
    else:
        ap.print_help()
        return 2
    for name, (p, y) in sets.items():
        print(report(p, y, name, a.bins, a.strategy))
    if a.svg:
        name, (p, y) = next(iter(sets.items()))
        with open(a.svg, "w", encoding="utf-8") as fh:
            fh.write(svg(reliability_table(p, y, a.bins, a.strategy), f"Reliability: {name}"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
