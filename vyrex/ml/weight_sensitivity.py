"""How much do the composite's ten hand-chosen weights matter? (plan item C4)

    python weight_sensitivity.py --out reports/weight-sensitivity.json
    (or: docker compose --profile ml run --rm --entrypoint python risk-engine weight_sensitivity.py)

The weights in scoring.WEIGHTS were asserted, not fitted. This re-scores every finding in
the database under changed weights and measures how much the RANKING and the BANDS move:

  one-at-a-time   each weight x0.5 and x1.5 (then renormalised to sum to 1)
  leave-one-out   each factor removed (weight 0, renormalised)
  equal weights   all ten at 0.1
  C2 split        CVSS and EPSS keep their combined weight, split 30:70 in EPSS's favour
                  (the mix chosen on 2023 in docs/RISK-VALIDATION.md)
  Dirichlet       1,000 random weight vectors around today's (concentration 100 and 20)
                  and 1,000 with no prior at all (flat)

Metrics, each against today's scores: Kendall's tau-b of the ranking (ties handled), the
share of the top 10 / top 50 still in the top 10 / top 50, the share of findings whose band
changes, and how many findings are critical or high.

It is read-only: factor values come from the scorer's own code (features.build,
features.applicability, fusion consensus), nothing is written. What it cannot say: whether
the ranking is RIGHT. That needs the human labels (C1); this only says how fragile it is.
"""
from __future__ import annotations

import argparse
import csv
import json
import pathlib
import sys

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import scoring  # noqa: E402

BANDS = ("info", "low", "medium", "high", "critical")


# ------------------------------------------------------------- pure parts ---
def normalise(w: dict[str, float]) -> dict[str, float]:
    s = sum(w.values())
    return {k: v / s for k, v in w.items()} if s > 0 else dict(w)


def scale_one(base: dict[str, float], factor: str, mult: float) -> dict[str, float]:
    w = dict(base)
    w[factor] = w[factor] * mult
    return normalise(w)


def scores_for(weights: dict[str, float], rows: list[tuple[dict, dict]]) -> np.ndarray:
    return np.array([scoring.composite(fd, app, weights)[0] for fd, app in rows], dtype=float)


def top_overlap(a: np.ndarray, b: np.ndarray, k: int) -> float:
    """Share of a's top k that is also in b's top k (ties at the cut broken by index: k is small
    against the population, and the same rule applies to both rankings)."""
    k = min(k, len(a))
    ta = set(np.argsort(-a, kind="mergesort")[:k])
    tb = set(np.argsort(-b, kind="mergesort")[:k])
    return len(ta & tb) / k if k else float("nan")


def compare(base: np.ndarray, other: np.ndarray) -> dict:
    from scipy.stats import kendalltau
    tau = kendalltau(base, other, variant="b").statistic
    bb = np.array([scoring.band(x) for x in base])
    ob = np.array([scoring.band(x) for x in other])
    order = {b: i for i, b in enumerate(BANDS)}
    moves = np.array([order[o] - order[b] for b, o in zip(bb, ob)])
    return {"kendall_tau_b": float(tau), "top10_kept": top_overlap(base, other, 10),
            "top50_kept": top_overlap(base, other, 50), "band_changed": float(np.mean(bb != ob)),
            "band_up": int((moves > 0).sum()), "band_down": int((moves < 0).sum()),
            "critical_high": int(np.isin(ob, ("critical", "high")).sum())}


def dirichlet_runs(base_w: dict[str, float], rows, base_scores, alpha: float | None, n: int, seed: int) -> dict:
    """alpha=None: flat Dirichlet(1,...,1); else Dirichlet(alpha * w0) (mean = today's weights)."""
    rng = np.random.default_rng(seed)
    names = list(base_w)
    conc = np.ones(len(names)) if alpha is None else alpha * np.array([base_w[k] for k in names])
    res = [compare(base_scores, scores_for(dict(zip(names, rng.dirichlet(conc))), rows)) for _ in range(n)]
    out = {}
    for key in ("kendall_tau_b", "top10_kept", "top50_kept", "band_changed", "critical_high"):
        v = np.array([r[key] for r in res], dtype=float)
        out[key] = {"median": float(np.median(v)), "p05": float(np.percentile(v, 5)), "p95": float(np.percentile(v, 95))}
    return out


def scenarios(base_w: dict[str, float]) -> dict[str, dict[str, float]]:
    out = {"equal weights": normalise({k: 1.0 for k in base_w})}
    for f in base_w:
        out[f"{f} x0.5"] = scale_one(base_w, f, 0.5)
        out[f"{f} x1.5"] = scale_one(base_w, f, 1.5)
        out[f"without {f}"] = scale_one(base_w, f, 0.0)
    pair = base_w["cvss"] + base_w["epss"]
    out["C2 split (EPSS 70% of CVSS+EPSS)"] = {**base_w, "cvss": 0.3 * pair, "epss": 0.7 * pair}
    return out


def optional_scenarios(rows, base_w, base) -> dict:
    """FR-RSK-05: the optional exploitation factor halved, x1.5 and removed. It is not part of
    the ten core weights (findings without it must not be charged for it), so the scenario
    changes scoring.OPTIONAL_WEIGHTS for the duration of the call."""
    out = {}
    w0 = scoring.OPTIONAL_WEIGHTS.get("exploit")
    if w0 is None:
        return out
    try:
        for name, mult in (("exploit factor x0.5", 0.5), ("exploit factor x1.5", 1.5),
                           ("without the exploit factor (before FR-RSK-05)", 0.0)):
            scoring.OPTIONAL_WEIGHTS["exploit"] = w0 * mult
            out[name] = compare(base, scores_for(base_w, rows))
    finally:
        scoring.OPTIONAL_WEIGHTS["exploit"] = w0
    return out


# --------------------------------------------------------------- loading ---
def load_rows(pg) -> tuple[list[tuple[dict, dict]], list[dict]]:
    import db
    import features
    import fusion
    findings = db.load_findings(pg)
    ctx = db.load_context(pg)
    clusters = fusion.build_clusters(findings)
    rows = []
    for fr in findings:
        con = clusters.get(fr["id"])
        if con:
            fr["_consensus"] = con["weight"]           # in memory only: nothing is written
        rows.append((features.build(fr, ctx), features.applicability(fr)))
    return rows, findings


def corpus_ids(pg, corpus: pathlib.Path) -> set[int]:
    keys = {r["case_key"] for r in csv.DictReader(corpus.open(encoding="utf-8")) if r.get("case_key")}
    with pg.cursor() as cur:
        cur.execute("SELECT id, fingerprint FROM findings")
        return {r["id"] for r in cur.fetchall() if r["fingerprint"] in keys}


def analyse(rows, base_w, seed: int, n_dirichlet: int) -> dict:
    base = scores_for(base_w, rows)
    bands = [scoring.band(x) for x in base]
    out = {"n": len(rows), "baseline": {"critical_high": int(sum(b in ("critical", "high") for b in bands)),
                                        "bands": {b: bands.count(b) for b in BANDS}},
           "scenarios": {**{name: compare(base, scores_for(w, rows)) for name, w in scenarios(base_w).items()},
                         **optional_scenarios(rows, base_w, base)}}
    if n_dirichlet:
        out["dirichlet"] = {
            "around today's weights (concentration 100)": dirichlet_runs(base_w, rows, base, 100.0, n_dirichlet, seed),
            "around today's weights (concentration 20)": dirichlet_runs(base_w, rows, base, 20.0, n_dirichlet, seed + 1),
            "no prior (flat)": dirichlet_runs(base_w, rows, base, None, n_dirichlet, seed + 2)}
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", type=pathlib.Path, default=None, help="frozen case file: also analyse that subset")
    ap.add_argument("--dirichlet", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=20261201)
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path("reports/weight-sensitivity.json"))
    args = ap.parse_args()
    import db
    from run import dsn
    pg = db.connect(dsn())
    rows, findings = load_rows(pg)
    result = {"weights": scoring.WEIGHTS, "optional_weights": dict(scoring.OPTIONAL_WEIGHTS), "all findings": analyse(rows, scoring.WEIGHTS, args.seed, args.dirichlet)}
    if args.corpus:
        ids = corpus_ids(pg, args.corpus)
        sub = [r for r, f in zip(rows, findings) if f["id"] in ids]
        result["frozen corpus"] = {"file": args.corpus.name, **analyse(sub, scoring.WEIGHTS, args.seed, args.dirichlet)}
    pg.close()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=1))
    for pop in [k for k in result if k not in ("weights", "optional_weights")]:
        r = result[pop]
        print(f"\n== {pop} (n={r['n']}; baseline critical+high {r['baseline']['critical_high']}, bands {r['baseline']['bands']})")
        print(f"  {'scenario':40s} {'tau-b':>6s} {'top10':>6s} {'top50':>6s} {'band chg':>8s} {'crit+high':>9s}")
        for name, m in r["scenarios"].items():
            print(f"  {name:40s} {m['kendall_tau_b']:6.3f} {m['top10_kept']:6.2f} {m['top50_kept']:6.2f} "
                  f"{m['band_changed']:8.1%} {m['critical_high']:9d}")
        for name, d in r.get("dirichlet", {}).items():
            print(f"  Dirichlet {name}: tau-b median {d['kendall_tau_b']['median']:.3f} "
                  f"[5-95%: {d['kendall_tau_b']['p05']:.3f}..{d['kendall_tau_b']['p95']:.3f}], "
                  f"top10 kept {d['top10_kept']['median']:.2f}, band changed {d['band_changed']['median']:.1%} "
                  f"[{d['band_changed']['p05']:.1%}..{d['band_changed']['p95']:.1%}]")
    print(f"\nwritten {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
