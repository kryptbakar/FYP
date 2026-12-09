"""The price of the air gap (innovation B2): what does stale intelligence cost?

    python staleness.py --data /data --out /out [--years 2024,2025] [--lags 0,1,7,14,30,60,90]

An air-gapped site knows only what its last update carried in. If that update is L days
old, then on day T the site:
  * ranks CVEs with features as they were on T - L (EPSS, exploits, GitHub PoCs, vendor
    history all frozen there);
  * believes the KEV catalogue of T - L ("known exploited, but not known here" for every CVE
    CISA added in between);
  * cannot see CVEs published after T - L at all.
It is scored on what CISA actually adds in (T, T + 90 days], exactly like model v3. L = 0 is
the ordinary evaluation and must reproduce v3's published numbers (a built-in check).

The model is v3's chosen recipe (ml/models/exploit-model-v3-eval/report.json: the three
selected configurations x 3 seeds), retrained only on monthly snapshots whose labels end
before the test year (the same purged protocol as v3). The production model is not used:
it was trained on data that includes the test years.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import sys
import time
from datetime import date, timedelta

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import exploit_model as E  # noqa: E402
import exploit_model_v3 as V  # noqa: E402
from kev_forecast import recall_at  # noqa: E402

REPORT = pathlib.Path(__file__).resolve().parent / "models" / "exploit-model-v3-eval" / "report.json"
CUTS = {"top_1pct": 0.01, "top_0.1pct": 0.001}


def site_view(S: dict, T: date, lag: int, epss_dir: pathlib.Path):
    """Features and population as an L-day-stale site sees them on day T, plus the truth."""
    s = T - timedelta(days=lag)
    X, _, _, rows = E.snapshot(S, s, epss_dir)
    t, h = E._day(T), E._day(T) + E.HORIZON_DAYS
    truth_pop = (S["pub"] < t) & (S["kev_day"] > t)
    positive = truth_pop & (S["kev_day"] > t) & (S["kev_day"] <= h)
    y_site = positive[rows]
    known_not_here = int(((S["kev_day"] > E._day(s)) & (S["kev_day"] <= t)).sum())
    return X, rows, y_site, int(positive.sum()), known_not_here


def stale_recall(y_site: np.ndarray, scores: np.ndarray, n_pos: int, frac: float) -> float | None:
    """Recall over ALL positives: those the site cannot see (published after its update)
    count as misses. recall_at shares ties proportionally at the cut."""
    if n_pos == 0:
        return None
    visible = int(y_site.sum())
    if visible == 0:
        return 0.0
    return recall_at(y_site.astype(float), scores, frac) * visible / n_pos


def top100(y_site, scores, n_pos):
    return stale_recall(y_site, scores, n_pos, 100 / len(scores)) if len(scores) else None


def chosen_recipe() -> list[dict]:
    rep = json.loads(REPORT.read_text())
    members = rep["selection"]["chosen"]["members"]
    by_id = {t["trial"]: t for t in rep["selection"]["trials"]}
    return [by_id[m]["params"] for m in members]


def train_protocol(S, epss_dir, T0: date, recipes, seeds: int, rng, log):
    Ts = [T for T in V.purged(T0) if V.have(epss_dir, T)]
    parts = [E.snapshot(S, T, epss_dir, rng, V.NEG_RATE) for T in Ts]
    X = np.vstack([p[0] for p in parts]); y = np.concatenate([p[1] for p in parts])
    w = np.concatenate([p[2] for p in parts])
    q = np.concatenate([np.full(len(p[1]), k, np.int32) for k, p in enumerate(parts)])
    del parts
    names = E.feature_names()
    leak = np.array([not (n.startswith("kw_") and n[3:] in E.LEAKY) for n in names])
    models = []
    for j, params in enumerate(recipes):
        p = {k: v for k, v in params.items() if k != "rounds"}
        for sd in range(seeds):
            models.append(V.fit(X, y, w, q, p, params["rounds"], leak, seed=1000 * j + sd))
    V.free_matrices()
    log(f"trained {len(models)} members on {len(y)} rows ({Ts[0]}..{Ts[-1]})")
    return models


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", type=pathlib.Path, required=True)
    ap.add_argument("--out", type=pathlib.Path, required=True)
    ap.add_argument("--years", default="2024,2025")
    ap.add_argument("--lags", default="0,1,7,14,30,60,90")
    ap.add_argument("--seeds", type=int, default=3)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    logf = (args.out / "staleness.log").open("a")

    def log(msg):
        print(msg, flush=True); logf.write(msg + "\n"); logf.flush()
    import psycopg
    dsn = (f"host={os.getenv('POSTGRES_HOST', 'postgres')} dbname={os.getenv('POSTGRES_DB', 'soc_central')} "
           f"user={os.getenv('POSTGRES_USER', 'soc')} password={os.getenv('POSTGRES_PASSWORD', '')}")
    with psycopg.connect(dsn) as conn:
        S = E.load_static(conn, args.data / "exploitdb.csv", args.data / "poc.csv")
    epss_dir = args.data / "epss"
    names = E.feature_names()
    ce, cc = names.index("epss"), names.index("cvss")
    lags = [int(x) for x in args.lags.split(",")]
    recipes = chosen_recipe()
    rng = np.random.default_rng(20261201)
    t0 = time.time()
    results = {}
    for year in (int(y) for y in args.years.split(",")):
        tests = [date(year, m, 1) for m in (1, 4, 7, 10)]
        models = train_protocol(S, epss_dir, tests[0], recipes, args.seeds, rng, log)
        per_lag = {}
        for lag in lags:
            rows_out = []
            for T in tests:
                try:
                    X, rows, y_site, n_pos, known_not_here = site_view(S, T, lag, epss_dir)
                except FileNotFoundError as e:
                    log(f"  skip {T} L={lag}: {e}")
                    continue
                model = V.ens_rank([E.predict(m, X) for m in models])
                epss = np.nan_to_num(X[:, ce], nan=-1.0)
                cvss = np.nan_to_num(X[:, cc], nan=-1.0)
                rec = {"T": str(T), "positives": n_pos, "visible_positives": int(y_site.sum()),
                       "known_exploited_not_known_here": known_not_here, "population": len(rows)}
                for name, sc in (("model", model), ("epss", epss), ("cvss", cvss)):
                    rec[name] = {cut: stale_recall(y_site, sc, n_pos, f) for cut, f in CUTS.items()}
                    rec[name]["top_100"] = top100(y_site, sc, n_pos)
                rows_out.append(rec)
                del X
            agg = {}
            for name in ("model", "epss", "cvss"):
                agg[name] = {cut: float(np.mean([r[name][cut] for r in rows_out if r[name][cut] is not None]))
                             for cut in ("top_1pct", "top_0.1pct", "top_100")} if rows_out else {}
            agg["positives"] = int(sum(r["positives"] for r in rows_out))
            agg["invisible_positives"] = int(sum(r["positives"] - r["visible_positives"] for r in rows_out))
            agg["known_exploited_not_known_here_mean"] = (float(np.mean([r["known_exploited_not_known_here"]
                                                                         for r in rows_out])) if rows_out else None)
            per_lag[lag] = {"aggregate": agg, "snapshots": rows_out}
            m = agg.get("model", {})
            log(f"{year} L={lag:3d}: model r@1% {m.get('top_1pct', float('nan')):.3f} | "
                f"EPSS {agg.get('epss', {}).get('top_1pct', float('nan')):.3f} | "
                f"CVSS {agg.get('cvss', {}).get('top_1pct', float('nan')):.3f} | "
                f"invisible positives {agg['invisible_positives']} | "
                f"known-exploited-not-known-here {agg['known_exploited_not_known_here_mean']} "
                f"[{time.time() - t0:.0f}s]")
        results[year] = per_lag
        del models
    (args.out / "staleness.json").write_text(json.dumps(results, indent=1, default=str))
    log("STALENESS DONE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
