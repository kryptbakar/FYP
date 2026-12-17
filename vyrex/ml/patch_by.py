"""FR-RSK-04 (b): a patch-by date for every CVE finding, from time-to-exploitation curves.

    python ml/patch_by.py --epss-dir D --exploitdb F --poc F --out reports/patch-by \
        [--model-out ml/models/patch-by]

The exploitation model v3 (exploit_model_v3.py) answers ONE question: how does this CVE rank
for "added to CISA KEV within 90 days". A remediation deadline needs more: HOW SOON is
exploitation likely. This module fits one calibrated classifier per horizon h in
{7, 30, 90, 180} days, all on the same point-in-time features (exploit_model.snapshot, so
training and serving share the feature code), and reads the four outputs as a cumulative
curve P(exploited within h days), made monotone in h.

The patch-by rule (`tier`): the earliest horizon whose probability reaches the tolerance
tau (default 0.10, "accept at most a 1-in-10 chance of being exploited before the deadline");
a CVE that never reaches tau gets the routine 180-day cycle. CVEs already in KEV are not
predicted: they are due now, or by CISA's own due date when one is set.

Honest evaluation (temporal, purged):
  * fold A: train on monthly snapshots 2021-07..2022 whose h-day labels end by 2023-01-01,
    calibrate (Platt on the log-odds) on 2023 snapshots whose labels end by 2024-01-01,
    test on every month of 2024;
  * fold B: the same one year later (train ..2023, calibrate 2024, test 2025);
  * production: train on everything whose labels have ended, calibrate on the latest 12
    months whose labels have ended.
Calibration on the held-out year is reported per horizon three ways: ECE over ten
equal-width bins (the usual definition; small by construction when events are rare), ECE
over twenty equal-count bins, and ECE among the CVEs the rule would actually move (p >= 0.01).
The FR fit criterion is <= 0.05 for each horizon and year. The deadline itself is judged
against the outcome: of the CVEs that WERE exploited within 180 days, how many had a
deadline on or before the day they were exploited, and at what workload, compared with
the common CVSS-severity SLA (critical 7 / high 30 / medium 90 / low 180 days).

Known leakage is inherited from exploit_model.py and stated there (today's NVD vectors,
descriptions; the leaky description keywords are excluded here too).
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import time
from datetime import date, timedelta

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import exploit_model as E  # noqa: E402
from kev_forecast import _logit, _platt, average_precision, ece, reliability  # noqa: E402

HORIZONS = (7, 30, 90, 180)
TAU = 0.10                 # only for the fixed-tolerance comparison; serving uses BUDGET thresholds
BUDGET = (0.005, 0.02, 0.10)   # share of open CVEs due within 7 / 30 / 90 days (rest: 180-d cycle)
MONTHS = [date(y, m, 1) for y in range(2021, 2027) for m in range(1, 13)]
FIRST_T = date(2021, 7, 1)
NEG_RATE = 0.05
PARAMS = {"objective": "binary:logistic", "max_depth": 4, "eta": 0.05, "min_child_weight": 20,
          "subsample": 0.8, "colsample_bytree": 0.6, "lambda": 5.0, "tree_method": "hist",
          "nthread": 4, "seed": 7}
ROUNDS = 300
MONO = {"epss", "epss_pct", "n_exploits", "has_msf", "vendor_kev", "product_kev", "n_poc", "epss_max3"}
MODEL_DIR = pathlib.Path(__file__).resolve().parent / "models" / "patch-by"


# ------------------------------------------------------------ pure parts ---
def monotone(P: np.ndarray) -> np.ndarray:
    """Rows = CVEs, columns = horizons in increasing order: a cumulative probability cannot
    fall as the window grows (separately fitted models can disagree slightly)."""
    return np.maximum.accumulate(np.clip(np.asarray(P, dtype=float), 0.0, 1.0), axis=1)


def tier(P: np.ndarray, tau: float = TAU, horizons=HORIZONS) -> np.ndarray:
    """Days until the patch-by date: the first horizon whose P reaches tau (a number, or one
    threshold per horizon), else the last."""
    P = np.atleast_2d(P)
    hit = P >= tau
    first = np.where(hit.any(axis=1), hit.argmax(axis=1), len(horizons) - 1)
    return np.asarray(horizons)[first]


def budget_thresholds(P: np.ndarray, shares) -> np.ndarray:
    """Per-horizon thresholds tau_h such that, applying `tier`, the cumulative share of CVEs due
    within each of the first horizons equals `shares` (the last horizon is the routine cycle:
    tau = inf). Fitted on a calibration year and applied unchanged to a later one, so the patch
    WORKLOAD is fixed in advance and only the allocation is the model's."""
    P = np.atleast_2d(np.asarray(P, float))
    n = len(P)
    assigned = np.zeros(n, bool)
    taus = []
    for j, share in enumerate(shares):
        need = int(round(share * n)) - int(assigned.sum())
        cand = P[~assigned, j]
        if need <= 0 or not len(cand):
            taus.append(np.inf)
            continue
        tau = float(np.partition(cand, len(cand) - min(need, len(cand)))[len(cand) - min(need, len(cand))])
        taus.append(tau)
        assigned |= P[:, j] >= tau
    return np.array(taus + [np.inf] * (P.shape[1] - len(taus)))


def cvss_sla(cvss: np.ndarray) -> np.ndarray:
    """The common severity SLA the deadline is compared with."""
    c = np.nan_to_num(np.asarray(cvss, dtype=float), nan=0.0)
    return np.select([c >= 9.0, c >= 7.0, c >= 4.0], [7, 30, 90], default=180)


def ece_quantile(y: np.ndarray, p: np.ndarray, bins: int = 20) -> float:
    """ECE over equal-count bins (does not hide everything in the first bin when p is small)."""
    y, p = np.asarray(y, float), np.asarray(p, float)
    if not len(p):
        return float("nan")
    order = np.argsort(p, kind="mergesort")
    err = 0.0
    for chunk in np.array_split(order, bins):
        if len(chunk):
            err += len(chunk) * abs(p[chunk].mean() - y[chunk].mean())
    return float(err / len(p))


def ece_stratum(y: np.ndarray, p: np.ndarray, lo: float = 0.01, bins: int = 10) -> tuple[float, int]:
    """ECE among the CVEs the rule acts on (p >= lo): (value, how many)."""
    m = np.asarray(p) >= lo
    if m.sum() == 0:
        return float("nan"), 0
    return ece_quantile(np.asarray(y)[m], np.asarray(p)[m], bins=min(bins, int(m.sum()))), int(m.sum())


def deadline_outcome(days_to_kev: np.ndarray, deadline: np.ndarray, horizon: int = 180) -> dict:
    """days_to_kev: days from the snapshot to the KEV listing (inf if not listed).
    In time = the deadline is on or before the listing day."""
    d = np.asarray(days_to_kev, float)
    dl = np.asarray(deadline, float)
    pos = d <= horizon
    n = len(d)
    out = {"exploited": int(pos.sum()),
           "in_time": int((pos & (dl <= d)).sum()),
           "workload": {str(h): int((dl == h).sum()) for h in HORIZONS},
           "workload_share_le30": float(((dl <= 30).sum()) / n) if n else 0.0}
    out["in_time_rate"] = out["in_time"] / out["exploited"] if out["exploited"] else None
    return out


def patch_by(as_of: date, P: np.ndarray, known_exploited: bool = False, kev_due: date | None = None,
             previous: date | None = None, tau: float = TAU) -> tuple[date, str, int]:
    """-> (date, basis, days). Sticky: a re-score never pushes an existing deadline later."""
    if known_exploited:
        # already exploited: due within the shortest horizon, or by CISA's due date if that is
        # sooner; a due date already past stays in the past (overdue), it is not reset
        cap = as_of + timedelta(days=HORIZONS[0])
        d, basis = (min(kev_due, cap) if kev_due else as_of), "known_exploited"
        days = (d - as_of).days
    else:
        days = int(tier(monotone(np.atleast_2d(P)), tau)[0])
        d, basis = as_of + timedelta(days=days), "model"
    if previous is not None and previous < d:
        return previous, basis, (previous - as_of).days
    return d, basis, days


# ---------------------------------------------------------------- model ---
def feature_mask(names: list[str]) -> np.ndarray:
    return np.array([not (n.startswith("kw_") and n[3:] in E.LEAKY) for n in names])


def fit(X, y, w, names, mask):
    import xgboost as xgb
    fn = [n for n, k in zip(names, mask) if k]
    p = dict(PARAMS, monotone_constraints="(" + ",".join("1" if f in MONO else "0" for f in fn) + ")")
    return xgb.train(p, xgb.DMatrix(X[:, mask], label=y, weight=w, feature_names=fn), num_boost_round=ROUNDS)


def margin(booster, X, names, mask):
    import xgboost as xgb
    fn = [n for n, k in zip(names, mask) if k]
    return booster.predict(xgb.DMatrix(X[:, mask], feature_names=fn), output_margin=True)


def calibrated(z: np.ndarray, ab: tuple[float, float]) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-(ab[0] * z + ab[1])))


def label(S: dict, rows: np.ndarray, T: date, h: int) -> np.ndarray:
    t = E._day(T)
    k = S["kev_day"][rows]
    return ((k > t) & (k <= t + h)).astype(np.float32)


def days_to_kev(S: dict, rows: np.ndarray, T: date) -> np.ndarray:
    k = S["kev_day"][rows].astype(float)
    return np.where(k < np.iinfo(np.int32).max, k - E._day(T), np.inf)


def load_model(model_dir: pathlib.Path = MODEL_DIR):
    """-> function(X full feature matrix) -> monotone P (n x 4), and the meta; None if absent."""
    meta_p = model_dir / "meta.json"
    if not meta_p.exists():
        return None, None
    import xgboost as xgb
    meta = json.loads(meta_p.read_text())
    names = E.feature_names()
    parts = []
    for h in HORIZONS:
        m = meta["horizons"][str(h)]
        b = xgb.Booster(); b.load_model(str(model_dir / m["file"]))
        fn = list(b.feature_names)
        parts.append((b, [names.index(f) for f in fn], fn, tuple(m["platt"])))

    def fn_(X):
        cols = []
        for b, idx, fn, ab in parts:
            z = b.predict(xgb.DMatrix(X[:, idx], feature_names=fn), output_margin=True)
            cols.append(calibrated(z, ab))
        return monotone(np.column_stack(cols))
    return fn_, meta


# ------------------------------------------------------------ data cache ---
class _Rows:
    def __init__(self, rows):
        self.rows = rows

    def fetchall(self):
        return self.rows


class CachedConn:
    """Stands in for the psycopg connection in exploit_model.load_static, answering its two
    mirror queries from a local cache, so the multi-hour experiment does not hold a 400k-row
    join open against the shared database (on an 8 GB laptop that query crashed Postgres)."""
    def __init__(self, cves, kev):
        self.cves, self.kev = cves, kev

    def execute(self, sql, *a):
        if "FROM nvd_cve" in sql:
            return _Rows(self.cves)
        if "FROM kev" in sql:
            return _Rows(self.kev)
        raise KeyError("query not cached (pass --exploitdb and --poc files): " + sql[:60])

    def rollback(self):
        pass


def fetch_static(conn, cache: pathlib.Path) -> CachedConn:
    """Stream the two tables with server-side cursors (no join, no GROUP BY on the server),
    aggregate here exactly as load_static's SQL does, and keep a local pickle."""
    import pickle
    if cache.exists():
        return pickle.loads(cache.read_bytes())
    aff: dict[str, list] = {}
    with conn.cursor(name="pb_aff") as cur:
        cur.itersize = 20000
        cur.execute("SELECT cve_id, lower(vendor), lower(product) FROM nvd_affected")
        for cve, v, pr in cur:
            a = aff.get(cve)
            if a is None:
                aff[cve] = [v, pr, 1]
            else:
                a[0] = v if a[0] is None or (v is not None and v < a[0]) else a[0]
                a[1] = pr if a[1] is None or (pr is not None and pr < a[1]) else a[1]
                a[2] += 1
    cves = []
    with conn.cursor(name="pb_cve") as cur:
        cur.itersize = 20000
        cur.execute("SELECT cve_id, published, cvss_score, cvss_vector, cwe, description FROM nvd_cve "
                    "WHERE published IS NOT NULL")
        for r in cur:
            a = aff.get(r[0], (None, None, None))
            cves.append((*r, a[0], a[1], a[2]))
    kev = conn.execute("SELECT cve_id, date_added FROM kev").fetchall()
    conn.commit()
    cc = CachedConn(cves, kev)
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_bytes(pickle.dumps(cc))
    return cc


# ----------------------------------------------------------------- main ---
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--epss-dir", type=pathlib.Path, required=True)
    ap.add_argument("--exploitdb", type=pathlib.Path, required=True)
    ap.add_argument("--poc", type=pathlib.Path, required=True)
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path("reports/patch-by"))
    ap.add_argument("--model-out", type=pathlib.Path, default=None)
    ap.add_argument("--tau", type=float, default=TAU)
    ap.add_argument("--catalogue-date", type=date.fromisoformat, default=None,
                    help="last day the KEV mirror is complete (default: newest date_added)")
    ap.add_argument("--folds", default="A,B")
    ap.add_argument("--cache", type=pathlib.Path, default=None, help="local pickle of the mirror tables")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    import psycopg
    dsn = (f"host={os.getenv('POSTGRES_HOST', 'postgres')} dbname={os.getenv('POSTGRES_DB', 'soc_central')} "
           f"user={os.getenv('POSTGRES_USER', 'soc')} password={os.getenv('POSTGRES_PASSWORD', '')}")
    cache = args.cache or (args.out / "mirror-cache.pkl")
    if cache.exists():
        cc = fetch_static(None, cache)
    else:
        with psycopg.connect(dsn) as conn:
            cc = fetch_static(conn, cache)
    S = E.load_static(cc, args.exploitdb, args.poc)
    cat = args.catalogue_date or max(d for _, d in cc.kev if d)
    names = E.feature_names()
    mask = feature_mask(names)
    rng = np.random.default_rng(20261218)
    t0 = time.time()

    def say(*a):
        print(f"[{time.time() - t0:6.0f}s]", *a, flush=True)

    def have(T):
        return all((args.epss_dir / f"epss_scores-{d.isoformat()}.csv.gz").exists()
                   for d in (T, T - timedelta(days=30)))

    def months(lo, hi, h):
        """Snapshots in [lo, hi) whose h-day label windows have ended by hi (purged) and by the catalogue."""
        return [T for T in MONTHS if lo <= T < hi and T + timedelta(days=h) <= min(hi, cat) and have(T)]

    def train_h(Ts, h):
        Xs, ys, ws = [], [], []
        for T in Ts:
            X, _, _, rows = E.snapshot(S, T, args.epss_dir)
            # subsample negatives on THIS horizon's label (every positive kept, negatives
            # weighted back up), so the weighted sample is unbiased for each h
            y = label(S, rows, T, h)
            keep = (y == 1) | (rng.random(len(y)) < NEG_RATE)
            w = np.where(y == 1, 1.0, 1.0 / NEG_RATE).astype(np.float32)
            Xs.append(X[keep]); ys.append(y[keep]); ws.append(w[keep])
        return fit(np.vstack(Xs), np.concatenate(ys), np.concatenate(ws), names, mask)

    def scored(booster, Ts, h):
        """Full population (no subsampling) of each snapshot -> (margins, labels, days-to-kev, cvss)."""
        out = []
        for T in Ts:
            X, _, _, rows = E.snapshot(S, T, args.epss_dir)
            out.append((margin(booster, X, names, mask), label(S, rows, T, h), days_to_kev(S, rows, T),
                        X[:, names.index("cvss")], T, X[:, names.index("epss")]))
        return out

    def curve(models, Ts):
        """All four calibrated curves on the same snapshots -> (P, cvss, epss)."""
        Ps, cvs, eps = [], [], []
        for T in Ts:
            X, _, _, rows = E.snapshot(S, T, args.epss_dir)
            Ps.append(monotone(np.column_stack([calibrated(margin(b, X, names, mask), ab)
                                                for b, ab in (models[h] for h in HORIZONS)])))
            cvs.append(X[:, names.index("cvss")]); eps.append(X[:, names.index("epss")])
        return np.vstack(Ps), np.concatenate(cvs), np.concatenate(eps)

    report = {"tau": args.tau, "horizons": list(HORIZONS), "catalogue_date": str(cat), "folds": {}}
    folds = {"A": (date(2023, 1, 1), date(2024, 1, 1), date(2025, 1, 1)),
             "B": (date(2024, 1, 1), date(2025, 1, 1), date(2026, 1, 1))}
    for name in [f for f in args.folds.split(",") if f in folds]:
        c0, t0_, t1 = folds[name]
        fold = {"calibrate": f"{c0.year}", "test": f"{t0_.year}", "horizons": {}}
        models, test_P, test_meta, cal_T = {}, [], None, None
        for h in HORIZONS:
            tr = months(FIRST_T, c0, h)
            ca = months(c0, t0_, h)
            te = [T for T in MONTHS if t0_ <= T < t1 and T + timedelta(days=h) <= cat and have(T)]
            say(f"fold {name} h={h}: train {len(tr)} snapshots, calibrate {len(ca)}, test {len(te)}")
            b = train_h(tr, h)
            cal = scored(b, ca, h)
            ab = _platt(np.concatenate([c[0] for c in cal]), np.concatenate([c[1] for c in cal]))
            del cal
            models[h] = (b, ab)
            cal_T = ca                                     # ends as the 180-d list: every horizon's labels ended
            tst = scored(b, te, h)
            z = np.concatenate([c[0] for c in tst]); y = np.concatenate([c[1] for c in tst])
            p = calibrated(z, ab)
            es, ns = ece_stratum(y, p)
            fold["horizons"][str(h)] = {
                "snapshots": {"train": len(tr), "calibrate": len(ca), "test": len(te)},
                "n": int(len(y)), "positives": int(y.sum()), "base_rate": float(y.mean()),
                "platt": [round(ab[0], 5), round(ab[1], 5)],
                "ece_10": ece(y, p), "ece_q20": ece_quantile(y, p), "ece_p_ge_0.01": es, "n_p_ge_0.01": ns,
                "brier": float(np.mean((p - y) ** 2)), "brier_constant": float(y.mean() * (1 - y.mean())),
                "pr_auc": average_precision(y, p), "mean_p": float(p.mean()),
                "reliability": reliability(y, p, 10)}
            say(f"  ECE {fold['horizons'][str(h)]['ece_10']:.5f} / q20 {fold['horizons'][str(h)]['ece_q20']:.5f}"
                f" / p>=.01 {es:.4f} (n={ns}); positives {int(y.sum())}; mean p {p.mean():.5f} vs {y.mean():.5f}")
            test_P.append({c[4]: calibrated(c[0], ab) for c in tst})
            if h == HORIZONS[-1]:
                test_meta = {c[4]: (c[2], c[3], c[5]) for c in tst}
            del tst
        # thresholds from the CALIBRATION year (all four curves on the same snapshots)
        Pc, cvc, epc = curve(models, cal_T)
        common = sorted(set.intersection(*[set(d) for d in test_P]))
        P = monotone(np.column_stack([np.concatenate([d[T] for T in common]) for d in test_P]))
        dk = np.concatenate([test_meta[T][0] for T in common])
        cv = np.concatenate([test_meta[T][1] for T in common])
        ep = np.concatenate([test_meta[T][2] for T in common])
        sla_c = cvss_sla(cvc)
        budgets = {"cvss-matched": [float((sla_c <= h).mean()) for h in HORIZONS[:-1]],
                   "realistic": list(BUDGET)}
        fold["deadline"] = {"snapshots": [str(T) for T in common], "calibration_snapshots": [str(T) for T in cal_T],
                            "cvss_sla": deadline_outcome(dk, cvss_sla(cv)), "budgets": {}}
        E3 = lambda e: np.repeat(np.nan_to_num(e, nan=0.0)[:, None], len(HORIZONS), axis=1)  # noqa: E731
        for bname, shares in budgets.items():
            tm, te_ = budget_thresholds(Pc, shares), budget_thresholds(E3(epc), shares)
            fold["deadline"]["budgets"][bname] = {
                "shares": shares, "taus": [None if not np.isfinite(t) else t for t in tm],
                "model": deadline_outcome(dk, tier(P, tm)),
                "epss": deadline_outcome(dk, tier(E3(ep), te_))}
            m_, e_ = fold["deadline"]["budgets"][bname]["model"], fold["deadline"]["budgets"][bname]["epss"]
            say(f"fold {name} budget {bname}: model {m_['in_time']}/{m_['exploited']}, "
                f"EPSS {e_['in_time']}/{e_['exploited']}; CVSS SLA {fold['deadline']['cvss_sla']['in_time']}")
        # ranking quality alone: thresholds set on the TEST year to exactly the same workload
        # (an oracle for the budget, not for the ranking): isolates allocation from threshold drift
        sla_t = cvss_sla(cv)
        for bname, shares in {"cvss-matched": [float((sla_t <= h).mean()) for h in HORIZONS[:-1]],
                              "realistic": list(BUDGET)}.items():
            fold["deadline"]["budgets"][bname]["equal_workload"] = {
                "shares": shares,
                "model": deadline_outcome(dk, tier(P, budget_thresholds(P, shares))),
                "epss": deadline_outcome(dk, tier(E3(ep), budget_thresholds(E3(ep), shares)))}
        fold["deadline"]["fixed_tau_sweep"] = {str(t): deadline_outcome(dk, tier(P, t)) for t in (0.02, 0.05, 0.10)}
        report["folds"][name] = fold
        (args.out / "patch-by.json").write_text(json.dumps(report, indent=1, default=str))

    if args.model_out:
        args.model_out.mkdir(parents=True, exist_ok=True)
        meta = {"horizons": {}, "tau": args.tau, "catalogue_date": str(cat), "features_excluded": sorted(E.LEAKY),
                "params": PARAMS, "rounds": ROUNDS, "neg_rate": NEG_RATE}
        models, cal_T = {}, None
        for h in HORIZONS:
            done = [T for T in MONTHS if T + timedelta(days=h) <= cat and have(T)]
            ca = done[-12:]                                   # the latest 12 months with ended labels
            tr = months(FIRST_T, ca[0], h)
            say(f"production h={h}: train {tr[0]}..{tr[-1]} ({len(tr)}), calibrate {ca[0]}..{ca[-1]} ({len(ca)})")
            b = train_h(tr, h)
            cal = scored(b, ca, h)
            ab = _platt(np.concatenate([c[0] for c in cal]), np.concatenate([c[1] for c in cal]))
            del cal
            models[h], cal_T = (b, ab), ca
            f = f"h{h}.ubj"
            b.save_model(str(args.model_out / f))
            meta["horizons"][str(h)] = {"file": f, "platt": [ab[0], ab[1]],
                                        "trained_on": [str(tr[0]), str(tr[-1])],
                                        "calibrated_on": [str(ca[0]), str(ca[-1])]}
        Pc, _, _ = curve(models, cal_T)
        taus = budget_thresholds(Pc, BUDGET)
        meta["budget"] = {"shares_due_within": dict(zip(map(str, HORIZONS[:-1]), BUDGET)),
                          "taus": [None if not np.isfinite(t) else t for t in taus],
                          "fitted_on": [str(cal_T[0]), str(cal_T[-1])]}
        say(f"production thresholds {meta['budget']['taus']}")
        (args.model_out / "meta.json").write_text(json.dumps(meta, indent=1))
    (args.out / "patch-by.md").write_text(to_markdown(report))
    print(to_markdown(report))
    return 0


def to_markdown(r: dict) -> str:
    L = ["# Patch-by dates from time-to-exploitation curves (FR-RSK-04 b)", "",
         f"Generated by `ml/patch_by.py`. Outcome: CISA KEV listing within h days of a monthly snapshot; "
         f"KEV mirror complete to {r['catalogue_date']}. Tolerance tau = {r['tau']}.", ""]
    for name, f in r["folds"].items():
        L += [f"## Fold {name}: calibrated on {f['calibrate']}, tested on {f['test']}", "",
              "| Horizon | test rows | exploited | base rate | mean p | ECE (10 bins) | ECE (20 equal-count) | ECE p>=0.01 (n) | Brier / constant | PR-AUC |",
              "|---|---|---|---|---|---|---|---|---|---|"]
        for h, m in f["horizons"].items():
            L.append(f"| {h} d | {m['n']:,} | {m['positives']} | {m['base_rate']:.5f} | {m['mean_p']:.5f} | "
                     f"{m['ece_10']:.5f} | {m['ece_q20']:.5f} | {m['ece_p_ge_0.01']:.4f} ({m['n_p_ge_0.01']:,}) | "
                     f"{m['brier']:.5f} / {m['brier_constant']:.5f} | {m['pr_auc']:.3f} |")
        d = f["deadline"]
        L += ["", f"Deadlines over {len(d['snapshots'])} monthly test snapshots (a CVE counts once per snapshot, "
              "as a live finding is re-scored). Thresholds were fitted on the calibration year "
              f"({d['calibration_snapshots'][0]}..{d['calibration_snapshots'][-1]}) and applied unchanged. "
              "In time = the deadline falls on or before the day CISA listed the CVE.", "",
              "| Budget (share due within 7 / 30 / 90 d) | Rule | exploited within 180 d | in time | due 7 d | 30 d | 90 d | 180 d |",
              "|---|---|---|---|---|---|---|---|"]

        def row(lab, rule, o):
            w = o["workload"]
            rate = f"{o['in_time']} ({100 * o['in_time_rate']:.0f}%)" if o["in_time_rate"] is not None else "—"
            return (f"| {lab} | {rule} | {o['exploited']} | {rate} | {w['7']:,} | {w['30']:,} | {w['90']:,} | {w['180']:,} |")
        L.append(row("CVSS severity SLA", "CVSS 9+/7+/4+ -> 7/30/90 d", d["cvss_sla"]))
        for bname, bd in d["budgets"].items():
            lab = f"{bname} ({' / '.join(f'{100 * x:.1f}%' for x in bd['shares'])})"
            L.append(row(lab, "**VYREX curve**", bd["model"]))
            L.append(row(lab, "EPSS alone, same budget", bd["epss"]))
            if "equal_workload" in bd:
                ew = bd["equal_workload"]
                lab2 = f"{bname}, exact test-year workload ({' / '.join(f'{100 * x:.1f}%' for x in ew['shares'])})"
                L.append(row(lab2, "VYREX curve (ranking only)", ew["model"]))
                L.append(row(lab2, "EPSS alone (ranking only)", ew["epss"]))
        L += ["", "Fixed probability tolerance (no budget): " + "; ".join(
            f"tau {t}: {o['in_time']}/{o['exploited']} in time, {o['workload']['7'] + o['workload']['30']:,} due within 30 d"
            for t, o in d["fixed_tau_sweep"].items()) + "."]
        L.append("")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
