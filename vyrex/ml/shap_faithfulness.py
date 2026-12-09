"""Do the SHAP explanations mean what the console says they mean? (plan item C3)

    python shap_faithfulness.py --out reports/shap-faithfulness.json
    (or: docker compose --profile ml run --rm --entrypoint python risk-engine shap_faithfulness.py)

The console shows two explanations per finding: the composite's factor contributions
(exact by construction: a weighted sum) and a SHAP waterfall for the XGBoost re-ranker.
TreeSHAP is exact FOR THE MODEL, so the questions worth measuring are:

  1. additivity    base value + contributions = the model's score (sanity of the export)
  2. agreement     do SHAP's top 3 factors match the composite's top 3 on real findings?
  3. leakage       how much SHAP credit goes to factors that CANNOT apply to a finding
                   (EPSS/KEV on a finding with no CVE, threat intel on a package)? The
                   composite excludes those; a model trained without that rule may not
  4. outside       how much credit goes to `attack_phase`, a model input the composite
                   does not have
  5. fidelity      deletion and insertion curves: replacing features with their average in
                   SHAP order must move the score faster than in random order
  6. surrogate     how closely the model reproduces the composite (it is trained on labels
                   made from it, docs/METHODOLOGY.md, so high agreement is expected and is
                   not accuracy)

Read-only: features come from the scorer's own code; nothing is written.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import scoring  # noqa: E402
from features import FEATURES  # noqa: E402


# ------------------------------------------------------------- pure parts ---
def top_k(d: dict[str, float | None], k: int, by_abs: bool) -> list[str]:
    items = [(n, v) for n, v in d.items() if v is not None]
    items.sort(key=lambda kv: -(abs(kv[1]) if by_abs else kv[1]))
    return [n for n, _ in items[:k]]


def curve_area(predict, X: np.ndarray, orders: np.ndarray, background: np.ndarray, insertion: bool) -> np.ndarray:
    """Per-row mean model output along a deletion (or insertion) path.

    orders[i] is the feature order for row i. Deletion starts from the row and replaces
    features with the background in that order; insertion starts from the background and
    restores them. Returns the area (mean over the d+1 steps) per row."""
    n, d = X.shape
    total = np.zeros(n)
    for step in range(d + 1):
        mask = np.zeros((n, d), dtype=bool)                  # features already moved
        for i in range(n):
            mask[i, orders[i, :step]] = True
        if insertion:
            M = np.where(mask, X, background)
        else:
            M = np.where(mask, background, X)
        total += predict(M)
    return total / (d + 1)


def analyse(predict, contribs_fn, rows: list[tuple[dict, dict]], comps: list[dict], seed: int,
            n_random: int = 20) -> dict:
    import features
    from scipy.stats import spearmanr
    X = np.array([features.to_vector(fd) for fd, _ in rows], dtype=float)
    pred = predict(X)
    C = contribs_fn(X)                                     # (n, d + 1): last column is the base value
    shap, base = C[:, :-1], C[:, -1]
    n, d = shap.shape
    idx = {f: i for i, f in enumerate(FEATURES)}

    additivity = float(np.max(np.abs(base + shap.sum(axis=1) - pred)))

    agree3, agree1, rho = [], [], []
    leak_share, leak_top3, epss_noncve = [], 0, []
    outside_share = []
    for i, ((fd, app), comp) in enumerate(zip(rows, comps)):
        s = {f: float(shap[i, idx[f]]) for f in FEATURES}
        tot = sum(abs(v) for v in s.values()) or 1.0
        c3 = top_k(comp, 3, by_abs=False)
        s3 = top_k(s, 3, by_abs=True)
        agree3.append(len(set(c3) & set(s3)) / 3)
        agree1.append(float(c3[:1] == s3[:1]))
        live = [f for f in scoring.WEIGHTS if comp.get(f) is not None]
        if len(live) >= 3:
            r = spearmanr([comp[f] for f in live], [abs(s[f]) for f in live]).statistic
            if r == r:                                     # not NaN (constant input)
                rho.append(float(r))
        undefined = [f for f, ok in app.items() if ok is False]
        leak_share.append(sum(abs(s[f]) for f in undefined) / tot)
        leak_top3 += bool(set(undefined) & set(s3))
        if app.get("epss") is False:
            epss_noncve.append(s["epss"])
        outside_share.append(abs(s.get("attack_phase", 0.0)) / tot)

    # fidelity: SHAP order (largest positive first) vs random orders
    bg = X.mean(axis=0)
    shap_order = np.argsort(-shap, axis=1, kind="mergesort")
    rng = np.random.default_rng(seed)
    del_shap = curve_area(predict, X, shap_order, bg, insertion=False)
    ins_shap = curve_area(predict, X, shap_order, bg, insertion=True)
    del_rand = np.mean([curve_area(predict, X, np.array([rng.permutation(d) for _ in range(n)]), bg, False)
                        for _ in range(n_random)], axis=0)
    ins_rand = np.mean([curve_area(predict, X, np.array([rng.permutation(d) for _ in range(n)]), bg, True)
                        for _ in range(n_random)], axis=0)

    comp_scores = np.array([scoring.composite(fd, app)[0] for fd, app in rows])
    bands_ml = [scoring.band(x) for x in pred]
    bands_c = [scoring.band(x) for x in comp_scores]
    return {
        "n": n,
        "additivity_max_error": additivity,
        "top3_agreement_mean": float(np.mean(agree3)),
        "top1_agreement": float(np.mean(agree1)),
        "rank_corr_composite_vs_abs_shap_mean": float(np.mean(rho)) if rho else None,
        "inapplicable_share_of_shap_mean": float(np.mean(leak_share)),
        "findings_with_inapplicable_factor_in_shap_top3": int(leak_top3),
        "findings_with_an_inapplicable_factor": int(sum(any(ok is False for ok in app.values()) for _, app in rows)),
        "epss_shap_on_findings_without_cve": {
            "n": len(epss_noncve),
            "mean": float(np.mean(epss_noncve)) if epss_noncve else None,
            "share_nonzero": float(np.mean(np.abs(epss_noncve) > 0.05)) if epss_noncve else None},
        "attack_phase_share_of_shap_mean": float(np.mean(outside_share)),
        "fidelity": {
            "deletion_area_shap_order": float(np.mean(del_shap)), "deletion_area_random": float(np.mean(del_rand)),
            "insertion_area_shap_order": float(np.mean(ins_shap)), "insertion_area_random": float(np.mean(ins_rand)),
            "rows_where_shap_deletion_beats_random": float(np.mean(del_shap <= del_rand)),
            "rows_where_shap_insertion_beats_random": float(np.mean(ins_shap >= ins_rand))},
        "surrogate": {
            "spearman_ml_vs_composite": float(spearmanr(pred, comp_scores).statistic),
            "mean_abs_diff_points": float(np.mean(np.abs(pred - comp_scores))),
            "band_agreement": float(np.mean([a == b for a, b in zip(bands_ml, bands_c)]))},
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path("reports/shap-faithfulness.json"))
    ap.add_argument("--seed", type=int, default=20261201)
    args = ap.parse_args()
    import xgboost as xgb

    import db
    from explain import Explainer
    from run import dsn
    from weight_sensitivity import load_rows
    ex = Explainer.load()
    if ex is None:
        raise SystemExit("no trained re-ranker in MODEL_DIR (run `make risk-train` first)")
    pg = db.connect(dsn())
    rows, _ = load_rows(pg)
    pg.close()
    comps = [scoring.composite(fd, app)[1] for fd, app in rows]

    def predict(M):
        return ex.booster.predict(xgb.DMatrix(np.asarray(M, dtype=float), feature_names=FEATURES))

    def contribs(M):
        return ex.booster.predict(xgb.DMatrix(np.asarray(M, dtype=float), feature_names=FEATURES), pred_contribs=True)

    res = analyse(predict, contribs, rows, comps, args.seed)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
