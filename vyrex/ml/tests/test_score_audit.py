"""The weight-sensitivity (C4) and SHAP-faithfulness (C3) analyses: their pure parts."""
from __future__ import annotations

import pathlib
import sys

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import scoring  # noqa: E402
import shap_faithfulness as SF  # noqa: E402
import weight_sensitivity as WS  # noqa: E402
from features import FEATURES  # noqa: E402


def _rows(n=40, seed=0):
    rng = np.random.default_rng(seed)
    rows = []
    for i in range(n):
        fd = {f: float(rng.random()) for f in FEATURES}
        app = {"epss": i % 3 != 0, "kev": i % 3 != 0, "threat_intel": i % 2 == 0}
        rows.append((fd, app))
    return rows


def test_composite_with_explicit_weights_equals_the_default():
    fd, app = _rows(1)[0]
    assert scoring.composite(fd, app) == scoring.composite(fd, app, dict(scoring.WEIGHTS))


def test_weight_scenarios_stay_normalised():
    sc = WS.scenarios(scoring.WEIGHTS)
    for name, w in sc.items():
        assert abs(sum(w.values()) - 1) < 1e-9, name
    assert sc["without kev"]["kev"] == 0
    assert sc["cvss x1.5"]["cvss"] > scoring.WEIGHTS["cvss"]
    c2 = sc["C2 split (EPSS 70% of CVSS+EPSS)"]
    assert abs(c2["epss"] / (c2["epss"] + c2["cvss"]) - 0.7) < 1e-9


def test_compare_identical_rankings_and_top_overlap():
    a = np.array([90.0, 70, 50, 30, 10])
    m = WS.compare(a, a.copy())
    assert abs(m["kendall_tau_b"] - 1) < 1e-12 and m["band_changed"] == 0 and m["top10_kept"] == 1
    assert WS.top_overlap(np.array([5.0, 4, 3, 2, 1]), np.array([1.0, 2, 3, 4, 5]), 2) == 0
    moved = WS.compare(a, np.array([90.0, 70, 50, 30, 25]))         # 10 (info) -> 25 (low)
    assert moved["band_up"] == 1 and moved["band_down"] == 0


def test_dirichlet_around_today_is_close_and_flat_is_not():
    rows = _rows(60)
    base = WS.scores_for(scoring.WEIGHTS, rows)
    tight = WS.dirichlet_runs(scoring.WEIGHTS, rows, base, 2000.0, 30, 1)
    flat = WS.dirichlet_runs(scoring.WEIGHTS, rows, base, None, 30, 1)
    assert tight["kendall_tau_b"]["median"] > 0.95
    assert flat["kendall_tau_b"]["median"] < tight["kendall_tau_b"]["median"]


def test_top_k_ignores_undefined_factors():
    assert SF.top_k({"a": None, "b": 1.0, "c": -3.0, "d": 2.0}, 2, by_abs=True) == ["c", "d"]
    assert SF.top_k({"a": None, "b": 1.0, "c": -3.0, "d": 2.0}, 2, by_abs=False) == ["d", "b"]


def _linear_model(w, b, X):
    mean = X.mean(axis=0)

    def predict(M):
        return b + np.asarray(M) @ w

    def contribs(M):                       # exact SHAP for a linear model with independent features
        M = np.asarray(M)
        return np.column_stack([w * (M - mean), np.full(len(M), b + mean @ w)])
    return predict, contribs


def test_faithfulness_on_an_exactly_explained_model():
    rows = _rows(30, seed=3)
    X = np.array([[fd[f] for f in FEATURES] for fd, _ in rows])
    w = np.linspace(20, 1, len(FEATURES))
    predict, contribs = _linear_model(w, 5.0, X)
    comps = [scoring.composite(fd, app)[1] for fd, app in rows]
    res = SF.analyse(predict, contribs, rows, comps, seed=0, n_random=5)
    assert res["additivity_max_error"] < 1e-9
    f = res["fidelity"]
    assert f["deletion_area_shap_order"] < f["deletion_area_random"]
    assert f["insertion_area_shap_order"] > f["insertion_area_random"]
    assert res["findings_with_an_inapplicable_factor"] == sum(
        any(ok is False for ok in app.values()) for _, app in rows)
