from datetime import date

import numpy as np

import patch_by as PB


def test_monotone_makes_the_curve_non_decreasing():
    P = np.array([[0.2, 0.1, 0.3, 0.25]])
    assert PB.monotone(P).tolist() == [[0.2, 0.2, 0.3, 0.3]]


def test_tier_is_the_first_horizon_reaching_tau_else_routine():
    P = np.array([[0.01, 0.05, 0.12, 0.30],     # reaches 0.10 at 90 d
                  [0.15, 0.20, 0.30, 0.40],     # already at 7 d
                  [0.00, 0.01, 0.02, 0.05]])    # never: routine cycle
    assert PB.tier(P, 0.10).tolist() == [90, 7, 180]
    assert PB.tier(P, 0.05).tolist() == [30, 7, 180]


def test_cvss_sla_baseline():
    assert PB.cvss_sla(np.array([9.8, 7.5, 5.0, 2.0, np.nan])).tolist() == [7, 30, 90, 180, 180]


def test_quantile_ece_sees_miscalibration_that_ten_bins_hide():
    rng = np.random.default_rng(0)
    p = rng.uniform(0, 0.02, 20000)
    y = (rng.random(20000) < 3 * p).astype(float)       # the model under-predicts threefold
    assert PB.ece_quantile(y, p) > 0.01
    assert PB.ece_quantile(y, np.clip(3 * p, 0, 1)) < 0.005


def test_deadline_outcome_counts_in_time_and_workload():
    dk = np.array([5, 40, 200, np.inf, 10])
    dl = np.array([7, 30, 180, 180, 7])
    o = PB.deadline_outcome(dk, dl)
    # exploited within 180 d: days 5, 40, 10; in time: 30 <= 40 only (7 > 5, 7 <= 10)
    assert o["exploited"] == 3 and o["in_time"] == 2
    assert o["workload"] == {"7": 2, "30": 1, "90": 0, "180": 2}


def test_patch_by_dates_and_stickiness():
    today = date(2026, 12, 18)
    d, basis, days = PB.patch_by(today, np.array([0.01, 0.04, 0.15, 0.3]))
    assert (d, basis, days) == (date(2027, 3, 18), "model", 90)
    # a later re-score never moves an existing deadline back
    d2, _, _ = PB.patch_by(today, np.array([0.0, 0.0, 0.0, 0.01]), previous=date(2027, 1, 5))
    assert d2 == date(2027, 1, 5)
    # known exploited: within 7 days, or CISA's earlier due date; an overdue date stays overdue
    assert PB.patch_by(today, None, known_exploited=True)[0] == today
    assert PB.patch_by(today, None, known_exploited=True, kev_due=date(2027, 1, 30))[0] == date(2026, 12, 25)
    assert PB.patch_by(today, None, known_exploited=True, kev_due=date(2026, 12, 20))[0] == date(2026, 12, 20)
    d3, b3, n3 = PB.patch_by(today, None, known_exploited=True, kev_due=date(2026, 12, 1))
    assert (d3, b3, n3) == (date(2026, 12, 1), "known_exploited", -17)


def test_label_windows_are_exclusive_of_the_snapshot_day():
    S = {"kev_day": np.array([PB.E._day(date(2024, 1, 1)), PB.E._day(date(2024, 1, 8)),
                              PB.E._day(date(2024, 1, 9)), np.iinfo(np.int32).max], dtype=np.int64)}
    rows = np.arange(4)
    assert PB.label(S, rows, date(2024, 1, 1), 7).tolist() == [0, 1, 0, 0]
    assert PB.days_to_kev(S, rows, date(2024, 1, 1)).tolist() == [0, 7, 8, np.inf]


def test_budget_thresholds_spend_exactly_the_budget():
    rng = np.random.default_rng(1)
    P = PB.monotone(rng.random((1000, 4)) * np.array([0.01, 0.03, 0.06, 0.1]))
    taus = PB.budget_thresholds(P, (0.01, 0.05, 0.20))
    t = PB.tier(P, taus)
    assert np.isinf(taus[-1])
    assert (t <= 7).mean() == 0.01 and (t <= 30).mean() == 0.05 and (t <= 90).mean() == 0.20
    # applied to new data the shares are approximately, not exactly, the budget
    t2 = PB.tier(PB.monotone(rng.random((1000, 4)) * np.array([0.01, 0.03, 0.06, 0.1])), taus)
    assert abs((t2 <= 90).mean() - 0.20) < 0.05


def test_the_shipped_models_load_and_give_a_monotone_curve():
    fn, meta = PB.load_model()
    if fn is None:
        return                                   # models not trained in this checkout
    X = np.random.default_rng(0).random((50, len(PB.E.feature_names()))).astype(np.float32)
    P = fn(X)
    assert P.shape == (50, 4) and (np.diff(P, axis=1) >= 0).all() and ((P >= 0) & (P <= 1)).all()
    taus = [np.inf if t is None else t for t in meta["budget"]["taus"]]
    assert len(taus) == 4 and np.isinf(taus[-1])
    assert set(PB.tier(P, np.array(taus))) <= {7, 30, 90, 180}
