import numpy as np

import exploit_model as E
import poc_robust as PR

C = PR.cols()
W = len(E.feature_names())


def rows(n_poc=0.0, n90=0.0, since=np.nan, age=400.0, n_exp=0.0, n=1):
    X = np.zeros((n, W), np.float32)
    X[:, C["n_poc"]], X[:, C["n_poc_90d"]], X[:, C["days_since_poc"]] = n_poc, n90, since
    X[:, C["age_days"]], X[:, C["n_exploits"]] = age, n_exp
    return X


def test_inject_edits_exactly_the_three_poc_features():
    X = rows(n_poc=2, n90=0, since=300)
    A = PR.inject(X, 3, 14)
    assert A[0, C["n_poc"]] == 5 and A[0, C["n_poc_90d"]] == 3 and A[0, C["days_since_poc"]] == 14
    other = [i for i in range(W) if i not in (C["n_poc"], C["n_poc_90d"], C["days_since_poc"])]
    assert np.array_equal(A[:, other], X[:, other])
    assert X[0, C["n_poc"]] == 2, "input is not modified"


def test_inject_first_poc_sets_days_since_and_keeps_an_older_one():
    assert PR.inject(rows(), 1, 45)[0, C["days_since_poc"]] == 45
    assert PR.inject(rows(n_poc=1, since=10), 1, 45)[0, C["days_since_poc"]] == 10


def test_inject_honours_the_poc_filter_window():
    # a CVE published 5 days before T: a repo created 89 days before T predates publication by
    # 84 days, more than poc_filter's 30, so it would not count; 30 days before T is fine
    young = rows(age=5)
    assert PR.inject(young, 2, 89)[0, C["n_poc"]] == 0
    assert np.isnan(PR.inject(young, 2, 89)[0, C["days_since_poc"]])
    assert PR.inject(young, 2, 30)[0, C["n_poc"]] == 2


def test_corroborated_ignores_github_without_moderated_exploit_code():
    X = np.vstack([rows(n_poc=4, n90=4, since=3, n_exp=0), rows(n_poc=4, n90=4, since=3, n_exp=1)])
    T = PR.transform(X, "corroborated")
    assert T[0, C["n_poc"]] == 0 and T[0, C["n_poc_90d"]] == 0 and np.isnan(T[0, C["days_since_poc"]])
    assert T[1, C["n_poc"]] == 4 and T[1, C["days_since_poc"]] == 3
    # so on an uncorroborated CVE the attack changes nothing the model sees
    assert np.array_equal(PR.transform(PR.inject(X[:1], 5, 1), "corroborated"), PR.transform(X[:1], "corroborated"),
                          equal_nan=True)


def test_cap1_and_drop():
    T = PR.transform(rows(n_poc=7, n90=3), "cap1")
    assert T[0, C["n_poc"]] == 1 and T[0, C["n_poc_90d"]] == 1
    base = np.ones(W, bool)
    m = PR.mask_for("drop", base)
    assert not m[C["n_poc"]] and not m[C["days_since_poc"]] and m[C["epss"]]
    assert PR.mask_for("v3", base).all()


def test_augment_adds_labelled_negative_copies_only():
    rng = np.random.default_rng(0)
    X = rows(n=1000)
    y = np.zeros(1000, np.float32); y[:50] = 1
    w = np.full(1000, 20.0, np.float32); w[:50] = 1
    q = np.zeros(1000, np.int32)
    Xa, ya, wa, qa = PR.augment(X, y, w, q, rng, rate=0.1)
    extra = len(ya) - 1000
    assert 50 < extra < 150
    assert ya[1000:].sum() == 0 and (wa[1000:] == 20).all()
    assert (Xa[1000:, C["n_poc"]] >= 1).all() and (Xa[1000:, C["n_poc"]] <= 5).all()


def test_promoted_ranks_against_the_clean_population():
    clean = [np.arange(1000, dtype=float)]            # one member; top 1% = scores 990..999
    targets = np.array([10, 500])
    attacked = [[np.array([10.0, 995.0])]]           # the second target jumps into the top
    assert PR.promoted(clean, attacked, targets).tolist() == [False, True]
    assert PR.promoted(clean, [[np.array([10.0, 500.0])]], targets).tolist() == [False, False]


def test_selection_rule():
    v = lambda r, p: {"recall": r, "promoted": p}
    # drop is robust but loses too much recall; corroborated is eligible and best
    assert PR.choose({"v3": v(0.56, 0.30), "drop": v(0.50, 0.0), "cap1": v(0.56, 0.25),
                      "corroborated": v(0.55, 0.05), "adv": v(0.56, 0.20)}) == "corroborated"
    # a tie on promotion (within 0.5 pp): higher recall, then the simpler variant
    assert PR.choose({"v3": v(0.56, 0.30), "drop": v(0.54, 0.0), "corroborated": v(0.55, 0.004)}) == "corroborated"
    assert PR.choose({"v3": v(0.56, 0.30), "drop": v(0.55, 0.0), "corroborated": v(0.55, 0.004)}) == "drop"
    # nothing beats v3 on promotion: no hardened model
    assert PR.choose({"v3": v(0.56, 0.10), "drop": v(0.40, 0.0), "cap1": v(0.56, 0.12)}) is None


def test_fit_criteria():
    t = {"v3": {"recall": 0.55, "promoted": 0.20}, "hardened": {"recall": 0.53, "promoted": 0.10}}
    assert PR.fits(t) == {"promoted_at_most_half": True, "recall_within_0.03": True}
    t["hardened"] = {"recall": 0.51, "promoted": 0.11}
    assert PR.fits(t) == {"promoted_at_most_half": False, "recall_within_0.03": False}
