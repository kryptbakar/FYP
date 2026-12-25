"""C9: PSI on known shifts, missing columns, constant columns, and the stored reference."""
from __future__ import annotations

import os

import drift as D
import numpy as np
import pytest

R = np.random.default_rng(7)
NAMES = ["a", "flag"]


def table(shift=0.0, flag=0.1, n=20_000):
    return np.column_stack([R.normal(shift, 1, n), (R.random(n) < flag).astype(float)])


def ref(X):
    return {k: D.histogram(X[:, j]) for j, k in enumerate(NAMES)}


def test_the_same_data_is_stable_and_a_moved_mean_is_not():
    r = ref(table())
    assert {f["status"] for f in D.compare(r, table(), NAMES)} == {"stable"}
    moved = D.compare(r, table(shift=1.0), NAMES)
    assert moved[0]["feature"] == "a" and moved[0]["status"] == "alert"


def test_psi_matches_the_formula_by_hand():
    a = {"edges": [0.0], "share": [0.5, 0.5], "missing": 0.0}
    b = {"edges": [0.0], "share": [0.8, 0.2], "missing": 0.0}
    want = 0.3 * np.log(0.8 / 0.5) + (-0.3) * np.log(0.2 / 0.5)
    assert abs(D.psi(a, b) - want) < 1e-3


def test_a_column_that_stops_being_filled_is_an_alert():
    now = table()
    now[:, 0] = np.nan
    f = next(x for x in D.compare(ref(table()), now, NAMES) if x["feature"] == "a")
    assert f["status"] == "alert" and f["missing_now"] == 1.0


def test_a_rare_flag_that_becomes_common_is_seen():
    f = next(x for x in D.compare(ref(table(flag=0.01)), table(flag=0.3), NAMES) if x["feature"] == "flag")
    assert f["status"] == "alert"


def test_an_all_missing_or_constant_reference_does_not_break():
    X = np.column_stack([np.full(100, np.nan), np.zeros(100)])
    assert {f["status"] for f in D.compare(ref(X), X, NAMES)} == {"stable"}
    assert D.compare({}, X, NAMES)[0]["status"] == "new"


@pytest.mark.skipif(not os.getenv("ML_TEST_DSN"), reason="needs a throwaway Postgres (ML_TEST_DSN)")
def test_first_run_is_the_reference_and_later_runs_are_compared():
    import psycopg
    with psycopg.connect(os.environ["ML_TEST_DSN"]) as c:
        c.execute(D.DDL)
        c.execute("DELETE FROM model_drift")
        assert D.record(c, "m", table(), NAMES)["status"] == "reference"
        assert D.record(c, "m", table(), NAMES)["status"] == "stable"
        assert D.record(c, "m", table(shift=2), NAMES)["status"] == "alert"
        assert D.record(c, "m2", table(shift=2), NAMES)["status"] == "reference"     # another model starts fresh
        assert c.execute("SELECT count(*) FROM model_drift WHERE is_reference").fetchone()[0] == 2
        c.rollback()
