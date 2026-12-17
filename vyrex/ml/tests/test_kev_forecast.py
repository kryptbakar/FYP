"""The KEV-forecast metrics and its leakage rules (ml/kev_forecast.py), against hand values."""
from __future__ import annotations

import pathlib
import sys
from datetime import date, datetime, timezone

import numpy as np
import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import kev_forecast as K  # noqa: E402


def test_average_precision_by_hand():
    y = np.array([1, 0, 1, 0])
    s = np.array([0.9, 0.8, 0.7, 0.1])
    assert K.average_precision(y, s) == pytest.approx(0.5 * 1.0 + 0.5 * (2 / 3))


def test_ties_are_one_step_not_a_lucky_order():
    y = np.array([0, 1, 0, 1])
    s = np.array([0.5, 0.5, 0.5, 0.5])          # every CVE tied (CVSS-like)
    assert K.average_precision(y, s) == pytest.approx(0.5)   # = base rate, whatever the order
    assert K.roc_auc(y, s) == pytest.approx(0.5)
    assert K.recall_at(y, s, 0.5) == pytest.approx(0.5), "ties at the cut share proportionally"


def test_roc_and_recall_at():
    y = np.array([1, 1, 0, 0, 0])
    s = np.array([0.9, 0.2, 0.8, 0.1, 0.0])
    assert K.roc_auc(y, s) == pytest.approx(5 / 6)
    assert K.recall_at(y, s, 0.2) == pytest.approx(0.5)
    assert K.brier(np.array([1, 0]), np.array([1.0, 0.0])) == 0.0


def test_cvss_vector_flags():
    f = dict(zip([f"{k}_{v}" for k, v in K.VECTOR_KEYS],
                 K.vector_flags("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N")))
    assert f["AV_N"] == 1 and f["AV_L"] == 0 and f["UI_N"] == 0 and f["C_H"] == 1 and f["A_H"] == 0
    assert all(np.isnan(K.vector_flags(None)))


def test_point_in_time_rules():
    """Already-KEV CVEs are not predictions; the label window is (T, T+365]; the vendor prior
    counts only KEV entries known at T; EPSS is the snapshot's."""
    T = date(2024, 1, 1)
    utc = timezone.utc
    cves = [("CVE-A", datetime(2023, 6, 1, tzinfo=utc), 9.8, "AV:N/AC:L", "acme"),   # added in window
            ("CVE-B", datetime(2023, 6, 1, tzinfo=utc), 5.0, None, "acme"),          # never added
            ("CVE-C", datetime(2022, 1, 1, tzinfo=utc), 7.0, None, "acme"),          # in KEV before T
            ("CVE-D", datetime(2023, 6, 1, tzinfo=utc), 7.0, None, "other"),         # added after window
            ("CVE-E", datetime(2024, 2, 1, tzinfo=utc), 9.0, None, "acme")]          # published after T
    kev = {"CVE-A": (date(2024, 3, 1), "acme"), "CVE-C": (date(2023, 1, 5), "acme"),
           "CVE-D": (date(2025, 6, 1), "other"), "CVE-Z": (date(2024, 5, 1), "acme")}
    X, y, ids = K.build(T, cves, kev, {"CVE-A": (0.4, 0.99)})
    assert ids == ["CVE-A", "CVE-B", "CVE-D"]
    assert list(y) == [1.0, 0.0, 0.0]
    vp = K.FEATURES.index("vendor_kev_prior")
    assert X[0, vp] == 1.0, "only CVE-C (added before T) counts; CVE-Z is in the future"
    assert X[0, K.FEATURES.index("epss")] == 0.4 and np.isnan(X[1, K.FEATURES.index("epss")])


def test_ece_matches_the_stdlib_implementation():
    """Same quantity, two implementations (numpy here, stdlib in eval/calibration.py)."""
    import pathlib
    import sys
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "eval"))
    import calibration as cal
    rng = np.random.default_rng(3)
    p = rng.random(2000) ** 3                       # crowded near 0, like KEV probabilities
    y = (rng.random(2000) < p * 0.7).astype(int)    # over-stated by design
    assert K.ece(y, p) == pytest.approx(cal.ece(list(p), list(y), 10, "quantile"), abs=1e-9)
    assert K.ece(y, p) > 0.02


def test_ece_zero_when_rate_matches():
    # Two deciles of identical p, observed rate equal to p in each: ECE 0.
    p = np.array([0.25] * 4 + [0.75] * 4)
    y = np.array([1, 0, 0, 0, 1, 1, 1, 0])
    assert K.ece(y, p, bins=2) == pytest.approx(0.0)
