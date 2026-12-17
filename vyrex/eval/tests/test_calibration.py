"""Known-answer tests for eval/calibration.py. Every expected value is worked by hand here,
not copied from a first run (same rule as test_metrics.py)."""
from __future__ import annotations

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import calibration as cal  # noqa: E402


def test_one_item_per_bin():
    # p .1 .4 .6 .9, y 0 1 0 1: each in its own bin. ECE = (.1+.6+.6+.1)/4 = .35.
    # Brier = (.01+.36+.36+.01)/4 = .185. reliability = Brier (bin mean = p, rate = y),
    # resolution = mean (y-.5)^2 = .25, uncertainty = .25, so the identity is exact.
    p, y = [0.1, 0.4, 0.6, 0.9], [0, 1, 0, 1]
    assert cal.ece(p, y) == pytest.approx(0.35)
    m = cal.murphy(p, y)
    assert m["brier"] == pytest.approx(0.185)
    assert m["reliability"] == pytest.approx(0.185)
    assert m["resolution"] == pytest.approx(0.25) and m["uncertainty"] == pytest.approx(0.25)
    assert m["within_bin"] == pytest.approx(0.0, abs=1e-12)


def test_two_bins_by_hand():
    # p .2 .2 .8 .8, y 0 1 1 1, 2 uniform bins.
    # bin [0,.5): mean .2, rate .5, gap .3; bin [.5,1]: mean .8, rate 1, gap .2. ECE = .25.
    # Brier = (.04+.64+.04+.04)/4 = .19. rel = (2*.09+2*.04)/4 = .065; base .75,
    # res = (2*.0625+2*.0625)/4 = .0625; unc = .75*.25 = .1875; .065-.0625+.1875 = .19.
    p, y = [0.2, 0.2, 0.8, 0.8], [0, 1, 1, 1]
    assert cal.ece(p, y, n_bins=2) == pytest.approx(0.25)
    m = cal.murphy(p, y, n_bins=2)
    assert (m["brier"], m["reliability"], m["resolution"], m["uncertainty"]) == pytest.approx((0.19, 0.065, 0.0625, 0.1875))
    assert m["within_bin"] == pytest.approx(0.0, abs=1e-12)


def test_probability_one_lands_in_the_last_bin():
    rows = cal.reliability_table([1.0, 0.95], [1, 1])
    assert len(rows) == 1 and rows[0]["n"] == 2


def test_quantile_bins_split_by_count():
    # Scores crowded near 0: uniform bins put three in one bin, quantile splits 2 + 2.
    p, y = [0.01, 0.02, 0.03, 0.9], [0, 0, 1, 1]
    assert [len(b) for b in cal.bins_of(p, 2, "quantile")] == [2, 2]
    # quantile: bin {.01,.02} mean .015 rate 0; bin {.03,.9} mean .465 rate 1.
    # ECE = .5*.015 + .5*.535 = .275
    assert cal.ece(p, y, 2, "quantile") == pytest.approx(0.275)


def test_synthetic_predictors_rank_as_designed():
    s = cal.synthetic(n=4000)
    e = {k: cal.ece(*v) for k, v in s.items()}
    assert e["calibrated"] < 0.03 < e["overconfident"]
    assert e["uninformative"] < 1e-9
    assert cal.murphy(*s["uninformative"])["resolution"] == pytest.approx(0.0, abs=1e-12)


def test_rejects_bad_input():
    with pytest.raises(ValueError):
        cal.brier([0.5], [2])
    with pytest.raises(ValueError):
        cal.ece([1.2], [1])
    with pytest.raises(ValueError):
        cal.brier([], [])


def test_svg_and_report_render():
    p, y = [0.2, 0.2, 0.8, 0.8], [0, 1, 1, 1]
    out = cal.svg(cal.reliability_table(p, y, 2), "t")
    assert out.startswith("<svg") and out.count("<circle") == 2
    assert "ECE (uniform, 2 bins) **0.250**" in cal.report(p, y, "x", 2)


def test_score_labels_calibration_section(capsys):
    import score_labels as sl
    labels = {str(i): {"disposition": "ESCALATE" if i % 2 else "MONITOR"} for i in range(12)}
    verdicts = {str(i): {"disposition": "ESCALATE", "confidence": 0.8, "risk_score": 90 if i % 2 else 20}
                for i in range(12)}
    sl.calibration_section(labels, verdicts)
    out = capsys.readouterr().out
    # confidence .8 for all, right on 6/12: one bin, gap .3 -> ECE .300
    assert "report confidence vs verdict correct: n 12  ECE 0.300" in out
    # risk .9 on the 6 ESCALATE, .2 on the 6 MONITOR: gaps .1 and .2 -> ECE .150
    assert "risk_score/100 vs labelled ESCALATE: n 12  ECE 0.150" in out
    sl.calibration_section({"1": {"disposition": "MONITOR"}}, {"1": {"disposition": "MONITOR", "confidence": 0.5}})
    assert "not computed" in capsys.readouterr().out
