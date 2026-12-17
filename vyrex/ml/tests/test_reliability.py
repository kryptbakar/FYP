"""Reliability-weighted consensus (survey Eq. 12). Expected values worked by hand."""
import math

import pytest

import reliability as R


def test_resolved_is_not_an_outcome():
    t = R.estimate([("agent", "resolved")] * 50 + [("agent", "open")] * 9)
    assert t["n_outcomes"] == 0 and t["tools"] == {}
    assert t["prior_precision"] == 0.5          # Beta(1,1) with no data


def test_estimate_by_hand():
    # misp: 9 real, 1 FP; agent: 5 real, 5 FP. Overall 14 real / 6 FP.
    t = R.estimate([("misp", "mitigated")] * 9 + [("misp", "false_positive")]
                   + [("agent", "risk_accepted")] * 5 + [("agent", "false_positive")] * 5)
    prior = 15 / 22                              # (14+1)/(20+2)
    assert t["prior_precision"] == pytest.approx(round(prior, 4))
    lg = lambda p: math.log(p / (1 - p))  # noqa: E731
    raw_misp = lg(10 / 12) - lg(prior)           # smoothed precision (9+1)/(10+2)
    k = 10 / 30                                  # n / (n + SHRINK_N)
    assert t["tools"]["misp"]["log_lr"] == pytest.approx(round(k * raw_misp + (1 - k) * math.log(2), 4))
    assert t["tools"]["misp"]["log_lr"] > t["tools"]["agent"]["log_lr"]


def test_dependence_discount_maps_tools_to_sources():
    assert R.source_of("sigma") == R.source_of("wazuh") == "host-logs"
    assert R.source_of("suricata") == R.source_of("zeek")
    assert R.source_of(None) == "endpoint-agent"
    assert R.source_of("newtool") == "newtool"   # unknown tools are their own source


def test_corroboration_defaults_by_hand():
    # prior odds 1, every source ln2: P1 = 2/3. Two: Pall = 4/5 -> 0.4. Three: 8/9 -> 2/3.
    assert R.corroboration(["agent"])["weight"] == 0.0
    assert R.corroboration(["agent", "misp"])["weight"] == 0.4
    assert R.corroboration(["agent", "misp", "trivy"])["weight"] == 0.667
    c = R.corroboration(["sigma", "wazuh", "osquery"])
    assert c["n_sources"] == 1 and c["weight"] == 0.0


def test_unreliable_tool_adds_nothing_but_does_not_subtract():
    bad = R.estimate([("nuclei", "false_positive")] * 200 + [("misp", "mitigated")] * 200)
    assert bad["tools"]["nuclei"]["log_lr"] < 0
    c = R.corroboration(["misp", "nuclei"], bad)
    assert c["n_sources"] == 2 and c["weight"] == 0.0


def test_save_and_load_round_trip(tmp_path):
    t = R.estimate([("misp", "mitigated")] * 3)
    R.save(t, tmp_path / "r.json")
    assert R.load(tmp_path / "r.json") == t
    assert R.load(tmp_path / "missing.json") == R.defaults()
