"""FR-RSK-07: a composite score is flagged low-confidence when less than 60% of the factor
weight applies to the finding, or when an applicable factor had no data and was defaulted."""
from __future__ import annotations

import features
import scoring


def _ctx(asset_known: bool = True, published: bool = True):
    a = {"web-01": 0.8} if asset_known else {}
    return features.Context(exposure=a, compliance_impact=dict(a), criticality=dict(a),
                            cve_published={"CVE-2024-3094": "2024-03-29"} if published else {})


def test_a_fully_evidenced_cve_on_a_known_asset_is_confident():
    f = {"cve_id": "CVE-2024-3094", "cvss_score": 10.0, "epss": 0.9, "asset_id": "web-01", "kev": True}
    c = scoring.confidence(features.applicability(f), features.missing_data(f, _ctx()))
    assert c["low"] is False and c["missing"] == [] and c["applicable_weight"] >= 0.6


def test_a_cve_without_epss_is_low_confidence_and_says_why():
    f = {"cve_id": "CVE-2024-3094", "cvss_score": 10.0, "epss": None, "asset_id": "web-01"}
    c = scoring.confidence(features.applicability(f), features.missing_data(f, _ctx()))
    assert c["low"] is True and c["missing"] == ["epss"] and any("EPSS" in r for r in c["reasons"])


def test_an_unknown_asset_is_low_confidence():
    f = {"cve_id": "CVE-2024-3094", "cvss_score": 9.8, "epss": 0.5, "asset_id": "ghost-host"}
    c = scoring.confidence(features.applicability(f), features.missing_data(f, _ctx(asset_known=False)))
    assert set(c["missing"]) == {"exposure", "compliance_impact", "criticality"} and c["low"]


def test_little_applicable_weight_is_low_confidence():
    """A package finding with no CVE loses EPSS, KEV and threat intel: 0.59 of the weight."""
    f = {"cve_id": None, "asset_id": "web-01", "severity": "HIGH"}
    c = scoring.confidence(features.applicability(f), features.missing_data(f, _ctx()))
    assert c["applicable_weight"] < scoring.LOW_CONFIDENCE_WEIGHT and c["low"]
    assert "applies" in c["reasons"][0]


def test_a_network_indicator_with_full_context_is_confident():
    f = {"cve_id": None, "observable_key": "web-01|203.0.113.45|443", "asset_id": "web-01",
         "threat_intel": True, "severity": "HIGH"}
    c = scoring.confidence(features.applicability(f), features.missing_data(f, _ctx()))
    assert c["applicable_weight"] == round(1 - 0.16 - 0.15, 4) and c["low"] is False


def test_absent_boolean_evidence_is_a_real_no_not_missing_data():
    f = {"cve_id": "CVE-2024-3094", "cvss_score": 7.5, "epss": 0.1, "asset_id": "web-01",
         "kev": False, "threat_intel": None}
    assert features.missing_data(f, _ctx()) == {}


def test_inapplicable_factors_are_never_counted_as_missing():
    c = scoring.confidence({"epss": False, "kev": False}, {"epss": "no EPSS"})
    assert c["missing"] == []


def test_max_swing_names_the_factor_the_score_hangs_on():
    fd = {"cvss": 1.0, "epss": 0.0, "kev": 0.0, "exposure": 0.2, "threat_intel": 0.0, "consensus": 0.0,
          "attack_ctx": 0.0, "compliance_impact": 0.5, "age": 0.2, "criticality": 0.5}
    sw = scoring.max_swing(fd, {"epss": True, "kev": True, "threat_intel": False})
    assert sw["factor"] == "cvss" and sw["points"] < 0          # removing CVSS lowers it most
    base, _ = scoring.composite(fd, {"threat_intel": False})
    alt, _ = scoring.composite(fd, {"threat_intel": False, "cvss": False})
    assert sw["points"] == round(alt - base, 2)


def test_confidence_carries_the_swing_when_given_the_features():
    fd = {k: 0.5 for k in scoring.WEIGHTS}
    c = scoring.confidence({}, {}, features=fd)
    assert "max_swing" in c and c["max_swing"]["factor"] in scoring.WEIGHTS
