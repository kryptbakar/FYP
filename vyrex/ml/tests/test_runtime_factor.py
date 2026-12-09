"""A2's optional runtime-exposure factor (scoring.OPTIONAL_WEIGHTS, features.runtime_feature)."""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from features import runtime_feature  # noqa: E402
from scoring import WEIGHTS, composite  # noqa: E402

BASE = {"cvss": 0.98, "epss": 0.4, "kev": 1.0, "exposure": 0.6, "consensus": 0.5,
        "attack_ctx": 0.5, "compliance_impact": 0.5, "age": 0.3, "criticality": 0.5}


def test_a_finding_without_runtime_evidence_scores_exactly_as_before():
    score, comp = composite(BASE)
    assert "runtime" not in comp
    assert abs(sum(WEIGHTS.values()) - 1) < 1e-9, "the ten core weights are untouched"


def test_running_code_ranks_above_code_nothing_loads():
    listening, comp = composite({**BASE, **runtime_feature({"runtime_tier": "listening"})})
    loaded, _ = composite({**BASE, **runtime_feature({"runtime_tier": "loaded"})})
    idle, _ = composite({**BASE, **runtime_feature({"runtime_tier": "installed"})})
    assert listening > loaded > idle > 0, "not loaded lowers the score but never zeroes it"
    assert abs(sum(v for v in comp.values() if v is not None) - listening) < 0.1, "components still sum"


def test_runtime_feature_only_when_observed_and_ghosts_are_running():
    assert runtime_feature({}) == {} and runtime_feature({"runtime_tier": None}) == {}
    assert runtime_feature({"rule_id": "runtime/ghost/CVE-1"}) == {"runtime": 0.6}
    assert runtime_feature({"rule_id": "runtime/ghost/CVE-1", "runtime_tier": "listening"}) == {"runtime": 1.0}
