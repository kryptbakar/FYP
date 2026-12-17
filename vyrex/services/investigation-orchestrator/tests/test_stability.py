"""Leave-one-out stability psi(I) of the rubric rules' verdict (survey Eq. 13)."""
from orchestrator.graph import guard_rubric
from orchestrator.models import Evidence, SourceType
from orchestrator.rubric_rules import stability


def _ev(cid, st, p):
    return Evidence.create(cid, st, f"{st.value}:{cid}", p)


F = _ev("F1", SourceType.FINDING, {"asset_id": "h", "source_tool": "sigma", "kev": "False", "attack": "T1571"})
A = _ev("A1", SourceType.ASSET, {"host_id": "h", "internet_exposed": "False", "environment": "production"})
T = _ev("T1", SourceType.ATTACK_MAPPING, {"technique": "T1571"})
H = _ev("H1", SourceType.HISTORICAL_FINDING, {"similar_findings": 3})


def test_detection_escalation_rests_on_the_technique():
    s = stability([F, A, T, H])
    assert s["n_items"] == 3                       # the subject finding is never removed
    assert s["flips"] == [{"citation_id": "T1", "to": "MONITOR"}]
    assert s["single_point"] is True
    assert set(s["needed"]) == {"A1", "T1"}        # A1 -> INSUFFICIENT: needed, not a flip
    assert s["psi"] == round(1 - 2 / 3, 3)


def test_monitor_with_irrelevant_items_is_stable_apart_from_the_asset():
    f = _ev("F1", SourceType.FINDING, {"asset_id": "h", "source_tool": "trivy", "kev": "False"})
    s = stability([f, A, H])
    assert s["flips"] == [] and s["single_point"] is False
    assert s["needed"] == ["A1"] and s["psi"] == 0.5


def test_no_items_besides_the_subject():
    f = _ev("F1", SourceType.FINDING, {"source_tool": "trivy"})
    assert stability([f]) == {"psi": 1.0, "n_items": 0, "needed": [], "flips": [], "single_point": False}


def test_guard_rubric_records_stability():
    rep = {"recommended_disposition": "ESCALATE", "recommended_severity": "HIGH", "summary": "",
           "rationale_claims": [], "missing_evidence": [], "completeness": "complete"}
    rc = guard_rubric(rep, [F, A, T, H])["rubric_check"]
    assert rc["stability"]["single_point"] is True and rc["stability"]["flips"][0]["citation_id"] == "T1"
