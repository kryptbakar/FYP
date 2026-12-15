"""A DISMISS against a matched indicator or a KEV CVE is withheld for an analyst.

Measured 2026-12-15: qwen2.5:7b with the evidence-first schema dismissed the Cobalt Strike
C2 IOC match (finding 9206) with valid citations. These tests pin the guard that stops a
grounded-but-wrong dismissal from being published.
"""
from orchestrator.graph import dismissal_blockers, guard_dismissal
from orchestrator.models import Disposition, Evidence, SourceType


def _f1(**kw):
    return Evidence.create("F1", SourceType.FINDING, "findings:1", {"title": "x", **kw})


IOC = Evidence.create("I1", SourceType.THREAT_INTEL, "intel:1",
                      {"indicator": "203.0.113.45", "misp_event": "Cobalt Strike C2 infrastructure"})
REPORT = {"recommended_disposition": "DISMISS", "recommended_severity": "LOW", "summary": "noise",
          "rationale_claims": [{"text": "lab host", "citation_ids": ["F1"]}],
          "missing_evidence": [], "completeness": "complete"}


def test_a_dismissal_of_a_matched_c2_indicator_is_withheld():
    out = guard_dismissal(REPORT, [_f1(), IOC])
    assert out["recommended_disposition"] == Disposition.INSUFFICIENT_EVIDENCE.value
    assert "203.0.113.45" in out["summary"] and "Cobalt Strike" in out["summary"]
    assert out["rationale_claims"] == REPORT["rationale_claims"]           # the cited claims are kept
    assert out["completeness"] == "partial" and out["missing_evidence"]


def test_a_dismissal_of_a_kev_cve_is_withheld():
    out = guard_dismissal(REPORT, [_f1(kev="True", cve_id="CVE-2021-44228")])
    assert out["recommended_disposition"] == "INSUFFICIENT_EVIDENCE" and "CVE-2021-44228" in out["summary"]


def test_a_dismissal_without_malicious_or_exploited_evidence_stands():
    assert guard_dismissal(REPORT, [_f1(kev="False")]) is REPORT


def test_other_verdicts_are_untouched_even_with_an_indicator():
    for d in ("ESCALATE", "MONITOR", "INSUFFICIENT_EVIDENCE"):
        r = {**REPORT, "recommended_disposition": d}
        assert guard_dismissal(r, [_f1(), IOC]) is r


def test_threat_intel_without_an_indicator_is_not_a_blocker():
    empty = Evidence.create("I2", SourceType.THREAT_INTEL, "intel:2", {"note": "no match"})
    assert dismissal_blockers([_f1(), empty]) == []


def test_a_dismissal_of_an_attack_technique_detection_is_withheld():
    """Rubric §9 rank 1 includes attack-technique detections: the 7B dismissed Sigma
    reverse-shell detections (T1571) that had no threat-intel record."""
    t = Evidence.create("T1", SourceType.ATTACK_MAPPING, "attack:T1571", {"technique": "T1571"})
    out = guard_dismissal(REPORT, [_f1(), t])
    assert out["recommended_disposition"] == "INSUFFICIENT_EVIDENCE" and "T1571" in out["summary"]
