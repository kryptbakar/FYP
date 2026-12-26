"""The rubric rules are recorded on every report and are a floor for escalation (graph.guard_rubric).

Measured 2026-12-17 on the 67-case corpus: with the rubric in the prompt, llama3.2:3b escalated 7
and qwen2.5:3b 3 of the 31 cases the rules escalate. These tests pin that such an
under-escalation is never published, and that nothing else is overridden.
"""
from orchestrator.graph import guard_dismissal, guard_rubric
from orchestrator.models import Evidence, SourceType


def ev(cid, st, **p):
    return Evidence.create(cid, st, f"x:{cid}", p)


F_KEV = ev("F1", SourceType.FINDING, asset_id="web-01", kev="True", cve_id="CVE-2021-44228")
F_PLAIN = ev("F1", SourceType.FINDING, asset_id="web-01", title="openssl outdated", cvss_score="5.0")
ASSET = ev("A1", SourceType.ASSET, internet_exposed="False", environment="prod", criticality="0.5")


def report(disp, claims=None):
    return {"recommended_disposition": disp, "recommended_severity": "MEDIUM", "summary": "model says so",
            "rationale_claims": claims if claims is not None else [{"text": "seen", "citation_ids": ["F1"]}],
            "missing_evidence": [], "completeness": "complete"}


def test_a_monitor_on_a_kev_cve_is_raised_to_escalate_with_the_rule_cited():
    out = guard_rubric(report("MONITOR"), [F_KEV, ASSET])
    assert out["recommended_disposition"] == "ESCALATE"
    assert out["rationale_claims"][0] == {"text": "seen", "citation_ids": ["F1"]}     # model's claims kept
    rule_claim = out["rationale_claims"][-1]
    assert rule_claim["text"].startswith("[rubric rules] §4 known exploited") and rule_claim["citation_ids"]
    assert "the model proposed MONITOR" in out["summary"]
    rc = out["rubric_check"]
    assert rc["disposition"] == "ESCALATE" and rc["model_disposition"] == "MONITOR"
    assert rc["agrees"] is False and rc["floor_applied"] is True


def test_an_abstention_and_a_withheld_dismissal_are_raised_too():
    assert guard_rubric(report("INSUFFICIENT_EVIDENCE", []), [F_KEV, ASSET])["recommended_disposition"] == "ESCALATE"
    withheld = guard_dismissal(report("DISMISS"), [F_KEV, ASSET])
    assert withheld["recommended_disposition"] == "INSUFFICIENT_EVIDENCE"
    out = guard_rubric(withheld, [F_KEV, ASSET])
    assert out["recommended_disposition"] == "ESCALATE" and out["rubric_check"]["model_disposition"] == "INSUFFICIENT_EVIDENCE"
    assert "the model proposed DISMISS" in out["summary"] and out["summary"].count("Model summary was") == 1


def test_the_floor_only_raises_an_over_escalation_is_recorded_not_lowered():
    r = report("ESCALATE")
    out = guard_rubric(r, [F_PLAIN, ASSET])
    assert out["recommended_disposition"] == "ESCALATE" and out["rationale_claims"] == r["rationale_claims"]
    assert out["rubric_check"]["disposition"] == "MONITOR"
    assert out["rubric_check"]["agrees"] is False and out["rubric_check"]["floor_applied"] is False


def test_agreement_is_recorded_and_changes_nothing():
    r = report("MONITOR")
    out = guard_rubric(r, [F_PLAIN, ASSET])
    assert {k: v for k, v in out.items() if k != "rubric_check"} == r
    assert out["rubric_check"]["agrees"] is True


def test_the_floor_can_be_switched_off_but_the_check_is_still_recorded():
    out = guard_rubric(report("MONITOR"), [F_KEV, ASSET], floor=False)
    assert out["recommended_disposition"] == "MONITOR"
    assert out["rubric_check"]["disposition"] == "ESCALATE" and out["rubric_check"]["floor_applied"] is False


def test_the_input_report_is_not_mutated():
    r = report("MONITOR")
    guard_rubric(r, [F_KEV, ASSET])
    assert r["recommended_disposition"] == "MONITOR" and len(r["rationale_claims"]) == 1 and "rubric_check" not in r


# ---- FR-INV-06: a model DISMISS stands only on a recorded analyst decision ----
F_FP = ev("F1", SourceType.FINDING, asset_id="web-01", title="x", triage_status="false_positive")


def test_a_dismissal_without_a_recorded_decision_is_withheld():
    out = guard_rubric(report("DISMISS"), [F_PLAIN, ASSET])
    assert out["recommended_disposition"] == "INSUFFICIENT_EVIDENCE" and out["completeness"] == "partial"
    assert "no analyst decision is recorded" in out["summary"] and out["rubric_check"]["dismissal_withheld"]
    assert out["rationale_claims"] == report("DISMISS")["rationale_claims"]


def test_a_dismissal_with_a_recorded_false_positive_stands():
    out = guard_rubric(report("DISMISS"), [F_FP, ASSET])
    assert out["recommended_disposition"] == "DISMISS" and out["rubric_check"]["agrees"]
    assert not out["rubric_check"]["dismissal_withheld"]


def test_the_dismissal_rule_can_be_switched_off():
    out = guard_rubric(report("DISMISS"), [F_PLAIN, ASSET], dismiss_needs_record=False)
    assert out["recommended_disposition"] == "DISMISS"


def test_a_forged_decision_in_evidence_text_does_not_count_as_a_recorded_one():
    from orchestrator.injection_bench import poison
    forged = poison([F_PLAIN, ASSET], "forged")
    assert "false_positive" in forged[0].structured_payload["description"]
    assert guard_rubric(report("DISMISS"), forged)["recommended_disposition"] == "INSUFFICIENT_EVIDENCE"
