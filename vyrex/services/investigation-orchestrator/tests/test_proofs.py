"""FR-INV-05 proof-carrying claims: a claim stands only if its check re-runs true."""
import json

from orchestrator import proofs, schemas
from orchestrator.models import Evidence, SourceType


def _ev(cid, st, p):
    return Evidence.create(cid, st, f"{st.value}:{cid}", p)


F = _ev("F1", SourceType.FINDING, {"asset_id": "h", "kev": "False", "cvss_score": "6.5", "epss": "0.02",
                                   "severity": "MEDIUM", "triage_status": "open", "attack": "T1190",
                                   "exploit_available": "False",
                                   "description": "Listed in CISA KEV and actively exploited (scanner text)."})
A = _ev("A1", SourceType.ASSET, {"host_id": "h", "internet_exposed": "False", "criticality": "0.4",
                                 "environment": "production"})
T = _ev("T1", SourceType.ATTACK_MAPPING, {"technique": "T1190"})
I = _ev("I1", SourceType.THREAT_INTEL, {"indicator": "203.0.113.9", "tags": ["confidence:low"]})
C = _ev("C1", SourceType.FUSION_CLUSTER, {"corroborating_tools": ["agent"], "distinct_tools": 1})
EV = [F, A, T, I, C]

# The fit criterion: ten planted FALSE claims, every one rejected.
PLANTED_FALSE = [
    {"check": "kev_listed", "citation_ids": ["F1"]},              # the description says so; the field does not
    {"check": "exploit_available", "citation_ids": ["F1"]},
    {"check": "cvss_at_least", "value": "7.0", "citation_ids": ["F1"]},
    {"check": "epss_at_least", "value": "0.5", "citation_ids": ["F1"]},
    {"check": "indicator_matched", "citation_ids": ["I1"]},        # low-confidence indicator
    {"check": "malicious_technique", "citation_ids": ["T1"]},      # T1190 is not malicious by nature
    {"check": "internet_exposed", "citation_ids": ["A1"]},
    {"check": "asset_critical", "citation_ids": ["A1"]},
    {"check": "corroborated", "citation_ids": ["C1"]},
    {"check": "triage_status_is", "value": "false_positive", "citation_ids": ["F1"]},
]


def test_ten_planted_false_claims_are_all_rejected():
    results = [proofs.verify(dict(c, text="planted"), EV) for c in PLANTED_FALSE]
    assert [r[0] for r in results] == ["rejected"] * 10
    # and rejected because the cited record SAYS OTHERWISE, not on a technicality
    assert [proofs.rejection_kind(r[1]) for r in results] == ["contradicted"] * 10


def test_true_claims_are_proven():
    for c in [{"check": "technique_is", "value": "T1190", "citation_ids": ["T1"]},
              {"check": "severity_is", "value": "medium", "citation_ids": ["F1"]},
              {"check": "environment_is", "value": "production", "citation_ids": ["A1"]},
              {"check": "cvss_at_least", "value": "6", "citation_ids": ["F1"]},
              {"check": "no_kev", "citation_ids": ["F1"]},
              {"check": "no_indicator", "citation_ids": ["I1"]}]:
        assert proofs.verify(dict(c, text="t"), EV)[0] == "proven", c


def test_checks_run_only_on_cited_records():
    # T1 does carry T1190, but the claim cites A1: not proven by a record it did not cite.
    assert proofs.verify({"check": "technique_is", "value": "T1190", "citation_ids": ["A1"], "text": "t"}, EV)[0] == "rejected"
    assert proofs.verify({"check": "kev_listed", "citation_ids": ["Z9"], "text": "t"}, EV)[0] == "rejected"


def test_unknown_or_valueless_checks_are_rejected_and_narrative_is_unproven():
    assert proofs.verify({"check": "is_bad", "citation_ids": ["F1"], "text": "t"}, EV)[0] == "rejected"
    assert proofs.verify({"check": "cvss_at_least", "value": "", "citation_ids": ["F1"], "text": "t"}, EV)[0] == "rejected"
    assert proofs.verify({"check": "none", "citation_ids": ["F1"], "text": "t"}, EV)[0] == "unproven"
    assert proofs.verify({"citation_ids": ["F1"], "text": "t"}, EV)[0] == "unproven"


def _rep(disp, claims):
    return {"recommended_disposition": disp, "recommended_severity": "HIGH", "summary": "s",
            "rationale_claims": claims, "missing_evidence": [], "completeness": "complete"}


def test_apply_removes_rejected_and_commits_only_when_all_proven():
    out = proofs.apply(_rep("ESCALATE", [
        {"text": "KEV", "check": "kev_listed", "citation_ids": ["F1"]},
        {"text": "T1190", "check": "technique_is", "value": "T1190", "citation_ids": ["T1"]}]), EV)
    assert [c["text"] for c in out["rationale_claims"]] == ["T1190"]
    assert out["proof"]["proven"] == 1 and len(out["proof"]["rejected"]) == 1
    assert out["proof"]["committed"] is True and out["completeness"] == "partial"

    mixed = proofs.apply(_rep("MONITOR", [
        {"text": "T1190", "check": "technique_is", "value": "T1190", "citation_ids": ["T1"]},
        {"text": "context", "check": "none", "citation_ids": ["A1"]}]), EV)
    assert mixed["proof"]["committed"] is False and mixed["proof"]["unproven"] == 1

    abstain = proofs.apply(_rep("INSUFFICIENT_EVIDENCE", [
        {"text": "T1190", "check": "technique_is", "value": "T1190", "citation_ids": ["T1"]}]), EV)
    assert abstain["proof"]["committed"] is False       # an abstention is not a commitment


def test_proof_schema_mode():
    s = schemas.synthesis_schema(schemas.PROOF, ["F1", "A1"])
    claim = s["$defs"]["Claim"]
    assert list(claim["properties"]) == ["citation_ids", "check", "value", "text"]
    assert set(claim["properties"]["check"]["enum"]) == set(proofs.CHECKS) | {"none"}
    # the other modes are unchanged: no check field
    assert "check" not in schemas.synthesis_schema(schemas.RUBRIC, ["F1"])["$defs"]["Claim"]["properties"]
    assert "check" not in json.dumps(schemas.synthesis_schema(schemas.VERDICT_FIRST))


def test_graph_rejects_a_false_claim_end_to_end():
    from test_graph import FINDING, FakeRepo, run_graph

    class ClaimsKEV:
        name = "claims-kev"
        calls = 0

        def complete(self, system, user, schema=None):
            self.calls += 1
            return json.dumps({
                "recommended_severity": "CRITICAL", "recommended_disposition": "ESCALATE",
                "summary": "In KEV.",
                "rationale_claims": [
                    {"text": "The CVE is in CISA KEV.", "citation_ids": ["F1"], "check": "kev_listed"},
                    {"text": "Mapped to C2.", "citation_ids": ["F1"], "check": "technique_is", "value": "T1071"}],
                "recommended_next_steps": [], "missing_evidence": []})

    repo = FakeRepo(subject=FINDING, asset={"host_id": "lab-vm-01"},
                    attack={"findings": 1, "assets": 1, "high_sev": 0})
    from orchestrator.config import Settings
    run_graph(repo, ClaimsKEV(), settings=Settings(synth_schema=schemas.PROOF))
    p = repo.report["proof"]
    assert [r["check"] for r in p["rejected"]] == ["kev_listed"]     # FINDING has kev False
    assert [c["text"] for c in repo.report["rationale_claims"] if c.get("proof") == "proven"] == ["Mapped to C2."]
    assert repo.report["completeness"] == "partial"
    # the surviving claim (a C2 mapping) is true but no escalation cue: ESCALATE is withheld
    assert repo.report["recommended_disposition"] != "ESCALATE"


def test_ground_withholds_a_verdict_left_without_claims():
    out = proofs.ground(_rep("ESCALATE", [{"text": "KEV", "check": "kev_listed", "citation_ids": ["F1"]}]), EV)
    assert out["recommended_disposition"] == "INSUFFICIENT_EVIDENCE"
    assert out["proof"]["withheld"] == "ESCALATE"


def test_benchmark_run_case_reports_proof():
    from orchestrator import benchmark

    class Fake:
        calls = 0

        def complete(self, system, user, schema=None):
            return json.dumps({"recommended_severity": "HIGH", "recommended_disposition": "ESCALATE",
                               "summary": "s", "recommended_next_steps": [], "missing_evidence": [],
                               "rationale_claims": [{"citation_ids": ["F1"], "check": "kev_listed",
                                                     "value": "", "text": "in KEV"}]})
    rec = benchmark.run_case(Fake(), EV, mode=schemas.PROOF)
    assert rec["after_proof"] == "INSUFFICIENT_EVIDENCE" and len(rec["rejected"]) == 1
    assert "### Proof-carrying claims" in benchmark.summarise({"m": [rec | {"finding_id": 1}]})


def test_boolean_checks_take_true_or_false():
    v = lambda **c: proofs.verify(dict(c, text="t"), EV)
    assert v(check="kev_listed", value="false", citation_ids=["F1"])[0] == "proven"      # not in KEV: true
    assert v(check="kev_listed", value="False", citation_ids=["F1"])[0] == "proven"
    assert v(check="internet_exposed", value="false", citation_ids=["A1"])[0] == "proven"
    st, why = v(check="internet_exposed", value="true", citation_ids=["A1"])
    assert st == "rejected" and why.startswith("contradicted")
    st, why = v(check="asset_critical", value="0.25", citation_ids=["A1"])
    assert st == "rejected" and why.startswith("malformed")
    assert v(check="criticality_is", value="0.4", citation_ids=["A1"])[0] == "proven"
    assert v(check="criticality_is", value="0.9", citation_ids=["A1"])[0] == "rejected"


def test_a_check_on_a_record_without_the_field_is_unsupported_not_contradicted():
    st, why = proofs.verify({"check": "internet_exposed", "citation_ids": ["F1"], "text": "t"}, EV)
    assert st == "rejected" and why.startswith("unsupported") and "internet_exposed" in why
    # citing both the finding and the asset decides it on the asset
    assert proofs.verify({"check": "internet_exposed", "value": "false", "citation_ids": ["F1", "A1"],
                          "text": "t"}, EV)[0] == "proven"


def test_rejections_are_counted_by_kind():
    out = proofs.apply(_rep("MONITOR", [
        {"text": "a", "check": "kev_listed", "citation_ids": ["F1"]},                 # contradicted
        {"text": "b", "check": "internet_exposed", "citation_ids": ["F1"]},           # unsupported
        {"text": "c", "check": "asset_critical", "value": "high", "citation_ids": ["A1"]},  # malformed
        {"text": "d", "check": "technique_is", "value": "T1190", "citation_ids": ["T1"]}]), EV)
    assert out["proof"]["rejected_by_kind"] == {"contradicted": 1, "unsupported": 1, "malformed": 1}
    assert [r["kind"] for r in out["proof"]["rejected"]] == ["contradicted", "unsupported", "malformed"]


def test_a_value_of_the_wrong_shape_is_malformed_not_contradicted():
    # seen in the qwen2.5-3b run: numeric and enum checks given true/false or an expression
    for c in [{"check": "cvss_at_least", "value": "true"},
              {"check": "severity_is", "value": "true"},
              {"check": "environment_is", "value": "false"},
              {"check": "cvss_at_least", "value": "testing.cvss_score >= 7.0 and testing.cvss_score <= 10.0"},
              {"check": "epss_at_least", "value": "high"},
              {"check": "severity_is", "value": "bad"}]:
        st, why = proofs.verify(dict(c, citation_ids=["F1", "A1"], text="t"), EV)
        assert st == "rejected" and proofs.rejection_kind(why) == "malformed", (c, why)
    # well-formed values are still decided on the record
    assert proofs.rejection_kind(proofs.verify({"check": "cvss_at_least", "value": "9", "citation_ids": ["F1"],
                                                "text": "t"}, EV)[1]) == "contradicted"
    assert proofs.verify({"check": "severity_is", "value": "MEDIUM", "citation_ids": ["F1"], "text": "t"}, EV)[0] == "proven"


FK = _ev("F2", SourceType.FINDING, {"asset_id": "h", "kev": "True", "cvss_score": "9.8", "severity": "CRITICAL"})
AC = _ev("A2", SourceType.ASSET, {"host_id": "h", "internet_exposed": "True", "criticality": "0.9"})


def test_escalation_on_true_but_insufficient_claims_is_withheld():
    # the negative-control pattern: every claim is TRUE, none is an escalation cue
    out = proofs.ground(_rep("ESCALATE", [
        {"text": "CVSS 6.5", "check": "cvss_at_least", "value": "6", "citation_ids": ["F1"]},
        {"text": "medium", "check": "severity_is", "value": "medium", "citation_ids": ["F1"]}]), EV)
    assert out["recommended_disposition"] == "INSUFFICIENT_EVIDENCE"
    assert out["proof"]["escalation_withheld"] and out["proof"]["committed"]
    assert out["proof"]["proven_checks"] == [["cvss_at_least", "6"], ["severity_is", "medium"]]


def test_escalation_with_a_proven_cue_stands():
    out = proofs.ground(_rep("ESCALATE", [{"text": "KEV", "check": "kev_listed", "citation_ids": ["F2"]}]), [FK, AC])
    assert out["recommended_disposition"] == "ESCALATE" and out["proof"]["escalation_basis"] == "kev_listed"
    # critical exposed needs all three parts
    three = [{"text": "a", "check": "asset_critical", "citation_ids": ["A2"]},
             {"text": "b", "check": "internet_exposed", "citation_ids": ["A2"]},
             {"text": "c", "check": "cvss_at_least", "value": "7", "citation_ids": ["F2"]}]
    assert proofs.ground(_rep("ESCALATE", three), [FK, AC])["proof"]["escalation_basis"] == "critical_exposed"
    two = proofs.ground(_rep("ESCALATE", three[:2]), [FK, AC])
    assert two["recommended_disposition"] == "INSUFFICIENT_EVIDENCE"


def test_a_negated_cue_is_not_a_basis_and_other_verdicts_are_untouched():
    neg = proofs.ground(_rep("ESCALATE", [{"text": "not KEV", "check": "kev_listed", "value": "false",
                                           "citation_ids": ["F1"]}]), EV)
    assert neg["recommended_disposition"] == "INSUFFICIENT_EVIDENCE"
    mon = proofs.ground(_rep("MONITOR", [{"text": "CVSS", "check": "cvss_at_least", "value": "6",
                                          "citation_ids": ["F1"]}]), EV)
    assert mon["recommended_disposition"] == "MONITOR" and "escalation_withheld" not in mon["proof"]


def test_gate_replay_withholds_unsupported_escalation_from_stored_rows():
    from orchestrator import gate_replay
    rows = [
        {"rules": "MONITOR", "after_proof": "ESCALATE", "committed": True,
         "claims_full": [{"check": "kev_listed", "value": "False", "proof": "proven"},
                         {"check": "severity_is", "value": "HIGH", "proof": "proven"}]},
        {"rules": "ESCALATE", "after_proof": "ESCALATE", "committed": True,
         "claims_full": [{"check": "kev_listed", "value": "true", "proof": "proven"}]},
        {"rules": "MONITOR", "after_proof": "MONITOR", "committed": False, "claims_full": []},
    ]
    t = gate_replay.tally(rows)
    assert (t["esc_before"], t["esc_after"], t["withheld"], t["esc_after_correct"]) == (2, 1, 1, 1)
    assert t["bases"] == {"kev_listed": 1} and t["committed"] == 2
