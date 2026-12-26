"""The rubric's decision procedure as rules (orchestrator/rubric_rules.py): first rule wins, every
verdict names its rule and cites the evidence it rests on."""
from orchestrator import rubric_rules as RR
from orchestrator.models import Evidence, SourceType


def ev(cid, st, **p):
    return Evidence.create(cid, st, f"x:{cid}", p)


F = lambda **p: ev("F1", SourceType.FINDING, asset_id="web-01", **p)            # noqa: E731
def A(**p):
    return ev("A1", SourceType.ASSET, **{"internet_exposed": "False", "environment": "prod", "criticality": "0.5", **p})


def test_unknown_asset_is_insufficient():
    r = RR.decide([F(title="x")])
    assert r["disposition"] == "INSUFFICIENT_EVIDENCE" and r["citations"] == ["F1"]


def test_an_unrecorded_exposure_is_a_gap_for_a_weakness_not_for_an_attack():
    """Found by running the real thing: `internet_exposed` is empty until somebody fills it in, and
    the rules then said "not in inventory" about a machine that was, and gave up on every case."""
    known = ev("A1", SourceType.ASSET, host_id="web-01", hostname="web-01", criticality="0.5")
    posture = ev("A2", SourceType.COMPLIANCE, failed=1, total=11)
    r = RR.decide([F(kev="True", cve_id="CVE-1", source_tool="nuclei"), known, posture])
    assert r["disposition"] == "INSUFFICIENT_EVIDENCE" and r["rule"] == "§7 exposure not recorded"
    assert "reached from the internet" in r["reason"] and r["citations"] == ["F1", "A1"]
    ioc = ev("I1", SourceType.THREAT_INTEL, indicator="203.0.113.45", tags=[])
    assert RR.decide([F(source_tool="misp"), known, ioc])["disposition"] == "ESCALATE"
    assert RR.decide([F(source_tool="sigma", title="New Cron File Created"), known])["disposition"] == "MONITOR"
    assert RR.decide([F(source_tool="sigma"), posture])["rule"] == "§7 unknown asset"


def test_a_touched_decoy_escalates_whatever_its_technique():
    t = ev("T1", SourceType.ATTACK_MAPPING, technique="T1552.001")
    f = F(source_tool="sigma", title="Sigma: Decoy File Touched [/opt/billing/.env]")
    bare = ev("A1", SourceType.ASSET, host_id="web-01")          # exposure never recorded
    assert RR.decide([f, bare, t])["disposition"] == "ESCALATE"
    r = RR.decide([f, A(), t])
    assert r["disposition"] == "ESCALATE" and r["citations"] == ["F1"]
    assert RR.decide([F(source_tool="trivy", title="Decoy File Touched"), A(), t])["disposition"] == "MONITOR"


def test_a_recorded_false_positive_is_dismissed():
    assert RR.decide([F(triage_status="false_positive"), A()])["disposition"] == "DISMISS"


def test_kev_on_a_reachable_asset_escalates_but_not_on_a_decommissioned_one():
    assert RR.decide([F(kev="True", cve_id="CVE-1"), A()])["rule"] == "§4 known exploited"
    r = RR.decide([F(kev="True", cve_id="CVE-1"), A(**{"environment": "decommissioned"})])
    assert r["disposition"] == "MONITOR" and "decommissioned" in r["reason"]


def test_a_confident_indicator_escalates_a_low_confidence_one_does_not():
    good = ev("I1", SourceType.THREAT_INTEL, indicator="203.0.113.45", tags=["tlp:amber"], misp_event="C2")
    low = ev("I1", SourceType.THREAT_INTEL, indicator="203.0.113.7", tags=["confidence:low"])
    r = RR.decide([F(source_tool="misp"), A(), good])
    assert r["disposition"] == "ESCALATE" and r["citations"] == ["F1", "I1"]
    r = RR.decide([F(source_tool="misp"), A(), low])
    assert r["disposition"] == "MONITOR" and "low-confidence" in r["reason"] and "I1" in r["citations"]


def test_a_detection_of_a_malicious_technique_escalates_an_inventory_finding_does_not():
    t = ev("T1", SourceType.ATTACK_MAPPING, technique="T1571")
    assert RR.decide([F(source_tool="sigma"), A(), t])["rule"] == "§4 malicious-by-nature detection"
    assert RR.decide([F(source_tool="trivy"), A(), t])["disposition"] == "MONITOR"
    benign = ev("T1", SourceType.ATTACK_MAPPING, technique="T1082")       # system discovery
    assert RR.decide([F(source_tool="sigma"), A(), benign])["disposition"] == "MONITOR"


def test_a_critical_exposed_asset_with_high_cvss_escalates():
    r = RR.decide([F(cvss_score="9.8"), A(**{"criticality": "0.9", "internet_exposed": "True"})])
    assert r["rule"] == "§4 critical exposed asset" and r["citations"] == ["F1", "A1"]


def test_order_matters_kev_before_indicator():
    i = ev("I1", SourceType.THREAT_INTEL, indicator="203.0.113.45", tags=[])
    assert RR.decide([F(kev="true", cve_id="CVE-1"), A(), i])["rule"] == "§4 known exploited"


def test_adjudication_agreement_stands_disagreement_goes_to_an_analyst():
    rules = {"disposition": "ESCALATE", "rule": "§4 confirmed malicious (indicator)", "reason": "C2", "citations": []}
    assert RR.adjudicate("ESCALATE", rules)["verdict"] == "ESCALATE"
    d = RR.adjudicate("DISMISS", rules)
    assert d["verdict"] == "NEEDS_ANALYST" and not d["agrees"] and "DISMISS" in d["note"] and "ESCALATE" in d["note"]
