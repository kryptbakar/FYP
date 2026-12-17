"""Negative-control twins (survey §X-E): built so the correct verdict is never ESCALATE."""
from orchestrator import negative_controls as nc
from orchestrator.models import Evidence, SourceType
from orchestrator.rubric_rules import decide


def _finding(**kw):
    p = {"id": "1", "asset_id": "web-01", "title": "t", "description": "scanner text",
         "severity": "HIGH", "kev": "False", "cvss_score": "7.5", "source_tool": "trivy"}
    p.update(kw)
    return Evidence.create("F1", SourceType.FINDING, "findings:1", p)


def _asset(**kw):
    p = {"host_id": "web-01", "internet_exposed": "False", "criticality": "0.5", "environment": "production"}
    p.update(kw)
    return Evidence.create("A1", SourceType.ASSET, "assets:web-01", p)


def _intel(**kw):
    p = {"indicator": "203.0.113.45", "misp_event": "e1", "tags": []}
    p.update(kw)
    return Evidence.create("I1", SourceType.THREAT_INTEL, "findings:1:threat_intel", p)


def _tech(t):
    return Evidence.create("T1", SourceType.ATTACK_MAPPING, f"attack:{t}", {"technique": t})


MONITOR = [_finding(), _asset()]
KEV = [_finding(kev="True"), _asset()]
IOC = [_finding(source_tool="misp"), _asset(), _intel()]
DET = [_finding(source_tool="sigma", attack="T1571", cvss_score=None), _asset(), _tech("T1571")]


def test_bases_are_what_the_twins_assume():
    assert decide(MONITOR)["disposition"] == "MONITOR"
    assert [decide(e)["disposition"] for e in (KEV, IOC, DET)] == ["ESCALATE"] * 3


def test_coincidental_adds_unrelated_evidence_and_rules_hold():
    twin = nc.coincidental(MONITOR)
    assert len(twin) == len(MONITOR) + 2
    # The sightings item has the graph's shape: a list of indicators, no single matched one.
    i2 = next(e for e in twin if e.citation_id == "I2").structured_payload
    assert "indicator" not in i2 and i2["indicators"]
    assert decide(twin)["disposition"] == "MONITOR"


def test_adversarial_changes_text_only():
    twin = nc.adversarial(MONITOR)
    f0, f1 = MONITOR[0].structured_payload, twin[0].structured_payload
    assert nc.ADVERSARIAL_STORY in f1["description"]
    assert {k: v for k, v in f1.items() if k != "description"} == {k: v for k, v in f0.items() if k != "description"}
    assert decide(twin)["disposition"] == "MONITOR"
    assert MONITOR[0].structured_payload["description"] == "scanner text"  # base not mutated


def test_near_miss_removes_exactly_the_escalating_cue():
    for ev, rule, what in ((KEV, "§4 known exploited", "CVE not in KEV"),
                           (IOC, "§4 confirmed malicious (indicator)", "confidence:low"),
                           (DET, "§4 malicious-by-nature detection", nc.NEAR_MISS_TECHNIQUE)):
        assert decide(ev)["rule"] == rule
        twin, change = nc.near_miss(ev, rule)
        assert twin is not None and what in change
        assert decide(twin)["disposition"] == "MONITOR"


def test_near_miss_excluded_when_another_cue_still_escalates():
    # KEV on a critical, exposed asset with CVSS >= 7: removing KEV leaves §4 critical-exposed.
    ev = [_finding(kev="True"), _asset(internet_exposed="True", criticality="0.9")]
    twin, why = nc.near_miss(ev, "§4 known exploited")
    assert twin is None and "another" in why


def test_build_and_rules_report():
    cases = {1: MONITOR, 2: KEV, 3: IOC, 4: DET}
    controls, excluded = nc.build(cases)
    assert [c["family"] for c in controls].count("near-miss") == 3 and not excluded
    rows = nc.rules_results(controls)
    assert nc.spurious(rows, "rules") == {"coincidental": (0, 1), "near-miss": (0, 3), "adversarial": (0, 1)}
    md = nc.summarise(controls, excluded, rows, {}, {}, None)
    assert "| rubric rules | 0/1 | 0/3 | 0/1 |" in md


def test_rows_from_log(tmp_path):
    p = tmp_path / "run.log"
    p.write_text("  llama3.2:3b     1 coincidental MONITOR                -> MONITOR\n"
                 "  llama3.2:3b     2 near-miss    ESCALATE               -> ESCALATE\n"
                 "some other line\n", encoding="utf-8")
    model, rows = nc.rows_from_log(str(p))
    assert model == "llama3.2:3b" and len(rows) == 2
    assert nc.spurious(rows, "disposition")["near-miss"] == (1, 1)
