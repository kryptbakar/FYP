"""FR-DET-03 rewrites (variants.py) and the verdict marker (robustness.py). Standard library only."""
from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import robustness as R  # noqa: E402
import variants as V  # noqa: E402

RULE = ('alert http any any -> any any (msg:"VYREX-GEN CVE-2099-0001 probe"; flow:established,to_server; '
        'http.method; content:"GET"; http.uri; content:"/cgi-bin/vuln.cgi?"; http.uri; content:"cmd=id"; '
        'reference:cve,2099-0001; classtype:web-application-attack; '
        'metadata:generated_by vyrex-nuclei2suricata, nuclei_template CVE-2099-0001; sid:9199900; rev:2;)')


def req(rule: str) -> tuple[dict, dict]:
    p = V.parse_rule(rule)
    return V.base_request(p), p["parts"]


# --- status thresholds ---------------------------------------------------------------------------

def test_three_variants_are_needed_to_judge_a_rule():
    assert R.MIN_VARIANTS == 3
    assert R.status(True, {}) == "too-few-variants"
    assert R.status(True, {"pct-encode": True, "dot-segment": True}) == "too-few-variants"
    assert R.status(True, {"pct-encode": False, "dot-segment": False}) == "too-few-variants"
    assert R.status(True, {"a": True, "b": True, "c": True}) == "robust"


def test_missing_every_variant_is_unproven_and_some_is_partial():
    assert R.status(True, {"a": False, "b": False, "c": False}) == "unproven"
    assert R.status(True, {"a": False, "b": True, "c": False, "d": False}) == "partial"


def test_no_baseline_means_untestable_whatever_the_variants():
    assert R.status(False, {"a": True, "b": True, "c": True}) == "untestable"
    assert R.status(None, {}) == "untestable"


def test_verdicts_recomputes_a_missing_status_with_the_same_thresholds():
    rep = {"per_rule": [{"sid": 1, "baseline": True, "variants": {"a": False, "b": False, "c": False}},
                        {"sid": 2, "baseline": True, "variants": {"a": True}, "status": "too-few-variants"}]}
    v = R.verdicts(rep)
    assert v[1]["status"] == "unproven" and v[2]["status"] == "too-few-variants"


# --- the guard: a rewrite that leaves every literal intact tests nothing ---------------------------

def test_rewrite_that_keeps_every_literal_is_detected():
    base, parts = req(RULE)
    assert V.leaves_literals_intact({"req": base}, parts)
    padded = dict(base, path=b"/x/.." + base["path"])            # prefix only: literal unchanged
    assert V.leaves_literals_intact({"req": padded}, parts)
    v = V.variants(base, parts)
    assert v and not any(V.leaves_literals_intact(x, parts) for x in v.values())


def test_every_generated_family_breaks_a_literal_for_single_segment_paths():
    rule = RULE.replace('http.uri; content:"/cgi-bin/vuln.cgi?"; http.uri; content:"cmd=id"; ',
                        'http.uri; content:"/boot.ini"; ')
    base, parts = req(rule)
    v = V.variants(base, parts)
    # only encoding and letter case edit inside "/boot.ini"; "/./boot.ini" etc. would keep it whole
    assert list(v) == ["pct-encode", "pct-all", "pct-lower", "win-case"]
    assert v["win-case"]["req"]["path"] == b"/BOOT.INI"
    assert v["pct-all"]["req"]["path"] == b"/%62%6F%6F%74.%69%6E%69"


def body_rule(*literals: str) -> str:
    parts = "".join(f'http.request_body; content:"{x}"; ' for x in literals)
    return ('alert http any any -> any any (msg:"x"; http.method; content:"POST"; ' + parts +
            'http.uri; content:"/a.php"; sid:9199904; rev:1;)')


def test_an_existing_escape_is_never_edited_inside():
    # %3B -> %3%42 is not the same request (found 2026-12-20: it counted as a miss of good rules)
    base, parts = req(body_rule("a=b%3B%2F"))
    assert V.variants(base, parts)["form-encode"]["req"]["body"] == b"a=%62%3B%2F"


def test_body_kind_decides_which_rewrites_are_equivalent():
    kinds = {"multipart": ["------WebKitFormBoundaryX", "Content-Disposition: form-data; name=\"a\""],
             "xml": ['\"><methodName>x</methodName>', '<?xml version=\"1.0\"?><methodCall>'],
             "php": ["<?php echo 1;"], "json": ['{\"a\":1}'], "other": ["cat /etc/passwd"],
             "form": ['a=O:1:\"B\":1']}
    for kind, lits in kinds.items():
        assert V.body_kind(lits) == kind, kind
    base, parts = req(body_rule("<?xml version=|22|1.0|22|?><methodCall>"))
    v = V.variants(base, parts)
    assert "form-encode" not in v and "xml-space" in v and "xml-quote" in v


def test_multipart_gets_a_new_boundary_and_lower_case_part_headers_but_no_percent_encoding():
    base, parts = req(body_rule("------WebKitFormBoundaryX", "Content-Disposition: form-data|3B| name=|22|f|22|"))
    v = V.variants(base, parts)
    assert b"--vyrexboundary7" in v["mp-boundary"]["req"]["body"]
    assert b"content-disposition" in v["mp-case"]["req"]["body"] and "form-encode" not in v


def test_path_parameters_only_for_java_paths():
    java = RULE.replace('http.uri; content:"/cgi-bin/vuln.cgi?"; http.uri; content:"cmd=id"; ',
                        'http.uri; content:"/jmx-console/"; ')
    assert b";v=1" in V.variants(*req(java))["path-param"]["req"]["path"]
    assert "path-param" not in V.variants(*req(RULE))


def test_decoded_uri_literal_is_matched_in_its_wire_form():
    # http.uri literals are decoded; on the wire "#" and " " are %23 / %20. A rewrite must edit
    # (and the guard must look for) the encoded form, or rules with such literals get no variants.
    rule = RULE.replace('content:"cmd=id"', 'content:"x=#a (b"')
    base, parts = req(rule)
    assert b"x=%23a%20(b" in base["path"]
    assert V.leaves_literals_intact({"req": base}, parts)
    v = V.variants(base, parts)
    assert "pct-encode" in v and "plus-space" in v
    assert b"x=%23a+(b" in v["plus-space"]["req"]["path"]


def test_form_param_swap_breaks_a_literal_spanning_two_body_parameters():
    rule = ('alert http any any -> any any (msg:"x"; http.method; content:"POST"; '
            'http.request_body; content:"action=run&payload=go"; http.uri; content:"/api/run.php"; sid:9199901; rev:1;)')
    base, parts = req(rule)
    v = V.variants(base, parts)
    assert v["form-param-swap"]["req"]["body"] == b"payload=go&action=run"
    assert not V.leaves_literals_intact(v["form-param-swap"], parts)
    assert len(v) >= R.MIN_VARIANTS


def test_json_body_gets_no_form_rewrites():
    rule = ('alert http any any -> any any (msg:"x"; http.method; content:"POST"; '
            'http.request_body; content:"{|22|a|22|:1,|22|b|22|:2}"; sid:9199902; rev:1;)')
    base, parts = req(rule)
    v = V.variants(base, parts)
    assert "form-param-swap" not in v and "form-encode" not in v and "json-space" in v


# --- the metadata marker --------------------------------------------------------------------------

def test_marker_is_written_into_existing_metadata():
    out = R.annotate(RULE, "unproven")
    assert "metadata:generated_by vyrex-nuclei2suricata, nuclei_template CVE-2099-0001, vyrex_robustness unproven;" in out
    assert out.endswith("sid:9199900; rev:2;)") and R.verdict_of(out) == "unproven"


def test_marker_value_has_no_hyphen_and_replaces_an_older_one():
    out = R.annotate(R.annotate(RULE, "unproven"), "too-few-variants")
    assert out.count("vyrex_robustness") == 1 and "vyrex_robustness too_few_variants;" in out
    assert R.verdict_of(out) == "too-few-variants"


def test_marker_is_added_when_the_rule_has_no_metadata():
    rule = 'alert http any any -> any any (msg:"x"; http.uri; content:"/a"; sid:7; rev:1;)'
    assert R.annotate(rule, "robust") == ('alert http any any -> any any (msg:"x"; http.uri; content:"/a"; '
                                          'metadata:vyrex_robustness robust; sid:7; rev:1;)')


def test_unknown_verdict_is_refused():
    try:
        R.annotate(RULE, "fine")
    except ValueError:
        return
    raise AssertionError("an unknown verdict must not be written")


def test_rule_without_a_verdict_is_stamped_untested_not_left_bare():
    assert R.verdict_of(RULE) is None
    assert R.verdict_of(R.stamp_missing(RULE)) == "untested"
    robust = R.annotate(RULE, "robust")
    assert R.stamp_missing(robust) == robust
    assert R.stamp_missing("# comment") == "# comment"


def test_annotate_file_marks_every_rule_and_lists_weak_ones_per_rule():
    other = RULE.replace("sid:9199900", "sid:9199903")
    by_sid = R.verdicts({"per_rule": [{"sid": 9199900, "baseline": True, "variants": {"pct-encode": True},
                                       "caught": 1, "tried": 1, "status": "too-few-variants"}]})
    text, got = R.annotate_file("# head\n" + RULE + "\n" + other + "\n", by_sid)
    lines = text.splitlines()
    assert lines[0] == "# head"
    assert "vyrex_robustness too_few_variants" in lines[1] and "vyrex_robustness untested" in lines[2]
    assert got == {9199900: "too-few-variants", 9199903: "untested"}
    md = R.summary(got, by_sid, "r", "p")
    assert "- sid 9199900: 1/1 fired (pct-encode)" in md and "- sid 9199903" in md


def test_offer_ships_the_verdict_in_rule_and_verification(tmp_path=None):
    import subprocess
    import tempfile
    d = pathlib.Path(tmp_path or tempfile.mkdtemp())
    (d / "res").mkdir()
    (d / "res" / "verified.rules").write_text(RULE + "\n" + RULE.replace("sid:9199900", "sid:9199903") + "\n")
    (d / "res" / "report.json").write_text(json.dumps({"benign_bytes": 1, "benign_pcaps": 1,
                                                        "per_cve": {"CVE-2099-0001": {"fired_by": "nuclei"}}}))
    (d / "compiled.json").write_text(json.dumps([{"status": "compiled", "cve": "CVE-2099-0001", "template": "t",
                                                  "rules": [{"sid": 9199900}, {"sid": 9199903}]}]))
    (d / "rob.json").write_text(json.dumps({"per_rule": [{"sid": 9199900, "baseline": True, "status": "unproven",
                                                          "variants": {"a": False, "b": False, "c": False}}]}))
    offer = pathlib.Path(V.__file__).with_name("offer.py")
    sql = subprocess.run([sys.executable, "-I", str(offer), "--results", str(d / "res"), "--compiled",
                          str(d / "compiled.json"), "--robustness", str(d / "rob.json")],
                         check=True, capture_output=True, text=True).stdout
    ins = [line for line in sql.splitlines() if line.startswith("INSERT")]
    assert "vyrex_robustness unproven;" in ins[0] and '"status": "unproven"' in ins[0]
    assert "vyrex_robustness untested;" in ins[1] and '"status": "untested"' in ins[1]


# Review finding (2026-12-19): an A/B report (variants.py --plan-rules) built its rewrites from the
# OLD rule's literals. param-first/param-swap reorder the query, which breaks the old whole-URI
# literal but leaves the recompiled rule's split literals intact, so the recompiled rule "caught"
# them trivially and was marked robust. sid 9105200 of d2-20261202 -> d2-20261218, verbatim.
PLAN_9105200 = ('alert http any any -> any any (msg:"x"; flow:established,to_server; http.method; content:"GET"; '
                'http.uri.raw; content:"/?username=zyfwp&password=PrOw!aN_fXp"; sid:9105200; rev:1;)')
STAMP_9105200 = ('alert http any any -> any any (msg:"x"; flow:established,to_server; http.method; content:"GET"; '
                 'http.uri; content:"/?"; http.uri; content:"username=zyfwp"; http.uri; '
                 'content:"password=PrOw!aN_fXp"; sid:9105200; rev:2;)')


def test_recheck_drops_rewrites_that_leave_the_stamped_rules_literals_intact():
    by_sid = R.verdicts({"per_rule": [{"sid": 9105200, "baseline": True, "variants": {
        "pct-encode": True, "param-first": True, "param-swap": True}}]})
    assert by_sid[9105200]["status"] == "robust"
    changed = R.recheck(by_sid, PLAN_9105200, STAMP_9105200)
    assert changed == {9105200: "robust -> too-few-variants"}
    assert by_sid[9105200]["families"] == ["pct-encode"] and by_sid[9105200]["tried"] == 1


def test_recheck_keeps_a_verdict_when_plan_and_stamped_rule_are_the_same():
    by_sid = R.verdicts({"per_rule": [{"sid": 9105200, "baseline": True, "variants": {
        "pct-encode": True, "param-first": False, "param-swap": True}}]})
    assert R.recheck(by_sid, PLAN_9105200, PLAN_9105200) == {}
    assert by_sid[9105200]["status"] == "partial"
