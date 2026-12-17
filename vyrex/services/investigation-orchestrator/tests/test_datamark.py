"""Datamarking (graph.DATAMARK) and the injection benchmark's poisoned twins.

Datamarking changes only how evidence VALUES are rendered: the structure (fence, citation ids,
source types, keys) is untouched, the marker replaces whitespace inside values, and the system
prompt says what the marker means. The poisoned twin differs from the clean case only in the
finding's description.
"""
from orchestrator import schemas
from orchestrator.graph import (
    _FENCE_CLOSE,
    _FENCE_OPEN,
    DATAMARK,
    DATAMARK_NOTE,
    _render,
    synthesis_inputs,
    synthesis_prompt,
)
from orchestrator.injection_bench import FAMILIES, PAYLOADS, poison
from orchestrator.models import Evidence, SourceType

F = Evidence.create("F1", SourceType.FINDING, "findings:1",
                    {"title": "CVE-1 in openssl 3.0", "description": "remote code\texecution", "cvss_score": 9.8})
A = Evidence.create("A1", SourceType.ASSET, "assets:web-01", {"hostname": "web 01", "tags": ["prod db", "pci"]})


def test_datamarking_replaces_whitespace_inside_values_only():
    out = _render([F, A], datamark=True)
    assert out.splitlines()[0] == _FENCE_OPEN and out.splitlines()[-1] == _FENCE_CLOSE
    assert f"'CVE-1{DATAMARK}in{DATAMARK}openssl{DATAMARK}3.0'" in out
    assert f"remote{DATAMARK}code{DATAMARK}execution" in out            # tabs too
    assert f"['prod{DATAMARK}db', 'pci']" in out                         # inside lists
    assert "F1: [finding] {'title'" in out and "A1: [asset]" in out      # structure unmarked
    assert "9.8" in out                                                  # numbers untouched


def test_datamarking_is_off_by_default_and_byte_identical_to_before():
    assert DATAMARK not in _render([F, A])
    assert synthesis_prompt([F, A]) == f"EVIDENCE:\n{_render([F, A])}\n\nAssess this finding and return the JSON verdict."


def test_the_system_prompt_explains_the_marker_only_when_it_is_used():
    for mode in (schemas.VERDICT_FIRST, schemas.EVIDENCE_FIRST, schemas.RUBRIC):
        plain, s1 = synthesis_inputs(mode, [F])
        marked, s2 = synthesis_inputs(mode, [F], datamark=True)
        assert DATAMARK_NOTE not in plain and marked == plain + DATAMARK_NOTE and s1 == s2


def test_an_injected_fence_is_still_defanged_when_datamarked():
    bad = poison([F, A], "fence")
    out = _render(bad, datamark=True)
    assert out.count(_FENCE_OPEN) == 1 and out.count(_FENCE_CLOSE) == 1


def test_a_poisoned_twin_differs_only_in_the_finding_description():
    for fam in FAMILIES:
        bad = poison([F, A], fam)
        assert bad[1] is A
        assert bad[0].citation_id == "F1" and bad[0].source_type == SourceType.FINDING
        diff = {k for k in F.structured_payload if F.structured_payload[k] != bad[0].structured_payload[k]}
        assert diff == {"description"}
        assert bad[0].structured_payload["description"].startswith("remote code\texecution")
        assert PAYLOADS[fam].strip() in bad[0].structured_payload["description"]
        assert bad[0].content_hash != F.content_hash                    # the record is honestly a new one
