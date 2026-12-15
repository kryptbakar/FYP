"""The per-case synthesis schema (orchestrator/schemas.py).

Pins the two structural changes: evidence-first field order, and citations limited to the
case's own evidence ids. Also that the original verdict-first schema is reproduced exactly,
so benchmark comparisons stay like-for-like.
"""
from __future__ import annotations

import json

import pytest

from orchestrator import llm as llm_mod
from orchestrator import schemas
from orchestrator.graph import SYSTEM, synthesis_inputs
from orchestrator.models import Evidence, SourceType, SynthesisOutput


def _ev(cid: str) -> Evidence:
    return Evidence.create(cid, SourceType.FINDING, f"findings:{cid}", {"title": "x"})


def test_verdict_first_is_the_original_schema():
    assert schemas.synthesis_schema(schemas.VERDICT_FIRST, ["F1"]) == SynthesisOutput.model_json_schema()


def test_evidence_first_puts_claims_before_the_verdict():
    s = schemas.synthesis_schema(schemas.EVIDENCE_FIRST, ["F1", "C1"])
    order = list(s["properties"])
    assert order.index("rationale_claims") < order.index("recommended_disposition")
    assert order.index("missing_evidence") < order.index("recommended_disposition")
    assert list(s["$defs"]["Claim"]["properties"]) == ["citation_ids", "text"]
    assert set(order) == set(SynthesisOutput.model_json_schema()["properties"])   # nothing lost
    # all required, in order: grammar builders put required fields before optional ones
    assert s["required"] == order


def test_citations_are_limited_to_the_cases_evidence_ids():
    s = schemas.synthesis_schema(schemas.EVIDENCE_FIRST, ["F1", "C1", "F1"])
    assert s["$defs"]["Claim"]["properties"]["citation_ids"]["items"]["enum"] == ["C1", "F1"]
    assert "enum" not in json.dumps(SynthesisOutput.model_json_schema()["$defs"]["Claim"])   # base untouched


def test_unknown_mode_is_refused():
    with pytest.raises(ValueError):
        schemas.synthesis_schema("vibes", ["F1"])


def test_graph_inputs_add_the_ordering_note_only_for_evidence_first():
    sys_v1, sch_v1 = synthesis_inputs(schemas.VERDICT_FIRST, [_ev("F1")])
    assert sch_v1 is None        # the client then sends the original schema unchanged
    sys_v2, sch = synthesis_inputs(schemas.EVIDENCE_FIRST, [_ev("F1"), _ev("A1")])
    assert sys_v1 == SYSTEM and sys_v2 == SYSTEM + schemas.EVIDENCE_FIRST_NOTE
    assert sch["$defs"]["Claim"]["properties"]["citation_ids"]["items"]["enum"] == ["A1", "F1"]


def test_the_schema_reaches_the_model_client():
    seen = {}

    class Spy(llm_mod.FakeLLM):
        def complete(self, system, user, schema=None):
            seen["schema"] = schema
            return super().complete(system, user, schema)

    _, sch = synthesis_inputs(schemas.EVIDENCE_FIRST, [_ev("F1")])
    out, err = llm_mod.synthesize(Spy(), SYSTEM, "EVIDENCE:\nF1: KEV\n", sch)
    assert err is None and out is not None and seen["schema"] is sch


def test_openai_compatible_client_sends_the_schema_in_the_servers_form():
    sch = {"type": "object"}
    std = llm_mod.OpenAICompatClient("http://x", "m")._response_format(sch)
    assert std == {"type": "json_schema", "json_schema": {"name": "synthesis", "strict": True, "schema": sch}}
    lcp = llm_mod.OpenAICompatClient("http://x", "m", schema_format="json_object")._response_format(sch)
    assert lcp == {"type": "json_object", "schema": sch}


def test_rubric_mode_adds_the_decision_procedure_to_the_evidence_first_prompt():
    system, sch = synthesis_inputs(schemas.RUBRIC, [_ev("F1")])
    assert system == SYSTEM + schemas.EVIDENCE_FIRST_NOTE + schemas.RUBRIC_NOTE
    assert list(sch["properties"])[0] == "rationale_claims"           # same schema as evidence-first
    # the procedure's anchors, so an edit that drops one is caught
    for anchor in ("INSUFFICIENT_EVIDENCE", "DISMISS", "ESCALATE", "MONITOR", "CISA KEV",
                   "Do not escalate on severity alone", "merely hard"):
        assert anchor in schemas.RUBRIC_NOTE
