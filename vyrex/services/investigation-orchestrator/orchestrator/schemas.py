"""The JSON schema handed to the model for synthesis, per case.

WHY THIS EXISTS (2026-12-15)
----------------------------
The benchmark (docs/AGENT-ORCHESTRATION.md) found two 3B models abstaining on 12/12 cases
and citing nothing, even with three-tool corroboration and a C2 indicator. Prompt tuning was
rightly declined: it tunes against the symptom being measured. This module changes the
STRUCTURE of the task instead, in two ways that do not depend on wording:

1. **Evidence before verdict.** With constrained decoding the model generates fields in
   schema order. The pydantic model lists ``recommended_disposition`` second, so the model
   had to commit to a verdict before writing a single claim. With nothing written yet, the
   safe choice for a small model is INSUFFICIENT_EVIDENCE. The evidence-first schema puts
   ``rationale_claims`` and ``missing_evidence`` first, and inside each claim the citation
   before the text: pick a record, say what it shows, and only then decide.

2. **Citations constrained to the case's evidence.** ``citation_ids`` items become an enum
   of the ids actually supplied for this case. A fabricated citation cannot be generated at
   all, rather than being dropped afterwards by the validator (which stays, as defence in
   depth for clients that ignore the schema).

The output is still validated against ``SynthesisOutput``; key order does not matter to the
validator. "verdict-first" reproduces the original schema exactly, so the benchmark can
compare the two on identical cases (``--schemas verdict-first,evidence-first``).
"""
from __future__ import annotations

import copy

from .models import SynthesisOutput

VERDICT_FIRST = "verdict-first"
EVIDENCE_FIRST = "evidence-first"
RUBRIC = "evidence-first+rubric"
MODES = (VERDICT_FIRST, EVIDENCE_FIRST, RUBRIC)

_ORDER = ["rationale_claims", "missing_evidence", "recommended_disposition",
          "recommended_severity", "summary", "recommended_next_steps"]

# Added to the system prompt with the evidence-first schema: it names the order the schema
# already enforces, so the instruction and the grammar agree. It adds no new rule.
EVIDENCE_FIRST_NOTE = (
    " Work in this order: first state what the relevant evidence records show, one claim per "
    "point, each citing its record; then list what is missing; only then choose the "
    "disposition and severity that those claims support."
)


# The decision procedure of the pre-registered labelling rubric (docs/LABELLING-RUBRIC.md
# v2, sections 3-7), condensed but not reworded in substance. The model is otherwise never
# told what ESCALATE / MONITOR / DISMISS mean; the human labellers are. Giving the model the
# SAME task definition is not tuning it toward labels: the rubric was fixed before any
# label existed and is not edited here. Measured 2026-12-15 (benchmark, 12 cases, two 3B
# models): evidence-first alone fixed grounding (0/12 -> 12/12 cited) but both models still
# abstained 12/12; this note tests whether the missing task definition is the cause.
RUBRIC_VERSION = "labelling-rubric-v2"
RUBRIC_NOTE = (
    " Decide with this procedure, in order, stopping at the first rule that fires: "
    "(1) If a competent analyst could not decide from the evidence (unknown asset, a rule "
    "fired with no observable, contradictory evidence), INSUFFICIENT_EVIDENCE, and name the "
    "missing evidence. A case that is merely hard is not insufficient. "
    "(2) False positive, not applicable, accepted risk or known-good activity: DISMISS. "
    "(3) ESCALATE when at least one holds: the CVE is in CISA KEV on a running, reachable "
    "asset; confirmed malicious activity (an IOC match, a C2 indicator, or a detection of "
    "activity malicious by nature such as a reverse shell or credential dumping); two or "
    "more tools corroborate a serious event and at least one source asserts malicious "
    "activity at better than low confidence; demonstrated access on an internet-exposed "
    "asset; a critical internet-exposed asset with a remotely exploitable CVSS >= 7.0. "
    "Do not escalate on severity alone. "
    "(4) Real but not urgent (no exploitation signal, unreachable, low-value asset, "
    "anomalous but not malicious): MONITOR. "
    "Signal precedence: confirmed malicious activity, then known exploitation, then "
    "reachability, then asset criticality, then corroboration, then intrinsic severity. "
    "An indicator whose own record says low confidence does not by itself make an event "
    "malicious."
)


def synthesis_schema(mode: str, evidence_ids: list[str] | None = None) -> dict:
    base = SynthesisOutput.model_json_schema()
    if mode == VERDICT_FIRST:
        return base
    if mode not in (EVIDENCE_FIRST, RUBRIC):
        raise ValueError(f"unknown synthesis schema mode {mode!r}; one of {MODES}")
    s = copy.deepcopy(base)
    props = s["properties"]
    s["properties"] = {k: props[k] for k in _ORDER if k in props} | \
                      {k: v for k, v in props.items() if k not in _ORDER}
    # Every field REQUIRED, in this order. Grammar builders (llama.cpp's, which Ollama
    # also uses) emit required properties before optional ones; with the claims optional
    # (they default to an empty list) the verdict would come first again, silently undoing
    # the reordering. An empty list still satisfies "required" when there is nothing to cite.
    s["required"] = list(s["properties"])
    claim = s["$defs"]["Claim"]
    cp = claim["properties"]
    claim["properties"] = {"citation_ids": cp["citation_ids"], "text": cp["text"]}
    if evidence_ids:
        claim["properties"]["citation_ids"]["items"] = {"type": "string", "enum": sorted(set(evidence_ids))}
    return s
