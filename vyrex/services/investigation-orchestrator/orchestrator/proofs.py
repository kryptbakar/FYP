"""FR-INV-05: proof-carrying claims.

A citation proves that a record exists, not that it supports the claim. "CVE-2024-3094 is in
CISA KEV [F1]" cites a real record whose `kev` field says False, and the citation check
passes. Measured 2026-12-18 (negative controls, AGENT-ORCHESTRATION section 7): a causal
story in a finding's text made llama3.2:3b escalate 26 of 33 MONITOR cases, every claim
properly cited.

So a claim may carry a CHECK from a closed vocabulary, and the validator re-executes it
against the structured fields of the evidence the claim cites (never against free text):

  claim accepted  its check re-runs true on a cited record that carries the checked field
  claim rejected  removed from the report, kept in `proof.rejected` with its kind:
                  contradicted (the cited record says otherwise), unsupported (no cited record
                  carries the field: a mis-citation), malformed (unknown check, missing value)
  claim unproven  no check (narrative): kept, counted, never promoted to proven

A report COMMITS when its verdict is a decision (ESCALATE, MONITOR or DISMISS) and every
surviving claim is proven. Rejections make the report partial. Nothing here asks a model
whether a claim is true: each check is a few lines of arithmetic on stored fields.
"""
from __future__ import annotations

from .models import Disposition, SourceType
from .rubric_rules import MALICIOUS_BY_NATURE, UNREACHABLE, _num, _truthy

NONE = "none"


def _p(e) -> dict:
    return e.structured_payload or {}


def _technique(e) -> str:
    p = _p(e)
    return str(p.get("technique") or p.get("attack") or "").strip()


def _confident_indicator(e) -> bool:
    p = _p(e)
    tags = [str(t).lower() for t in p.get("tags") or []]
    return e.source_type == SourceType.THREAT_INTEL and bool(p.get("indicator")) and "confidence:low" not in tags


# name -> (needs a value?, predicate(evidence_record, value) -> bool, what it means, fields read)
# A check WITHOUT a value is boolean: its value may be "true" (the default) or "false", which
# asserts the opposite ("kev_listed false" = the CVE is not in KEV). Any other value is
# malformed. A check is only ever decided on a cited record that CARRIES the fields it reads:
# a claim about exposure that cites the finding record is unsupported, not contradicted.
VOCAB = {
    "kev_listed": (False, lambda e, v: _truthy(_p(e).get("kev")), "the CVE is in CISA KEV", ("kev",)),
    "exploit_available": (False, lambda e, v: _truthy(_p(e).get("exploit_available")),
                          "a public exploit exists", ("exploit_available",)),
    "cvss_at_least": (True, lambda e, v: _num(_p(e).get("cvss_score"), -1) >= _num(v, 99),
                      "CVSS is at least <value>", ("cvss_score",)),
    "epss_at_least": (True, lambda e, v: _num(_p(e).get("epss"), -1) >= _num(v, 99),
                      "EPSS is at least <value>", ("epss",)),
    "severity_is": (True, lambda e, v: str(_p(e).get("severity") or "").upper() == str(v or "").upper(),
                    "the tool severity is <value>", ("severity",)),
    "triage_status_is": (True, lambda e, v: str(_p(e).get("triage_status") or "").lower() == str(v or "").lower(),
                         "the recorded analyst decision is <value>", ("triage_status",)),
    "indicator_matched": (False, lambda e, v: _confident_indicator(e),
                          "a threat-intel indicator matched, not tagged low-confidence", ("indicator",)),
    "technique_is": (True, lambda e, v: bool(v) and _technique(e).split(".")[0] == str(v).split(".")[0],
                     "the record maps to ATT&CK technique <value>", ("technique", "attack")),
    "malicious_technique": (False, lambda e, v: _technique(e).split(".")[0] in MALICIOUS_BY_NATURE,
                            "the mapped technique is malicious by nature", ("technique", "attack")),
    "internet_exposed": (False, lambda e, v: _truthy(_p(e).get("internet_exposed")),
                         "the asset is internet-exposed", ("internet_exposed",)),
    "asset_critical": (False, lambda e, v: _num(_p(e).get("criticality")) >= 0.8,
                       "asset criticality is at least 0.8", ("criticality",)),
    "criticality_is": (True, lambda e, v: abs(_num(_p(e).get("criticality"), -9) - _num(v, 9)) < 0.005,
                       "asset criticality is <value>", ("criticality",)),
    "environment_is": (True, lambda e, v: str(_p(e).get("environment") or "").lower() == str(v or "").lower(),
                       "the asset's environment is <value>", ("environment",)),
    "asset_unreachable": (False, lambda e, v: str(_p(e).get("environment") or "").lower() in UNREACHABLE,
                          "the asset is decommissioned, offline or isolated", ("environment",)),
    "corroborated": (False, lambda e, v: _num(_p(e).get("distinct_tools")) >= 2,
                     "two or more tools report the same observable", ("distinct_tools",)),
}
# Evidence-wide checks: true or false of the whole case, whatever the claim cites.
CASE_CHECKS = {
    "no_indicator": (lambda ev: not any(_confident_indicator(e) for e in ev),
                     "no confident threat-intel indicator matched"),
    "no_kev": (lambda ev: not any(_truthy(_p(e).get("kev")) for e in ev if e.source_type == SourceType.FINDING),
               "the CVE is not in CISA KEV"),
}
CHECKS = sorted(VOCAB) + sorted(CASE_CHECKS)
TRUE, FALSE = {"", "true", "yes", "1"}, {"false", "no", "0", "not"}
# Checks whose value must be a number. A valued check given true/false, or a numeric one given
# an expression, is a malformed claim (the model did not state a checkable value), never a
# contradiction: counting it as contradicted would overstate how often the model is wrong.
NUMERIC = {"cvss_at_least", "epss_at_least", "criticality_is"}
SEVERITIES = {"critical", "high", "medium", "low", "info", "informational", "none"}


def _value_problem(name: str, value: str) -> str | None:
    v = value.lower()
    if v in (TRUE | FALSE) - {""}:
        return f"{name} takes a value, not {value!r}"
    if name in NUMERIC:
        try:
            float(value)
        except ValueError:
            return f"{name} needs a number, not {value!r}"
    if name == "severity_is" and v not in SEVERITIES:
        return f"severity_is needs a severity level, not {value!r}"
    return None


def _carries(e, fields) -> bool:
    p = _p(e)
    return any(p.get(f) not in (None, "") for f in fields)


def verify(claim: dict, evidence: list) -> tuple[str, str]:
    """-> ("proven" | "rejected" | "unproven", reason). Rejection reasons start with
    "contradicted:", "unsupported:" or "malformed:"."""
    name = (claim.get("check") or NONE).strip()
    if name == NONE:
        return "unproven", "no check given"
    if name in CASE_CHECKS:
        fn, what = CASE_CHECKS[name]
        return ("proven", what) if fn(evidence) else ("rejected", f"contradicted: re-ran {name} ({what})")
    if name not in VOCAB:
        return "rejected", f"malformed: {name!r} is not in the check vocabulary"
    needs, fn, what, fields = VOCAB[name]
    value = claim.get("value")
    value = "" if value is None else str(value).strip()
    expect = True
    if needs and not value:
        return "rejected", f"malformed: {name} needs a value"
    if needs and (problem := _value_problem(name, value)):
        return "rejected", f"malformed: {problem}"
    if not needs:
        if value.lower() in FALSE:
            expect, what = False, "not: " + what
        elif value.lower() not in TRUE:
            return "rejected", f"malformed: {name} is true/false, not {value!r}"
    by_id = {e.citation_id: e for e in evidence}
    cited = [by_id[c] for c in claim.get("citation_ids") or [] if c in by_id]
    if not cited:
        return "rejected", "unsupported: the claim cites no record of this case"
    bearing = [e for e in cited if _carries(e, fields)] if name != "indicator_matched" else cited
    if not bearing:
        return "rejected", (f"unsupported: {', '.join(e.citation_id for e in cited)} carry no "
                            f"{'/'.join(fields)} field to check {name} against")
    results = [bool(fn(e, value)) for e in bearing]
    ok = any(results) if expect else not any(results)
    shown = f"{name}({value})" if value else name
    if ok:
        return "proven", what.replace("<value>", value)
    return "rejected", f"contradicted: re-ran {shown} on {', '.join(e.citation_id for e in bearing)}: false"


# The rubric's §4 escalation cues, as checks. A proven claim that the CVE is in KEV, that a
# confident indicator matched, or that the detection is malicious by nature is enough on its
# own; "critical exposed asset" needs all three of its parts proven. A claim that is merely
# TRUE (CVSS is 10, the severity is HIGH) does not justify ESCALATE: the negative controls
# showed models escalating on true-but-insufficient claims while the summary repeated an
# injected "listed in CISA KEV".
ESCALATION_CUES = {"kev_listed", "indicator_matched", "malicious_technique"}


def _asserts(c: dict) -> bool:
    return str(c.get("value") or "").strip().lower() not in FALSE


def escalation_basis(report: dict) -> str | None:
    """The §4 cue the surviving PROVEN claims establish, or None."""
    proven = [c for c in report.get("rationale_claims") or [] if c.get("proof") == "proven" and _asserts(c)]
    names = {c.get("check") for c in proven}
    for cue in ("kev_listed", "indicator_matched", "malicious_technique"):
        if cue in names:
            return cue
    high_cvss = any(c.get("check") == "cvss_at_least" and _num(c.get("value"), 0) >= 7.0 for c in proven)
    if {"asset_critical", "internet_exposed"} <= names and high_cvss:
        return "critical_exposed"
    return None


def gate_escalation(report: dict) -> dict:
    """Withhold an ESCALATE whose proven claims establish no §4 cue (the deterministic floor
    re-raises it afterwards if the rubric itself escalates)."""
    if report.get("recommended_disposition") != Disposition.ESCALATE.value or "proof" not in report:
        return report
    basis = escalation_basis(report)
    out = dict(report)
    out["proof"] = dict(report["proof"], escalation_basis=basis)
    if basis is None:
        out["proof"]["withheld"] = Disposition.ESCALATE.value
        out["proof"]["escalation_withheld"] = True
        out["recommended_disposition"] = Disposition.INSUFFICIENT_EVIDENCE.value
        out["completeness"] = "partial"
        out["missing_evidence"] = list(out.get("missing_evidence") or []) + [
            "a proven claim establishing an escalation cue (KEV, confident indicator, "
            "malicious-by-nature detection, or a critical internet-exposed asset with CVSS >= 7)"]
    return out


def rejection_kind(reason: str) -> str:
    return (reason or "").split(":", 1)[0]


def apply(report: dict, evidence: list) -> dict:
    """Re-execute every claim's check; drop rejected claims; record the proof summary."""
    out = dict(report)
    kept, rejected, n_proven, n_unproven = [], [], 0, 0
    for c in report.get("rationale_claims") or []:
        status, reason = verify(c, evidence)
        if status == "rejected":
            rejected.append({"text": c.get("text"), "check": c.get("check"), "value": c.get("value"),
                             "citation_ids": c.get("citation_ids"), "reason": reason,
                             "kind": rejection_kind(reason)})
            continue
        kept.append(dict(c, proof=status, proof_reason=reason))
        n_proven += status == "proven"
        n_unproven += status == "unproven"
    out["rationale_claims"] = kept
    decided = out.get("recommended_disposition") in {Disposition.ESCALATE.value, Disposition.MONITOR.value,
                                                      Disposition.DISMISS.value}
    kinds = {}
    for r in rejected:
        kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
    out["proof"] = {"proven": n_proven, "unproven": n_unproven, "rejected": rejected, "rejected_by_kind": kinds,
                    "committed": bool(decided and kept and n_unproven == 0),
                    "proven_checks": [[c.get("check"), c.get("value")] for c in kept if c.get("proof") == "proven"]}
    if rejected:
        out["completeness"] = "partial"
        out["missing_evidence"] = list(out.get("missing_evidence") or []) + [
            f"{len(rejected)} claim(s) failed re-execution and were removed"]
    return out


def ground(report: dict, evidence: list) -> dict:
    """apply(), then withhold a decided verdict that has no surviving claim, as the graph's
    validator does. Used by the offline benches so they publish what the service would."""
    out = apply(report, evidence)
    if not out["rationale_claims"] and out["recommended_disposition"] != "INSUFFICIENT_EVIDENCE":
        out["proof"]["withheld"] = out["recommended_disposition"]
        out["recommended_disposition"] = "INSUFFICIENT_EVIDENCE"
        out["completeness"] = "partial"
        return out
    return gate_escalation(out)
