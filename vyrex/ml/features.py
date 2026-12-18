"""Feature engineering — turn a finding + its asset context into a model vector.

Eleven features (all normalized 0..1). The first ten feed the linear composite
(scoring.py) — including the three Phase-F fusion factors (threat_intel, attack_ctx,
consensus); `attack_phase` is the extra ML-only signal that makes the model
"attack-phase aware" (adapted from the Attack-Phase-Aware reference) — it lets the
model learn that, e.g., a C2-egress finding deserves more weight than its CVSS alone.

The fusion factors come from earlier phases' enrichment:
  - threat_intel : a live MISP IOC match on the asset (findings.threat_intel)
  - attack_ctx   : the finding is mapped to a MITRE ATT&CK technique (findings.attack),
                   graded so late-tactic techniques (C2/exfil/impact) weigh more
  - consensus    : how many independent tools corroborate it (fusion.build_clusters)
"""
from __future__ import annotations

import math

from datetime import datetime, timezone

FEATURES = ["cvss", "epss", "kev", "exposure", "threat_intel", "consensus", "attack_ctx",
            "compliance_impact", "age", "criticality", "attack_phase"]

# ATT&CK technique → tactic-severity (later tactics score higher). Matched by prefix so
# sub-techniques (T1071.001) inherit their parent's grade.
_ATTACK_GRADE = {
    "T1190": 0.7, "T1133": 0.7, "T1566": 0.6,            # initial access
    "T1059": 0.7, "T1203": 0.7,                          # execution
    "T1547": 0.6, "T1543": 0.6,                          # persistence
    "T1068": 0.8, "T1548": 0.7,                          # privilege escalation
    "T1562": 0.8, "T1070": 0.7,                          # defense evasion
    # Lateral movement. T1021 was MISSING while services/intel-enricher/attack.py could
    # already assign it, so any finding the enricher tagged as Remote Services fell through
    # to the 0.5 default and scored as if its ATT&CK context were unknown — two components
    # disagreeing about the same vocabulary. Graded above initial access (0.7) because the
    # attacker is already inside and expanding, below active C2 (0.9) because movement is
    # not yet control. test_attack_grade_covers_enricher.py stops this recurring.
    "T1021": 0.75, "T1550": 0.8,                         # lateral movement
    "T1071": 0.9, "T1571": 0.9, "T1090": 0.85,           # command & control
    "T1041": 1.0, "T1048": 0.95,                         # exfiltration
    "T1486": 1.0, "T1490": 0.95,                         # impact
}

# Coarse Lockheed-Martin kill-chain ordinal (1..7) per finding type, normalized /7.
_PHASE = {"recon": 1, "delivery": 2, "exploitation": 4, "installation": 5, "c2": 6, "actions": 7, "hardening": 3}

# Fallback CVSS-from-severity when a finding has no numeric CVSS (system/network rules).
_SEV = {"CRITICAL": 0.95, "HIGH": 0.75, "MEDIUM": 0.5, "LOW": 0.25, "INFO": 0.1, "UNKNOWN": 0.4}


def _num(x, default=0.0) -> float:
    try:
        return float(x)
    except (TypeError, ValueError):
        return default


def attack_phase(domain: str, rule_id: str | None) -> float:
    rid = (rule_id or "").lower()
    if domain == "network" and "egress" in rid:
        return _PHASE["c2"] / 7
    if domain == "network" and "exposed" in rid:
        return _PHASE["delivery"] / 7
    if domain == "application":
        return _PHASE["exploitation"] / 7
    if domain == "system":
        return _PHASE["hardening"] / 7
    return _PHASE["recon"] / 7


def age_norm(published, first_seen, now: datetime | None = None) -> float:
    """Days since the CVE was published (or the finding first seen), capped at 1y."""
    now = now or datetime.now(timezone.utc)
    ref = published or first_seen
    if not ref:
        return 0.2
    if isinstance(ref, str):
        try:
            ref = datetime.fromisoformat(ref.replace("Z", "+00:00"))
        except ValueError:
            return 0.2
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    days = (now - ref).days
    return max(0.0, min(1.0, days / 365.0))


def attack_ctx(attack: str | None) -> float:
    """Grade a finding by its mapped MITRE ATT&CK technique (0 if unmapped)."""
    if not attack:
        return 0.0
    base = str(attack).split(".")[0]  # T1071.001 -> T1071
    return _ATTACK_GRADE.get(base, 0.5)  # mapped-but-unranked techniques still count


def build(finding: dict, ctx: "Context") -> dict[str, float]:
    """finding: a findings row dict (may carry fusion fields threat_intel / attack /
    _consensus). ctx: per-asset context (exposure/compliance/criticality/cve dates)."""
    asset = finding.get("asset_id")
    cvss = _num(finding.get("cvss_score")) / 10.0 if finding.get("cvss_score") is not None \
        else _SEV.get((finding.get("severity") or "UNKNOWN").upper(), 0.4)
    return {
        "cvss": max(0.0, min(1.0, cvss)),
        "epss": max(0.0, min(1.0, _num(finding.get("epss")))),
        "kev": 1.0 if finding.get("kev") else 0.0,
        "exposure": ctx.exposure.get(asset, 0.2),
        "threat_intel": 1.0 if finding.get("threat_intel") else 0.0,
        "consensus": max(0.0, min(1.0, _num(finding.get("_consensus")))),
        "attack_ctx": attack_ctx(finding.get("attack")),
        "compliance_impact": ctx.compliance_impact.get(asset, 0.5),
        "age": age_norm(ctx.cve_published.get(finding.get("cve_id")), finding.get("first_seen")),
        "criticality": ctx.criticality.get(asset, 0.5),
        "attack_phase": attack_phase(finding.get("domain"), finding.get("rule_id")),
        **runtime_feature(finding),
        **exploit_feature(finding),
    }


def exploit_tail(pct: float) -> float:
    """Spread the top of the exploitation percentile: 0.99 -> 0.4, 0.999 -> 0.6, 0.9999 -> 0.8,
    1.0 (known exploited) -> 1.0. A linear percentile squeezes the whole top 1% into 0.99..1.00,
    where CVSS differences then decide the order (2024: recall@top-1% 0.32 linear vs 0.56)."""
    return min(1.0, -math.log10(max(1.0 - pct, 1e-5)) / 5.0)


def exploit_feature(finding: dict) -> dict[str, float]:
    """FR-RSK-05's optional composite factor: the exploitation model's percentile among CVEs
    not yet exploited (exploit_score.py writes it; a CVE already in CISA KEV is 1.0), through
    `exploit_tail`. Present only for CVE findings that have been ranked, so every other finding
    scores as before (scoring.OPTIONAL_WEIGHTS; transform and weight chosen on 2024, tested on
    2025 by ml/composite_exploit.py)."""
    pct = finding.get("exploit_pred_pct")
    if not finding.get("cve_id") or pct is None:
        return {}
    return {"exploit": exploit_tail(max(0.0, min(1.0, _num(pct))))}


RUNTIME_TIER_VALUE = {"listening": 1.0, "loaded": 0.6, "installed": 0.15}


def runtime_feature(finding: dict) -> dict[str, float]:
    """A2's optional composite factor, present only when the agent observed the host (see
    scoring.OPTIONAL_WEIGHTS). A ghost finding is running by definition."""
    tier = finding.get("runtime_tier")
    if (finding.get("rule_id") or "").startswith("runtime/ghost") and tier not in RUNTIME_TIER_VALUE:
        tier = "loaded"
    return {"runtime": RUNTIME_TIER_VALUE[tier]} if tier in RUNTIME_TIER_VALUE else {}


def applicability(finding: dict) -> dict[str, bool]:
    """Which composite factors are DEFINED for this finding — not which have data.

    The distinction is the whole point, and getting it wrong is what produced
    "0 critical, 0 high" across 63 findings on a corpus containing an actively
    exploited CVSS-10 backdoor and a three-tool Cobalt Strike C2 beacon.

    `build()` above returns 0.0 for anything it cannot compute, which collapses two
    very different statements into one number:

      * "we looked and the answer is no"  — a real negative. One tool reported this
        (consensus 0); no IOC matched (threat_intel 0). The finding genuinely earns
        less risk, and 0 is correct.
      * "this question cannot be asked"   — an IP indicator has no CVSS, no EPSS
        percentile and cannot appear on the CISA KEV list, because KEV lists CVEs.
        Scoring it 0 charges the finding for failing to be a different KIND of
        finding, and there is no evidence it could ever produce to earn those
        31 points back.

    Only the second case belongs here. `composite()` renormalises over the weight
    that is actually in play, so a finding is measured against the worst IT could
    be rather than against the worst ANY finding could be.

    Returns only the factors that may be False; `composite()` assumes True.
    """
    has_cve = bool(finding.get("cve_id"))
    # MISP ships network observables — IPs, domains, URLs, file hashes. There is no
    # IOC that can match "liblzma5 is version 5.6.0", so threat-intel corroboration
    # is undefined for a package finding rather than absent from it.
    can_match_ioc = bool(finding.get("observable_key")) or finding.get("domain") == "network"
    return {
        "epss": has_cve,          # EPSS is a per-CVE exploit-probability percentile
        "kev": has_cve,           # the CISA KEV catalogue is a list of CVEs
        "threat_intel": can_match_ioc,
    }


# Why a factor cannot be evidenced, in the words an analyst should see. Keyed
# identically to `applicability()` and consumed by `inapplicable_reasons()` below,
# so the rule and its explanation cannot drift apart.
_WHY_UNDEFINED = {
    "epss": "no CVE — EPSS is a per-CVE exploit-probability percentile",
    "kev": "no CVE — the CISA KEV catalogue is a list of CVEs",
    "threat_intel": "no network observable — IOC feeds match IPs, domains and hashes, "
                    "not package versions",
}


def inapplicable_reasons(finding: dict) -> dict[str, str]:
    """Human-readable WHY for each factor that could not be evidenced.

    Derived FROM `applicability()` rather than re-deriving the predicates, so the
    reason a factor is excluded can never disagree with the fact that it was.

    This exists because "—" in the XAI panel is only half an explanation. An
    analyst reading a blank cell cannot tell "we have no EPSS data for this CVE"
    (missing — and scored 0, conservatively) from "EPSS does not apply to an IP
    address" (undefined — and excluded from the weight). Those lead to different
    actions: the first is a data-quality gap worth chasing, the second is nothing
    at all. FR5 says explain every score; a dash is not an explanation.
    """
    return {k: _WHY_UNDEFINED[k] for k, ok in applicability(finding).items()
            if not ok and k in _WHY_UNDEFINED}


def missing_data(finding: dict, ctx: "Context") -> dict[str, str]:
    """Factors that APPLY to this finding but had no data, so `build()` used a default.

    The other half of the distinction `applicability()` draws: there, "this question cannot
    be asked" (excluded from the weight); here, "it can be asked and we do not know the
    answer" (still weighted, scored with a default). The second lowers confidence in the
    score without changing it, and an analyst should see it (FR-RSK-07). Boolean evidence
    (KEV, threat intel, consensus, ATT&CK) is not listed: its absence is a real "no".
    """
    has_cve = bool(finding.get("cve_id"))
    asset = finding.get("asset_id")
    out: dict[str, str] = {}
    if has_cve and finding.get("cvss_score") is None:
        out["cvss"] = "no CVSS for this CVE: severity label used instead"
    if has_cve and finding.get("epss") is None:
        out["epss"] = "no EPSS score for this CVE in the mirror"
    if asset not in ctx.exposure:
        out["exposure"] = "asset exposure unknown (not in inventory): default used"
    if asset not in ctx.compliance_impact:
        out["compliance_impact"] = "no compliance results for this asset: default used"
    if asset not in ctx.criticality:
        out["criticality"] = "asset criticality unknown: default used"
    if has_cve and not ctx.cve_published.get(finding.get("cve_id")) and not finding.get("first_seen"):
        out["age"] = "no publication or first-seen date: default used"
    return out


def to_vector(fd: dict[str, float]) -> list[float]:
    return [fd[f] for f in FEATURES]


class Context:
    """Per-asset context, assembled once per scoring run (see db.load_context)."""

    def __init__(self, exposure: dict, compliance_impact: dict, criticality: dict, cve_published: dict):
        self.exposure = exposure
        self.compliance_impact = compliance_impact
        self.criticality = criticality
        self.cve_published = cve_published
