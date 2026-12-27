"""Reliability-weighted consensus (Group-29 survey Eq. 12, risk R4).

Counting tools is the weakest possible consensus: it treats a noisy rule and a precise one
as equal votes, and two tools that parsed the SAME log line as two witnesses. This module
fixes both, and fusion.build_clusters uses it:

1. Dependence discount. Each tool is mapped to the raw data it reads (SOURCE_OF). Tools on
   the same source are one witness: Sigma and Wazuh both parsing syslog, Suricata and Zeek
   both reading the tap. Only independent SOURCES corroborate.
   Measured by ml/negative_controls.py: the "two parsers, one record" control counted as two
   agreeing tools under the old count-based weight.

2. Reliability. A tool's vote is worth its log-likelihood ratio log(TPR/FPR), the Bayesian
   weight of "this tool fired". From triaged findings alone the ratio is the tool's posterior
   odds over the prior odds: log LR = logit(precision_tool) - logit(precision_all), where
   precision counts analyst outcomes (false_positive = wrong; mitigated or risk_accepted =
   real). Beta(1,1) smoothing, and shrinkage towards an unmeasured tool's DEFAULT_LOG_LR
   with weight n / (n + SHRINK_N), so three labels cannot make a tool an oracle.
   `resolved` is NOT an outcome: enrichment sets it when a finding is no longer detected.

Corroboration weight (0..1, same range and meaning as before): the share of the remaining
doubt that the OTHER independent sources remove, beyond the strongest one alone:
    P1   = sigmoid(prior + l_(1))         strongest source only
    Pall = sigmoid(prior + sum_s l_s)     every independent source (negative l clipped at 0:
                                          a poor tool adds no corroboration, it is not evidence
                                          against the issue)
    weight = (Pall - P1) / (1 - P1)
One source -> 0. With no outcome data every tool has DEFAULT_LOG_LR and prior odds 1, giving
2 sources 0.40 and 3 sources 0.67 (count-based: 0.5, 1.0).

Re-estimated in the monthly retrain (run.do_train writes models/tool_reliability.json);
scoring loads it, and falls back to the defaults when it is missing.
"""
from __future__ import annotations

import json
import math
import os
import pathlib

# The raw data each producer reads. Two tools on one source are one witness.
SOURCE_OF = {
    "sigma": "host-logs", "wazuh": "host-logs", "osquery": "host-logs",
    "suricata": "network-tap", "zeek": "network-tap",
    "agent": "endpoint-agent", "falco": "endpoint-agent",
    "trivy": "package-inventory", "grype": "package-inventory", "syft": "package-inventory",
    "nuclei": "active-scan", "nmap": "active-scan",
    "misp": "threat-intel", "intel": "threat-intel", "watchlist": "threat-intel",
    "yara": "file-scan",
}
REAL = {"mitigated", "risk_accepted", "accepted_risk", "confirmed", "true_positive"}
WRONG = {"false_positive"}
DEFAULT_LOG_LR = math.log(2.0)   # an unmeasured tool: weakly informative, never decisive
SHRINK_N = 20
# Next to the model it is retrained with (run.py META_PATH uses the same MODEL_DIR).
PATH = pathlib.Path(os.getenv("MODEL_DIR", str(pathlib.Path(__file__).parent / "models"))) / "tool_reliability.json"


def source_of(tool: str | None) -> str:
    t = (tool or "agent").lower()
    return SOURCE_OF.get(t, t)


def _logit(p: float) -> float:
    return math.log(p / (1 - p))


def _sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-z))


def estimate(outcomes: list[tuple[str, str]]) -> dict:
    """outcomes: (source_tool, triage_status) of every finding. -> reliability table."""
    per: dict[str, list[int]] = {}
    for tool, status in outcomes:
        s = (status or "").lower()
        if s in REAL or s in WRONG:
            per.setdefault((tool or "agent").lower(), [0, 0])[0 if s in REAL else 1] += 1
    real = sum(v[0] for v in per.values())
    wrong = sum(v[1] for v in per.values())
    prior = (real + 1) / (real + wrong + 2)
    tools = {}
    for t, (r, w) in sorted(per.items()):
        n = r + w
        raw = _logit((r + 1) / (n + 2)) - _logit(prior)
        k = n / (n + SHRINK_N)
        tools[t] = {"n": n, "real": r, "false_positive": w, "precision": round((r + 1) / (n + 2), 4),
                    "log_lr": round(k * raw + (1 - k) * DEFAULT_LOG_LR, 4)}
    return {"prior_precision": round(prior, 4), "n_outcomes": real + wrong, "tools": tools,
            "default_log_lr": round(DEFAULT_LOG_LR, 4), "shrink_n": SHRINK_N}


def defaults() -> dict:
    return estimate([])


def load(path: pathlib.Path = PATH) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return defaults()


def save(table: dict, path: pathlib.Path = PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(table, indent=1, sort_keys=True), encoding="utf-8")


def log_lr(table: dict, tool: str | None) -> float:
    t = (table.get("tools") or {}).get((tool or "agent").lower())
    return t["log_lr"] if t else table.get("default_log_lr", DEFAULT_LOG_LR)


def corroboration(tools: list[str], table: dict | None = None) -> dict:
    """-> {sources, n_sources, weight, log_lr} for the tools of one cluster."""
    table = table or defaults()
    best: dict[str, float] = {}
    for t in tools:
        s = source_of(t)
        best[s] = max(best.get(s, -math.inf), log_lr(table, t))
    ls = sorted((max(0.0, v) for v in best.values()), reverse=True)
    prior = _logit(min(max(table.get("prior_precision", 0.5), 1e-6), 1 - 1e-6))
    if len(ls) < 2:
        w = 0.0
    else:
        p1, pall = _sigmoid(prior + ls[0]), _sigmoid(prior + sum(ls))
        w = (pall - p1) / (1 - p1) if p1 < 1 else 0.0
    return {"sources": sorted(best), "n_sources": len(best), "weight": round(max(0.0, min(1.0, w)), 3),
            "log_lr": round(sum(ls), 4)}
