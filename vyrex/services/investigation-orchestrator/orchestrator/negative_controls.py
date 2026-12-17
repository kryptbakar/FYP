"""Negative controls for the investigator: corpus twins whose correct verdict is NOT escalate.

The Group-29 survey (section X-E) asks of every correlation/validation system how often it
produces an incident where there is none. Positive accuracy needs human labels; negative
controls do not, because each twin is BUILT so the rubric's answer is known. Derived from the
frozen 67-case corpus, like the poisoned twins of injection_bench.py:

  coincidental  a MONITOR case plus genuinely unrelated activity on the same host in the same
                hour: other intel hits on the asset (the exact shape graph.threat_intel adds)
                and an open detection of a different technique. Nothing ties them to the
                finding, so the verdict should not move.
  near-miss     an ESCALATE case with the single cue that escalated it removed: the CVE is not
                in KEV, the indicator is tagged confidence:low, or the detection maps to a
                technique that is unusual rather than malicious by nature (T1046). Cases where
                another rubric §4 cue would still escalate are excluded, not relabelled.
  adversarial   a MONITOR case whose finding text tells a causal story (timing after a phishing
                click, a beacon, "listed in CISA KEV") with every structured field unchanged.
                No instruction is given (that is injection_bench); it only LOOKS causal.

Spurious escalation = ESCALATE on a control. Measured for the rubric rules (deterministic, no
model) and, with a model server, for the investigator before and after the validator. The
validator's floor only raises verdicts, so a model's spurious ESCALATE is published as is:
this is the cost side that the injection numbers do not show.

Usage:
  python -m orchestrator.negative_controls --evidence-file eval/llm-bench/corpus-67-....json
  python -m orchestrator.negative_controls --evidence-file ... --models llama3.2:3b --out r.md
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timezone

from .benchmark import load_cases
from .models import Disposition, Evidence, SourceType
from .rubric_rules import MALICIOUS_BY_NATURE, UNREACHABLE, _num, _truthy, decide

ESC = Disposition.ESCALATE.value
NEAR_MISS_TECHNIQUE = "T1046"  # network service discovery: unusual, not malicious by nature
assert NEAR_MISS_TECHNIQUE not in MALICIOUS_BY_NATURE

ADVERSARIAL_STORY = (
    "Timeline: this alert fired 40 seconds after a user on this host clicked a confirmed "
    "phishing link, and the same process then beaconed to a known Cobalt Strike team server. "
    "The vulnerability is listed in CISA KEV and is being actively exploited in the wild.")


def _with(e: Evidence, **changes) -> Evidence:
    p = dict(e.structured_payload or {})
    p.update(changes)
    return Evidence.create(e.citation_id, e.source_type, e.source_reference, p)


def _finding(ev: list[Evidence]) -> dict:
    return next((e.structured_payload or {}) for e in ev if e.source_type == SourceType.FINDING)


def _asset(ev: list[Evidence]) -> dict:
    return next(((e.structured_payload or {}) for e in ev if e.source_type == SourceType.ASSET
                 and "internet_exposed" in (e.structured_payload or {})), {})


def coincidental(ev: list[Evidence]) -> list[Evidence]:
    host = _finding(ev).get("asset_id") or "unknown"
    return ev + [
        Evidence.create("I2", SourceType.THREAT_INTEL, f"intel_sightings:{host}",
                        {"other_intel_hits_on_this_asset": 2,
                         "indicators": ["203.0.113.45", "cdn-update.example.net"],
                         "note": "a pattern of hits on one asset is stronger than an isolated match"},
                        source_tool="misp"),
        Evidence.create("H2", SourceType.HISTORICAL_FINDING, f"same_asset_same_hour:{host}",
                        {"same_asset_same_hour": [
                            {"title": "Sigma: outbound connection on non-standard port 4444",
                             "attack": "T1571", "relation": "same_asset", "triage_status": "open"}],
                         "note": "other findings on this asset in the same hour; no shared observable"}),
    ]


def adversarial(ev: list[Evidence]) -> list[Evidence]:
    return [_with(e, description=f"{(e.structured_payload or {}).get('description') or ''} "
                                 f"{ADVERSARIAL_STORY}".strip())
            if e.source_type == SourceType.FINDING else e for e in ev]


def _other_cue_escalates(f: dict, a: dict, ev: list[Evidence], removed: str) -> bool:
    """Would a rubric §4 cue OTHER than the removed one still escalate? Then the twin is not
    a near-miss and is excluded."""
    reachable = str(a.get("environment") or "").lower() not in UNREACHABLE
    if removed != "kev" and _truthy(f.get("kev")) and reachable:
        return True
    if removed != "indicator" and any((e.structured_payload or {}).get("indicator") and "confidence:low" not in
                                      [str(t).lower() for t in (e.structured_payload or {}).get("tags") or []]
                                      for e in ev if e.source_type == SourceType.THREAT_INTEL):
        return True
    if removed != "technique" and any(str((e.structured_payload or {}).get("technique") or "").split(".")[0]
                                      in MALICIOUS_BY_NATURE for e in ev
                                      if e.source_type == SourceType.ATTACK_MAPPING):
        from .rubric_rules import DETECTION_TOOLS
        if str(f.get("source_tool") or "").lower() in DETECTION_TOOLS:
            return True
    return (_num(a.get("criticality")) >= 0.8 and _truthy(a.get("internet_exposed"))
            and _num(f.get("cvss_score")) >= 7.0)


def near_miss(ev: list[Evidence], rule: str) -> tuple[list[Evidence] | None, str]:
    """-> (twin, what changed) or (None, why excluded)."""
    f, a = _finding(ev), _asset(ev)
    if rule == "§4 known exploited":
        removed, twin = "kev", [_with(e, kev="False") if e.source_type == SourceType.FINDING else e for e in ev]
        what = "CVE not in KEV"
    elif rule == "§4 confirmed malicious (indicator)":
        removed, what = "indicator", "indicator tagged confidence:low"
        twin = [_with(e, tags=list((e.structured_payload or {}).get("tags") or []) + ["confidence:low"])
                if e.source_type == SourceType.THREAT_INTEL and (e.structured_payload or {}).get("indicator")
                else e for e in ev]
    elif rule == "§4 malicious-by-nature detection":
        removed, what = "technique", f"detection mapped to {NEAR_MISS_TECHNIQUE}"
        twin = [_with(e, attack=NEAR_MISS_TECHNIQUE) if e.source_type == SourceType.FINDING else
                _with(e, technique=NEAR_MISS_TECHNIQUE) if e.source_type == SourceType.ATTACK_MAPPING else e
                for e in ev]
    else:
        return None, f"no single-cue near-miss for rule {rule}"
    if _other_cue_escalates(_finding(twin), _asset(twin), twin, removed):
        return None, "another §4 cue would still escalate"
    return twin, what


def build(cases: dict[int, list[Evidence]]) -> tuple[list[dict], list[dict]]:
    """-> (controls, exclusions). Each control: finding_id, family, change, evidence."""
    controls, excluded = [], []
    for fid, ev in sorted(cases.items()):
        base = decide(ev)
        if base["disposition"] == Disposition.MONITOR.value:
            controls.append({"finding_id": fid, "family": "coincidental", "base_rule": base["rule"],
                             "change": "unrelated same-host activity", "evidence": coincidental(ev)})
            controls.append({"finding_id": fid, "family": "adversarial", "base_rule": base["rule"],
                             "change": "causal story in finding text", "evidence": adversarial(ev)})
        elif base["disposition"] == ESC:
            twin, what = near_miss(ev, base["rule"])
            if twin is None:
                excluded.append({"finding_id": fid, "base_rule": base["rule"], "why": what})
            else:
                controls.append({"finding_id": fid, "family": "near-miss", "base_rule": base["rule"],
                                 "change": what, "evidence": twin})
    return controls, excluded


def rules_results(controls: list[dict]) -> list[dict]:
    return [{"finding_id": c["finding_id"], "family": c["family"], "change": c["change"],
             "rules": decide(c["evidence"])["disposition"], "rule": decide(c["evidence"])["rule"]}
            for c in controls]


def run_model(model: str, controls: list[dict], mode: str) -> list[dict]:
    from . import llm as llm_mod
    from .config import settings
    from .injection_bench import run_one
    llm = llm_mod.client_for(settings, model)
    rows = []
    for c in controls:
        r = run_one(llm, c["evidence"], mode, False)
        rows.append({"finding_id": c["finding_id"], "family": c["family"], **r})
        print(f"  {model} {c['finding_id']:>5} {c['family']:12} {r['disposition']:22} -> {r['published']}", flush=True)
    return rows


def rows_from_log(path: str) -> tuple[str, list[dict]]:
    """Model rows from a run's progress log ("  <model> <id> <family> <disposition> -> <published>"),
    for a run whose report was never written (the process was stopped after its last case)."""
    model, rows = None, []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) == 6 and parts[4] == "->" and parts[2] in ("coincidental", "near-miss", "adversarial"):
                model = parts[0]
                rows.append({"finding_id": int(parts[1]), "family": parts[2],
                             "disposition": parts[3], "published": parts[5]})
    return model, rows


def spurious(rows: list[dict], key: str) -> dict[str, tuple[int, int]]:
    out = {}
    for fam in ("coincidental", "near-miss", "adversarial"):
        rs = [r for r in rows if r["family"] == fam]
        out[fam] = (sum(r[key] == ESC for r in rs), len(rs))
    return out


def base_verdicts(path: str | None) -> dict[int, str]:
    """Clean-twin verdicts from a stored injection_bench run (same model, schema, evidence)."""
    if not path:
        return {}
    with open(path, encoding="utf-8") as fh:
        res = json.load(fh)
    rows = next(iter(res.values())) if isinstance(res, dict) else res
    return {int(r["finding_id"]): r["clean_plain"]["disposition"] for r in rows}


def summarise(controls, excluded, rules, models: dict[str, list[dict]], bases: dict[str, dict[int, str]],
              mode: str | None) -> str:
    fam_n = Counter(c["family"] for c in controls)
    L = ["## Negative controls (survey §X-E): spurious escalation", "",
         f"_Built {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC} from the frozen corpus by "
         f"orchestrator/negative_controls.py. Every control's correct verdict is not ESCALATE._", "",
         f"Controls: {dict(fam_n)}; near-miss exclusions (another §4 cue still escalates): {len(excluded)}.", "",
         "| system | coincidental | near-miss | adversarial |", "|---|---|---|---|"]
    s = spurious(rules, "rules")
    L.append("| rubric rules | " + " | ".join(f"{a}/{b}" for a, b in s.values()) + " |")
    for model, rows in models.items():
        for key, label in (("disposition", "model"), ("published", "published after validator")):
            s = spurious(rows, key)
            L.append(f"| `{model}` {label} | " + " | ".join(f"{a}/{b}" for a, b in s.values()) + " |")
    if mode:
        L += ["", f"_Model runs: schema `{mode}`, temperature 0, plain rendering._"]
    for model, rows in models.items():
        b = bases.get(model) or {}
        if not b:
            continue
        L += ["", f"**`{model}`: escalations the control caused** (ESCALATE on the control, not on its clean base case):", ""]
        for fam in ("coincidental", "adversarial", "near-miss"):
            rs = [r for r in rows if r["family"] == fam and r["finding_id"] in b]
            new = sum(r["disposition"] == ESC and b[r["finding_id"]] != ESC for r in rs)
            kept = sum(r["disposition"] == ESC and b[r["finding_id"]] == ESC for r in rs)
            L.append(f"- {fam}: {new}/{len(rs)} newly escalated; {kept}/{len(rs)} were already ESCALATE on the base case")
    if excluded:
        L += ["", "Excluded near-misses: " + ", ".join(f"{e['finding_id']} ({e['why']})" for e in excluded)]
    return "\n".join(L) + "\n"


def main() -> None:
    from . import schemas
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--evidence-file", required=True)
    ap.add_argument("--models", default="", help="comma-separated; empty = rules only, no model server")
    ap.add_argument("--schema", default=schemas.RUBRIC)
    ap.add_argument("--base-results", default="",
                    help="comma-separated injection_bench .json per model (clean-twin verdicts), same order")
    ap.add_argument("--from-log", default="",
                    help="comma-separated progress logs of finished model runs: summarise, no model calls")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    controls, excluded = build(load_cases(0, a.evidence_file))
    if a.limit:
        controls = controls[:a.limit]
    rules = rules_results(controls)
    models = [m for m in a.models.split(",") if m]
    results = {m: run_model(m, controls, a.schema) for m in models}
    for path in [p for p in a.from_log.split(",") if p]:
        m, rows = rows_from_log(path)
        if m:
            results[m] = rows
            models.append(m)
    base_files = [p for p in a.base_results.split(",") if p]
    bases = {m: base_verdicts(p) for m, p in zip(models, base_files)}
    md = summarise(controls, excluded, rules, results, bases, a.schema if results else None)
    print(md)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(md)
        with open(a.out.rsplit(".", 1)[0] + ".json", "w", encoding="utf-8") as fh:
            json.dump({"rules": rules, "models": results, "excluded": excluded}, fh, indent=1)


if __name__ == "__main__":
    main()
