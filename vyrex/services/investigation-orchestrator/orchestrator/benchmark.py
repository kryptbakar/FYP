"""Model benchmark for the synthesis step.

    python -m orchestrator.benchmark --models llama3.2:3b,qwen3:4b --repeats 2

WHAT THIS MEASURES — AND WHAT IT DOES NOT
-----------------------------------------
It measures model BEHAVIOUR on VYREX's real prompt and real evidence:

  schema_valid     did it produce output matching SynthesisOutput at all
  needed_repair    did it take a second attempt to get there
  citation_valid   did every id it cited actually exist in the evidence
  uncited          did it reach a verdict while citing nothing
  abstain_rate     how often it declined to decide
  latency          p50 / p95 wall clock, CPU-only
  determinism      same input twice at temperature 0 -> same verdict?

It does NOT measure accuracy. That needs ground-truth labels, which this project does not
yet have (0 rows in analyst_feedback), and inventing them here — or scoring the model
against another model's opinion — would be exactly the circular evaluation that
docs/METHODOLOGY.md §4.1 already calls out in the ML layer. Accuracy is Phase 4, after
blinded labelling.

Everything above is objective and needs no labels, which is precisely why it is worth
running now: it is enough to CHOOSE a model, which is the decision actually blocked.

The prompt and evidence are the real ones — the same SYSTEM text and the same repository
queries the specialists use — so the only variable is the model.
"""
from __future__ import annotations

import argparse
import json
import statistics
import time
from datetime import datetime, timezone

from . import llm as llm_mod
from . import repository as repo
from .config import settings
from . import proofs, rubric_rules, schemas
from .graph import synthesis_inputs, synthesis_prompt
from .models import Disposition, Evidence, SourceType


def collect_evidence(pg, finding_id: int) -> list[Evidence]:
    """Assemble the same evidence set the specialists would, for one finding.

    Deliberately independent of graph.py's node closures: a benchmark that imports the
    graph's internals breaks whenever the graph is refactored, and the point here is a
    stable yardstick across model comparisons over time.
    """
    out: list[Evidence] = []
    f = repo.load_subject(pg, "finding", finding_id)
    if not f:
        return out
    out.append(Evidence.create(
        "F1", SourceType.FINDING, f"findings:{finding_id}",
        {k: str(v) if v is not None else None for k, v in f.items()
         if k in ("id", "title", "severity", "cve_id", "risk_score", "kev", "cvss_score",
                  "epss", "attack", "asset_id", "source_tool", "description",
                  "exploit_available", "triage_status", "port")}))

    exp = repo.load_explanation(pg, finding_id)
    if exp:
        out.append(Evidence.create(
            "X1", SourceType.EXPLANATION, f"finding_explanations:{finding_id}",
            {"ml_risk_score": str(exp.get("ml_risk_score")),
             "top_factors": exp.get("top_factors")}))

    if f.get("asset_id"):
        a = repo.load_asset(pg, f["asset_id"])
        if a:
            # Mirrors graph.asset_context: exposure and criticality are ranks 3 and 4 in
            # the rubric's precedence, so the benchmark must show the model the same
            # business context the real graph does, or it is measuring a different task.
            out.append(Evidence.create(
                "A1", SourceType.ASSET, f"assets:{a['host_id']}",
                {k: str(v) for k, v in a.items()
                 if k in ("host_id", "hostname", "os", "ip", "criticality",
                          "internet_exposed", "environment", "data_sensitivity",
                          "business_service", "owner_team", "criticality_rationale")
                 and v is not None}))
        c = repo.load_compliance(pg, f["asset_id"])
        if c and c.get("total"):
            out.append(Evidence.create(
                "A2", SourceType.COMPLIANCE, f"compliance_results:{f['asset_id']}",
                {"failed": c["failed"], "passed": c["passed"], "total": c["total"]}))

    if f.get("attack"):
        ctx = repo.load_attack_context(pg, f["attack"])
        out.append(Evidence.create(
            "T1", SourceType.ATTACK_MAPPING, f"attack:{f['attack']}",
            {"technique": f["attack"], "findings_with_technique": ctx.get("findings"),
             "assets_affected": ctx.get("assets")}))

    if f.get("threat_intel"):
        out.append(Evidence.create(
            "I1", SourceType.THREAT_INTEL, f"findings:{finding_id}:threat_intel",
            dict(f["threat_intel"])))

    sib = repo.load_fusion_cluster(pg, finding_id)
    if sib:
        tools = sorted({s["source_tool"] for s in sib if s["source_tool"]})
        out.append(Evidence.create(
            "C1", SourceType.FUSION_CLUSTER, f"fusion:{finding_id}",
            {"corroborating_tools": tools, "distinct_tools": len(tools)}))

    hist = repo.load_historical(pg, f)
    if hist:
        out.append(Evidence.create(
            "H1", SourceType.HISTORICAL_FINDING, f"historical:{finding_id}",
            {"similar_findings": len(hist),
             "previously_triaged": len([h for h in hist if h.get("triage_status")])}))
    return out


def pick_cases(pg, limit: int) -> list[int]:
    """A spread of cases, not just the easy ones.

    Ordered so corroborated and intel-backed findings come first: those are where a model
    has the most to work with, and therefore where declining to decide is most revealing.
    """
    with pg.cursor() as cur:
        cur.execute(
            """SELECT id FROM findings
                ORDER BY (observable_key IS NOT NULL) DESC,
                         (threat_intel IS NOT NULL) DESC,
                         risk_score DESC NULLS LAST
                LIMIT %s""", (limit,))
        return [r["id"] for r in cur.fetchall()]


def run_case(llm, evidence: list[Evidence], subject_type: str = "finding",
             mode: str = schemas.VERDICT_FIRST) -> dict:
    prompt = synthesis_prompt(evidence, subject_type)
    known = {e.citation_id for e in evidence}
    t0 = time.time()
    calls_before = getattr(llm, "calls", None)
    system, schema = synthesis_inputs(mode, evidence)
    out, err = llm_mod.synthesize(llm, system, prompt, schema)
    elapsed = time.time() - t0

    rules = rubric_rules.decide(evidence)
    rec = {"latency_s": round(elapsed, 1), "schema_valid": out is not None, "error": err,
           "rules": rules["disposition"], "rules_rule": rules["rule"]}
    if out is None:
        return rec

    cited = [cid for c in out.rationale_claims for cid in c.citation_ids]
    bad = [c for c in cited if c not in known]
    rec.update({
        "disposition": out.recommended_disposition.value,
        "severity": out.recommended_severity.value,
        "claims": len(out.rationale_claims),
        "cited": len(cited),
        "unresolved": bad,
        "citation_valid": (not bad) and bool(cited),
        "uncited": len(cited) == 0,
        "abstained": out.recommended_disposition is Disposition.INSUFFICIENT_EVIDENCE,
        "summary": out.summary[:160],
        "agrees_with_rules": out.recommended_disposition.value == rules["disposition"],
    })
    if mode == schemas.PROOF:
        rep = proofs.ground({"recommended_disposition": out.recommended_disposition.value,
                             "recommended_severity": out.recommended_severity.value,
                             "summary": out.summary, "missing_evidence": [],
                             "completeness": "complete",
                             "rationale_claims": [c.model_dump() for c in out.rationale_claims
                                                  if all(i in known for i in c.citation_ids)]},
                            evidence)
        p = rep["proof"]
        rec.update(proven=p["proven"], unproven=p["unproven"], rejected=p["rejected"],
                   rejected_by_kind=p["rejected_by_kind"],
                   committed=p["committed"], after_proof=rep["recommended_disposition"],
                   checks=[c.check for c in out.rationale_claims],
                   claims_full=[{k: c.get(k) for k in ("text", "check", "value", "citation_ids",
                                                       "proof", "proof_reason")}
                                for c in rep["rationale_claims"]])
    if calls_before is not None:
        rec["needed_repair"] = getattr(llm, "calls", 0) - calls_before > 1
    return rec


# Ablations. Each evidence record carries a citation prefix that identifies which
# specialist produced it, so a branch can be removed by dropping its prefix — no graph
# surgery, and the remaining evidence is byte-identical to a real run without that branch.
# This is what answers "does this specialist earn its place?" (EVALUATION-PROTOCOL §4).
ABLATIONS = {
    "asset": "A",        # asset + compliance context
    "attack": "X",       # ATT&CK / SHAP explanation
    "intel": "T",        # threat intel
    "fusion": "C",       # multi-tool corroboration
    "historical": "H",   # prior triage of similar findings
}


def ablate(evidence: list, drop: str | None) -> list:
    """Remove one specialist's evidence by citation prefix.

    NOTE what this does and does not measure. It ablates the EVIDENCE, not the retrieval:
    the specialist still ran, and its cost is unchanged. So it answers "does this evidence
    change the verdict?" and not "is this branch worth its latency" — the latter is
    already answered by B6 in BENCHMARKS.md, where every specialist costs tens of ms.
    """
    if not drop:
        return evidence
    prefix = ABLATIONS[drop]
    return [e for e in evidence if not e.citation_id.startswith(prefix)]


def corpus_cases(pg, corpus_csv: str) -> dict[int, str]:
    """{finding id: case id} for a frozen labelling corpus, joined on case_key = fingerprint
    (eval/case_keys.py explains why never on the raw id). Unresolved cases are reported."""
    import csv
    with open(corpus_csv, encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    keys = {r["case_key"].strip(): r["case_id"].strip() for r in rows if (r.get("case_key") or "").strip()}
    with pg.cursor() as cur:
        cur.execute("SELECT id, fingerprint FROM findings WHERE fingerprint = ANY(%s)", (list(keys),))
        found = {r["fingerprint"]: r["id"] for r in cur.fetchall()}
    missing = [keys[k] for k in keys if k not in found]
    if missing:
        print(f"corpus: {len(missing)} case(s) not in this database: {missing[:10]}")
    return {found[k]: keys[k] for k in keys if k in found}


def load_cases(n_cases: int, evidence_file: str | None = None) -> dict[int, list[Evidence]]:
    """The cases' evidence: from the database, or from a file written by --dump-evidence.

    The file makes comparisons exact (every model sees byte-identical evidence, even after
    the demo data changes) and lets a large model run with the database stopped, when the
    memory it frees is what makes the model fit.
    """
    if evidence_file:
        with open(evidence_file, encoding="utf-8") as fh:
            raw = json.load(fh)
        return {int(k): [Evidence.model_validate(e) for e in v] for k, v in raw.items()}
    pg = repo.connect(settings.postgres_dsn)
    case_ids = pick_cases(pg, n_cases)
    evidence = {cid: collect_evidence(pg, cid) for cid in case_ids}
    pg.close()
    return {k: v for k, v in evidence.items() if v}


def benchmark(models: list[str], n_cases: int, repeats: int, drop: str | None = None,
              modes: tuple[str, ...] = (schemas.VERDICT_FIRST,),
              evidence_file: str | None = None) -> dict:
    evidence = {k: ablate(v, drop) for k, v in load_cases(n_cases, evidence_file).items()}
    label = f" [ablation: -{drop}]" if drop else ""
    print(f"benchmark: {len(evidence)} case(s) x {len(models)} model(s) x {repeats} repeat(s){label}")
    print(f"evidence per case: {sorted({len(v) for v in evidence.values()})} records\n")

    results: dict[str, list[dict]] = {}
    for model in models:
      for mode in modes:
        llm = llm_mod.client_for(settings, model)
        rows: list[dict] = []
        key = model if len(modes) == 1 else f"{model} [{mode}]"
        for cid, ev in evidence.items():
            for r in range(repeats):
                rec = run_case(llm, ev, mode=mode)
                rec.update(finding_id=cid, model=model, mode=mode, run=r + 1)
                rows.append(rec)
                print(f"  {key:30} finding {cid:>5} run {r+1}: "
                      f"{rec.get('disposition', 'INVALID'):22} "
                      f"{rec['latency_s']:>6.1f}s "
                      f"cites={rec.get('cited', 0)} "
                      f"{'BAD-CITES' if rec.get('unresolved') else ''}")
        results[key] = rows
    return results


def summarise(results: dict[str, list[dict]]) -> str:
    lines = ["", "## Model benchmark — synthesis step", "",
             f"_Measured {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}, {settings.ollama_url}, "
             "temperature 0._", "",
             "**Behaviour only — not accuracy.** Accuracy requires ground-truth labels "
             "(analyst_feedback is empty); scoring a model against another model's opinion "
             "would repeat the circular evaluation documented in METHODOLOGY.md §4.1.", "",
             "| model | n | schema valid | citations valid | uncited verdicts | abstained | "
             "agrees with rubric rules | p50 s | p95 s | deterministic |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for model, rows in results.items():
        n = len(rows)
        ok = [r for r in rows if r["schema_valid"]]
        lat = sorted(r["latency_s"] for r in rows)
        p50 = statistics.median(lat) if lat else 0
        p95 = lat[max(0, int(len(lat) * 0.95) - 1)] if lat else 0
        # Determinism: at temperature 0 the same case must yield the same disposition.
        by_case: dict[int, set] = {}
        for r in ok:
            by_case.setdefault(r["finding_id"], set()).add(r.get("disposition"))
        repeated = {k: v for k, v in by_case.items() if len(v) > 0}
        stable = all(len(v) == 1 for v in repeated.values()) if repeated else True
        lines.append(
            f"| `{model}` | {n} | {len(ok)}/{n} | "
            f"{sum(1 for r in ok if r.get('citation_valid'))}/{len(ok) or 1} | "
            f"{sum(1 for r in ok if r.get('uncited'))}/{len(ok) or 1} | "
            f"{sum(1 for r in ok if r.get('abstained'))}/{len(ok) or 1} | "
            f"{sum(1 for r in ok if r.get('agrees_with_rules'))}/{len(ok) or 1} | "
            f"{p50:.1f} | {p95:.1f} | {'yes' if stable else 'NO'} |")
    proof_rows = {m: [r for r in rows if "committed" in r] for m, rows in results.items()}
    if any(proof_rows.values()):
        lines += ["", "### Proof-carrying claims (FR-INV-05)", "",
                  "A claim that names a check is re-run against the structured fields of the "
                  "records it cites; a false one is removed. *Committed* = a decided verdict "
                  "whose every surviving claim is proven.", "",
                  "| model | n | claims proven | narrative | rejected: contradicted / unsupported "
                  "/ malformed | committed | verdict withheld (no claim left) |",
                  "|---|---|---|---|---|---|---|"]
        for m, rs in proof_rows.items():
            if not rs:
                continue
            pr, un = sum(r["proven"] for r in rs), sum(r["unproven"] for r in rs)
            kd = {k: sum(r.get("rejected_by_kind", {}).get(k, 0) for r in rs)
                  for k in ("contradicted", "unsupported", "malformed")}
            rj = f"{kd['contradicted']} / {kd['unsupported']} / {kd['malformed']}"
            lines.append(f"| `{m}` | {len(rs)} | {pr} | {un} | {rj} | "
                         f"{sum(r['committed'] for r in rs)}/{len(rs)} | "
                         f"{sum(r['after_proof'] != r['disposition'] for r in rs)} |")
        rej = [(r["finding_id"], x) for rs in proof_rows.values() for r in rs for x in r["rejected"]]
        if rej:
            lines += ["", "Rejected claims:", ""] + [
                f"- {fid}: `{x['check']}{' ' + x['value'] if x.get('value') else ''}` "
                f"on {', '.join(x.get('citation_ids') or [])} - {x['reason']}" for fid, x in rej[:60]]
    lines += ["", "### Per-case dispositions (rubric rules first)", "",
              "| finding | rubric rules | " + " | ".join(f"`{m}`" for m in results) + " |",
              "|---|---|" + "---|" * len(results)]
    cases = sorted({r["finding_id"] for rows in results.values() for r in rows})
    for cid in cases:
        cells = []
        for model, rows in results.items():
            ds = [r.get("disposition", "INVALID") for r in rows if r["finding_id"] == cid]
            cells.append("/".join(sorted(set(ds))) or "-")
        rule = next((r.get("rules") for rows in results.values() for r in rows if r["finding_id"] == cid), "-")
        lines.append(f"| {cid} | {rule} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Benchmark models on the synthesis step")
    ap.add_argument("--models", default="llama3.2:3b",
                    help="comma-separated Ollama model tags")
    ap.add_argument("--cases", type=int, default=5)
    ap.add_argument("--repeats", type=int, default=1,
                    help="runs per case; >=2 measures determinism")
    ap.add_argument("--out", default=None, help="write the markdown report here")
    ap.add_argument("--schemas", default=schemas.VERDICT_FIRST,
                    help=f"comma-separated synthesis schema modes to compare: {', '.join(schemas.MODES)}")
    ap.add_argument("--corpus", default=None,
                    help="with --dump-evidence: the frozen labelling corpus CSV (eval/cases/...) to dump")
    ap.add_argument("--dump-evidence", default=None,
                    help="write the selected cases' evidence to this JSON file and exit")
    ap.add_argument("--evidence-file", default=None,
                    help="benchmark on evidence saved by --dump-evidence (no database needed)")
    ap.add_argument("--drop", choices=sorted(ABLATIONS), default=None,
                    help="ablation: withhold one specialist's evidence from synthesis")
    a = ap.parse_args()
    if a.dump_evidence:
        if a.corpus:
            pg = repo.connect(settings.postgres_dsn)
            mapping = corpus_cases(pg, a.corpus)
            cases = {fid: ev for fid in mapping if (ev := collect_evidence(pg, fid))}
            pg.close()
            with open(a.dump_evidence + ".cases.json", "w", encoding="utf-8") as fh:
                json.dump({str(k): v for k, v in mapping.items()}, fh, indent=1)    # finding -> case id
        else:
            cases = load_cases(a.cases)
        with open(a.dump_evidence, "w", encoding="utf-8") as fh:
            json.dump({str(k): [e.model_dump(mode="json") for e in v] for k, v in cases.items()}, fh, indent=1)
        print(f"wrote {len(cases)} case(s) to {a.dump_evidence}")
        return

    results = benchmark([m.strip() for m in a.models.split(",") if m.strip()],
                        a.cases, a.repeats, a.drop,
                        tuple(m.strip() for m in a.schemas.split(",") if m.strip()), a.evidence_file)
    report = summarise(results)
    print(report)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(report + "\n")
        # the full per-case results (claims, reasons, verdicts) so a run can be re-analysed
        # without re-running the models
        with open(a.out.rsplit(".", 1)[0] + ".json", "w", encoding="utf-8") as fh:
            json.dump(results, fh, default=str)
        print(f"\nwrote {a.out}")
    print("\nraw:", json.dumps(results, default=str)[:400], "...")


if __name__ == "__main__":
    main()
