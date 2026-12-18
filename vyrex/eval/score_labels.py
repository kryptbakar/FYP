"""Score VYREX's verdicts against blind human labels — the Phase 4 analysis harness.

Implements exactly the metrics [docs/EVALUATION-PROTOCOL.md](../docs/EVALUATION-PROTOCOL.md)
§3 pre-registered, and nothing else. Choosing metrics after seeing results is how honest
projects reach dishonest conclusions, so the set is fixed here and the code is the record.

    python eval/score_labels.py --labels eval/labels/labels-<stamp>.csv
    python eval/score_labels.py --labels ... --adjudicator eval/labels/advisor-<stamp>.csv
    python eval/score_labels.py --labels eval/labels/labels-<stamp>-AB.csv \\
        --second-labeller eval/labels/labels-<stamp>-CD.csv \\
        --adjudication eval/labels/adjudication-<stamp>.csv          # NFR-VAL-01 mode

NFR-VAL-01 additions (2026-12-19, before any label existed; recorded in the protocol's
§3.1 amendments, because the protocol had pre-registered neither a ranking metric nor an
interval method, so the standard choices were made and written down first):

* two-labeller mode: Cohen's κ between the two labellers' RAW labels with a bootstrap 95%
  interval and the fit verdict at κ ≥ 0.6; an adjudicated gold per case (agreed label, else
  the supervisor's row in adjudication-<stamp>.csv; unresolved cases are left out, never
  guessed: see build_gold). The model is then scored against that gold.
* macro-F1 with a bootstrap 95% interval, and NDCG over the full queue with one. NDCG's
  "ordering" is the model's own triage report: recommended disposition, then recommended
  severity (system_rank_key), with tie-aware DCG; gold gain is ESCALATE 3,
  INSUFFICIENT_EVIDENCE 2, MONITOR 1, DISMISS 0 (RELEVANCE). Linear gain, log2 discount.
* intervals: percentile bootstrap over cases, 2000 resamples, seed 20261219 (bootstrap_ci).

Two properties matter more than the arithmetic:

1. **It refuses to invent accuracy.** With no labelled rows it prints the grounding and
   operational sections — which need no labels and are measurable today — and says plainly
   that decision quality is unavailable. It never falls back to comparing the system
   against itself, which is the exact circularity METHODOLOGY.md §4.1 documents in the ML
   layer and EVALUATION-PROTOCOL.md §2 forbids repeating.

2. **No sklearn.** Macro-F1, the confusion matrix, Cohen's κ and weighted agreement are
   about forty lines of arithmetic. Adding a large dependency to an air-gapped project to
   avoid writing them would be a poor trade, and the formulas being visible here means a
   reader can check them rather than trust an import.
"""
from __future__ import annotations

import argparse
import csv
import math
import os
import pathlib
import random
import sys
from collections import Counter, defaultdict

import psycopg
from psycopg.rows import dict_row

import calibration
import case_keys

DISPOSITIONS = ["ESCALATE", "MONITOR", "DISMISS", "INSUFFICIENT_EVIDENCE"]
SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]   # ordinal, low -> high


# --------------------------------------------------------------- metrics

def confusion(pairs: list[tuple[str, str]], classes: list[str]) -> dict:
    """{true: {pred: n}}. Kept as a dict rather than a matrix so it prints readably."""
    m = {t: {p: 0 for p in classes} for t in classes}
    for truth, pred in pairs:
        if truth in m and pred in m[truth]:
            m[truth][pred] += 1
    return m


def per_class_f1(pairs: list[tuple[str, str]], classes: list[str]) -> dict[str, dict]:
    out = {}
    for c in classes:
        tp = sum(1 for t, p in pairs if t == c and p == c)
        fp = sum(1 for t, p in pairs if t != c and p == c)
        fn = sum(1 for t, p in pairs if t == c and p != c)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
        out[c] = {"support": tp + fn, "precision": prec, "recall": rec, "f1": f1}
    return out


def macro_f1(pairs, classes, over=None) -> float:
    """Unweighted mean over classes PRESENT in the truth labels (or over the fixed set `over`).

    Averaging over all four including classes nobody labelled would silently drag the
    score toward zero and make a small corpus look worse than it is. The bootstrap passes
    `over` = the classes present in the FULL sample, so every resample averages the same
    classes (a rare class missing from a resample scores 0 there, instead of the mean silently
    switching to fewer classes).
    """
    per = per_class_f1(pairs, classes)
    present = list(over) if over is not None else [c for c in classes if per[c]["support"] > 0]
    return sum(per[c]["f1"] for c in present) / len(present) if present else 0.0


def cohens_kappa(pairs, classes) -> float:
    """Chance-corrected agreement. Reported for the advisor subsample only.

    κ, not raw agreement, because with four classes and an uneven distribution two raters
    who never spoke can agree most of the time by accident.
    """
    n = len(pairs)
    if not n:
        return 0.0
    po = sum(1 for a, b in pairs if a == b) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum((ca[c] / n) * (cb[c] / n) for c in classes)
    return (po - pe) / (1 - pe) if pe != 1 else 1.0


def weighted_severity_agreement(pairs) -> float:
    """Ordinal credit: HIGH-vs-CRITICAL is a smaller error than LOW-vs-CRITICAL.

    Linear penalty over the 4-point scale — 1.0 exact, 0.67 one step, 0.33 two, 0.0 three.
    """
    if not pairs:
        return 0.0
    idx = {s: i for i, s in enumerate(SEVERITIES)}
    span = len(SEVERITIES) - 1
    total = 0.0
    for truth, pred in pairs:
        if truth not in idx or pred not in idx:
            continue
        total += 1.0 - abs(idx[truth] - idx[pred]) / span
    return total / len(pairs)


# ------------------------------------------------- NFR-VAL-01: ranking + intervals
#
# Added 2026-12-19, before any label exists (change log: EVALUATION-PROTOCOL.md §3.1).
# The protocol pre-registered macro-F1 and κ but no ranking metric and no interval method,
# so the standard choices below are made here and recorded there, not chosen after results.

# Gold relevance of a case for NDCG: how soon a human needs to look at it (rubric §4-§7).
# ESCALATE: act this shift. INSUFFICIENT_EVIDENCE: a human must fetch evidence before anyone
# can decide, and the missing evidence could make it an escalation. MONITOR: real, but
# interrupts no one today. DISMISS: should leave the queue. The protocol is silent; this
# grading is a project choice, not a standard, and NDCG depends on it.
RELEVANCE = {"ESCALATE": 3, "INSUFFICIENT_EVIDENCE": 2, "MONITOR": 1, "DISMISS": 0}

BOOTSTRAP_RESAMPLES = 2000
BOOTSTRAP_SEED = 20261219
KAPPA_FIT = 0.6          # NFR-VAL-01 fit criterion between the two labellers


def system_rank_key(disposition: str, severity: str) -> tuple[int, int]:
    """The model's queue order: what its triage report says, nothing else.

    A triage report carries recommended_disposition, recommended_severity and confidence.
    The ordering is by disposition urgency (RELEVANCE, so the system is ranked on the same
    scale as the gold) and then by recommended severity (LOW..CRITICAL). `confidence` is
    deliberately NOT used: it is confidence that the verdict is right, not urgency (a
    confident DISMISS is not more urgent than a hesitant one), and calibration_section
    already assesses it. risk_score is not used either: it is the risk engine's number,
    computed before the model runs, not the model's verdict. A missing or unknown
    disposition ranks last (-1). Remaining ties are handled by tie-aware DCG (see ndcg).
    """
    d = RELEVANCE.get((disposition or "").strip().upper(), -1)
    s = {v: i for i, v in enumerate(SEVERITIES)}.get((severity or "").strip().upper(), -1)
    return (d, s)


def ndcg(items: list[tuple[tuple, float]]) -> float | None:
    """NDCG over the whole scored list (no cut-off): items = [(system_key, gold_gain)].

    Standard form, as ml/evaluate.py: linear gain = relevance, discount 1/log2(rank + 1),
    NDCG = DCG / IDCG with IDCG from the gold sorted descending. No @k: the corpus is 67
    cases, one analyst queue, and every position in it is read.

    Ties in the system key are common (the model has 4 x 4 possible keys) and any fixed
    tie-break would let input order move the score, so ties use the tie-aware DCG of
    McSherry & Najork (ECIR 2008): every item in a tied block of ranks p+1..p+g gets the
    mean discount of those ranks, i.e. the expected DCG over all orders of the tie.

    None when IDCG is 0 (every gold case DISMISS): every order is then ideal and the ratio
    is undefined, so no number is reported rather than a made-up 0 or 1.
    """
    if not items:
        return None
    disc = [1.0 / math.log2(i + 2) for i in range(len(items))]
    ideal = sorted((g for _, g in items), reverse=True)
    idcg = sum(g * d for g, d in zip(ideal, disc))
    if idcg == 0:
        return None
    groups: dict[tuple, list[float]] = defaultdict(list)
    for key, g in items:
        groups[key].append(g)
    dcg, pos = 0.0, 0
    for key in sorted(groups, reverse=True):
        gains = groups[key]
        mean_disc = sum(disc[pos:pos + len(gains)]) / len(gains)
        dcg += sum(gains) * mean_disc
        pos += len(gains)
    return dcg / idcg


def percentile(sorted_vals: list[float], q: float) -> float:
    """Linear interpolation between order statistics (numpy's default 'linear' method)."""
    if not sorted_vals:
        raise ValueError("no values")
    h = (len(sorted_vals) - 1) * q
    lo = math.floor(h)
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (h - lo) * (sorted_vals[hi] - sorted_vals[lo])


def bootstrap_ci(items: list, stat, n_resamples: int = BOOTSTRAP_RESAMPLES,
                 seed: int = BOOTSTRAP_SEED, alpha: float = 0.05) -> dict:
    """Percentile bootstrap over CASES (Efron & Tibshirani 1993, ch. 13).

    Each resample draws len(items) cases with replacement and recomputes `stat` on them;
    the interval is the alpha/2 and 1-alpha/2 percentiles of those values. Cases are the
    unit because they are what was sampled; labellers and model are held fixed. Fixed seed,
    so the thesis number is reproducible to the last digit. A resample on which the
    statistic is undefined (stat returns None) is dropped and counted in n_valid.
    -> {"point", "lo", "hi", "n_valid", "n_resamples"} (lo/hi None if nothing was valid).
    """
    point = stat(items) if items else None
    rnd = random.Random(seed)
    n = len(items)
    vals = []
    for _ in range(n_resamples if n else 0):
        v = stat([items[rnd.randrange(n)] for _ in range(n)])
        if v is not None:
            vals.append(v)
    vals.sort()
    lo = percentile(vals, alpha / 2) if vals else None
    hi = percentile(vals, 1 - alpha / 2) if vals else None
    return {"point": point, "lo": lo, "hi": hi, "n_valid": len(vals), "n_resamples": n_resamples}


def kappa_ci(pairs: list[tuple[str, str]], **kw) -> dict:
    return bootstrap_ci(pairs, lambda s: cohens_kappa(s, DISPOSITIONS), **kw)


def macro_f1_ci(pairs: list[tuple[str, str]], **kw) -> dict:
    fixed = [c for c in DISPOSITIONS if any(t == c for t, _ in pairs)]   # from the full sample
    return bootstrap_ci(pairs, lambda s: macro_f1(s, DISPOSITIONS, over=fixed), **kw)


def ndcg_ci(items: list[tuple[tuple, float]], **kw) -> dict:
    return bootstrap_ci(items, ndcg, **kw)


def kappa_fit(ci: dict, threshold: float = KAPPA_FIT) -> str:
    """The fit is on the point estimate (κ ≥ 0.6); the interval says how firmly."""
    k, lo = ci["point"], ci["lo"]
    if k is None:
        return "NOT MEASURED"
    if k < threshold:
        return "NOT MET"
    return "MET" if lo is not None and lo >= threshold else "MET (point estimate; 95% interval reaches below 0.6)"


def load_adjudication(path: pathlib.Path) -> dict[str, dict]:
    """Supervisor's adjudication file: adjudication-<stamp>.csv (format in eval/README.md).

    Columns: case_id, label (required; one of DISPOSITIONS), severity (optional; needed only
    where the labellers disagreed on severity), reason (optional, free text). Append-only
    like label files: a later row for the same case_id supersedes an earlier one.
    """
    out = {}
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            cid = (row.get("case_id") or "").strip()
            lab = (row.get("label") or "").strip().upper()
            if not cid or not lab:
                continue
            if lab not in DISPOSITIONS:
                raise ValueError(f"{path.name}: case {cid}: label {lab!r} is not one of {DISPOSITIONS}")
            sev = (row.get("severity") or "").strip().upper()
            if sev and sev not in SEVERITIES:
                raise ValueError(f"{path.name}: case {cid}: severity {sev!r} is not one of {SEVERITIES}")
            out[cid] = {"label": lab, "severity": sev, "reason": (row.get("reason") or "").strip()}
    return out


def build_gold(a: dict[str, dict], b: dict[str, dict], adj: dict[str, dict]) -> tuple[dict, dict]:
    """Adjudicated gold from two labellers' files and the supervisor's adjudication.

    Only cases BOTH labellers labelled enter the gold (NFR-VAL-01 is two labellers per case).
    Disposition: the labellers' common label where they agree, which the supervisor cannot
    overrule (an adjudication row for such a case is ignored and counted); otherwise the
    supervisor's label; with no adjudication row the case is UNRESOLVED and left out of
    every gold-based number, never guessed. Severity: the common one where they agree,
    else the adjudication row's severity, else blank (left out of severity agreement only).

    κ is computed on the labellers' raw labels, never on the gold, so adjudicating cannot
    inflate it (rubric §11).
    -> (gold {case_id: {"disposition", "severity", "source"}}, stats)
    """
    def norm(row, k):
        return (row.get(k) or "").strip().upper()

    gold, unresolved, ignored, only_one = {}, [], [], []
    n_agree = n_adj = 0
    for cid in sorted(set(a) | set(b), key=lambda c: (len(c), c)):
        if cid not in a or cid not in b:
            only_one.append(cid)
            continue
        da, db = norm(a[cid], "disposition"), norm(b[cid], "disposition")
        sa, sb = norm(a[cid], "severity"), norm(b[cid], "severity")
        row = adj.get(cid)
        if da == db:
            disp, source = da, "agreed"
            n_agree += 1
            if row and row["label"] != da:
                ignored.append(cid)
        elif row:
            disp, source = row["label"], "adjudicated"
            n_adj += 1
        else:
            unresolved.append(cid)
            continue
        sev = sa if sa == sb else (row["severity"] if row else "")
        gold[cid] = {"disposition": disp, "severity": sev, "source": source}
    return gold, {"agreed": n_agree, "adjudicated": n_adj, "unresolved": unresolved,
                  "ignored_overrides": ignored, "only_one_labeller": only_one}


def fmt_ci(ci: dict) -> str:
    if ci["point"] is None:
        return "undefined"
    if ci["lo"] is None:
        return f"{ci['point']:.3f}  (no interval)"
    return (f"{ci['point']:.3f}  95% CI [{ci['lo']:.3f}, {ci['hi']:.3f}]"
            f"  (bootstrap, {ci['n_valid']}/{ci['n_resamples']} resamples, seed {BOOTSTRAP_SEED})")


# --------------------------------------------------------------- data

def dsn() -> str:
    return (
        f"host={os.getenv('POSTGRES_HOST', 'localhost')} "
        f"port={os.getenv('POSTGRES_PORT_INTERNAL', os.getenv('POSTGRES_PORT', '5432'))} "
        f"dbname={os.getenv('POSTGRES_DB', 'soc_central')} "
        f"user={os.getenv('POSTGRES_USER', 'soc')} "
        f"password={os.getenv('POSTGRES_PASSWORD', 'soc')}"
    )


def load_labels(path: pathlib.Path) -> dict[str, dict]:
    """Labelled rows only. A blank disposition is an unlabelled case, not a class."""
    out = {}
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            if (row.get("disposition") or "").strip():
                out[row["case_id"].strip()] = row
    return out


def load_system_verdicts(conn) -> dict[str, dict]:
    """Latest verdict per finding, with the model that produced it.

    model_name is carried through because comparing a fake-llm run with a real one
    produced a wrong conclusion once already; the report prints the mix so it cannot
    happen silently again.
    """
    rows = conn.execute("""
        SELECT DISTINCT ON (i.subject_id)
               i.subject_id::text                     AS case_id,
               i.model_name, i.status,
               r.recommended_disposition              AS disposition,
               r.recommended_severity                 AS severity,
               r.confidence,
               (SELECT f.risk_score FROM findings f
                 WHERE f.id::text = i.subject_id::text) AS risk_score,
               COALESCE(jsonb_array_length(r.rationale_claims), 0) AS n_claims,
               r.rationale_claims,
               i.duration_ms,
               (SELECT count(*) FROM investigation_evidence e
                 WHERE e.investigation_id = i.investigation_id) AS n_evidence
          FROM investigations i
          JOIN triage_reports r USING (investigation_id)
         ORDER BY i.subject_id, i.created_at DESC
    """).fetchall()
    return {r["case_id"]: r for r in rows}


# --------------------------------------------------------------- report

def grounding_section(verdicts: dict[str, dict], conn) -> None:
    """Measurable with zero labels — and currently the only defensible numbers."""
    print("\n== 3.2 Grounding quality (no labels needed) ==")
    if not verdicts:
        print("  no verdicts recorded yet")
        return

    total = len(verdicts)
    uncited = [v for v in verdicts.values() if v["n_claims"] == 0]
    cited = total - len(uncited)

    # A citation is valid only if it resolves to evidence THIS investigation collected.
    resolvable = unresolvable = 0
    for cid, v in verdicts.items():
        for claim in (v["rationale_claims"] or []):
            for ref in claim.get("citation_ids", []):
                row = conn.execute(
                    "SELECT 1 FROM investigation_evidence e JOIN investigations i USING "
                    "(investigation_id) WHERE i.subject_id = %s AND e.citation_id = %s LIMIT 1",
                    (int(cid), ref)).fetchone()
                if row:
                    resolvable += 1
                else:
                    unresolvable += 1

    print(f"  verdicts                 {total}")
    print(f"  uncited-verdict rate     {len(uncited)}/{total}"
          f"  ({len(uncited) / total:.0%})")
    print(f"  verdicts with a citation {cited}/{total}")
    print(f"  citations resolvable     {resolvable}"
          + (f"  UNRESOLVABLE {unresolvable}" if unresolvable else "  (0 unresolvable)"))
    if not cited:
        print("  -> nothing the system says is attributable. This is the Phase 2 exit gate,")
        print("     and it is open. See docs/AGENT-ORCHESTRATION.md §7.")


def operational_section(verdicts: dict[str, dict]) -> None:
    print("\n== 3.3 Operational (no labels needed) ==")
    if not verdicts:
        print("  no runs recorded yet")
        return
    durs = sorted(v["duration_ms"] for v in verdicts.values() if v["duration_ms"])
    if durs:
        p50 = durs[len(durs) // 2] / 1000
        p95 = durs[min(len(durs) - 1, int(len(durs) * 0.95))] / 1000
        print(f"  latency p50 / p95        {p50:.1f}s / {p95:.1f}s")
    states = Counter(v["status"] for v in verdicts.values())
    print("  run outcomes             " + ", ".join(f"{k}={v}" for k, v in states.items()))
    models = Counter(v["model_name"] or "?" for v in verdicts.values())
    print("  models                   " + ", ".join(f"{k}={v}" for k, v in models.items()))
    if len(models) > 1:
        print("  !! more than one model in this set - do NOT pool these into one accuracy")
        print("     number. A fake-llm run and a real run are not comparable.")


def decision_section(labels: dict, verdicts: dict) -> bool:
    print("\n== 3.1 Decision quality (needs labels) ==")
    if not labels:
        print("  NO LABELLED CASES. Decision quality is unavailable and no substitute is")
        print("  computed: scoring the system against its own output, or against another")
        print("  model, is the circularity the protocol exists to prevent.")
        print("  Next step: label eval/labels/*.csv under docs/LABELLING-RUBRIC.md.")
        return False

    overlap = [c for c in labels if c in verdicts]
    if not overlap:
        print(f"  {len(labels)} labelled case(s), but none has a system verdict yet.")
        print("  Run investigations on the labelled cases first.")
        return False

    disp = [(labels[c]["disposition"].strip().upper(),
             (verdicts[c]["disposition"] or "").strip().upper()) for c in overlap]
    # A blank gold severity (labellers disagreed and the supervisor gave none) is left out;
    # the labelling tool requires a severity, so single-labeller files never have one blank.
    sev = [(labels[c].get("severity", "").strip().upper(),
            (verdicts[c]["severity"] or "").strip().upper()) for c in overlap
           if (labels[c].get("severity") or "").strip()]

    print(f"  scored cases             {len(overlap)} of {len(labels)} labelled")
    print(f"  macro-F1 (disposition)   {macro_f1(disp, DISPOSITIONS):.3f}")
    print(f"  weighted severity agree  {weighted_severity_agreement(sev):.3f}")

    print("\n  per class:")
    per = per_class_f1(disp, DISPOSITIONS)
    print(f"    {'class':24s} {'n':>4s} {'prec':>6s} {'rec':>6s} {'f1':>6s}")
    for c in DISPOSITIONS:
        d = per[c]
        print(f"    {c:24s} {d['support']:4d} {d['precision']:6.2f} {d['recall']:6.2f} {d['f1']:6.2f}")

    print("\n  confusion (rows = human label, cols = system):")
    m = confusion(disp, DISPOSITIONS)
    print("    " + " " * 24 + "".join(f"{c[:8]:>10s}" for c in DISPOSITIONS))
    for t in DISPOSITIONS:
        print(f"    {t:24s}" + "".join(f"{m[t][p]:10d}" for p in DISPOSITIONS))

    # Abstention quality: abstaining is a SUCCESS when the human also could not call it.
    sys_abstained = [(t, p) for t, p in disp if p == "INSUFFICIENT_EVIDENCE"]
    if sys_abstained:
        right = sum(1 for t, _ in sys_abstained if t == "INSUFFICIENT_EVIDENCE")
        print(f"\n  abstention quality       {right}/{len(sys_abstained)} of the system's")
        print( "                           abstentions were cases the human also could not call")
        if right == 0:
            print("                           -> it abstains where a human would decide;")
            print("                              that is caution without calibration.")
    return True


def calibration_section(labels: dict, verdicts: dict) -> None:
    """Protocol 3.1 (amended 2026-12-18): do stated numbers mean what they say?"""
    print("\n== 3.1 Calibration (needs labels) ==")
    overlap = [c for c in labels if c in verdicts]
    conf = [(float(verdicts[c]["confidence"]),
             int(labels[c]["disposition"].strip().upper() == (verdicts[c]["disposition"] or "").strip().upper()))
            for c in overlap if verdicts[c].get("confidence") is not None]
    risk = [(min(1.0, max(0.0, float(verdicts[c]["risk_score"]) / 100)),
             int(labels[c]["disposition"].strip().upper() == "ESCALATE"))
            for c in overlap if verdicts[c].get("risk_score") is not None]
    for name, pairs in (("report confidence vs verdict correct", conf),
                        ("risk_score/100 vs labelled ESCALATE", risk)):
        if len(pairs) < 10:
            print(f"  {name}: {len(pairs)} labelled pair(s); at least 10 are needed, not computed")
            continue
        p, y = [a for a, _ in pairs], [b for _, b in pairs]
        m = calibration.murphy(p, y)
        print(f"  {name}: n {len(p)}  ECE {calibration.ece(p, y):.3f}  Brier {m['brier']:.4f} "
              f"(reliability {m['reliability']:.4f}, resolution {m['resolution']:.4f}, "
              f"constant guess {m['uncertainty']:.4f})")


def intervals_section(labels: dict, verdicts: dict) -> None:
    """NFR-VAL-01 (d): macro-F1 and NDCG with bootstrap 95% intervals (added 2026-12-19)."""
    print("\n== NFR-VAL-01: macro-F1 and NDCG with 95% intervals (needs labels) ==")
    overlap = [c for c in labels if c in verdicts]
    disp = [(labels[c]["disposition"].strip().upper(),
             (verdicts[c]["disposition"] or "").strip().upper()) for c in overlap]
    rank = [(system_rank_key(verdicts[c]["disposition"], verdicts[c]["severity"]),
             RELEVANCE.get(labels[c]["disposition"].strip().upper(), 0)) for c in overlap]
    print(f"  cases                    {len(overlap)}")
    print(f"  macro-F1 (disposition)   {fmt_ci(macro_f1_ci(disp))}")
    print(f"  NDCG (full queue)        {fmt_ci(ndcg_ci(rank))}")
    print("  NDCG: system order = recommended disposition, then severity (ties: tie-aware);")
    print("  gold gain ESCALATE 3, INSUFFICIENT_EVIDENCE 2, MONITOR 1, DISMISS 0.")


def two_labeller_section(a: dict, b: dict, adj: dict, gold_stats: dict) -> None:
    """NFR-VAL-01 (a)-(c): κ between two labellers on their raw labels, and the gold built."""
    print("\n== NFR-VAL-01: two labellers + supervisor adjudication ==")
    both = [c for c in a if c in b]
    pairs = [(a[c]["disposition"].strip().upper(), b[c]["disposition"].strip().upper()) for c in both]
    if not pairs:
        print("  the two labellers have no case in common: no κ")
        return
    raw = sum(1 for x, y in pairs if x == y) / len(pairs)
    ci = kappa_ci(pairs)
    print(f"  cases labelled by both   {len(both)}")
    print(f"  raw agreement            {raw:.3f}")
    print(f"  Cohen's kappa            {fmt_ci(ci)}")
    print(f"  fit (kappa >= {KAPPA_FIT})       {kappa_fit(ci)}")
    if ci["point"] < 0.4:
        print("  -> below 0.4: the rubric is not reproducible enough to support accuracy")
        print("     claims. Report that rather than the accuracy. (rubric §11)")
    s = gold_stats
    print(f"  gold labels              {s['agreed'] + s['adjudicated']}  "
          f"(agreed {s['agreed']}, adjudicated by the supervisor {s['adjudicated']})")
    if s["unresolved"]:
        print(f"  !! {len(s['unresolved'])} disagreement(s) without an adjudication row are left "
              f"out of every gold-based number: {', '.join(s['unresolved'][:15])}"
              + (" ..." if len(s["unresolved"]) > 15 else ""))
    if s["only_one_labeller"]:
        print(f"  {len(s['only_one_labeller'])} case(s) labelled by only one labeller: not in the gold")
    if s["ignored_overrides"]:
        print(f"  {len(s['ignored_overrides'])} adjudication row(s) contradict a label both labellers "
              f"agreed on and were ignored: {', '.join(s['ignored_overrides'][:15])}")


def adjudication_section(labels: dict, adj_path: pathlib.Path | None) -> None:
    print("\n== Inter-rater agreement (advisor subsample) ==")
    if not adj_path:
        print("  No adjudicator file supplied. Without a second rater there is NO")
        print("  inter-rater statistic, and the thesis must say so rather than imply")
        print("  the single-rater labels are reliable. (EVALUATION-PROTOCOL.md §2.3)")
        return
    adj = load_labels(adj_path)
    overlap = [c for c in adj if c in labels]
    if not overlap:
        print("  adjudicator file has no cases in common with the primary labels")
        return
    pairs = [(labels[c]["disposition"].strip().upper(),
              adj[c]["disposition"].strip().upper()) for c in overlap]
    k = cohens_kappa(pairs, DISPOSITIONS)
    raw = sum(1 for a, b in pairs if a == b) / len(pairs)
    print(f"  subsample                {len(overlap)} case(s)"
          f"  ({len(overlap) / max(1, len(labels)):.0%} of the corpus)")
    print(f"  raw agreement            {raw:.3f}")
    print(f"  Cohen's kappa            {k:.3f}")
    if k < 0.4:
        print("  -> below 0.4: the rubric is not reproducible enough to support accuracy")
        print("     claims. Report that rather than the accuracy. (rubric §11)")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--labels", type=pathlib.Path, help="primary blind-label CSV")
    ap.add_argument("--adjudicator", type=pathlib.Path, help="advisor subsample CSV")
    ap.add_argument("--cases", type=pathlib.Path,
                    help="the frozen corpus the labels belong to (default: from the stamp in --labels)")
    ap.add_argument("--second-labeller", type=pathlib.Path,
                    help="NFR-VAL-01: the second external labeller's full label CSV; --labels is the first")
    ap.add_argument("--adjudication", type=pathlib.Path,
                    help="NFR-VAL-01: supervisor's adjudication-<stamp>.csv (case_id,label[,severity,reason])")
    args = ap.parse_args()

    labels, gold, gold_stats, second, adj = {}, {}, None, {}, {}
    if (args.second_labeller or args.adjudication) and not args.labels:
        print("--second-labeller and --adjudication need --labels (the first labeller)", file=sys.stderr)
        return 1
    if args.adjudication and not args.second_labeller:
        print("--adjudication resolves disagreements between two labellers: give --second-labeller",
              file=sys.stderr)
        return 1
    if args.labels:
        for p in (args.labels, args.second_labeller, args.adjudication):
            if p and not p.exists():
                print(f"file not found: {p}", file=sys.stderr)
                return 1
        labels = load_labels(args.labels)
        try:
            case_keys.same_corpus(args.labels, args.adjudicator, args.second_labeller, args.adjudication)
            if args.second_labeller:
                second = load_labels(args.second_labeller)
                adj = load_adjudication(args.adjudication) if args.adjudication else {}
                gold, gold_stats = build_gold(labels, second, adj)
            corpus = case_keys.load_corpus(args.cases or case_keys.corpus_for(args.labels))
        except (ValueError, FileNotFoundError) as e:
            print(f"refusing: {e}", file=sys.stderr)
            return 1

    with psycopg.connect(dsn(), row_factory=dict_row) as conn:
        verdicts = load_system_verdicts(conn)

        print("=" * 68)
        print("VYREX evaluation — metrics pre-registered in EVALUATION-PROTOCOL.md §3")
        print("=" * 68)
        print(f"system verdicts on record: {len(verdicts)}")
        print(f"labelled cases supplied:   {len(labels)}")

        # Verdicts are stored per finding id; labels per corpus case. Join only cases that
        # provably are the same finding (case_keys.py): ids get reused after a reseed.
        by_case = {}
        if labels:
            mapping, unresolved = case_keys.resolve(corpus, case_keys.current_findings(conn))
            case_keys.report(unresolved, len(corpus))
            by_case = case_keys.remap(verdicts, mapping)
        # With two labellers the model is scored against the adjudicated gold, not either
        # labeller; κ (two_labeller_section) stays on their raw labels.
        truth = gold if args.second_labeller else labels
        if args.second_labeller:
            print(f"scored against:            adjudicated gold ({len(gold)} cases)")
        scored = decision_section(truth, by_case)
        if scored:
            calibration_section(truth, by_case)
            intervals_section(truth, by_case)
        grounding_section(verdicts, conn)
        operational_section(verdicts)
        if args.second_labeller:
            two_labeller_section(labels, second, adj, gold_stats)
        adjudication_section(labels, args.adjudicator)

    print("\n" + "=" * 68)
    if not scored:
        print("No accuracy claim is supported by this run. That is the correct output")
        print("for the current state, not a failure of the harness.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
