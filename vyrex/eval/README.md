# `eval/` — evaluation corpus, blind-labelling artefacts and security probes

Everything here exists to make [docs/EVALUATION-PROTOCOL.md](../docs/EVALUATION-PROTOCOL.md)
and [docs/LABELLING-RUBRIC.md](../docs/LABELLING-RUBRIC.md) executable rather than aspirational.

| Script | What it does |
|---|---|
| `corpus_audit.py` | Checks the corpus against the rubric's §10 stratification targets. Exit 0 = labelling may begin. |
| `export_cases.py` | Freezes a labeller-visible CSV + an empty label file. Joins **no** investigation table. |
| `seed_missing_evidence.py` | Seeds the 6 constructed cases where abstaining is the *correct* answer. |
| `score_labels.py` | Scores system verdicts against blind labels — the §3 metrics, and only those. |
| `injection_probe.py` | Prompt-injection probe with a control (docs/THREAT-MODEL.md §3.1). |
| `make_labelling_tool.py` | Builds `labelling/labelling-tool-<stamp>.html`, an offline, blind labelling page for the human labellers (primary + advisor subsample); exports the exact label-file format. |
| `../services/investigation-orchestrator/orchestrator/negative_controls.py` | 99 corpus twins whose correct verdict is not ESCALATE (coincidental, near-miss, adversarial); spurious-escalation rate for the rubric rules and, with a model server, the investigator. `--from-log` re-summarises a finished run. |
| `calibration.py` | ECE, Brier (Murphy decomposition) and reliability diagrams (survey Eq. 15-16). `score_labels.py` prints calibration of report confidence and risk score once labels exist; `--synthetic` shows it on predictors with a known answer (calibrated ECE 0.016, overconfident 0.090). |
| `case_keys.py` | Joins labels to system verdicts only for cases that provably are the same finding (`case_key` = fingerprint; ids get reused after a reseed). Used by `score_labels.py` and `compare_systems.py`. |
| `usability/` | NFR-VAL-04 usability study kit: pre-registered [PROTOCOL](usability/PROTOCOL.md), task cards, SUS form, and `usability.py` (`prepare` a session, `check` tasks 1–4 against the server, `score` success with a Wilson interval and SUS with a t interval against the fit). Running it needs five participants. |

**Before labelling, read [labels/PRE-LABELLING-DECISIONS.md](labels/PRE-LABELLING-DECISIONS.md):**
the 2026-08-29 corpus no longer resolves to the database (0 of 63 cases), so it has to be
re-frozen before anyone labels.

## Scoring the results

```bash
python eval/score_labels.py --labels eval/labels/labels-<stamp>.csv \
                            --adjudicator eval/labels/advisor-<stamp>.csv
```

It computes exactly what [EVALUATION-PROTOCOL.md](../docs/EVALUATION-PROTOCOL.md) §3
pre-registers — macro-F1, confusion matrix, ordinal severity agreement, abstention
quality, citation validity, uncited-verdict rate, latency, and Cohen's κ — and nothing
else. Picking metrics after seeing results is how honest projects reach dishonest
conclusions, so the set is fixed in code.

**NFR-VAL-01 mode** (two external labellers, supervisor adjudication; added 2026-12-19,
before any label existed; definitions in EVALUATION-PROTOCOL.md §3.1):

```bash
python eval/score_labels.py --labels eval/labels/labels-<stamp>-AB.csv \
                            --second-labeller eval/labels/labels-<stamp>-CD.csv \
                            --adjudication eval/labels/adjudication-<stamp>.csv
```

It reports Cohen's κ between the two labellers on their raw labels, with a bootstrap 95%
interval and the fit verdict at κ ≥ 0.6. It then builds an adjudicated gold and scores the
model against it: the existing §3.1 numbers, plus macro-F1 and NDCG with bootstrap 95%
intervals (2000 resamples over cases, seed 20261219).

The labelling tool has no adjudication step, so the supervisor writes
`eval/labels/adjudication-<stamp>.csv` by hand. It needs one row per case where the two
labellers disagree:

| column | required | meaning |
|---|---|---|
| `case_id` | yes | the corpus case |
| `label` | yes | the supervisor's disposition: `ESCALATE`, `MONITOR`, `DISMISS` or `INSUFFICIENT_EVIDENCE` |
| `severity` | only if the labellers' severities differ | `LOW` … `CRITICAL` |
| `reason` | no | free text, for the thesis |

The file is append-only like label files: a later row for a case supersedes an earlier one.
If both labellers agree on a disposition, the supervisor's row cannot overrule it (it is
ignored and reported). A disagreement with no row is left out of the gold and listed.
`--adjudicator` (the advisor-subsample κ) works as before.

**It refuses to invent accuracy.** With no labelled rows it prints the grounding and
operational sections, which need no labels, and states that decision quality is
unavailable. It never falls back to scoring the system against its own output or against
another model — that is the circularity §2 exists to prevent.

No `sklearn`: the four formulas are ~40 lines of arithmetic, and adding a large dependency
to an air-gapped project to avoid writing them would be a poor trade. `eval/tests/` pins
every one against a hand-computed expected value (16 cases, in CI), because with nothing
labelled yet the decision-quality path never executes on real data — and a metric that
silently returns a plausible *wrong* number is the worst failure available here.

**Current output, unlabelled:** 9 verdicts, uncited-verdict rate **9/9 (100%)**, 0
resolvable citations, latency p50 124 s / p95 294 s, all `llama3.2:3b`. No accuracy claim
is supported, which is the correct result for this state rather than a broken harness.

All four take `POSTGRES_*` from the environment. From a host with the stack up:

```bash
docker run --rm --network vyrex_default -v "$PWD/eval:/e" -w /e \
  -e POSTGRES_HOST=postgres -e POSTGRES_DB=soc_central \
  -e POSTGRES_USER=soc -e POSTGRES_PASSWORD="$POSTGRES_PASSWORD" \
  python:3.11-slim sh -c "pip install -q 'psycopg[binary]' && python corpus_audit.py"
```

## Corpus status — 2026-11-29 (re-frozen)

**`cases-20261129T142532Z.csv`: 67 findings; every §10 stratification target met.**
Labelling may begin (decisions settled: [labels/PRE-LABELLING-DECISIONS.md](labels/PRE-LABELLING-DECISIONS.md)).
Every case carries `case_key` (the finding's fingerprint), so labels stay joinable to system
verdicts after a reseed. The 2026-08-29 corpus no longer resolves (0 of 63) and is superseded.

| | |
|---|---|
| severity (tool) | 8 CRITICAL / 41 HIGH / 13 MEDIUM / 5 LOW |
| tools | agent 20, trivy 18, sigma 14, nuclei 9, misp 6 |
| KEV | 12 vs 55 non-KEV (real CISA catalogue 2026.11.27) |
| corroborated (`n_tools ≥ 2`) | 9 — **all engineered, read below** |
| IOC matches | 5 |
| deliberate missing-evidence | 6 |
| assets | 10, each with business context (`seed_asset_context.py`), one with exposure deliberately unknown |

How it was built, so it can be rebuilt identically:

1. KEV mirrored from the real catalogue (`feed-sync --feeds kev`, which now replaces the table).
2. `enrichment --scan`: Trivy and Nuclei fixtures. Each Nuclei result is filed against the host
   its URL names (`app-gw-02`, `web-prod-03`, `mail-gw-01`, `vpn-edge-01`, `api`).
3. `fake-producer --scenario scenarios/eval-corpus.json` through the real mTLS ingest-edge:
   - **Real package lists** (complete inventory snapshots) for three hosts: Ubuntu 22.04
     release day, Debian 12.0 release day, and Debian 12 fully updated on 2026-11-29.
   - **Scenario flows** to RFC 5737 addresses.
4. `intel-enricher` (MISP, Sigma, ATT&CK), then `enrichment --once`.
5. `seed_asset_context.py`, `seed_missing_evidence.py`, then `risk-engine score` (fusion + risk).
6. `corpus_audit.py`, then `export_cases.py`.

### Things not to misread

**Corroboration is engineered, every case of it.** The scenario file states each flow and why
it exists. Tools agree because the scenario makes them. That is fine as evaluation *input*:
the labeller and the system see the same evidence. But it is not evidence that independent
tools converge in the wild, and **no base rate may be computed from it**.
EVALUATION-PROTOCOL.md §5 states what may and may not be claimed.

**The missing-evidence cases carry `risk_score = NULL` on purpose.** They must not be scored
as though the absent evidence were merely unimportant. `rule_id LIKE 'eval-missing-%'`
identifies them.

**No "not installed" finding without a complete package list.** System findings (auditd,
firewall, automatic updates) exist only for the three hosts that sent a complete inventory.
Before the rebuild, hosts that had sent no inventory at all got them too
(`domains.assess_system`).

## Files

`cases/` holds frozen exports and `labels/` the matching (initially empty) label files,
both stamped with the export time. The newest one supersedes the rest:

- `*-20260828T113823Z` — 54 findings, taken when the rubric was frozen, **before** corpus
  expansion. Kept, not deleted: it is the git-visible evidence that the rubric predates the
  corpus. Do not label it.
- `*-20260828T193136Z`, `*-20260829T102410Z` — 63 findings; superseded (their ids were reused
  after a reseed, so they cannot be scored).
- `*-20261129T142532Z` — **67 findings, the corpus to label** (with `case_key`).

Labels are **append-only** (rubric §12). A mistaken label is superseded by a new row with a
reason, never edited — the git history is what proves temporal blinding held, so rewriting
it destroys the evidence the whole protocol rests on.
