# ml — risk engine

**Language:** Python · **Image:** `vyrex-risk-engine` (`make risk-score`, `make exploit-predict`) ·
**Role:** the intelligence layer

## Module map

All modules sit flat in this folder (the image copies it as it is, and services import the
modules by name), grouped here by role:

| Role | Modules | What they do |
|---|---|---|
| **Engine (production scoring)** | `run.py` | CLI: `score`, `train`, `exploit-predict`, and the `evaluate*` studies |
| | `scoring.py`, `features.py` | The composite score: 10 weighted factors, renormalised over the factors that can apply |
| | `fusion.py` | Cross-tool dedup and consensus (the AI Fusion Engine, [FUSION.md](FUSION.md)) |
| | `explain.py`, `train.py`, `dataset.py`, `feedback.py` | The XGBoost re-ranker: training (synthetic labels, capped analyst feedback), SHAP and counterfactuals |
| | `trigger.py`, `db.py` | When a score change starts an investigation; database access |
| **Exploitation model** | `exploit_model.py` | Point-in-time feature code shared by training and serving (v2 trainer) |
| | `exploit_model_v3.py` | The v3 trainer: monthly purged snapshots, search, ensemble, two held-out test years |
| | `exploit_score.py` | Serving: ranks every CVE not yet in KEV and writes `exploit_pred_pct` to findings |
| | `patch_by.py` | FR-RSK-04 (b): time-to-exploitation curves (7/30/90/180 d) and budgeted patch-by dates; `exploit-predict` writes `findings.patch_by` |
| | `poc_robust.py` | FR-RSK-04 (a): fabricated-PoC attack on the v3 recipe, hardened variants chosen on 2023, tested on 2024/2025 (`models/exploit-model-v3h-eval/`) |
| | `forecast_publish.py` | FR-RSK-04 (c): each weekly forecast's statement, OpenTimestamps proof and signed public tag; `audit` checks the fit over the whole ledger |
| | `composite_exploit.py` | FR-RSK-05: chooses (on 2024) and tests (on 2025) the optional `exploit` composite factor, v3 percentile through `features.exploit_tail`, weight 0.8; composite recall@top-1% 2025: 0.49 vs EPSS 0.20 |
| **Validation and audits** (read-only) | `kev_forecast.py` | The non-circular test: do the risk factors predict a KEV listing? |
| | `weight_sensitivity.py`, `shap_faithfulness.py` | C4 (how much the weights matter) and C3 (do the explanations match the score) |
| | `evaluate.py`, `eval_fusion.py`, `attack_scenario.py` | The original evaluation harnesses (the ranking one is circular: see docs/METHODOLOGY.md §4.1) |
| **Artefacts** | `models/` | The shipped exploitation models (`exploit-model-v3/`, `exploit-model-v2.json`) and v3's evaluation report |
| **Tests** | `tests/` | 120 tests: point-in-time rules, train/serve parity, metrics, the audits |

Results of the validation work: [docs/RISK-VALIDATION.md](../docs/RISK-VALIDATION.md).

## Composite score and re-ranker

Turns enriched findings into a **ranked, explainable risk score**. Two layers:

1. **Composite score** (`scoring.py`): a transparent weighted sum of 10 factors (CVSS,
   EPSS, KEV, exposure, threat intel, consensus, ATT&CK context, compliance impact, age,
   criticality) → `risk_score` 0..100, with each factor's point contribution stored. A
   factor that cannot apply to a finding (EPSS for an IP address) is excluded and the
   other weights are renormalised. This is the ranking driver and needs no model.
2. **ML re-ranker** (`train.py`, `explain.py`): an **XGBoost** regressor over 11 features
   (the 10 factors plus a kill-chain *attack_phase*), with per-finding **SHAP**
   contributions from XGBoost's native TreeSHAP (`pred_contribs`) and **counterfactuals**.
   Its training labels are synthetic and built from the composite, so it is a secondary
   signal: the C3 audit found it agrees with the composite's band for only 30% of findings,
   and the console shows the composite's own breakdown first.

```
findings + asset context ──▶ features (11) ──▶ composite (risk_score, components)
                                           └──▶ XGBoost ──▶ ml_risk_score + SHAP + counterfactuals
analyst_feedback ──────────────────────────────────────▶ retrain (capped weight)
```

## Phase F — the AI Fusion Engine
The engine is now **multi-tool**. Before scoring, `fusion.py` groups findings from all
tools by their `dedup_key` into clusters, records *which* tools agree, and derives a
**consensus weight** (1 tool→0, 2→0.5, 3+→1.0). That weight plus the inherited
threat-intel (MISP IOC) and ATT&CK context (OpenCTI/Sigma) become **3 new features**,
lifting the vector from 8 to **11** and the composite from 7 to **10 weighted factors**
(still summing to 1.0). SHAP now also emits a **waterfall** (base → each factor → final)
for the console. Dedup rules + consensus formula: **[FUSION.md](FUSION.md)**.

## Inapplicable is not zero (2026-08-30, D-063)

The ten weights sum to 1.0 only if all ten questions can be asked of one finding, and
they never can — the factor sets are close to disjoint by finding type. A package
vulnerability has CVSS/EPSS/KEV but cannot match a network IOC; an IP indicator has
threat-intel and consensus but has no CVE, so EPSS and KEV are *undefined* for it.

Scoring the undefined factors 0 charged each type for the other's evidence and capped
**both** below the band thresholds. On 63 real findings that produced **0 critical and 0
high** — including an actively exploited CVSS-10 backdoor (54.7) and a Cobalt Strike C2
beacon three tools agreed on (57.5). Both were at their structural ceiling, and it is why
Phase 0 recorded that an automatic trigger at 60/80 "fires on nothing".

`features.applicability()` now marks the factors a finding *cannot* evidence and
`scoring.composite()` renormalises over the weight actually in play. Components are scaled
by the same divisor, so the XAI waterfall still sums to the score, and an inapplicable
factor is stored as `null` — the console renders it as an em dash, never a confident `0.0`.

**The distinction the whole thing rests on:**

| | meaning | treatment |
|---|---|---|
| `consensus: 0` | one tool reported it — we looked | **real negative, keeps its weight** |
| `threat_intel: 0` on a package | no IOC can match a version string | **undefined, consumes no weight** |

Without that line this is a score-inflation knob, so
`tests/test_applicability.py::test_evidence_bearing_factors_are_never_marked_inapplicable`
asserts the six evidenceable factors can never be excluded.

Measured: bands `0/0/19/42` → **1 critical, 8 high, 40 medium, 14 low**; range 18.9–57.5 →
30.9–83.4. Live three-tool C2 (83.4) now outranks latent KEV CVEs (60.8).

⚠️ **Rank agreement with the XGBoost score FELL, 0.965 → 0.808.** That is expected and is
not a regression: `dataset.py:_label` starts from `composite(fd)`, so the model was trained
on the pre-renormalisation composite and its old agreement was arithmetic, not evidence.
Retraining would deepen the circularity, not resolve it. Only analyst labels can say which
ranking is right — see [EVALUATION-PROTOCOL.md](../docs/EVALUATION-PROTOCOL.md).

`evaluate.py` and `dataset.py` call `composite()` **without** an applicability map, so they
score exactly as before; the harnesses did not silently change meaning.

## Files
`scoring.py` weights/composite (10 factors) · `features.py` 11-feature vector + context ·
`fusion.py` **dedup + consensus front-end (Phase F)** ·
`dataset.py` bootstrapped training set (synthetic + interactions + feedback) ·
`train.py` XGBoost train/eval/save · `explain.py` TreeSHAP + waterfall + counterfactuals ·
`db.py` read findings/context, write risk + consensus + explanations · `run.py` CLI.

## Run

```bash
make feeds-seed && make assess     # produce findings first (Phases 3-4)
make risk-train                    # train XGBoost (synthetic + any analyst feedback)
make risk-score                    # composite + ML + SHAP for every finding
curl localhost:8000/risk/ranking
curl localhost:8000/findings/<id>/explain
```

Why no `shap` package? XGBoost computes exact TreeSHAP itself — same maths, far smaller
image (D-024). Why bootstrap labels? No historical labels at day one; analyst feedback
progressively steers the model (D-025).

## Deferred
Real labeled history (still bootstrapping from synthetic + feedback); the monthly
retraining cadence is wired in code (feedback folded at 5× on every `train`) but the
scheduler itself lands with K3s CronJobs in Phase 8. Model metrics live in
`/models/meta.json`.

## Audits of the composite and its explanations

- `weight_sensitivity.py` (plan item C4): re-scores every finding under changed weights
  (each ×0.5/×1.5, each removed, equal, the C2 split, 3×1,000 Dirichlet samples) and reports
  Kendall τ-b, top-k overlap and band churn.
- `shap_faithfulness.py` (plan item C3): checks SHAP additivity, agreement with the
  composite's contributions, credit given to factors that cannot apply, and deletion/
  insertion curves against random orders.

Both are read-only. The results are in docs/RISK-VALIDATION.md; the raw outputs are in
`eval/results/`.

## Exploitation model (v3, in production)

`exploit_model_v3.py` trains it. `exploit_score.py` serves it (`run.py exploit-predict`,
`make exploit-predict`). The same job gives every CVE finding a patch-by date from the curves in
`models/patch-by/` (train: `python ml/patch_by.py --epss-dir D --exploitdb F --poc F --model-out
ml/models/patch-by`; results in docs/RISK-VALIDATION.md).

**Artefacts:**
- `models/exploit-model-v3/`: 9 xgboost 2.1 boosters (`.ubj`, 15 MB) and `meta.json`, which
  holds the features, the data windows, the ensemble rule and both test years' results;
- `models/exploit-model-v3-eval/`: the full selection report (all 80 trials) and the run log.

v2 (`models/exploit-model-v2.json`, a single booster from `exploit_model.py`) still loads;
pass its path to `exploit_score.run`.

**What it predicts:** a CISA KEV listing within 90 days, as a rank among all CVEs not yet in
KEV. It is validated on two held-out years, 2024 and 2025 (docs/RISK-VALIDATION.md, "Model v3").

**Serving needs, from feed-sync:**
- `--feeds epss`: today's EPSS, plus the values 30 and 90 days earlier;
- `--feeds exploit`: Exploit-DB, with publication dates and exploit type;
- `--feeds poc`: the PoC-in-GitHub index, with repository creation dates;
- `kev` and the full `nvd`.

Without the PoC feed the model still runs, but loses one of its strongest signals (a warning
is logged).

**Retraining** is the one step that needs internet. It downloads:
- FIRST's historical EPSS files for every month and the days 30 and 90 before each;
- Exploit-DB's CSV;
- the PoC-in-GitHub archive, as a `cve,created,repo` CSV.

Then run:

```bash
python ml/exploit_model_v3.py --epss-dir <dir> --exploitdb <csv> --poc <csv> \
    --v2-model ml/models/exploit-model-v2.json --out <dir> --trials 80 --seeds 3
```

- Set POSTGRES_* first.
- `--stages A,B,prod` resumes part of a run.
- It needs about 2.5 GB of RAM. On the 8 GB development Mac that meant stopping OpenSearch
  for the duration of the run.

**Fabricated-PoC robustness (FR-RSK-04 a)** uses the same inputs and the selected v3
configurations from the v3 evaluation report:

```bash
python ml/poc_robust.py --epss-dir <dir> --exploitdb <csv> --poc <csv> \
    --v3-report ml/models/exploit-model-v3-eval/report.json --out ml/models/exploit-model-v3h-eval
```

- It selects a variant on 2023, then trains and attacks the v3 recipe and the chosen variant
  on 2024 and 2025.
- It takes about 8 minutes and about 2 GB of RAM.
- Results and the decision not to serve the variant: RISK-VALIDATION.md and D-072.

Copy the output into `models/` only if it beats the current model on both untouched test
years.
