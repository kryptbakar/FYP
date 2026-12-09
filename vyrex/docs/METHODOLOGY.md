# Research methodology

This document gives the FYP report its academic spine. VYREX is an engineering
artifact, so the natural frame is **Design-Science Research (DSR)** — the
Hevner/Peffers paradigm for building and rigorously evaluating an IT artifact
that solves a real organisational problem. This chapter states the problem, the
requirements it must meet, the artifact, and — critically — *how the artifact is
evaluated against those requirements*. Evaluation is what turns "we built a lot"
into a defensible result.

## 1. Problem statement

Public-sector and defence-adjacent organisations in Pakistan (the motivating
stakeholder is PITB) need a Security Operations Centre that can run **fully
air-gapped / on-premises**. Commercial SaaS SIEMs (Splunk Cloud, Microsoft
Sentinel, Elastic Cloud) are non-starters where data cannot leave the premises
and no host may reach the internet. The open-source alternatives solve pieces
(Wazuh for host security, Suricata/Zeek for network, Trivy/Nuclei for
vulnerabilities) but leave the analyst drowning: each tool has its own console,
its own severity scale, and no shared notion of *which finding to work first*.

**The gap VYREX addresses:** not another detector, but the **intelligence layer**
that fuses many independent detectors, prioritises with exploit-aware,
explainable scoring, and does it all without a single live internet call.

## 2. Design-science process (Peffers DSRM)

| DSRM activity | Where it lives in this project |
|---|---|
| 1. Problem identification | §1 above; stakeholder = PITB air-gapped SOC |
| 2. Objectives of a solution | §3 requirements (functional + non-functional) |
| 3. Design & development | The artifact: `vyrex/` — 4 layers, 10 tool integrations, fusion engine (docs/ARCHITECTURE.md) |
| 4. Demonstration | LIVE demo path (README) + attack simulation (docs/VALIDATION-ATTACK-SIM.md) |
| 5. Evaluation | `ml/evaluate.py`, `ml/eval_fusion.py`, docs/BENCHMARKS.md, the attack-sim study |
| 6. Communication | The FYP report + this repo's docs + the DECISIONS log |

The **49 logged design decisions** (docs/DECISIONS.md) are the DSR audit trail:
each records context → decision → rationale → alternatives, which is exactly the
"design as a search process" evidence a DSR evaluation expects. Cite specific
decisions in the report (e.g. D-028 signed command channel, D-048 signed agent
supply chain) rather than describing choices generically.

## 3. Requirements (the yardstick for evaluation)

State requirements as testable objectives so §5 can score each one.

### Functional (FR)

| ID | Requirement | Evaluated by |
|---|---|---|
| FR1 | Collect endpoint telemetry (process, network, FIM, osquery) over a secure channel | Attack-sim: agent findings appear (VALIDATION §5) |
| FR2 | Ingest and normalise ≥10 OSS security tools to one envelope | Integration phases A–E; tool-profile bring-up |
| FR3 | Enrich CVEs with CVSS + EPSS + KEV from a local mirror | `make assess`; enrichment fixtures |
| FR4 | Prioritise findings with an exploit-aware score | `ml/evaluate.py` ranking experiment |
| FR5 | Explain every score (per-finding factor attribution) | SHAP waterfall; composite factor breakdown |
| FR6 | Deduplicate + corroborate across tools (consensus) | `ml/eval_fusion.py` merge-rate study |
| FR7 | Analyst-controlled, signed active response | D-028; response router + audit chain |

### Non-functional (NFR)

| ID | Requirement | Target | Evaluated by |
|---|---|---|---|
| NFR1 | Air-gapped: only `feed-sync` egresses | 0 other egress | `make airgap-verify` |
| NFR2 | Ingest throughput | (set from B1) | docs/BENCHMARKS.md B1 |
| NFR3 | End-to-end latency | p95 target | docs/BENCHMARKS.md B2 |
| NFR4 | API responsiveness under load | p95 < 400 ms | k6 gate (B3) |
| NFR5 | Tamper-evidence of audit + compliance | hash-chain verifies | audit-chain tests |
| NFR6 | Explainable & reproducible ML | SHAP per finding + fixed seeds reproduce byte-identical scores | evaluate.py regression + seeds |

> **NFR6 deliberately does not use R² as an acceptance target.** The synthetic R² is
> circular (see §4.1) and would be a target that is trivially met while saying nothing
> about real performance. Reproducibility and per-finding explainability are the
> properties actually being claimed here.

## 4. Evaluation strategy

Three complementary methods, each answering a different examiner question:

1. **Controlled experiment (quantitative, in-silico).** `ml/evaluate.py` compares
   three rankers — CVSS-only baseline, VYREX composite, VYREX ML — on a held-out
   population with metrics (Spearman, NDCG@k, precision@k, KEV-capture). `ml/eval_fusion.py`
   does the same for dedup with pairwise false/missed-merge rates on a labeled sample.

   **Threat to validity — the ranking metrics are CIRCULAR, and this must be stated
   wherever they appear.** The ground-truth label (`ml/dataset.py::_label`) is computed as
   `composite() + fixed interaction boosts + N(0,4) noise`. Consequently:

   - The **composite** ranker is being correlated with *itself* plus monotone terms. Its
     high Spearman/NDCG is arithmetic, not evidence.
   - The **ML** model's R²/MAE/RMSE measure how well XGBoost refits a smooth deterministic
     polynomial whose only irreducible noise is σ=4, against a label of σ≈15–20. A high R²
     means the fit converged — not that real findings are ranked well. It is **not** an
     accuracy figure and must never be reported as one.
   - Only **cvss_only** is independent of the label, so the CVSS-vs-composite gap is the
     single comparison carrying meaning — and even that is partly guaranteed by
     construction, since the label contains six non-CVSS terms.

   **Non-circular test of the ranking factors (2026-11-30):** `ml/kev_forecast.py` scores
   them against a real outcome, CISA KEV listing within a year, using point-in-time EPSS
   and a temporal split. Result (docs/RISK-VALIDATION.md): adding EPSS to CVSS, as the
   composite does, improves precision about 10× over CVSS alone; but the composite does not
   beat EPSS alone, and the XGBoost re-ranker does not either. Those are the ranking claims
   that may be made.

   **`ml/eval_fusion.py` is the other non-circular quantitative harness**: it
   scores clustering against hand-labelled `truth_cluster` values that were not produced
   by the code under test. Its false-merge / missed-merge rates are the results that can
   be quoted without qualification (bounded by fixture size, not by circularity).

   The ranking harness re-runs unchanged once real labels exist; until `analyst_feedback`
   holds independently-assigned labels, its output is a **regression guard against weight
   changes**, not a performance claim. Real evaluation of the investigation layer is
   specified separately (blinded labelling protocol, ablations) and is the only basis on
   which accuracy will be reported.
2. **Adversary emulation (behavioural, out-of-distribution).** The Atomic Red
   Team study (docs/VALIDATION-ATTACK-SIM.md) runs real techniques against a
   monitored host and measures detection coverage, latency, fusion lift, and
   explanation fidelity on events the system has never seen.
3. **Performance & resource benchmarking (systems).** docs/BENCHMARKS.md measures
   throughput, latency, and footprint with in-repo harnesses, feeding the capacity
   model in the deployment guide.

## 5. Competitive comparison

The intelligence-layer contribution is clearest against what a buyer would
otherwise deploy. This table belongs in the report's evaluation chapter (verify
each cell against current product docs before submission — capabilities change).

| Capability | Wazuh (alone) | Elastic Security | Splunk ES | **VYREX** |
|---|---|---|---|---|
| Fully air-gapped, no telemetry egress | Yes | Self-managed only | Self-managed only | **Yes, verified (`airgap-verify`)** |
| Host + network + vuln + intel in one pipeline | Host-centric | Broad (paid tiers) | Broad (paid) | **Yes, 10 OSS tools normalised** |
| Cross-tool consensus / dedup as a ranking signal | No | Correlation rules (manual) | Correlation searches (manual) | **Yes, automatic (fusion engine)** |
| Exploit-aware scoring (EPSS + KEV) built in | Partial (CVSS) | Via integrations | Via apps | **Yes, native factor weights** |
| Per-finding ML explanation (SHAP) | No | ML tier, limited explain | MLTK, limited explain | **Yes, exact TreeSHAP per finding** |
| Signed, two-person active response | Limited | Via connectors | Via SOAR (paid) | **Yes, Ed25519 + approval (D-028)** |
| Cost model | Free/OSS | Paid tiers | Licensed | **OSS + on-prem** |
| Analyst re-training loop (feedback → model) | No | Limited | Limited | **Yes (`analyst_feedback` → retrain)** |

The honest framing for the viva: VYREX does **not** out-feature Splunk on breadth
of connectors or scale-out maturity. Its thesis is that for the **air-gapped,
budget-constrained, prioritisation-overwhelmed** SOC, a fusion-and-explanation
layer over best-in-class OSS beats both "one big vendor" and "ten disjoint
consoles." The evaluation in §4 is what substantiates that thesis.

## 6. Ethics & scope

- All attack simulation runs in an isolated lab against systems the team owns
  (docs/VALIDATION-ATTACK-SIM.md §1). No third-party systems are touched.
- Active response is containment-only and requires two-person approval (D-028);
  no destructive actions are automated.
- Threats to the platform itself are analysed in docs/THREAT-MODEL.md.
