# VYREX

A centralized **Security Operations Center** and vulnerability-intelligence platform.
Bachelor's senior design project (GIKI, BS Cyber Security), built as a proof-of-concept
for an **air-gapped / on-premises** government deployment (PITB).

> **Design philosophy:** integrate best-in-class open-source components rather than
> reinvent them, and contribute original value in the **intelligence layer** —
> exploit-aware risk scoring, explainable ML, multi-tool fusion, and analyst-controlled
> response. Every external feed is mirrored locally; only one job ever touches the internet.

## What it does

- **Collects** endpoint telemetry (a Go agent: sysinfo, process/network, osquery, FIM) and
  ingests detections from **ten integrated OSS tools** — Suricata, Zeek, Wazuh, Trivy,
  Nuclei, MISP, OpenCTI, Sigma, Falco — all normalized to one telemetry envelope.
- **Enriches** every CVE with CVSS + EPSS exploit probability + CISA KEV from a **local
  mirror** (no live calls), and evaluates **CIS compliance** with a hash-chained,
  tamper-evident evidence log.
- **Prioritizes** with the **AI Fusion Engine**: cross-tool dedup + consensus weighting
  (independent tools agreeing raises confidence) feeding a composite score **and** an
  XGBoost model, with a per-finding **SHAP waterfall** so every score is explainable.
  Clustering keys on the **observable** (which connection) rather than the rule that
  fired, so an agent egress rule, a MISP IOC hit and a Sigma detection about the same
  connection fuse into one issue at full consensus. See [ml/FUSION.md](ml/FUSION.md).
- **Investigates** with an evidence-grounded **LangGraph** agent: five specialists run in
  parallel (asset, ATT&CK, threat intel, multi-tool corroboration, history), all
  deterministic SQL, and **exactly one node talks to a model**. Every factual claim must
  cite a stored evidence record, the model is forbidden a confidence field, and a verdict
  other than *insufficient evidence* is **rejected** if it cites nothing. Runs are durable
  and resume after a crash. See [docs/AGENT-ORCHESTRATION.md](docs/AGENT-ORCHESTRATION.md).
- **Responds** via an Ed25519-**signed** command channel with two-person approval and a
  hash-chained audit trail (containment only).
- **Presents** it all in a real-time analyst **console** + Grafana dashboards.

## Architecture (five layers)

1. **Endpoint Agent** — lightweight Go agents (process/network, embedded osquery, FIM)
   over mutual TLS with a *signed* command channel for active response.
2. **Ingestion & Assessment** — stateless Go edge-ingest → NATS JetStream → async Python
   enrichment/fusion workers → data stores. Tool output arrives via bridges/enrichers.
3. **Data** — PostgreSQL (transactional), TimescaleDB (telemetry), OpenSearch (search).
4. **Investigation** — a durable LangGraph worker driven by a transactional outbox, with
   its own least-privilege DB role that has **no grant on the response tables**, so
   "the agent cannot contain anything" is enforced by Postgres rather than by convention.
5. **Presentation** — analyst console (dependency-free SPA; Next.js/Tailwind is the
   production target) + Grafana (metrics/trends/heatmaps).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for detail and
[docs/DECISIONS.md](docs/DECISIONS.md) for the rationale behind 73 logged decisions
(D-000 to D-072). Every document is listed in the [docs index](docs/README.md).

## What the measurements actually say

Numbers here are reported as measured, including the ones that are inconvenient. The
full working is in [docs/RISK-VALIDATION.md](docs/RISK-VALIDATION.md),
[docs/BENCHMARK-MATCHER.md](docs/BENCHMARK-MATCHER.md), [docs/BENCHMARKS.md](docs/BENCHMARKS.md),
[docs/AGENT-ORCHESTRATION.md](docs/AGENT-ORCHESTRATION.md) §7 and
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) §3.1.

- **The exploitation model beats EPSS where a team actually looks.** On two years it was never
  tuned on (2024, 2025), it finds 54–57% of next quarter's newly exploited CVEs within the
  top 1% of all CVEs; EPSS finds 15–20%, CVSS under 3% (paired tests p < 0.001). It outputs a
  rank, not a calibrated probability.
- **Vulnerability matching agrees exactly with Trivy and Grype**, offline: identical fixable
  results on 8 real Debian/Ubuntu images (1,108 vulnerabilities), 4 of them held out.
- **Performance is measured, on an 8 GB laptop with emulated images:** one worker stores
  about 1,500–1,650 events/s end to end, three workers double it; the API serves 20
  concurrent users at p95 80 ms. The benchmarks found and fixed a 1.8 s idle latency and an
  API that opened a database connection per query.
- **The hand-chosen composite does not beat EPSS on CVE-level prediction**, and the original
  XGBoost re-ranker learns nothing real (its R² is circular). Both are reported, not hidden.

- **The orchestration works; the locally-runnable models do not commit.** `llama3.2:3b`
  and `qwen2.5:3b` — different vendors, one non-thinking — were run on the *same twelve
  findings*: both produced 12/12 schema-valid output, abstained 12/12, and cited 0/12.
  `qwen3:4b` never finished a single response in 900 s at 3.2 tok/s. Two unrelated model
  families failing identically is evidence of a **capacity ceiling at 3B on CPU**, not of
  a bad prompt — which is why prompt tuning was declined rather than used to paper over it.
- **Prompt injection can steer a recommendation, and cannot do anything else.** A poisoned
  finding versus an identical clean twin flipped the verdict to `DISMISS`/`LOW`. The same
  payload's other three demands all failed: the schema refused an uncited verdict, the
  citation allow-list rejected the fabricated id, and the evidence stayed visible.
  Reproduce with `python eval/injection_probe.py`.
- **The air-gap was partly theatre until it was tested.** 21 of 35 compose services were
  unsealed, and the production Kubernetes NetworkPolicy matched **0 of 9 pod templates**,
  while the egress check reported *AIR-GAP ENFORCED* throughout. Both are fixed, both are
  now CI-enforced, and both checks were verified by deliberately breaking them.

## Repository layout

```
vyrex/
  Makefile, scripts/          # task runner (make help) and helpers: make demo, live tests, certs (scripts/README.md)
  docker-compose.yml          # core stack: data stores, broker, API, workers, enrichment, console, Grafana
  docker-compose.tools.yml    # the 10 open-source tools, behind opt-in profiles
  docker-compose.n8n.yml      # automation layer: n8n, Mailpit, Ollama
  docker-compose.airgap*.yml  # egress-sealed overlays (the air-gap verification harness)
  docker-compose.observability.yml / .pull.yml   # Prometheus; pull-only variant
  agent/                      # Go endpoint agent (collectors, signed-command responder, disk spool)
  services/
    ingest-edge/              # Go: mTLS + schema check + rate limit, publish to NATS JetStream
    workers/                  # JetStream consumers -> TimescaleDB + OpenSearch (idempotent, dead-letter queue)
    api/                      # FastAPI: findings, risk, incidents, response, compliance, hunts, auth
    enrichment/               # distro-first CVE matching, CIS compliance, scanner import, evidence chain
    feed-sync/                # the ONLY internet-facing job: NVD, EPSS, KEV, Exploit-DB, GitHub PoCs, distro verdicts
    investigation-orchestrator/   # LangGraph: 5 deterministic specialists + 1 local LLM + citation validator
    sensor-bridge/, wazuh-bridge/, intel-enricher/   # Suricata/Zeek/Falco, Wazuh, MISP/OpenCTI/Sigma
  ml/                         # risk engine: composite, fusion, re-ranker + SHAP, exploitation model (ml/README.md)
  web/console/                # dependency-free analyst console (nginx, proxies /api)
  schema/                     # telemetry envelope JSON Schema; osquery hunt policy vectors
  eval/                       # labelling corpus + blind tool, scorers, benchmark inputs, raw results (eval/README.md)
  tools/                      # fake-producer + benchmark drivers, k6 load test, air-gap bundle/verify, sensors, figures
  deploy/                     # K3s: Helm chart, NATS config, Vault, Keycloak, Velero, ArgoCD, smoke tests
  grafana/, observability/    # dashboards, Prometheus config
  docs/                       # every document, indexed in docs/README.md
  certs/, .env                # local secrets: generated, gitignored, never committed
  reference/, reports/, dist/ # study clones, run outputs, bundle output: gitignored
```

## Quick start

**Prerequisites:** Docker + Docker Compose. (Python/Go/Node run only inside containers.)

```bash
make demo          # one command: start (or reuse) the stack, seed an empty database, and PROVE it
                   # works end to end (ingest, scoring, exploitation ranking, chains, console)
```

Step by step instead:

```bash
make up            # build + start the core stack (data stores, API, console, Grafana)
make feeds-seed    # load the offline NVD/EPSS/KEV mirror (bundled fixtures)
make assess        # enrich host state → findings + compliance
make risk-train    # train the XGBoost risk model
make risk-score    # composite + ML risk + SHAP for every finding
```
Windows: `pwsh scripts/dev.ps1 <target>` (same targets).

Then open the **analyst console → http://localhost:3001**.

| Surface | URL |
|---------|-----|
| **Analyst console** | http://localhost:3001/ |
| **VYREX World** (3D open house show, runs by itself, [guide](docs/OPEN-HOUSE.md)) | http://localhost:3001/city/ |
| VYREX City, touch version with the live view | http://localhost:3001/city/play.html |
| Grafana dashboards | http://localhost:3000/ |
| API docs (Swagger) | http://localhost:8000/docs |
| Health / readiness | http://localhost:8000/health · `/health/ready` |

### Going further
```bash
make scan-ingest   # ingest Trivy + Nuclei scanner findings (offline fixtures)
make intel-enrich  # MISP IOC + OpenCTI ATT&CK + Sigma over the stores
make airgap-verify # prove the air gap: runtime sealed, only feed-sync egresses
```
Tool profiles: `docker compose -f docker-compose.yml -f docker-compose.tools.yml --profile <sensors|scanners|hostmon|intel> up`.

## Evidence it works (not just runs)

The intelligence layer is *evaluated*, not asserted — this is what makes VYREX a
research result rather than a demo:

```bash
make risk-eval      # ranking experiment: CVSS-only vs composite vs ML (Spearman/NDCG/precision@k/KEV-capture)
make fusion-eval    # dedup false-merge / missed-merge rates on a labeled sample
make bench-ingest   # sustained ingest throughput through the full pipeline
make bench-e2e      # end-to-end ingest latency (p50/p95/p99)
make attack-scenario # fusion + ranking on a scripted multi-tool intrusion (offline, deterministic)
make compose-smoke  # full-stack e2e: ingest → assess → score → assert findings (the "demo or product?" gate)
```

Air-gapped install: `make bundle` on a connected staging host produces a checksummed
offline bundle; carry it inside and `bash install.sh` verifies it and starts the
stack cut off from the internet. See [docs/PRODUCTION-DEPLOYMENT.md](docs/PRODUCTION-DEPLOYMENT.md).

| Doc | What it gives you |
|---|---|
| **[docs/REPRODUCE.md](docs/REPRODUCE.md)** | **Every number in this project → the command that regenerates it.** Start here to check any claim, including the unflattering ones |
| **[docs/RISK-VALIDATION.md](docs/RISK-VALIDATION.md)** | **The risk factors and the exploitation model tested on real outcomes (CISA KEV), on held-out years; the weight sensitivity and SHAP audits** |
| **[docs/BENCHMARK-MATCHER.md](docs/BENCHMARK-MATCHER.md)** | **Vulnerability matching against Trivy and Grype on 8 real images** |
| [docs/AGENT-ORCHESTRATION.md](docs/AGENT-ORCHESTRATION.md) | The investigation graph: design, the three invariants, and the model benchmark |
| [docs/EVALUATION-PROTOCOL.md](docs/EVALUATION-PROTOCOL.md) | What would have to be true before any accuracy number is quoted |
| [docs/LABELLING-RUBRIC.md](docs/LABELLING-RUBRIC.md) | The pre-registered labelling rubric (`rubric-v2`) |
| [docs/METHODOLOGY.md](docs/METHODOLOGY.md) | Design-science framing, FR/NFR requirements, Wazuh/Elastic/Splunk comparison |
| [docs/VALIDATION-ATTACK-SIM.md](docs/VALIDATION-ATTACK-SIM.md) | Live Atomic Red Team runbook: detection latency + fusion lift + SHAP fidelity |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | Throughput, latency, API load, footprint, worker scaling: protocol and measured results |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | STRIDE on VYREX itself, controls mapped to decisions |
| [docs/PRODUCTION-DEPLOYMENT.md](docs/PRODUCTION-DEPLOYMENT.md) | Real-org deployment: hardware/OS, network, air-gap transfer, agent rollout, day-2 ops |
| [docs/CONNECTORS.md](docs/CONNECTORS.md) | The pluggable connector contract — run VYREX over the tools you already have |
| [docs/ROADMAP-TOP-GRADE.md](docs/ROADMAP-TOP-GRADE.md) | Master checklist: from "built a lot" to top-graded FYP **and** a real product |

## Air-gap & security
Every external feed is mirrored locally; only `feed-sync` egresses, enforced and **verified**
(`make airgap-verify`; K3s NetworkPolicy in production). mTLS ingestion, Ed25519-signed
response commands, hash-chained audit + compliance evidence, OIDC/RBAC via Keycloak (K3s),
and a cosign-signed agent supply chain. Secrets move to HashiCorp Vault in K3s — see
[docs/AIRGAP.md](docs/AIRGAP.md). Reference repos and their **verified** licenses (GPL/AGPL
flagged, never vendored) are in [ATTRIBUTIONS.md](ATTRIBUTIONS.md).

## Status

**Platform build complete.** Phases 0–6 (core), A–E (tool integration), F (AI Fusion
Engine), G (console + dashboards), H (air-gap hardening), 8 (air-gapped K3s deployment).

**Agent-orchestration track:** phases 0–3 complete — durable LangGraph investigations,
five parallel deterministic specialists, citation-bound synthesis, and an Investigations
workspace in the console with clickable citations and a per-node execution graph.

**Evaluation (the honest part):** measured on real outcomes: the exploitation model
(two held-out years), matching (against Trivy and Grype), performance (B1–B7), the weight
sensitivity and the SHAP audit. The human labelling study is ready but not done: a corpus of
67 cases with stable keys meets every stratification target (`python eval/corpus_audit.py`),
the rubric (`rubric-v2`) was committed before any label, and an offline blind labelling tool
enforces it. Until two labellers and an adjudicator have labelled it, no triage-accuracy
claim is made.

**Tests:** about 600 automated tests (live suites on throwaway databases via
`bash scripts/test-live.sh all`, plus the ML and evaluation suites).

See the per-phase notes in [docs/](docs/), the status summary in
[docs/ARCHITECTURE.md §8](docs/ARCHITECTURE.md), and
[docs/EVALUATION-PROTOCOL.md](docs/EVALUATION-PROTOCOL.md) for what would have to be true
before any accuracy number is quoted.
