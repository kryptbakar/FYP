# =====================================================================
# SOC Central — developer task runner.
# Linux/macOS: use `make <target>`.
# Windows (no make): use `pwsh scripts/dev.ps1 <target>` (same targets).
# =====================================================================

COMPOSE ?= docker compose
COMPOSE_TOOLS = $(COMPOSE) -f docker-compose.yml -f docker-compose.tools.yml
COMPOSE_AIRGAP = $(COMPOSE) -f docker-compose.yml -f docker-compose.airgap.yml

.DEFAULT_GOAL := help
.PHONY: k3d-data-jobs audit-checkpoint demo forecast-weekly forecast-reveal d2-verify d3-variants d3-tolerant d3-annotate d2-offer deploy-generated-rules ghost-bench help up down restart logs ps health seed test lint observability-up loadtest loadtest-pipeline k3d-smoke k3d-edge-policy k3d-restore-drill k3d-availability k3d-ingest-drain compose-smoke agent-run clone-refs env certs produce feeds-seed feeds-sync assess risk-train risk-score exploit-predict risk-eval fusion-eval attack-scenario bench-e2e bench-ingest clone-tools sensors-test wazuh-pull scan-ingest intel-enrich console mirror-sync airgap-up airgap-verify bundle install-offline airgap-supplychain-test image-bump-compat key-compromise-drill attack-sim anchor-drill

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

env: ## Create .env from .env.example if missing
	@test -f .env || (cp .env.example .env && echo "Created .env from .env.example")

certs: ## Generate the dev mTLS PKI (idempotent; --force to regenerate)
	bash scripts/gen-certs.sh

demo: ## Bring the stack up for a demo and PROVE it works (safe to re-run; never deletes data, never forces a rebuild; DEMO_TARGET=k8s: against an installed chart)
	bash scripts/demo.sh

up: env certs ## Build images and start the full MVP stack
	$(COMPOSE) up -d --build

N ?= 500
produce: ## Send N fake telemetry envelopes through the pipeline (default N=500)
	$(COMPOSE) run --rm fake-producer --count $(N)

agent-run: ## Build and launch the Go endpoint agent against the local stack
	$(COMPOSE) --profile agent up -d --build agent
	@echo "agent up. Follow logs:  $(COMPOSE) logs -f agent"

feeds-seed: ## Populate the local feed mirror from bundled fixtures (offline)
	$(COMPOSE) --profile feeds run --rm feed-sync --seed

feeds-sync: ## Mirror NVD/EPSS/KEV/Exploit-DB/GitHub PoCs + Debian/Ubuntu fix verdicts LIVE (the only internet-facing job)
	$(COMPOSE) --profile feeds run --rm feed-sync --feeds kev,epss,nvd,exploit,poc,distro

assess: ## Run a one-shot enrichment/assessment pass now
	$(COMPOSE) run --rm enrichment --once

risk-train: ## Train the XGBoost risk model (synthetic + analyst feedback)
	$(COMPOSE) --profile ml run --rm risk-engine train

risk-score: ## Score all findings: composite + ML risk + SHAP explanations
	$(COMPOSE) --profile ml run --rm risk-engine score

exploit-predict: ## Rank CVE findings by predicted exploitation in the next 90 days (docs/RISK-VALIDATION.md)
	$(COMPOSE) --profile ml run --rm risk-engine exploit-predict

forecast-weekly: ## B1 sealed-envelope forecast: sync feeds, rank every CVE with the FROZEN model, hash it into forecasts/LEDGER.md
	$(COMPOSE) --profile feeds run --rm feed-sync --feeds kev,epss,nvd,exploit,poc
	$(COMPOSE) --profile ml run --rm -v "$(CURDIR)/forecasts:/forecasts" --entrypoint python risk-engine forecast.py export --out /forecasts

forecast-reveal: ## B1: score every forecast whose 90-day window has closed (forecasts/REVEAL.json)
	$(COMPOSE) --profile ml run --rm -v "$(CURDIR)/forecasts:/forecasts" --entrypoint python risk-engine forecast.py reveal --out /forecasts

# ---- D2: Nuclei -> verified Suricata rules (tools/nuclei2suricata, docs/NUCLEI2SURICATA.md) ----
D2_DATA ?= $(CURDIR)/../../datasets/d2
D2_STAMP ?= $(shell date +%Y%m%d)
d2-verify: ## D2: compile the D3 queue's Nuclei templates; keep rules that alert on the attack and not on benign
	bash tools/nuclei2suricata/run.sh verify "$(D2_DATA)" "$(D2_STAMP)"

d3-variants: ## FR-DET-03: replay equivalent rewrites of each verified rule's attack (D2_STAMP's rules)
	python3 -I tools/nuclei2suricata/variants.py --rules eval/results/d2-$(D2_STAMP)/verified.rules \
	  --run "$(D2_DATA)/variants-$(D2_STAMP)" --out eval/results/d3var-$(D2_STAMP)

d3-tolerant: ## FR-DET-03: loosen D2_STAMP's rules (tolerant.py), keep what passes both D2 tests; D2_RUN=<dir with attack.pcap> OUT_STAMP=<new stamp>
	python3 -I tools/nuclei2suricata/renormalize.py --tolerant --rules eval/results/d2-$(D2_STAMP)/verified.rules \
	  --run "$(D2_RUN)" --benign "$(D2_DATA)/benign" --work "$(D2_DATA)/tolerant-$(OUT_STAMP)" --out eval/results/d2-$(OUT_STAMP)

D3_REPORT ?= $(firstword $(wildcard eval/results/d3var-$(D2_STAMP)/report.json eval/results/d3var-$(D2_STAMP)/hybrid/report.json))
d3-annotate: ## FR-DET-03: write D2_STAMP's verified rules with each rule's vyrex_robustness verdict (pure, offline)
	python3 -I tools/nuclei2suricata/robustness.py annotate --rules eval/results/d2-$(D2_STAMP)/verified.rules \
	  --report $(D3_REPORT) $(if $(D3_PLAN_RULES),--plan-rules $(D3_PLAN_RULES)) --out eval/results/d2rob-$(shell date +%Y%m%d)

d2-offer: ## D2: offer the verified rules for two-person approval (API /detections/generated)
	bash tools/nuclei2suricata/run.sh offer "$(D2_DATA)" "$(D2_STAMP)"

deploy-generated-rules: ## D2: write the two-person-APPROVED generated rules where Suricata loads them
	bash tools/nuclei2suricata/run.sh deploy "$(D2_DATA)" "$(D2_STAMP)"

ghost-bench: ## A1: ghost-vulnerability benchmark (eval/results/ghost-<date>/summary.md)
	bash eval/bench/ghost/run_ghost_bench.sh

investigate: ## Drain pending investigation requests through the orchestrator, then exit
	$(COMPOSE) --profile agentic run --rm investigation-orchestrator --once

# Behaviour, NOT accuracy — accuracy needs analyst labels (see benchmark.py header).
# Override e.g.: make model-benchmark MODELS=llama3.2:3b,qwen3:4b CASES=5 REPEATS=2
MODELS  ?= llama3.2:3b
CASES   ?= 5
REPEATS ?= 1
model-benchmark: ## Compare LLMs on the synthesis step (schema/citations/latency/determinism)
	@echo "NOTE: stop the heavy tools profile first — a 4B model needs the RAM."
	$(COMPOSE) --profile agentic run --rm --entrypoint python investigation-orchestrator \
		-m orchestrator.benchmark --models $(MODELS) --cases $(CASES) --repeats $(REPEATS)

risk-eval: ## Ranking experiment: CVSS-only vs composite vs ML on held-out data → reports/
	$(COMPOSE) --profile ml run --rm -v "$(CURDIR)/reports:/reports" risk-engine evaluate --out /reports

fusion-eval: ## Dedup evaluation: false/missed-merge rates on the labeled sample → reports/
	$(COMPOSE) --profile ml run --rm -v "$(CURDIR)/reports:/reports" risk-engine evaluate-fusion --out /reports

attack-scenario: ## Validate fusion + ranking on a scripted intrusion (offline, deterministic) → reports/
	$(COMPOSE) --profile ml run --rm -v "$(CURDIR)/reports:/reports" risk-engine evaluate-scenario --out /reports

clone-tools: ## Clone the tool-integration reference repos into reference/ (study only)
	bash scripts/clone-references-tools.sh

sensors-test: ## (Phase B) run Suricata on the test pcap and ship alerts through the pipeline
	docker run --rm -v "$(CURDIR)/tools/sensors:/w" -w /w python:3.12-slim python make_test_pcap.py data/test.pcap
	$(COMPOSE_TOOLS) build sensor-bridge
	$(COMPOSE_TOOLS) run --rm --entrypoint suricata suricata -r /pcaps/test.pcap -l /var/log/suricata -S /var/lib/suricata/rules/local.rules -k none
	$(COMPOSE_TOOLS) run --rm sensor-bridge --once
	@echo "Suricata alerts shipped. Query: curl localhost:9200/telemetry-v1/_count -d '{\"query\":{\"term\":{\"source_tool.keyword\":\"suricata\"}}}'"

wazuh-pull: ## (Phase C) pull Wazuh FIM/SCA into the pipeline (FIXTURES=1 for offline)
	$(COMPOSE_TOOLS) build wazuh-bridge
	$(COMPOSE_TOOLS) run --rm wazuh-bridge $(if $(FIXTURES),--from-fixtures,)

scan-ingest: ## (Phase D) ingest Trivy + Nuclei scanner findings (bundled fixtures, offline)
	$(COMPOSE) build enrichment
	$(COMPOSE) run --rm enrichment --scan
	@echo "Scanner findings ingested. curl 'localhost:8000/findings?asset_id=scan-target-01'"

intel-enrich: ## (Phase E) MISP IOC match + OpenCTI ATT&CK + Sigma detection over the stores
	$(COMPOSE_TOOLS) build intel-enricher
	$(COMPOSE_TOOLS) run --rm intel-enricher

console: ## (Phase G) build + open the analyst console (http://localhost:3001)
	$(COMPOSE) up -d --build console
	@echo "Console:  http://localhost:$${CONSOLE_PORT:-3001}    Grafana:  http://localhost:$${GRAFANA_PORT:-3000}"

mirror-sync: ## (Phase H) mirror Nuclei/Trivy/Sigma/Suricata feeds into local volumes (SEED=1 for offline)
	bash tools/airgap/mirror-sync.sh $(if $(SEED),--seed,)

airgap-up: ## (Phase H) start the stack with egress SEALED (only feed-sync may reach the net)
	$(COMPOSE_AIRGAP) up -d --build

airgap-verify: ## (Phase H) prove the air gap holds: runtime network sealed, sync path egresses
	bash tools/airgap/verify-egress.sh

bundle: ## Build the offline installer bundle (run on a CONNECTED staging host) → dist/vyrex-bundle
	bash tools/airgap/bundle.sh $(OUT)

install-offline: ## Install VYREX from a bundle INSIDE the air-gap (run from the bundle dir)
	bash install.sh $(TARGET)

airgap-supplychain-test: ## FR-AIR-02: signed bundle, digests, SBOMs, model hash, vuln gate (negative tests)
	bash tools/airgap/test-supplychain.sh

image-bump-compat: ## FR-AIR-02(d): test the proposed third-party image bumps on throwaway containers (OUT=dir)
	bash tools/airgap/compat/bump-compat.sh $${OUT:-eval/results/image-bumps-$$(date +%Y%m%d)}

attack-sim: ## NFR-VAL-02 laptop dry run: Atomic Red Team plan vs the real agent + Sigma (OUT=dir; ~30 min)
	bash deploy/smoke/attack-sim.sh $${OUT:-eval/results/attack-sim-$$(date +%Y%m%d)}

key-compromise-drill: ## FR-SEC-07(c): rehearse the key-compromise runbook on throwaway state (OUT=dir)
	bash deploy/smoke/key-compromise-drill.sh $${OUT:-eval/results/key-compromise-drill-$$(date +%Y%m%d)}

anchor-drill: ## FR-SEC-08(c): superuser + key rewrite of both chains on a throwaway DB; the anchor must catch it (OUT=dir)
	bash deploy/smoke/anchor-rewrite-drill.sh $${OUT:-eval/results/anchor-drill-$$(date +%Y%m%d)}

audit-checkpoint: ## FR-SEC-08: write the audit-chain checkpoint the AUDITOR signs (daily) -> dist/checkpoints/
	@mkdir -p dist/checkpoints
	@f=$$($(COMPOSE) exec -T api python -m app.anchors checkpoint /tmp 2>/dev/null | head -1) && \
	  $(COMPOSE) cp api:$$f dist/checkpoints/ >/dev/null && \
	  echo "dist/checkpoints/$$(basename $$f): the auditor signs it on their own machine" && \
	  echo "  (python3 tools/audit-anchor/anchor.py sign <file> <secret>, or minisign -Sm <file>);" && \
	  echo "  then the pair goes to the write-once media mounted at AUDIT_ANCHOR_HOST_DIR"

down: ## Stop the stack (keep data volumes)
	$(COMPOSE) down

clean: ## Stop the stack AND remove data volumes (destructive)
	$(COMPOSE) down -v

restart: ## Restart the stack
	$(COMPOSE) restart

ps: ## Show running services
	$(COMPOSE) ps

logs: ## Tail logs for all services
	$(COMPOSE) logs -f --tail=100

health: ## Curl the API liveness + readiness endpoints
	@echo "--- /health ---"   && curl -fsS http://localhost:8000/health   && echo
	@echo "--- /version ---"  && curl -fsS http://localhost:8000/version  && echo
	@echo "--- /health/ready ---" && curl -fsS http://localhost:8000/health/ready && echo

clone-refs: ## Shallow-clone all reference repos into reference/ (study only)
	bash scripts/clone-references.sh

seed: ## (Phase 1+) Seed databases / feed mirror — placeholder
	@echo "seed: not implemented until Phase 1"

test: ## Run unit tests: Python (ml + api) and JS syntax check
	docker run --rm -v "$(CURDIR):/src" -w /src python:3.12-slim \
		sh -c "pip install -q -r services/api/requirements.txt -r ml/requirements.txt pytest && python -m pytest -q ml/tests services/api/tests services/enrichment/tests services/investigation-orchestrator/tests"
	docker run --rm -v "$(CURDIR)/web/console/assets:/a" -w /a node:22-alpine \
		sh -c 'for f in *.js; do node --check "$$f" || exit 1; done; echo "console JS OK"'
	docker run --rm -v "$(CURDIR)/web/console:/c" -w /c node:22-alpine \
		sh -c 'for t in tests/*.test.js; do node "$$t" || exit 1; done'

lint: ## Vet/build the Go modules (no live cluster needed)
	docker run --rm -v "$(CURDIR):/src" -w /src/services/ingest-edge golang:1.26 sh -c "go vet ./... && go build ./..."
	docker run --rm -v "$(CURDIR):/src" -w /src/agent golang:1.26 sh -c "go vet ./... && go build ./..."

observability-up: ## Start Prometheus + Loki + promtail alongside the core stack
	$(COMPOSE) -f docker-compose.yml -f docker-compose.observability.yml up -d
	@echo "Prometheus: http://localhost:$${PROMETHEUS_PORT:-9090}   Grafana 'API metrics' dashboard is provisioned"

bench-e2e: ## End-to-end ingest latency (edge→JetStream→worker→Timescale), P=100 probes; pause enrichment first
	$(COMPOSE) --profile tools run --rm --entrypoint python fake-producer e2e_latency.py --probes $${P:-100} --cleanup

bench-ingest: ## Sustained end-to-end throughput: N envelopes until all are stored (default 50000); pause enrichment first
	$(COMPOSE) --profile tools run --rm --entrypoint python fake-producer bench_ingest.py --count $${N:-50000} --batch 200 --cleanup

loadtest: ## Run the k6 API load test (stack must be up)
	docker run --rm -i --network host -e BASE=http://localhost:$${API_PORT:-8000} \
		-v "$(CURDIR)/tools/load:/s" grafana/k6 run /s/k6-api.js

loadtest-pipeline: ## NFR-PERF-08: isolated ingest pipeline, rate steps (RATES, SECS) into OUT
	PYTHON=$${PYTHON:-python3} bash scripts/loadtest/loadtest.sh steps $${RATES:-100,250,500,1000,2000,3000,4000} $${SECS:-30} $${OUT:-eval/results/loadtest}

k3d-smoke: ## Stand up a throwaway k3d cluster and validate the Helm chart end-to-end
	bash deploy/smoke/k3d-smoke.sh

k3d-restore-drill: ## NFR-REL-03: CNPG backup to S3, destroy, recover, verify counts + audit chains
	bash deploy/smoke/k3d-restore-drill.sh

k3d-availability: ## NFR-REL-04/NFR-QUA-07: 3-node k3d, api x2 spread + PDB; pod kill, drain, node loss under probe
	bash deploy/smoke/k3d-availability.sh

k3d-ingest-drain: ## NFR-REL-04: drain/rollout/node loss under 200 events/s; 0 accepted events lost
	bash deploy/smoke/k3d-ingest-drain.sh

k3d-edge-policy: ## FR-AIR-03/FR-SEC-09 on a live k3d cluster: agents host, SSO split, API NetworkPolicy
	bash deploy/smoke/k3d-edge-policy.sh

k3d-data-jobs: ## Chart jobs, workers and TimescaleDB on a live k3d cluster (credentials, TLS, storage)
	bash deploy/smoke/k3d-data-jobs.sh

compose-smoke: ## End-to-end smoke on Compose: ingest → assess → score → assert findings
	bash deploy/smoke/compose-smoke.sh
