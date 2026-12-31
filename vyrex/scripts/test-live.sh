#!/usr/bin/env bash
# Run the test suites that need real infrastructure, against the running compose stack.
#
#   bash scripts/test-live.sh            # api + orchestrator + agent + ingest-edge
#   bash scripts/test-live.sh api -k two_person   # one suite, extra pytest args
#
# Why this exists: `make test` runs in a bare python:3.12-slim with no database, so every
# Postgres-backed test (two-person rule, dispatch races, defense honesty, the outbox
# transaction tests) is SKIPPED there. This runs them for real.
#
# Safety: API tests run against a THROWAWAY database (vyrex_test) on the compose
# Postgres, never the demo database — `action_audit` is an append-only hash chain, and
# test rows written into it could never be removed without breaking `audit verify`.
# The findings tables are copied in fresh each run for the investigation tests.
#
# Needs: Postgres + TimescaleDB up (the full stack locally; CI starts just those two:
# .github/workflows/live-tests.yml), and the service images built.
# A service's environment (passwords, settings) is read from its running container when
# there is one (what is deployed), else resolved by `docker compose config` from the
# compose file and .env (CI, where the services themselves never start).
# VYREX_PROJECT: compose project name (default vyrex), e.g. to rehearse CI beside a live stack.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
P="${VYREX_PROJECT:-vyrex}"
NET="${P}_default"
SUITE="${1:-all}"; [ $# -gt 0 ] && shift
PLAT="${DOCKER_DEFAULT_PLATFORM:-linux/amd64}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

svc_env() {  # $1 compose service -> its KEY=VALUE environment, image-level variables dropped
  if docker inspect "$P-$1-1" >/dev/null 2>&1; then
    docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$P-$1-1"
  else
    (cd "$ROOT" && docker compose -p "$P" --profile feeds --profile agentic config --format json) |
      python3 -c 'import json,sys; e=json.load(sys.stdin)["services"][sys.argv[1]].get("environment") or {}
[print(f"{k}={v}") for k, v in e.items() if v is not None]' "$1"
  fi | grep -vE '^(PATH|HOME|LANG|GPG_KEY|PYTHON[A-Z0-9_]*|HOSTNAME)=' | grep .
}
svc_var() { svc_env "$1" | sed -n "s/^$2=//p" | head -1; }

need_image() {  # $1 image, $2 service: these two live in docker-compose.tools.yml, so a new machine lacks them
  docker image inspect "$1" >/dev/null 2>&1 \
    || docker build -q -t "$1" -f "$ROOT/services/$2/Dockerfile" "$ROOT" >/dev/null
}

test_image() {  # $1 base image, $2 tag
  printf 'FROM %s\nUSER root\nRUN pip install --no-cache-dir -q pytest==8.3.4 jsonschema==4.23.0\n' "$1" > "$TMP/Dockerfile"
  # Build for the base image's own platform: images pulled or extracted for amd64 and images
  # rebuilt natively (arm64 on Apple silicon) must both work, or a stale test image is reused.
  local plat
  plat=$(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$1" 2>/dev/null || echo "$PLAT")
  docker build --platform "$plat" -q -t "$2" "$TMP" >/dev/null
}

run_api() {
  echo "== API (throwaway database vyrex_test) =="
  test_image vyrex-api:latest vyrex-api-test:local
  docker exec "$P-postgres-1" psql -U soc -d soc_central -tAc \
    "SELECT 1 FROM pg_database WHERE datname='vyrex_test'" | grep -q 1 \
    || docker exec "$P-postgres-1" psql -U soc -d soc_central -qc "CREATE DATABASE vyrex_test" >/dev/null
  docker exec "$P-postgres-1" psql -U soc -d vyrex_test -qc \
    "DROP TABLE IF EXISTS finding_explanations, findings, assets, compliance_results CASCADE" >/dev/null 2>&1 || true
  # A fresh audit chain per run: whole-chain verify tests must not depend on what earlier
  # runs left behind. DROP is not blocked by the append-only row triggers, and this is the
  # throwaway database, never soc_central.
  docker exec "$P-postgres-1" psql -U soc -d vyrex_test -qc \
    "DROP TABLE IF EXISTS action_audit CASCADE" >/dev/null 2>&1 || true
  docker exec "$P-postgres-1" sh -c \
    "pg_dump -U soc -d soc_central -t findings -t finding_explanations --no-owner | psql -q -U soc -d vyrex_test" >/dev/null 2>&1 || true
  # Hosts and compliance results arrive empty: the tests that need rows add their own.
  docker exec "$P-postgres-1" sh -c \
    "pg_dump -U soc -d soc_central -s -t assets -t compliance_results --no-owner | psql -q -U soc -d vyrex_test" >/dev/null 2>&1 || true
  # NFR-SEC-04 retention tests purge telemetry: give them the throwaway TimescaleDB only.
  docker exec "$P-timescaledb-1" psql -U soc -d soc_telemetry -tAc \
    "SELECT 1 FROM pg_database WHERE datname='vyrex_ts_test'" | grep -q 1 \
    || docker exec "$P-timescaledb-1" psql -U soc -d soc_telemetry -qc "CREATE DATABASE vyrex_ts_test" >/dev/null
  # The API container's own environment, minus image-level variables.
  svc_env api > "$TMP/api.env"
  # On a new machine there was nothing to copy: the services that own these tables create them.
  docker run --rm --network "$NET" --env-file "$TMP/api.env" -e POSTGRES_DB=vyrex_test -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$ROOT:/repo:ro" --entrypoint python vyrex-api-test:local /repo/scripts/test-tables.py
  docker run --rm --network "$NET" --env-file "$TMP/api.env" \
    -e TS_TEST_DSN="host=timescaledb port=5432 dbname=vyrex_ts_test user=soc password=$(svc_var workers TIMESCALE_PASSWORD)" \
    -e POSTGRES_DB=vyrex_test -e ORCH_DB_PASSWORD= -e PYTHONDONTWRITEBYTECODE=1 \
    -e ORCH_ROLE_TEST_PASSWORD="$(svc_var api ORCH_DB_PASSWORD)" \
    -v "$ROOT:/repo" -v "$ROOT/certs/command_signing.key:/keys/command_signing.key:ro" \
    -w /repo/services/api --entrypoint python vyrex-api-test:local \
    -m pytest -p no:cacheprovider -q "$@"
}

run_orch() {
  echo "== investigation orchestrator =="
  test_image vyrex-investigation-orchestrator:latest vyrex-orch-test:local
  docker run --rm -e PYTHONDONTWRITEBYTECODE=1 -v "$ROOT:/repo" \
    -w /repo/services/investigation-orchestrator --entrypoint python vyrex-orch-test:local \
    -m pytest -p no:cacheprovider -q "$@"
}

run_agent() {
  echo "== Go endpoint agent (vet + tests) =="
  # Whole project mounted: the osquery policy vectors in schema/ are shared with the API.
  docker run --rm -v "$ROOT:/src" -w /src/agent -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
    golang:1.26-alpine sh -c "go vet ./... && go test -count=1 ./... $*"
}

run_edge() {
  echo "== Go ingest-edge (vet + tests) =="
  # main.go embeds the telemetry schema, which the Dockerfile copies in; do the same here.
  # The agent first writes one real envelope per kind it ships; the edge must accept them all
  # (contract_test.go on both sides): a payload that drifts from the schema is dropped at admission.
  docker run --rm -v "$ROOT:/repo:ro" -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false golang:1.26-alpine sh -c \
    "mkdir -p /w/schema /a && cp -r /repo/agent/. /a/ && \
     (cd /a && VYREX_CONTRACT_OUT=/contract go test -count=1 -run 'TestWriteContractEnvelopes' .) && \
     cp -r /repo/services/ingest-edge/. /w/ && \
     cp /repo/schema/telemetry/v1/envelope.schema.json /w/schema/envelope.schema.json && \
     cd /w && go vet ./... && AGENT_CONTRACT_DIR=/contract go test -count=1 ./... $*" 2>&1 | grep -v "go: downloading"
}

run_workers() {
  echo "== telemetry workers (throwaway TimescaleDB vyrex_ts_test) =="
  test_image vyrex-workers:latest vyrex-workers-test:local
  docker exec "$P-timescaledb-1" psql -U soc -d soc_telemetry -tAc \
    "SELECT 1 FROM pg_database WHERE datname='vyrex_ts_test'" | grep -q 1 \
    || docker exec "$P-timescaledb-1" psql -U soc -d soc_telemetry -qc "CREATE DATABASE vyrex_ts_test" >/dev/null
  local pw; pw="$(svc_var workers TIMESCALE_PASSWORD)"
  docker run --rm --network "$NET" -e PYTHONDONTWRITEBYTECODE=1 \
    -e TS_TEST_DSN="host=timescaledb port=5432 dbname=vyrex_ts_test user=soc password=$pw" \
    -v "$ROOT:/repo" -w /repo/services/workers --entrypoint python vyrex-workers-test:local \
    -m pytest -p no:cacheprovider -q tests "$@"
}

run_enrichment() {
  echo "== enrichment (throwaway database vyrex_ev_test) =="
  test_image vyrex-enrichment:latest vyrex-enrichment-test:local
  docker exec "$P-postgres-1" psql -U soc -d soc_central -tAc \
    "SELECT 1 FROM pg_database WHERE datname='vyrex_ev_test'" | grep -q 1 \
    || docker exec "$P-postgres-1" psql -U soc -d soc_central -qc "CREATE DATABASE vyrex_ev_test" >/dev/null
  local pw; pw="$(svc_var enrichment POSTGRES_PASSWORD)"
  docker run --rm --network "$NET" -e PYTHONDONTWRITEBYTECODE=1 \
    -e EV_TEST_DSN="host=postgres port=5432 dbname=vyrex_ev_test user=soc password=$pw" \
    -v "$ROOT:/repo" -w /repo/services/enrichment --entrypoint python vyrex-enrichment-test:local \
    -m pytest -p no:cacheprovider -q tests "$@"
}

run_feeds() {
  echo "== feed-sync: distro verdicts + cache integrity (throwaway database vyrex_feed_test) =="
  test_image vyrex-feed-sync:latest vyrex-feed-sync-test:local
  docker exec "$P-postgres-1" psql -U soc -d soc_central -tAc \
    "SELECT 1 FROM pg_database WHERE datname='vyrex_feed_test'" | grep -q 1 \
    || docker exec "$P-postgres-1" psql -U soc -d soc_central -qc "CREATE DATABASE vyrex_feed_test" >/dev/null
  local pw; pw="$(svc_var enrichment POSTGRES_PASSWORD)"
  docker run --rm --network "$NET" -e PYTHONDONTWRITEBYTECODE=1 \
    -e FEED_TEST_DSN="host=postgres port=5432 dbname=vyrex_feed_test user=soc password=$pw" \
    -v "$ROOT:/repo" -w /repo/services/feed-sync --entrypoint python vyrex-feed-sync-test:local \
    -m pytest -p no:cacheprovider -q tests "$@"
}

run_nats() {
  echo "== NATS per-service permissions (throwaway broker nats-probe) =="
  test_image vyrex-workers:latest vyrex-workers-test:local
  docker rm -f nats-probe >/dev/null 2>&1 || true
  # A throwaway PKI for this run (the broker requires TLS): a CA, the probe broker's cert,
  # and a second, unrelated CA the tests use as an impostor's.
  local pki="$TMP/pki"; mkdir -p "$pki"
  ( cd "$pki"
    for ca in ca wrong-ca; do
      openssl req -x509 -newkey rsa:2048 -nodes -keyout "$ca.key" -out "$ca.crt" -days 1 \
        -subj "/CN=probe $ca" 2>/dev/null
    done
    openssl req -newkey rsa:2048 -nodes -keyout nats.key -out nats.csr -subj "/CN=nats-probe" 2>/dev/null
    printf 'subjectAltName = DNS:nats-probe\nextendedKeyUsage = serverAuth\n' > nats.ext
    openssl x509 -req -in nats.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 \
      -extfile nats.ext -out nats.crt 2>/dev/null
    chmod 644 ./* )
  # Test passwords only; this broker is created for the run and removed afterwards.
  docker run -d --name nats-probe --network "$NET" \
    -e NATS_USER=op -e NATS_PASSWORD=probe-op-pw -e NATS_EDGE_PASSWORD=probe-edge-pw \
    -e NATS_WORKERS_PASSWORD=probe-workers-pw -e NATS_SENSOR_PASSWORD=probe-sensor-pw \
    -e NATS_WAZUH_PASSWORD=probe-wazuh-pw \
    -v "$pki/nats.crt:/certs/nats.crt:ro" -v "$pki/nats.key:/certs/nats.key:ro" \
    -v "$ROOT/deploy/nats/nats.conf:/etc/nats/nats.conf:ro" "${NATS_IMAGE:-nats:2.10}" -c /etc/nats/nats.conf >/dev/null
  sleep 2
  docker run --rm --network "$NET" -e PYTHONDONTWRITEBYTECODE=1 \
    -e NATS_PROBE_HOST=nats-probe -e NATS_PROBE_CA=/pki/ca.crt -e NATS_PROBE_WRONG_CA=/pki/wrong-ca.crt \
    -v "$pki/ca.crt:/pki/ca.crt:ro" -v "$pki/wrong-ca.crt:/pki/wrong-ca.crt:ro" \
    -v "$ROOT:/repo" -w /repo/deploy/nats \
    --entrypoint python vyrex-workers-test:local -m pytest -p no:cacheprovider -q test_permissions.py "$@" \
    || { docker rm -f nats-probe >/dev/null; return 1; }
  docker rm -f nats-probe >/dev/null
}

run_bridges() {
  echo "== sensor-bridge =="
  need_image vyrex-sensor-bridge:latest sensor-bridge
  test_image vyrex-sensor-bridge:latest vyrex-sensor-bridge-test:local
  docker run --rm -e PYTHONDONTWRITEBYTECODE=1 -v "$ROOT:/repo" \
    -w /repo/services/sensor-bridge --entrypoint python vyrex-sensor-bridge-test:local \
    -m pytest -p no:cacheprovider -q tests "$@"
  echo "== wazuh-bridge (a pretend manager) =="
  need_image vyrex-wazuh-bridge:latest wazuh-bridge
  test_image vyrex-wazuh-bridge:latest vyrex-wazuh-bridge-test:local
  docker run --rm -e PYTHONDONTWRITEBYTECODE=1 -v "$ROOT:/repo" \
    -w /repo/services/wazuh-bridge --entrypoint python vyrex-wazuh-bridge-test:local \
    -m pytest -p no:cacheprovider -q tests "$@"
}

run_intel() {
  echo "== intel-enricher: Sigma rules, matcher, event reader (throwaway database vyrex_ts_test) =="
  # The image carries pySigma, RE2 and pytest (requirements.txt). The reader's test uses a
  # temporary table, so the telemetry of the running stack is never touched.
  docker exec "$P-timescaledb-1" psql -U soc -d soc_telemetry -tAc \
    "SELECT 1 FROM pg_database WHERE datname='vyrex_ts_test'" | grep -q 1 \
    || docker exec "$P-timescaledb-1" psql -U soc -d soc_telemetry -qc "CREATE DATABASE vyrex_ts_test" >/dev/null
  local img="${INTEL_IMAGE:-vyrex-intel-enricher:latest}"
  need_image "$img" intel-enricher
  local pw; pw="$(svc_var workers TIMESCALE_PASSWORD)"
  docker run --rm --network "$NET" -e PYTHONDONTWRITEBYTECODE=1 \
    -e TIMESCALE_TEST_DSN="host=timescaledb port=5432 dbname=vyrex_ts_test user=soc password=$pw" \
    -e INTEL_TEST_DSN="host=timescaledb port=5432 dbname=vyrex_ts_test user=soc password=$pw" \
    -v "$ROOT:/repo:ro" -w /repo/services/intel-enricher --entrypoint python \
    "$img" -m pytest -p no:cacheprovider -q tests "$@"
}

case "$SUITE" in
  api)   run_api "$@" ;;
  intel) run_intel "$@" ;;
  bridges) run_bridges "$@" ;;
  workers) run_workers "$@" ;;
  enrichment) run_enrichment "$@" ;;
  feeds) run_feeds "$@" ;;
  nats)  run_nats "$@" ;;
  orch)  run_orch "$@" ;;
  agent) run_agent "$@" ;;
  edge)  run_edge "$@" ;;
  all)   # Every suite runs even when an earlier one fails, so one run shows every failure.
         failed=""
         for s in api workers enrichment feeds nats bridges intel orch agent edge; do
           "run_$s" || failed="$failed $s"
         done
         if [ -n "$failed" ]; then echo "FAILED suites:$failed" >&2; exit 1; fi
         echo "all suites passed" ;;
  *) echo "usage: $0 [all|api|workers|enrichment|feeds|nats|bridges|intel|orch|agent|edge] [extra test args]" >&2; exit 2 ;;
esac
