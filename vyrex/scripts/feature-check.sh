#!/usr/bin/env bash
# Prove every main feature on a fresh, separate copy of VYREX, then remove the copy.
#
#   make feature-check                    everything
#   make feature-check ARGS="itself"      only some areas (python scripts/feature-check.py --help)
#   KEEP=1 make feature-check             leave the copy running, to look at it
#
# The copy is its own compose project (vyrexcheck) with its own databases, on ports 28xxx of this
# machine only. Your own stack and its data are not touched, but both together need memory: on a
# machine with 8 GB stop yours first (make down keeps the data).
set -euo pipefail
cd "$(dirname "$0")/.."
P=vyrexcheck
T="$(mktemp -d /tmp/vyrexcheck.XXXXXX)"
OUT="${OUT:-reports/feature-check.json}"

[ -f certs/ca.crt ] || bash scripts/gen-certs.sh
grep -vE '^(SOC_ENV|API_AUTH_REQUIRED|MFA_REQUIRED|AGENT_SHARED_TOKEN_ALLOWED|MISP_URL|MISP_API_KEY)=' .env.example > "$T/env"
cat >> "$T/env" <<'V'
SOC_ENV=development
BIND_ADDR=127.0.0.1
API_PORT=28000
CONSOLE_PORT=28001
GRAFANA_PORT=28002
INGEST_PORT=28443
POSTGRES_PORT=28432
TIMESCALE_PORT=28433
OPENSEARCH_PORT=28200
NATS_PORT=28222
NATS_MONITOR_PORT=28223
AGENT_SHARED_TOKEN_ALLOWED=false
SMTP_HOST=mailpit
SMTP_PORT=1025
V
cat > "$T/copy.yml" <<'V'
services:
  api:
    environment: { API_AUTH_REQUIRED: "true", MFA_REQUIRED: "false" }
  agent:
    environment: { HUNT_POLL_SEC: "3" }
  mailpit:
    image: axllent/mailpit:v1.30.7
    ports: ["127.0.0.1:28025:8025"]
V
export COMPOSE="docker compose -p $P --env-file $T/env -f docker-compose.yml -f docker-compose.tools.yml -f $T/copy.yml" ENV_FILE="$T/env"
read -r -a DC <<< "$COMPOSE"
end() {
  code=$?
  if [ "${KEEP:-}" = 1 ]; then
    echo "The copy is still running: http://127.0.0.1:28001 (admin, password vyrex). Remove it with:"
    echo "  docker compose -p $P down -v"
  else
    "${DC[@]}" --profile "*" down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
    rm -rf "${T:?}"
  fi
  exit "$code"
}
trap end EXIT
quiet() { "$@" > "$T/log" 2>&1 || { tail -30 "$T/log" >&2; echo "failed: $*" >&2; return 1; }; }

echo "Building the copy"
quiet "${DC[@]}" build api console workers ingest-edge enrichment intel-enricher risk-engine
quiet "${DC[@]}" --profile agent --profile sensors --profile feeds --profile tools build agent sensor-bridge feed-sync fake-producer
echo "Starting it"
quiet "${DC[@]}" up -d postgres timescaledb opensearch nats api console workers ingest-edge enrichment intel-enricher risk-engine sensor-bridge mailpit
quiet "${DC[@]}" --profile feeds run --rm feed-sync --seed
quiet "${DC[@]}" run --rm enrichment --scan
quiet "${DC[@]}" --profile tools run --rm --entrypoint python fake-producer produce.py --scenario scenarios/eval-corpus.json
quiet bash scripts/agent-run.sh
sleep 20          # the agent's first look at the machine is the starting point its changes are measured from
mkdir -p "$(dirname "$OUT")"
# shellcheck disable=SC2086
python3 scripts/feature-check.py --project "$P" --api http://127.0.0.1:28000 --mail http://127.0.0.1:28025 --out "$OUT" ${ARGS:+--only $ARGS}
