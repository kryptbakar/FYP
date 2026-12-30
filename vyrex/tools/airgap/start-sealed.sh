#!/usr/bin/env bash
# Start VYREX cut off from the internet, on a machine that has its images, and prove that it is.
# Used by install.sh; run it in the folder of the installation (compose files beside it):
#   bash tools/airgap/start-sealed.sh
#
#   SERVER_NAMES="10.0.0.5 vyrex.lab"   the names and addresses agents will dial (first start)
#   PARTS="core"                        without the AI analyst and the automation engine
#   FEED_SIGNING_PUBKEY=...             the key the vulnerability lists were signed with (kept in .env)
#   METRICS=1                           also the history of metrics and program logs (Prometheus, Loki)
#   VYREX_OPEN=1                        NOT sealed: the programs can reach the internet (also undoes the seal)
set -euo pipefail
cd "$(dirname "$0")/../.."
step() { echo "==> $*"; }

step "settings and certificates"
[ -f .env ] || python3 scripts/lab/make_env.py
SERVER_NAMES="${SERVER_NAMES:-}" bash scripts/gen-certs.sh >/dev/null
echo "    certificates in $PWD/certs (the private keys never leave this machine)"
set_of() { sed -n "s/^$1=//p" .env | tail -1 | tr -d '\r'; }
P="${COMPOSE_PROJECT_NAME:-$(set_of COMPOSE_PROJECT_NAME)}"; export COMPOSE_PROJECT_NAME="${P:-vyrex}"

FILES=(-f docker-compose.yml); PROFILE=()
if [ "${PARTS:-all}" = all ]; then FILES+=(-f docker-compose.n8n.yml); PROFILE=(--profile agentic); fi
if [ "${VYREX_OPEN:-}" != 1 ]; then
  FILES+=(-f docker-compose.airgap.yml); [ "${PARTS:-all}" != all ] || FILES+=(-f docker-compose.airgap.n8n.yml)
fi
if [ "${METRICS:-}" = 1 ]; then
  FILES+=(-f docker-compose.observability.yml); [ "${VYREX_OPEN:-}" = 1 ] || FILES+=(-f docker-compose.airgap.observability.yml)
fi
# Somebody gave it a Slack token: one guarded way out, to Slack only (make slack; docs/SLACK.md).
if [ "${VYREX_OPEN:-}" != 1 ] && [ -n "$(set_of SLACK_BOT_TOKEN)" ]; then FILES+=(-f docker-compose.airgap.slack.yml); fi
if [ "${VYREX_OPEN:-}" != 1 ] && [ -n "$(set_of MAILGATE)" ]; then FILES+=(-f docker-compose.airgap.mail.yml); fi
dc() { docker compose "${FILES[@]}" ${PROFILE[@]+"${PROFILE[@]}"} "$@"; }
# From now on a plain `docker compose ...` in this folder, and every make target, uses the same
# files. Without this the next `docker compose up -d` would put the programs back on the open network.
remember() {
  local t; t="$(mktemp .env.XXXXXX)"
  # The name too: two installations on one machine would otherwise work on each other's containers.
  grep -v '^COMPOSE_FILE=\|^COMPOSE_PROFILES=\|^COMPOSE_PATH_SEPARATOR=\|^COMPOSE_PROJECT_NAME=' .env > "$t" || true
  if [ -n "${FEED_SIGNING_PUBKEY:-}" ]; then
    grep -v '^FEED_SIGNING_PUBKEY=' "$t" > "$t.2" || true; mv "$t.2" "$t"; printf 'FEED_SIGNING_PUBKEY=%s\n' "$FEED_SIGNING_PUBKEY" >> "$t"
  fi
  { echo "COMPOSE_PROJECT_NAME=$COMPOSE_PROJECT_NAME"; echo "COMPOSE_PATH_SEPARATOR=:"; echo "COMPOSE_FILE=$(printf '%s\n' "${FILES[@]}" | grep -v '^-f$' | paste -sd: -)"
    [ ${#PROFILE[@]} -eq 0 ] || echo "COMPOSE_PROFILES=${PROFILE[1]}"; } >> "$t"
  cat "$t" > .env; rm -f "$t"
}
remember

step "starting"
if [ -f services/api/Dockerfile ] && [ "${NO_BUILD:-}" != 1 ]; then dc up -d --build   # beside the source: build
else dc up -d --no-build --pull never; fi

step "waiting until it answers"
API="http://127.0.0.1:${API_PORT:-$(set_of API_PORT)}"; [ "$API" != "http://127.0.0.1:" ] || API="http://127.0.0.1:8000"
for _ in $(seq 1 90); do curl -fsS -m 3 "$API/health/ready" >/dev/null 2>&1 && ok=1 && break; sleep 2; done
[ "${ok:-}" = 1 ] || { echo "It does not answer at $API: docker compose ps, docker compose logs" >&2; exit 1; }
echo "    it answers at $API"

if [ "${PARTS:-all}" = all ]; then
  step "the automation engine and its canvas"
  bash scripts/n8n-up.sh || echo "    NOTE: the automation engine is not ready. Try again later: make n8n-up" >&2
fi

step "vulnerability lists"
loaded() { dc exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "select count(*) from feed_sync_log '"$1"'"' 2>/dev/null | tr -d '\r' || true; }
real="$(loaded "where mode <> 'seed'")"; any="$(loaded "")"
if [ "${real:-0}" != 0 ]; then
  echo "    the real lists are loaded and stay as they are. Newer ones: make feeds-load"
elif [ -n "$(set_of FEED_SIGNING_PUBKEY)" ] && docker run --rm --network none -v "${COMPOSE_PROJECT_NAME}_feedscache:/c:ro" alpine:3 test -s /c/MANIFEST.json 2>/dev/null; then
  dc --profile feeds run --rm --no-deps -T feed-sync --from-cache
else
  [ "${any:-0}" != 0 ] || dc --profile feeds run --rm --no-deps -T feed-sync --seed 2>&1 | tail -1
  echo "    NOTE: only the few samples that ship with VYREX. For the real lists bring the signed feed cache," >&2
  echo "    set FEED_SIGNING_PUBKEY in .env and run: make feeds-load (docs/AIRGAP.md, section 3)." >&2
fi

if [ "${VYREX_OPEN:-}" = 1 ]; then echo "NOT sealed, as you asked (VYREX_OPEN=1)."
else step "is it really cut off?"; bash tools/airgap/verify-egress.sh; fi
echo
echo "VYREX runs. Console: http://localhost:${CONSOLE_PORT:-$(set_of CONSOLE_PORT | grep . || echo 3001)}"
case "${BIND_ADDR:-$(set_of BIND_ADDR)}" in 127.*) echo "It opens on this machine only. For others: turn the sign-in on (API_AUTH_REQUIRED=true), then BIND_ADDR=0.0.0.0 in .env." ;; esac
