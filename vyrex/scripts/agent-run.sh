#!/usr/bin/env bash
# Build and start the endpoint agent of the local stack, WITH its own credential.
#
# Telemetry needs only the agent's certificate, but commands, hunts and automatic defense go over
# a second channel that wants a credential. Without one the agent is refused there every few
# seconds and nothing it is asked to do ever happens. So this makes sure it has one: it is issued
# by the API, kept in .env (AGENT_API_TOKEN) and never printed.
#
#   bash scripts/agent-run.sh            keep a credential that works, else issue one
#   bash scripts/agent-run.sh --renew    issue a new one (the old one stops working)
set -euo pipefail
cd "$(dirname "$0")/.."
AGENT="${AGENT_ID:-agent-001}"; HOST="${AGENT_HOST:-vyrex-agent-01}"; ENVF="${ENV_FILE:-.env}"
read -r -a DC <<< "${COMPOSE:-docker compose}"

"${DC[@]}" up -d api
for _ in $(seq 60); do
  "${DC[@]}" exec -T api python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=2)" >/dev/null 2>&1 && ok=1 && break
  sleep 2
done
[ "${ok:-}" = 1 ] || { echo "The API did not start: docker compose logs api" >&2; exit 1; }

token="$(sed -n 's/^AGENT_API_TOKEN=//p' "$ENVF" | tail -1)"
works() {   # does the server accept this credential for this agent? (read from stdin, not the command line)
  printf '%s' "$1" | "${DC[@]}" exec -T -e A="$AGENT" api python -c "
import os, sys, urllib.request as u
r = u.Request('http://127.0.0.1:8000/v1/agents/%s/hunts' % os.environ['A'], headers={'Authorization': 'Bearer ' + sys.stdin.read()})
u.urlopen(r, timeout=5)" >/dev/null 2>&1
}
if [ "${1:-}" != --renew ] && [ -n "$token" ] && works "$token"; then
  echo "$AGENT keeps its credential."
else
  token="$("${DC[@]}" exec -T api python -m app.agent_auth enroll "$AGENT" "$HOST" 2>/dev/null | tr -d '\r' | tail -1)"
  [ "${token#vxa_}" != "$token" ] || { echo "The API issued no credential for $AGENT." >&2; exit 1; }
  tmp="$(mktemp "$ENVF.XXXXXX")"; trap 'rm -f "${tmp:?}"' EXIT
  chmod 600 "$tmp"
  grep -v '^AGENT_API_TOKEN=' "$ENVF" > "$tmp" || true
  printf 'AGENT_API_TOKEN=%s\n' "$token" >> "$tmp"
  cat "$tmp" > "$ENVF"          # keeps the file's own permissions
  echo "$AGENT has a new credential (in $ENVF as AGENT_API_TOKEN)."
fi
export AGENT_API_TOKEN="$token"
build=(--build); [ -f services/api/Dockerfile ] || build=(--no-build)      # a site has the images, not the source
"${DC[@]}" --profile agent up -d "${build[@]}" agent
echo "Agent started. Its log: docker compose logs -f agent"
