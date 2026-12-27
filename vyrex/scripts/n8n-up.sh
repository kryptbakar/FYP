#!/usr/bin/env bash
# Start the automation engine (n8n) and the mail catcher WITH an identity at VYREX, and put the
# Command Center in it.
#
#   bash scripts/n8n-up.sh             keep the identity that is in .env, or make one
#   bash scripts/n8n-up.sh --renew     make a new one (the old one stops working)
#
# The identity is AUTOMATION_TOKEN in .env: made here, never printed. Its role can read and ask,
# it can never approve (services/api/app/auth_guard.py).
set -euo pipefail
cd "$(dirname "$0")/.."
ENVF="${ENV_FILE:-.env}"
read -r -a DC <<< "${COMPOSE:-docker compose}"
DC+=(-f docker-compose.yml -f docker-compose.n8n.yml)
# A sealed installation stays sealed.
! grep -qs '^COMPOSE_FILE=.*airgap' "$ENVF" || DC+=(-f docker-compose.airgap.yml -f docker-compose.airgap.n8n.yml)
[ -f "$ENVF" ] || { echo "There is no $ENVF yet: make env" >&2; exit 1; }

token="$(sed -n 's/^AUTOMATION_TOKEN=//p' "$ENVF" | tail -1 | tr -d '\r')"
if [ "${1:-}" = --renew ] || [ "${#token}" -lt 32 ]; then
  token="$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 48 || true)"
  [ "${#token}" = 48 ] || { echo "Could not make a token." >&2; exit 1; }
  tmp="$(mktemp "$ENVF.XXXXXX")"; trap 'rm -f "${tmp:?}"' EXIT
  chmod 600 "$tmp"
  grep -v '^AUTOMATION_TOKEN=' "$ENVF" > "$tmp" || true
  printf 'AUTOMATION_TOKEN=%s\n' "$token" >> "$tmp"
  cat "$tmp" > "$ENVF"          # keeps the file's own permissions
  echo "n8n has a new identity at VYREX (in $ENVF as AUTOMATION_TOKEN)."
else
  echo "n8n keeps its identity at VYREX."
fi
export AUTOMATION_TOKEN="$token"
"${DC[@]}" up -d api n8n mailpit
box="$("${DC[@]}" ps -q n8n)"
for _ in $(seq 60); do
  docker exec "$box" wget -qO- http://127.0.0.1:5678/healthz >/dev/null 2>&1 && ok=1 && break
  sleep 2
done
[ "${ok:-}" = 1 ] || { echo "n8n did not start: docker logs $box" >&2; exit 1; }
bash deploy/n8n/setup.sh "$box"
# Proof that the identity works, asked from inside n8n itself.
docker exec "$box" node -e '
fetch(process.env.VYREX_API + "/orchestrator/status", { headers: { Authorization: "Bearer " + (process.env.VYREX_TOKEN || "") } })
  .then(r => { console.log(r.ok ? "VYREX accepts n8n." : "VYREX refuses n8n: HTTP " + r.status); process.exit(r.ok ? 0 : 1); })
  .catch(e => { console.log("n8n cannot reach VYREX: " + e.message); process.exit(1); });'
echo "n8n: http://localhost:${N8N_PORT:-5678}   mail: http://localhost:${MAILPIT_UI_PORT:-8025}"
