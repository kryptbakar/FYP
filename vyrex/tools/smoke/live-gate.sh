#!/usr/bin/env bash
# End-to-end check of the console's live containment panel (tools/smoke/live-gate.js).
#
#   bash tools/smoke/live-gate.sh [finding_id]
#
# Needs the compose stack up. Builds the console from the working tree, then runs it with its
# own throwaway database (vyrex_gate_e2e: schema of soc_central plus ONE finding and its asset),
# its own API (auth required, MFA off, approver cooling-off 0) and a headless browser.
# The live stack is only read: schema dump, one finding row, TimescaleDB for blast radius.
# Everything it creates is removed on exit.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
FID="${1:-}"
DB=vyrex_gate_e2e
PGPW="$(docker exec vyrex-postgres-1 printenv POSTGRES_PASSWORD)"
PGU="$(docker exec vyrex-postgres-1 printenv POSTGRES_USER)"
TSPW="$(docker exec vyrex-timescaledb-1 printenv POSTGRES_PASSWORD)"
psqlx() { docker exec -i -e PGPASSWORD="$PGPW" vyrex-postgres-1 psql -q -v ON_ERROR_STOP=1 -U "$PGU" "$@"; }
cleanup() {
  docker rm -f vyrex-gate-api vyrex-gate-console >/dev/null 2>&1
  psqlx -d postgres -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1
  docker image rm vyrex-console:gate-e2e >/dev/null 2>&1
  echo "cleaned up"
}
trap cleanup EXIT

echo "== throwaway database"
psqlx -d postgres -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null
psqlx -d postgres -c "CREATE DATABASE $DB" >/dev/null
docker exec -e PGPASSWORD="$PGPW" vyrex-postgres-1 pg_dump -s -U "$PGU" soc_central | psqlx -d $DB >/dev/null
if [ -z "$FID" ]; then   # the top-ranked open finding on a host with an agent
  FID="$(docker exec -e PGPASSWORD="$PGPW" vyrex-postgres-1 psql -U "$PGU" -d soc_central -Atc \
    "select id from findings where asset_id in (select host_id from assets) and triage_status='open' order by risk_score desc nulls last limit 1")"
fi
HOSTID="$(docker exec -e PGPASSWORD="$PGPW" vyrex-postgres-1 psql -U "$PGU" -d soc_central -Atc "select asset_id from findings where id=$FID")"
echo "   finding $FID on $HOSTID"
docker exec -e PGPASSWORD="$PGPW" vyrex-postgres-1 psql -U "$PGU" -d soc_central -c "\copy (select * from assets where host_id='$HOSTID') to stdout" \
  | psqlx -d $DB -c "\copy assets from stdin"
docker exec -e PGPASSWORD="$PGPW" vyrex-postgres-1 psql -U "$PGU" -d soc_central -c "\copy (select * from findings where id=$FID) to stdout" \
  | psqlx -d $DB -c "\copy findings from stdin"
echo "   findings: $(psqlx -d $DB -Atc 'select count(*) from findings'), actions: $(psqlx -d $DB -Atc 'select count(*) from response_actions')"

echo "== throwaway API (auth required) and console"
docker build -q -t vyrex-console:gate-e2e -f "$REPO/web/console/Dockerfile" "$REPO" >/dev/null
docker run -d --name vyrex-gate-api --network vyrex_default \
  -e SOC_ENV=development -e API_AUTH_REQUIRED=true -e MFA_REQUIRED=false -e APPROVER_COOLING_OFF_H=0 \
  -e POSTGRES_HOST=postgres -e POSTGRES_PORT=5432 -e POSTGRES_DB=$DB -e POSTGRES_USER="$PGU" -e POSTGRES_PASSWORD="$PGPW" \
  -e OPENSEARCH_HOST=opensearch -e OPENSEARCH_PORT=9200 -e OPENSEARCH_SCHEME=http \
  -e TIMESCALE_DSN="host=timescaledb port=5432 dbname=soc_telemetry user=soc password=$TSPW" \
  -e NATS_HOST=nats -e NATS_PORT=4222 -e AUDIT_HMAC_KEY="$(openssl rand -hex 32)" \
  -e COMMAND_SIGNING_KEY=/keys/command_signing.key \
  -v "$REPO/certs/command_signing.key:/keys/command_signing.key:ro" vyrex-api >/dev/null
docker run -d --name vyrex-gate-console --network vyrex_default -e API_UPSTREAM=vyrex-gate-api:8000 \
  vyrex-console:gate-e2e >/dev/null
for i in $(seq 1 60); do
  docker run --rm --network vyrex_default curlimages/curl:8.11.1 -fs http://vyrex-gate-console:8080/api/health >/dev/null 2>&1 && break
  sleep 2
done
echo "== browser"
docker run --rm --network vyrex_default -e BASE=http://vyrex-gate-console:8080 -e FID="$FID" -e HOST="$HOSTID" \
  -e NODE_PATH=/usr/src/app/node_modules -v "$HERE:/work:ro" -w /work \
  zenika/alpine-chrome:with-puppeteer node live-gate.js
rc=$?
echo "== server state"
psqlx -d $DB -Atc "select id, action_type, status, requested_by, (select string_agg(x->>'approver', ',') from jsonb_array_elements(approvals) x) from response_actions"
psqlx -d $DB -Atc "select seq, event, actor from action_audit order by seq" 2>/dev/null || true
docker logs vyrex-gate-api 2>&1 | grep -iE "error|traceback" | head -5
echo "browser rc=$rc"
exit $rc
