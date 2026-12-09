#!/usr/bin/env bash
# make demo: bring VYREX up for a demonstration and PROVE it works, in one command.
#
# Safe to re-run on an existing demo. Unlike deploy/smoke/compose-smoke.sh (CI: it builds
# from scratch and ends with `down -v`, deleting every volume), this script never deletes
# data and never forces a rebuild:
#   * images that already exist are used as they are (compose builds only missing ones);
#   * demo data is seeded ONLY when the database has no findings (a fresh install), or
#     when DEMO_RESEED=1;
#   * the ingest check uses a labelled host (host-bench-demo-*) with enrichment paused, and
#     deletes its telemetry from both stores afterwards.
# It fails loudly: the first failed assertion stops it with a non-zero exit code.
#
# Usage:  make demo                 (or: bash scripts/demo.sh)
#         DEMO_RESEED=1 make demo   (seed the bundled demo data even if findings exist)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."            # repo root = vyrex/
export DOCKER_DEFAULT_PLATFORM="${DOCKER_DEFAULT_PLATFORM:-linux/amd64}"
COMPOSE="docker compose"
API="http://localhost:${API_PORT:-8000}"
CONSOLE="http://localhost:${CONSOLE_PORT:-3001}"
T0=$(date +%s)
step() { printf '\n==> %s\n' "$*"; }
ok()   { printf '    ok    %s\n' "$*"; }
fail() { printf '\nDEMO FAIL: %s\n' "$*" >&2; exit 1; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
psql_c() { $COMPOSE exec -T postgres psql -U "${POSTGRES_USER:-soc}" -d "${POSTGRES_DB:-soc_central}" -Atc "$1"; }
wait_for() {  # url seconds
  local deadline=$(( $(date +%s) + $2 ))
  until curl -fsS -m 5 "$1" >/dev/null 2>&1; do
    [ "$(date +%s)" -lt "$deadline" ] || fail "timed out waiting for $1"
    sleep 3
  done
}
[ -f .env ] && { set -a; . ./.env; set +a; }

step "0. environment and certificates (idempotent)"
make -s env
bash scripts/gen-certs.sh >/dev/null 2>&1 || fail "certificate generation failed (scripts/gen-certs.sh)"
ok ".env present, PKI present"

step "1. start the core stack (existing images; only missing ones are built)"
$COMPOSE up -d >/dev/null 2>&1 || fail "docker compose up failed: run '$COMPOSE up -d' to see why"
ok "containers: $($COMPOSE ps --services --filter status=running | wc -l | tr -d ' ') running"

step "2. wait for the API to report every store ready"
wait_for "$API/health" 180
deadline=$(( $(date +%s) + 420 ))
until curl -fsS -m 5 "$API/health/ready" 2>/dev/null | grep -q '"status":"ready"'; do
  [ "$(date +%s)" -lt "$deadline" ] || fail "API not ready: $(curl -s -m 5 "$API/health/ready")"
  sleep 5
done
ok "$(curl -fsS "$API/health/ready" | json "', '.join(k + ' ' + ('ok' if v['ok'] else 'DOWN') for k, v in d['checks'].items())")"

n_findings=$(psql_c "SELECT count(*) FROM findings" 2>/dev/null || echo 0)
if [ "${DEMO_RESEED:-0}" = 1 ] || [ "$n_findings" = 0 ]; then
  step "3. seed the bundled demo data (fresh install or DEMO_RESEED=1)"
  $COMPOSE --profile feeds run --rm feed-sync --seed >/dev/null 2>&1 || fail "feed mirror seed failed"
  ok "offline feed mirror seeded (a real sync loaded earlier is never wiped)"
  $COMPOSE run --rm enrichment --scan >/dev/null 2>&1 || fail "scanner fixture ingest failed"
  ok "Trivy + Nuclei fixtures ingested"
  $COMPOSE --profile tools run --rm fake-producer --scenario scenarios/eval-corpus.json >/dev/null 2>&1 \
    || fail "scenario telemetry through ingest-edge failed"
  ok "reviewable scenario sent through the real mTLS edge"
  $COMPOSE run --rm enrichment --once >/dev/null 2>&1 || fail "assessment pass failed"
  ok "assessment pass done"
  $COMPOSE --profile ml run --rm risk-engine train >/dev/null 2>&1 || fail "risk model training failed"
  ok "risk re-ranker trained"
else
  step "3. existing demo data kept ($n_findings findings; DEMO_RESEED=1 to seed again)"
fi

step "4. ingest path end to end: agent mTLS -> ingest-edge -> NATS -> workers -> TimescaleDB + OpenSearch"
$COMPOSE stop enrichment >/dev/null 2>&1 || true            # the probe host must never become an asset
trap '$COMPOSE start enrichment >/dev/null 2>&1 || true' EXIT
probe=$($COMPOSE --profile tools run --rm --entrypoint python fake-producer bench_ingest.py \
          --count 200 --batch 50 --timeout 120 --cleanup --json --host-id "host-bench-demo-$(date +%s)" 2>/dev/null \
        | grep '^RESULT ' | sed 's/^RESULT //') || true
$COMPOSE start enrichment >/dev/null 2>&1 || true
trap - EXIT
[ -n "$probe" ] || fail "ingest probe produced no result"
echo "$probe" | json "'stored %s/%s, lost %s, end to end %.1f s, cleaned %s' % (d['stored'], d['accepted'], d.get('lost'), d.get('end_to_end_seconds') or -1, d['cleanup'])" \
  | sed 's/^/    ok    /'
echo "$probe" | json "0 if d['accepted'] == 200 and d['stored'] == 200 and d.get('lost') == 0 else 1" | grep -q '^0$' \
  || fail "ingest probe lost events: $probe"

step "5. score every finding (composite + re-ranker + explanations) and rank exploitation"
$COMPOSE --profile ml run --rm risk-engine score >/dev/null 2>&1 || fail "risk scoring failed"
ok "risk scores refreshed"
if $COMPOSE --profile ml run --rm risk-engine exploit-predict >/dev/null 2>&1; then
  ok "exploitation model ranked every CVE not yet in KEV"
else
  fail "exploitation ranking failed (make exploit-predict)"
fi

step "6. assertions"
n=$(psql_c "SELECT count(*) FROM findings")
[ "$n" -gt 0 ] || fail "no findings"
scored=$(psql_c "SELECT round(100.0 * count(risk_score) / count(*)) FROM findings")
[ "$scored" -ge 95 ] || fail "only ${scored}% of findings carry a risk score"
hi=$(psql_c "SELECT count(*) FROM findings WHERE risk_score >= 60")
[ "$hi" -gt 0 ] || fail "no finding reaches the high band: the scoring would hide everything"
ok "$n findings, ${scored}% risk-scored, $hi high or critical"
xp=$(psql_c "SELECT count(*) FROM findings WHERE exploit_pred_basis IS NOT NULL")
[ "$xp" -gt 0 ] || fail "no CVE finding carries an exploitation prediction"
ok "$xp findings carry an exploitation prediction"
ev=$(curl -fsS "$API/compliance/evidence/verify") || fail "evidence verify endpoint failed"
echo "$ev" | json "0 if d['ok'] else 1" | grep -q '^0$' || fail "compliance evidence chain BROKEN: $ev"
ok "compliance evidence chain verifies ($(echo "$ev" | json "d['length']") records)"
au=$(curl -fsS "$API/response/audit/verify") || fail "audit verify endpoint failed"
echo "$au" | json "0 if d['ok'] else 1" | grep -q '^0$' || fail "action audit chain BROKEN: $au"
ok "action audit chain verifies"
[ "$(curl -s -o /dev/null -w '%{http_code}' "$CONSOLE/")" = 200 ] || fail "console not serving at $CONSOLE"
[ "$(curl -s -o /dev/null -w '%{http_code}' "$CONSOLE/api/health")" = 200 ] || fail "console does not proxy /api to the API"
ok "console serving and proxying the API"
python3 tools/airgap/check-coverage.py >/dev/null 2>&1 || fail "air-gap coverage check failed (python3 tools/airgap/check-coverage.py)"
ok "air-gap overlay seals every service (static check)"

step "DEMO READY in $(( $(date +%s) - T0 )) s"
echo "    console  $CONSOLE   (dev logins: see .env / docs/DEMO-SCRIPT.md)"
echo "    API      $API/docs"
echo "    bands    $(psql_c "SELECT string_agg(b || ' ' || c, ', ' ORDER BY r) FROM (SELECT CASE WHEN risk_score >= 80 THEN 'critical' WHEN risk_score >= 60 THEN 'high' WHEN risk_score >= 40 THEN 'medium' ELSE 'low' END b, CASE WHEN risk_score >= 80 THEN 1 WHEN risk_score >= 60 THEN 2 WHEN risk_score >= 40 THEN 3 ELSE 4 END r, count(*) c FROM findings GROUP BY 1, 2) t")"
