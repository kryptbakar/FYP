#!/usr/bin/env bash
# FR-AIR-02 (d) follow-up: can the third-party images that block the bundle's vulnerability
# gate be bumped without breaking VYREX? Every check runs on THROWAWAY containers and volumes
# (prefix "vyrexcompat"); the running demo stack is only read (n8n's data volume is copied).
#
#   bash tools/airgap/compat/bump-compat.sh [OUT]          # all sections
#   SECTIONS="db nats" bash tools/airgap/compat/bump-compat.sh OUT
#
# Sections:
#   db         Postgres + TimescaleDB: the real API/workers/enrichment/feeds suites on the OLD
#              images, then the SAME volumes upgraded in place to the NEW images
#              (ALTER EXTENSION timescaledb UPDATE), marker rows checked, suites re-run.
#   nats       deploy/nats/nats.conf permission suite on the NEW broker, and the isolated ingest
#              pipeline (scripts/loadtest) through it: nothing lost.
#   grafana    repo provisioning (datasources + dashboards) loads with NO network (air gap).
#   n8n        a COPY of the live n8n data migrates on the NEW image with no network; the
#              repo's workflow library imports into a fresh instance.
#   opensearch an index made by the workers' own mapping on the OLD image is readable after
#              an in-place upgrade to each NEW image; a fresh index works too.
#   tools      the patched sensor/scanner images (tools/airgap/patched/*) still run:
#              Zeek and Suricata on the test pcap give the same output as upstream.
#   gate       the bundle's own vulnerability gate (supplychain.sh) over every NEW image.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT"
OUT="${1:-eval/results/image-bumps-$(date +%Y%m%d)}"
SECTIONS="${SECTIONS:-db nats grafana n8n opensearch tools gate}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
RES="$OUT/result.md"; LOG="$OUT/detail.log"

PG_OLD="${PG_OLD:-postgres:16.15}";                      PG_NEW="${PG_NEW:-postgres:16.16}"
TS_OLD="${TS_OLD:-timescale/timescaledb:2.29.2-pg16}";   TS_NEW="${TS_NEW:-timescale/timescaledb:2.29.3-pg16}"
NATS_NEW="${NATS_NEW:-nats:2.15.4}"
GF_OLD="${GF_OLD:-grafana/grafana:11.4.0}";              GF_NEW="${GF_NEW:-grafana/grafana:12.4.17}"
N8N_OLD="${N8N_OLD:-n8nio/n8n:2.35.4}";                  N8N_NEW="${N8N_NEW:-n8nio/n8n:2.50.16}"
OS_OLD="${OS_OLD:-opensearchproject/opensearch:2.18.0}"
OS_NEWS="${OS_NEWS:-opensearchproject/opensearch:2.19.9 opensearchproject/opensearch:3.10.1}"

FAILS=0
{ echo "# Image bump compatibility ($(date -u +%FT%TZ))"; echo
  echo "Sections: $SECTIONS. Throwaway containers only; details in detail.log."; echo; } >"$RES"
: >"$LOG"
pass() { echo "PASS  $*" | tee -a "$RES"; }
fail() { echo "FAIL  $*" | tee -a "$RES"; FAILS=$((FAILS + 1)); }
note() { echo "      $*" | tee -a "$RES"; }
head2() { printf '\n## %s\n\n' "$*" | tee -a "$RES"; }
expect() {  # description, then a command that must succeed
  local d="$1"; shift
  echo ">> $d: $*" >>"$LOG"
  if "$@" >>"$LOG" 2>&1; then pass "$d"; else fail "$d"; fi
}
wait_for() {  # tries, command...
  local n="$1"; shift
  for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done
  return 1
}
healthy() { [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = healthy ]; }
suite_line() { grep -E '[0-9]+ (passed|failed)' "$1" | tail -1; }

# --------------------------------------------------------------------------------------------
DC=(docker compose -p vyrexcompat -f docker-compose.yml -f tools/airgap/compat/docker-compose.compat.yml)
db_down() { "${DC[@]}" down -v >/dev/null 2>&1 || true; }

run_suites() {  # label
  local s rc
  # workers first: the API's retention tests make telemetry_raw a plain table in the shared
  # test database, after which the workers' create_hypertable refuses it.
  for s in workers enrichment feeds api; do
    VYREX_PROJECT=vyrexcompat bash scripts/test-live.sh "$s" >"$OUT/db-$1-$s.log" 2>&1; rc=$?
    if [ $rc -eq 0 ]; then pass "$1: $s suite ($(suite_line "$OUT/db-$1-$s.log"))"
    else fail "$1: $s suite ($(suite_line "$OUT/db-$1-$s.log"); see db-$1-$s.log)"; fi
  done
}

section_db() {
  head2 "Postgres $PG_OLD -> $PG_NEW, TimescaleDB $TS_OLD -> $TS_NEW (in place)"
  db_down
  COMPAT_PG_IMAGE="$PG_OLD" COMPAT_TS_IMAGE="$TS_OLD" "${DC[@]}" up -d postgres timescaledb >>"$LOG" 2>&1
  expect "old images healthy" wait_for 60 sh -c 'docker inspect -f "{{.State.Health.Status}}" vyrexcompat-postgres-1 | grep -q healthy && docker inspect -f "{{.State.Health.Status}}" vyrexcompat-timescaledb-1 | grep -q healthy'
  # The API suite reads the findings tables, which the enrichment service creates in the
  # live stack. Copy their DEFINITIONS (schema only, no rows) from the demo database.
  docker exec vyrex-postgres-1 pg_dump -U soc -d soc_central -s -t findings -t finding_explanations \
    --no-owner --no-privileges | docker exec -i vyrexcompat-postgres-1 psql -q -U soc -d soc_central >>"$LOG" 2>&1
  run_suites old
  local PG=vyrexcompat-postgres-1 TS=vyrexcompat-timescaledb-1
  docker exec $PG psql -U soc -d soc_central -qc \
    "CREATE TABLE compat_marker(v text); INSERT INTO compat_marker VALUES ('before-upgrade')" >>"$LOG" 2>&1
  docker exec $TS psql -U soc -d soc_telemetry -qc \
    "CREATE TABLE compat_marker(t timestamptz NOT NULL, v text);
     SELECT create_hypertable('compat_marker', 't');
     INSERT INTO compat_marker VALUES (now(), 'before-upgrade')" >>"$LOG" 2>&1
  local ext_before; ext_before=$(docker exec $TS psql -U soc -d soc_telemetry -tAc \
    "SELECT extversion FROM pg_extension WHERE extname='timescaledb'")

  # In place: same volumes, new images.
  COMPAT_PG_IMAGE="$PG_NEW" COMPAT_TS_IMAGE="$TS_NEW" "${DC[@]}" up -d postgres timescaledb >>"$LOG" 2>&1
  expect "new images healthy on the old volumes" wait_for 60 sh -c 'docker inspect -f "{{.State.Health.Status}}" vyrexcompat-postgres-1 | grep -q healthy && docker inspect -f "{{.State.Health.Status}}" vyrexcompat-timescaledb-1 | grep -q healthy'
  note "postgres now: $(docker exec $PG psql -U soc -d soc_central -tAc 'SHOW server_version')"
  # Every database that has the extension must be updated, first command of a fresh session.
  local db ok=1
  for db in $(docker exec $TS psql -U soc -d soc_telemetry -tAc \
      "SELECT datname FROM pg_database WHERE datallowconn AND datname NOT IN ('template0','template1')"); do
    if docker exec $TS psql -U soc -d "$db" -tAc "SELECT 1 FROM pg_extension WHERE extname='timescaledb'" | grep -q 1; then
      docker exec $TS psql -X -U soc -d "$db" -qc "ALTER EXTENSION timescaledb UPDATE" >>"$LOG" 2>&1 || ok=0
    fi
  done
  local ext_after; ext_after=$(docker exec $TS psql -U soc -d soc_telemetry -tAc \
    "SELECT extversion FROM pg_extension WHERE extname='timescaledb'")
  if [ $ok = 1 ]; then pass "ALTER EXTENSION timescaledb UPDATE in every database ($ext_before -> $ext_after)"
  else fail "ALTER EXTENSION timescaledb UPDATE ($ext_before -> $ext_after)"; fi
  expect "postgres marker row survived" sh -c "docker exec $PG psql -U soc -d soc_central -tAc 'SELECT v FROM compat_marker' | grep -q before-upgrade"
  expect "timescale hypertable marker survived" sh -c "docker exec $TS psql -U soc -d soc_telemetry -tAc 'SELECT v FROM compat_marker' | grep -q before-upgrade"
  run_suites new

  head2 "NATS $NATS_NEW: deploy/nats/nats.conf permissions"
  local rc
  NATS_IMAGE="$NATS_NEW" VYREX_PROJECT=vyrexcompat bash scripts/test-live.sh nats >"$OUT/nats-permissions.log" 2>&1; rc=$?
  if [ $rc -eq 0 ]; then pass "per-service permission suite on $NATS_NEW ($(suite_line "$OUT/nats-permissions.log"))"
  else fail "per-service permission suite on $NATS_NEW ($(suite_line "$OUT/nats-permissions.log"))"; fi
  db_down
}

section_nats() {
  head2 "NATS $NATS_NEW: isolated ingest pipeline (edge -> JetStream -> workers -> Timescale)"
  LOAD_NATS_IMAGE="$NATS_NEW" PYTHON="${PYTHON:-python3}" \
    bash scripts/loadtest/loadtest.sh steps 200,1000 20 "$OUT/pipeline-$(echo "$NATS_NEW" | tr ':/' '__')" >>"$LOG" 2>&1
  local f="$OUT/pipeline-$(echo "$NATS_NEW" | tr ':/' '__')/steps.log"
  if [ -s "$f" ] && python3 - "$f" >>"$RES" <<'PYEOF'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]
rows = [r for r in rows if "lost" in r]
for r in rows:
    print(f"      rate {r.get('target_rate'):.0f}/s: accepted {r.get('accepted')}, stored {r.get('stored')}, "
          f"lost {r['lost']}, p95 {r.get('e2e_p95_ms')} ms")
sys.exit(0 if rows and all(r["lost"] == 0 for r in rows) else 1)
PYEOF
  then pass "pipeline through $NATS_NEW: 0 lost"; else fail "pipeline through $NATS_NEW (see $f)"; fi
}

# --------------------------------------------------------------------------------------------
section_grafana() {
  head2 "Grafana: repo provisioning with no network"
  local want_dash want_ds img c=vyrexcompat-grafana
  want_dash=$(ls grafana/dashboards/*.json | wc -l | tr -d ' ')
  want_ds=$(grep -c '^ *- name:' grafana/provisioning/datasources/datasources.yml)
  # The compose file's Grafana environment (air-gap settings included); DB passwords dropped.
  local gfenv="$OUT/.grafana.env"
  docker compose config --format json | python3 -c '
import json, sys
env = json.load(sys.stdin)["services"]["grafana"].get("environment") or {}
for k, v in env.items():
    if v is not None and "PASSWORD" not in k:
        print(f"{k}={v}")' >"$gfenv"
  for img in "$GF_OLD" "$GF_NEW"; do
    docker rm -f $c >/dev/null 2>&1
    docker run -d --name $c --network none --env-file "$gfenv" \
      -e GF_SECURITY_ADMIN_USER=admin -e GF_SECURITY_ADMIN_PASSWORD=compat-only \
      -v "$ROOT/grafana/provisioning:/etc/grafana/provisioning:ro" \
      -v "$ROOT/grafana/dashboards:/var/lib/grafana/dashboards:ro" "$img" >>"$LOG" 2>&1
    if ! wait_for 60 docker exec $c wget -qO- http://localhost:3000/api/health; then
      fail "$img did not become healthy"; docker logs $c >"$OUT/grafana-$(basename "$img").log" 2>&1
      docker rm -f $c >/dev/null; continue
    fi
    sleep 5
    local dash ds errs
    dash=$(docker exec $c wget -qO- "http://admin:compat-only@localhost:3000/api/search?type=dash-db" |
      python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
    ds=$(docker exec $c wget -qO- "http://admin:compat-only@localhost:3000/api/datasources" |
      python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
    docker logs $c >"$OUT/grafana-$(basename "$img" | tr ':' '_').log" 2>&1
    errs=$(grep -c 'level=error' "$OUT/grafana-$(basename "$img" | tr ':' '_').log")
    if [ "$dash" = "$want_dash" ] && [ "$ds" = "$want_ds" ]; then
      pass "$img: $dash/$want_dash dashboards and $ds/$want_ds datasources provisioned"
    else fail "$img: $dash/$want_dash dashboards, $ds/$want_ds datasources"; fi
    note "$img: $errs error lines in the log (no network: anything that phones home logs an error)"
    grep 'level=error' "$OUT/grafana-$(basename "$img" | tr ':' '_').log" |
      sed -E 's/.*logger=([^ ]+).*msg="?([^"]*).*/\1: \2/' | sort | uniq -c | head -5 |
      while read -r l; do note "  $l"; done
    docker rm -f $c >/dev/null
  done
  rm -f "$gfenv"
}

# --------------------------------------------------------------------------------------------
n8n_env=(-e N8N_DIAGNOSTICS_ENABLED=false -e N8N_VERSION_NOTIFICATIONS_ENABLED=false
         -e N8N_TEMPLATES_ENABLED=false -e N8N_PERSONALIZATION_ENABLED=false
         -e N8N_SECURE_COOKIE=false -e N8N_BLOCK_ENV_ACCESS_IN_NODE=false -e GENERIC_TIMEZONE=UTC)
n8n_up() {  # image volume
  docker rm -f vyrexcompat-n8n >/dev/null 2>&1
  docker run -d --name vyrexcompat-n8n --network none "${n8n_env[@]}" \
    -v "$2:/home/node/.n8n" -v "$ROOT/deploy/n8n/workflows:/workflows:ro" "$1" >>"$LOG" 2>&1
  wait_for 90 docker exec vyrexcompat-n8n node -e \
    "fetch('http://localhost:5678/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
}
n8n_count() { docker exec vyrexcompat-n8n n8n list:workflow 2>/dev/null | grep -c '|'; }

section_n8n() {
  head2 "n8n $N8N_OLD -> $N8N_NEW: a copy of the live data, upgraded in place, no network"
  local v=vyrexcompat_n8n n want lib
  lib=$(ls deploy/n8n/workflows/*.json | wc -l | tr -d ' ')
  docker volume rm -f $v >/dev/null 2>&1; docker volume create $v >/dev/null
  docker run --rm -v vyrex_n8ndata:/from:ro -v "$v:/to" alpine cp -a /from/. /to/ >>"$LOG" 2>&1
  if n8n_up "$N8N_OLD" $v; then
    n=$(n8n_count)
    # The live instance may hold no workflows (they are imported on demand), so import the
    # repo library on the OLD version first: the upgrade then has to carry real workflows.
    docker exec vyrexcompat-n8n n8n import:workflow --separate --input=/workflows >>"$LOG" 2>&1
    want=$(n8n_count)
    [ "$want" -eq $((n + lib)) ] && pass "$N8N_OLD on a copy of the live data: $n live + $lib repo workflows" \
      || fail "$N8N_OLD: expected $((n + lib)) workflows, listed $want"
  else fail "$N8N_OLD did not start on the copied data"; fi
  docker logs vyrexcompat-n8n >"$OUT/n8n-old.log" 2>&1; docker stop vyrexcompat-n8n >/dev/null 2>&1
  if n8n_up "$N8N_NEW" $v; then
    n=$(n8n_count)
    [ "$n" = "$want" ] && pass "$N8N_NEW migrated the same volume in place: $n/$want workflows" \
      || fail "$N8N_NEW after the in-place migration: $n/$want workflows"
    expect "$N8N_NEW: an imported workflow exports intact" docker exec vyrexcompat-n8n n8n export:workflow --all --output=/tmp/all.json
  else fail "$N8N_NEW did not start on the migrated data"; fi
  docker logs vyrexcompat-n8n >"$OUT/n8n-new.log" 2>&1
  docker rm -f vyrexcompat-n8n >/dev/null 2>&1; docker volume rm -f $v >/dev/null 2>&1
}

# --------------------------------------------------------------------------------------------
os_up() {  # image volume
  docker rm -f vyrexcompat-os >/dev/null 2>&1
  docker run -d --name vyrexcompat-os --network none -e discovery.type=single-node \
    -e "OPENSEARCH_JAVA_OPTS=-Xms512m -Xmx512m" -e DISABLE_SECURITY_PLUGIN=true \
    -e DISABLE_INSTALL_DEMO_CONFIG=true --ulimit nofile=65536:65536 \
    -v "$2:/usr/share/opensearch/data" "$1" >>"$LOG" 2>&1
  wait_for 90 docker exec vyrexcompat-os curl -fsS 'localhost:9200/_cluster/health?wait_for_status=yellow&timeout=1s'
}
os_q() { docker exec -i vyrexcompat-os curl -fsS -H 'Content-Type: application/json' "$@"; }

section_opensearch() {
  head2 "OpenSearch $OS_OLD -> each candidate, in place, no network"
  local body new v
  body=$(docker run --rm --entrypoint python vyrex-workers -c \
    'import json, storage; print(json.dumps(storage._OS_INDEX_BODY))') || { fail "cannot read the workers' index mapping"; return; }
  for new in $OS_NEWS; do
    v=vyrexcompat_os; docker volume rm -f $v >/dev/null 2>&1; docker volume create $v >/dev/null
    if ! os_up "$OS_OLD" $v; then fail "$OS_OLD did not start"; docker rm -f vyrexcompat-os >/dev/null; continue; fi
    printf '%s' "$body" | os_q -XPUT localhost:9200/compat-v1 -d @- >>"$LOG" 2>&1
    printf '%s\n' \
      '{"index":{"_index":"compat-v1","_id":"e1"}}' \
      '{"event_id":"e1","agent_id":"a1","kind":"process","collected_at":"2026-12-18T10:00:00Z","ingested_at":"2026-12-18T10:00:01Z","host":{"host_id":"h1","hostname":"web-01","ip":"10.0.0.5"},"payload":{"cmd":"curl"}}' \
      '{"index":{"_index":"compat-v1","_id":"e2"}}' \
      '{"event_id":"e2","agent_id":"a1","kind":"network","collected_at":"2026-12-18T10:01:00Z","ingested_at":"2026-12-18T10:01:01Z","host":{"host_id":"h1","hostname":"web-01","ip":"10.0.0.5"},"payload":{"remote_ip":"203.0.113.9","remote_port":443}}' |
      docker exec -i vyrexcompat-os curl -fsS -H 'Content-Type: application/x-ndjson' 'localhost:9200/_bulk?refresh=true' --data-binary @- >>"$LOG" 2>&1
    docker stop vyrexcompat-os >/dev/null; docker rm vyrexcompat-os >/dev/null
    if ! os_up "$new" $v; then
      fail "$new did not start on $OS_OLD's data"; docker logs vyrexcompat-os >"$OUT/os-$(echo "$new" | tr ':/' '__').log" 2>&1
      docker rm -f vyrexcompat-os >/dev/null; docker volume rm -f $v >/dev/null; continue
    fi
    note "$new reports version $(os_q localhost:9200 | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"]["number"])')"
    expect "$new reads $OS_OLD's index (2 docs)" sh -c \
      "docker exec vyrexcompat-os curl -fsS localhost:9200/compat-v1/_count | grep -q '\"count\":2'"
    expect "$new: term query on host.hostname + ip range still work" sh -c \
      "docker exec vyrexcompat-os curl -fsS -H 'Content-Type: application/json' localhost:9200/compat-v1/_search -d '{\"query\":{\"bool\":{\"filter\":[{\"term\":{\"host.hostname\":\"web-01\"}},{\"term\":{\"host.ip\":\"10.0.0.0/24\"}}]}}}' | grep -q '\"value\":2'"
    # The request shapes VYREX sends (api insights.py, intel-enricher sigma_eval.py,
    # api retention.py), replayed against the upgraded index.
    expect "$new: log search (query_string on *, term kind, range + sort on ingested_at)" sh -c \
      "docker exec vyrexcompat-os curl -fsS -H 'Content-Type: application/json' localhost:9200/compat-v1/_search -d '{\"size\":10,\"sort\":[{\"ingested_at\":{\"order\":\"desc\"}}],\"query\":{\"bool\":{\"must\":[{\"query_string\":{\"query\":\"curl\",\"default_field\":\"*\"}},{\"term\":{\"kind\":\"process\"}}],\"filter\":[{\"range\":{\"ingested_at\":{\"gte\":\"now-1000000m\"}}}]}}}' | grep -q '\"_id\":\"e1\"'"
    expect "$new: Sigma aggregation host -> payload.remote_ip.keyword -> remote_port" sh -c \
      "docker exec vyrexcompat-os curl -fsS -H 'Content-Type: application/json' localhost:9200/compat-v1/_search -d '{\"size\":0,\"query\":{\"query_string\":{\"query\":\"kind:network\"}},\"aggs\":{\"by_host\":{\"terms\":{\"field\":\"host.host_id\",\"size\":100},\"aggs\":{\"by_peer\":{\"terms\":{\"field\":\"payload.remote_ip.keyword\",\"size\":10},\"aggs\":{\"by_port\":{\"terms\":{\"field\":\"payload.remote_port\",\"size\":10}}}}}}}}' | grep -q '\"key\":443'"
    expect "$new: retention purge (HEAD, _count, _delete_by_query refresh+conflicts)" sh -c \
      "docker exec vyrexcompat-os curl -fsS -o /dev/null -I localhost:9200/compat-v1 &&
       docker exec vyrexcompat-os curl -fsS -H 'Content-Type: application/json' localhost:9200/compat-v1/_count -d '{\"query\":{\"range\":{\"ingested_at\":{\"lt\":\"2026-12-18T10:00:30Z\"}}}}' | grep -q '\"count\":1' &&
       docker exec vyrexcompat-os curl -fsS -XPOST -H 'Content-Type: application/json' 'localhost:9200/compat-v1/_delete_by_query?refresh=true&conflicts=proceed' -d '{\"query\":{\"range\":{\"ingested_at\":{\"lt\":\"2026-12-18T10:00:30Z\"}}}}' | grep -q '\"deleted\":1'"
    expect "$new: the workers' mapping creates a fresh index" sh -c \
      "printf '%s' '$body' | docker exec -i vyrexcompat-os curl -fsS -XPUT -H 'Content-Type: application/json' localhost:9200/compat-fresh -d @-"
    docker logs vyrexcompat-os >"$OUT/os-$(echo "$new" | tr ':/' '__').log" 2>&1
    docker rm -f vyrexcompat-os >/dev/null; docker volume rm -f $v >/dev/null
  done
}

# --------------------------------------------------------------------------------------------
section_tools() {
  head2 "Patched sensor and scanner images (tools/airgap/patched)"
  local n
  for n in zeek nuclei suricata; do
    expect "build vyrex-patched-$n" docker build -q -t "vyrex-patched-$n:compat" "tools/airgap/patched/$n"
  done
  local up_z pa_z
  zeek_conn() { docker run --rm --network none -v "$ROOT/tools/sensors/data:/pcaps:ro" --entrypoint sh "$1" -c \
      'cd /tmp && zeek -r /pcaps/test.pcap LogAscii::use_json=T >/dev/null 2>&1; cat conn.log 2>/dev/null | wc -l'; }
  up_z=$(zeek_conn "$(sed -n 's/^FROM //p' tools/airgap/patched/zeek/Dockerfile)" | tr -d ' ')
  pa_z=$(zeek_conn vyrex-patched-zeek:compat | tr -d ' ')
  [ "$pa_z" = "$up_z" ] && [ "${pa_z:-0}" -gt 0 ] && pass "zeek: same conn.log on the test pcap ($pa_z records)" \
    || fail "zeek: conn.log records upstream $up_z, patched $pa_z"
  suri_alerts() { docker run --rm --network none -v "$ROOT/tools/sensors/data:/pcaps:ro" \
      -v "$ROOT/tools/suricata/rules:/rules:ro" --entrypoint sh "$1" -c \
      'suricata -r /pcaps/test.pcap -l /tmp -S /rules/local.rules -k none >/dev/null 2>&1; grep -c "\"event_type\":\"alert\"" /tmp/eve.json'; }
  local up_s pa_s
  up_s=$(suri_alerts "$(sed -n 's/^FROM //p' tools/airgap/patched/suricata/Dockerfile)" | tr -d ' ')
  pa_s=$(suri_alerts vyrex-patched-suricata:compat | tr -d ' ')
  [ "$pa_s" = "$up_s" ] && [ "${pa_s:-0}" -gt 0 ] && pass "suricata: same alerts on the test pcap ($pa_s)" \
    || fail "suricata: alerts upstream $up_s, patched $pa_s"
  mkdir -p "$OUT/nuclei-t"
  printf '%s\n' 'id: compat-check' 'info:' '  name: compat check' '  author: vyrex' '  severity: info' \
    'http:' '  - method: GET' '    path: ["{{BaseURL}}/"]' '    matchers:' '      - type: status' '        status: [200]' \
    >"$OUT/nuclei-t/compat.yaml"
  expect "nuclei: patched binary runs and validates a template offline" docker run --rm --network none \
    -v "$OUT/nuclei-t:/t:ro" --entrypoint nuclei vyrex-patched-nuclei:compat \
    -validate -t /t/compat.yaml -duc
  rm -rf "$OUT/nuclei-t"
}

# --------------------------------------------------------------------------------------------
section_gate() {
  head2 "The bundle's vulnerability gate over the proposed set"
  # shellcheck source=../supplychain.sh
  . tools/airgap/supplychain.sh
  local imgs=("$PG_NEW" "$TS_NEW" "$NATS_NEW" "$GF_NEW" "$N8N_NEW" $OS_NEWS
              vyrex-patched-zeek:compat vyrex-patched-nuclei:compat vyrex-patched-suricata:compat)
  local i; for i in "${imgs[@]}"; do docker image inspect "$i" >/dev/null 2>&1 || docker pull -q "$i" >>"$LOG" 2>&1; done
  sc_scan_gate "$OUT" "${imgs[@]}" >>"$LOG" 2>&1
  note "$(tail -1 "$OUT/SCAN-REPORT.md")"
  grep '^| `' "$OUT/SCAN-REPORT.md" | while read -r l; do note "$l"; done
}

for s in $SECTIONS; do "section_$s"; done
# Evidence is committed: no absolute host paths in it.
sed -i.bak "s#$ROOT/##g" "$LOG" && rm -f "$LOG.bak"
printf '\n%s failure(s)\n' "$FAILS" | tee -a "$RES"
[ "$FAILS" -eq 0 ]
