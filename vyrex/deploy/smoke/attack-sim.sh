#!/usr/bin/env bash
# NFR-VAL-02 attack simulation, laptop dry run (item 49): `make attack-sim`.
#
# Brings up an isolated pipeline (compose project vyrexsim: NATS, ingest edge with mutual TLS,
# workers, continuous Sigma detection), a victim running the real agent, and a separate
# attacker. The attacker runs the pre-registered Atomic Red Team plan
# (attack-sim/plan.yaml) after a routine-admin baseline, and score.py reports coverage,
# time to detect and baseline false positives.
#
# Stores: throwaway only. Databases vyrex_sim (Postgres) and vyrex_sim_ts (TimescaleDB) and
# the attacksim-v1 index are created here and dropped at the end (KEEP=1 keeps them). The live
# stack must be up (it provides the database and search containers); demo data is not touched.
# Knobs: OUT=dir, SIM_GAP_S (45), SIM_PROCMON_POLL_S (5, the agent's default),
# SIM_DETECT_EVERY_S (20), SIM_BUILD=0 to reuse the images.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HERE="$ROOT/deploy/smoke/attack-sim"
OUT="${1:-${OUT:-$ROOT/eval/results/attack-sim-$(date +%Y%m%d)}}"
P="${VYREX_PROJECT:-vyrex}"
TAG="${SIM_TAG:-item49}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"   # compose needs an absolute bind path
WORK="$(mktemp -d)"; chmod 700 "$WORK"
export SIM_PKI="$WORK/pki" SIM_KEYS="$WORK/keys" SIM_OUT="$OUT"
export SIM_EDGE_IMAGE="vyrex-ingest-edge:$TAG" SIM_WORKERS_IMAGE="vyrex-workers:$TAG" SIM_INTEL_IMAGE="vyrex-intel-enricher:$TAG"
SIM_PG_PASSWORD="$(docker exec "$P-postgres-1" printenv POSTGRES_PASSWORD)"
SIM_TS_PASSWORD="$(docker exec "$P-timescaledb-1" printenv POSTGRES_PASSWORD)"
SIM_AGENT_TOKEN="sim-$(openssl rand -hex 16)"
export SIM_PG_PASSWORD SIM_TS_PASSWORD SIM_AGENT_TOKEN
DC=(docker compose -p vyrexsim -f "$HERE/docker-compose.yml")
pg() { docker exec "$P-postgres-1" psql -U soc -d "${2:-soc_central}" -qtAc "$1"; }
ts() { docker exec "$P-timescaledb-1" psql -U soc -d "${2:-soc_telemetry}" -qtAc "$1"; }
os() { curl -s "$@"; }   # the stack publishes OpenSearch on localhost:9200

cleanup() {
  "${DC[@]}" --profile attack logs --no-color sintel 2>/dev/null | sed "s#$ROOT#<repo>#g" | grep -E -A4 "sigma:|continuous|failed|Traceback" | grep -v "not run (unsupported" | head -60 > "$OUT/detector.log" || true
  docker exec vyrexsim-victim-1 grep -E "procmon source|agent up|starting|error" /var/log/vyrex-agent.log > "$OUT/agent.log" 2>/dev/null || true
  "${DC[@]}" --profile attack down -v --remove-orphans >/dev/null 2>&1 || true
  if [ "${KEEP:-0}" != 1 ]; then
    pg "DROP DATABASE IF EXISTS vyrex_sim WITH (FORCE)" >/dev/null 2>&1 || true
    ts "DROP DATABASE IF EXISTS vyrex_sim_ts WITH (FORCE)" >/dev/null 2>&1 || true
    os -X DELETE "localhost:9200/attacksim-v1" >/dev/null 2>&1 || true
  fi
  rm -r -f -- "${WORK:?}"
}
trap cleanup EXIT

echo "== images"
if [ "${SIM_BUILD:-1}" = 1 ]; then
  docker build -q -t "$SIM_EDGE_IMAGE" -f "$ROOT/services/ingest-edge/Dockerfile" "$ROOT" >/dev/null
  docker build -q -t "$SIM_WORKERS_IMAGE" -f "$ROOT/services/workers/Dockerfile" "$ROOT" >/dev/null
  docker build -q -t "$SIM_INTEL_IMAGE" -f "$ROOT/services/intel-enricher/Dockerfile" "$ROOT" >/dev/null
  "${DC[@]}" --profile attack build -q victim attacker
fi

echo "== throwaway PKI and SSH key"
mkdir -p "$SIM_PKI" "$SIM_KEYS"
(cd "$SIM_PKI"
 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=vyrex-sim-ca" \
   -keyout ca.key -out ca.crt 2>/dev/null
 for n in edge agent; do
   cn=$([ $n = edge ] && echo sedge || echo sim-victim)
   openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$cn" -keyout $n.key -out $n.csr 2>/dev/null
   printf 'subjectAltName=DNS:%s\nextendedKeyUsage=%s\n' "$cn" "$([ $n = edge ] && echo serverAuth || echo clientAuth)" > $n.ext
   openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -extfile $n.ext -out $n.crt 2>/dev/null
 done
 rm -f ca.key ./*.csr ./*.ext; chmod 644 ./*)
ssh-keygen -q -t ed25519 -N "" -C sim-attacker -f "$SIM_KEYS/attacker"   # removed with the work dir

echo "== throwaway stores"
pg "DROP DATABASE IF EXISTS vyrex_sim WITH (FORCE)"; pg "CREATE DATABASE vyrex_sim"
docker exec "$P-postgres-1" sh -c "pg_dump -U soc -d soc_central -s -t findings -t assets --no-owner | psql -q -U soc -d vyrex_sim" >/dev/null
ts "DROP DATABASE IF EXISTS vyrex_sim_ts WITH (FORCE)"; ts "CREATE DATABASE vyrex_sim_ts"
os -X DELETE "localhost:9200/attacksim-v1" >/dev/null

echo "== pipeline + victim"
"${DC[@]}" up -d snats sedge sworkers sintel victim >/dev/null
for _ in $(seq 1 60); do
  n=$(os "localhost:9200/attacksim-v1/_count?q=host.host_id:sim-victim" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("count",0))' 2>/dev/null || echo 0)
  [ "${n:-0}" -gt 0 ] && break; sleep 3
done
[ "${n:-0}" -gt 0 ] || { echo "the victim's telemetry never reached the index" >&2; "${DC[@]}" logs --no-color sedge victim | tail -20 >&2; exit 1; }
echo "   victim telemetry flowing ($n events); $(docker exec vyrexsim-victim-1 grep -o '"procmon_mode":"[a-z]*"' /var/log/vyrex-agent.log | head -1)"

echo "== attacker (baseline, then $(grep -c 'guid:' "$HERE/plan.yaml") Atomic Red Team tests)"
"${DC[@]}" --profile attack run --rm attacker

echo "== score"
export PG_DSN="host=postgres dbname=vyrex_sim user=soc password=$SIM_PG_PASSWORD"
docker run --rm --network "${P}_default" -e PG_DSN \
  -e OS_URL=http://opensearch:9200 -v "$HERE:/sim:ro" -v "$OUT:/out" --entrypoint python "$SIM_INTEL_IMAGE" \
  /sim/score.py /out/runlog.json /out
{ echo "# Environment"; echo; echo "- date: $(date -u +%FT%TZ)"; echo "- docker: $(docker info --format '{{.KernelVersion}} {{.OperatingSystem}} {{.NCPU}} CPU {{.MemTotal}} B')"
  echo "- agent procmon poll: ${SIM_PROCMON_POLL_S:-5} s; detection pass every ${SIM_DETECT_EVERY_S:-20} s; gap between tests ${SIM_GAP_S:-45} s"
  echo "- rules: $(find "$ROOT/services/intel-enricher/rules" -name '*.yml' | wc -l | tr -d ' ') files"; } > "$OUT/environment.md"
