#!/usr/bin/env bash
# Detection measurement 2 (attack-sim/v2/PREREGISTRATION.md): the same isolated pipeline as
# attack-sim.sh, with a virtual machine as the victim, because the agent's kernel audit source
# needs a kernel of its own. The attacker is this computer, over SSH.
#
#   attack-sim-vm.sh up OUT                 build images, throwaway stores and PKI, start the pipeline
#   attack-sim-vm.sh victim OUT NAME PORT   fresh victim cloned from the base VM, agent shipping to it
#   attack-sim-vm.sh run OUT NAME LABEL ... run_tests.py on that victim (arguments passed on)
#   attack-sim-vm.sh finish OUT             export findings, delete pipeline, stores and PKI
#
# LIMA_HOME holds a stopped VM called "victim" with the agent installed as its packaged unit
# (README.md, "Measurement 2"). VM_SSH is a command that takes a VM name and a root command.
# Nothing is printed about the tests except their technique, exit code and validity.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; HERE="$ROOT/deploy/smoke/attack-sim"
CMD="${1:?up|victim|run|finish}"; mkdir -p "${2:?OUT}"; OUT="$(cd "$2" && pwd)"; shift 2
P="${VYREX_PROJECT:-vyrex}"; TAG="${SIM_TAG:-det2}"
STATE="$OUT/.state"   # PKI and token of this run: removed by finish, ignored by git
VM_SSH="${VM_SSH:?command: VM_SSH NAME REMOTE_COMMAND}"
export SIM_PKI="$STATE/pki" SIM_KEYS="$STATE" SIM_OUT="$OUT" SIM_TRACE=/out/trace.jsonl SIM_LOOKBACK=30m
export SIM_DETECT_EVERY_S="${SIM_DETECT_EVERY_S:-10}" SIM_EDGE_PORT="${SIM_EDGE_PORT:-18443}"
export SIM_EDGE_IMAGE="vyrex-ingest-edge:$TAG" SIM_WORKERS_IMAGE="vyrex-workers:$TAG" SIM_INTEL_IMAGE="vyrex-intel-enricher:$TAG"
SIM_PG_PASSWORD="$(docker exec "$P-postgres-1" printenv POSTGRES_PASSWORD)"
SIM_TS_PASSWORD="$(docker exec "$P-timescaledb-1" printenv POSTGRES_PASSWORD)"
export SIM_PG_PASSWORD SIM_TS_PASSWORD
DC=(docker compose -p vyrexsim -f "$HERE/docker-compose.yml")
pg() { docker exec "$P-postgres-1" psql -U soc -d "${2:-soc_central}" -qtAc "$1"; }
ts() { docker exec "$P-timescaledb-1" psql -U soc -d "${2:-soc_telemetry}" -qtAc "$1"; }
if [ "$CMD" = up ]; then
  mkdir -p "$STATE/pki"; chmod 700 "$STATE"
  SIM_AGENT_TOKEN="sim-$(openssl rand -hex 16)"; (umask 077; echo "$SIM_AGENT_TOKEN" > "$STATE/token")
fi
SIM_AGENT_TOKEN="$(cat "$STATE/token")"; export SIM_AGENT_TOKEN

cert() {  # NAME CN USAGE
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" -keyout "$1.key" -out "$1.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=%s\n' "$2" "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile "$1.ext" -out "$1.crt" 2>/dev/null
}

case "$CMD" in
up)
  if [ "${SIM_BUILD:-1}" = 1 ]; then
    for s in ingest-edge workers intel-enricher; do
      docker build -q -t "vyrex-$s:$TAG" -f "$ROOT/services/$s/Dockerfile" "$ROOT" >/dev/null
    done
  fi
  (cd "$SIM_PKI"
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=vyrex-sim-ca" -keyout ca.key -out ca.crt 2>/dev/null
   cert edge sedge serverAuth; chmod 644 edge.key)
  pg "DROP DATABASE IF EXISTS vyrex_sim WITH (FORCE)"; pg "CREATE DATABASE vyrex_sim"
  docker exec "$P-postgres-1" sh -c "pg_dump -U soc -d soc_central -s -t findings -t assets --no-owner | psql -q -U soc -d vyrex_sim" >/dev/null
  ts "DROP DATABASE IF EXISTS vyrex_sim_ts WITH (FORCE)"; ts "CREATE DATABASE vyrex_sim_ts"
  curl -s -X DELETE "localhost:9200/attacksim-v1" >/dev/null
  : > "$OUT/trace.jsonl"; chmod 666 "$OUT/trace.jsonl"
  "${DC[@]}" up -d snats sedge sworkers sintel >/dev/null
  echo "pipeline up: detection pass every $SIM_DETECT_EVERY_S s" ;;
victim)
  name="$1"; port="$2"
  limactl clone --tty=false victim "$name" >/dev/null 2>&1
  sed -i.bak "s/^ssh: .*/ssh: {localPort: $port, loadDotSSHPubKeys: false}/" "$LIMA_HOME/$name/lima.yaml"
  limactl start --tty=false "$name" >/dev/null 2>&1
  (cd "$SIM_PKI"; cert "$name" "$name" clientAuth)
  tar -C "$SIM_PKI" -cf - ca.crt "$name.crt" "$name.key" | $VM_SSH "$name" "mkdir -p /etc/vyrex/pki && tar -C /etc/vyrex/pki --no-same-owner -xf - && chmod 600 /etc/vyrex/pki/*.key"
  if [ -n "${ATOMICS_DIR:-}" ]; then   # the files the tests refer to, all of them, never listed
    tar -C "$ATOMICS_DIR" -cf - . | $VM_SSH "$name" "mkdir -p /root/AtomicRedTeam/atomics && tar -C /root/AtomicRedTeam/atomics --no-same-owner -xf -"
  fi
  printf '%s\n' "AGENT_ID=$name" "AGENT_HOST_ID=$name" "INGEST_URL=https://sedge:$SIM_EDGE_PORT/v1/telemetry" "INGEST_AGENT_TOKEN=$SIM_AGENT_TOKEN" \
    CA_CERT=/etc/vyrex/pki/ca.crt "CLIENT_CERT=/etc/vyrex/pki/$name.crt" "CLIENT_KEY=/etc/vyrex/pki/$name.key" \
    ENABLE_OSQUERY=false ENABLE_YARA=false AGENT_STATE_DIR=/var/lib/vyrex-agent \
    | $VM_SSH "$name" "umask 077; cat > /etc/vyrex/agent.env; systemctl stop vyrex-agent; rm -rf /etc/systemd/system/vyrex-agent.service.d; rm -f /var/lib/vyrex-agent/rec.jsonl; echo \"\$(getent hosts host.lima.internal | cut -d' ' -f1) sedge\" >> /etc/hosts; systemctl daemon-reload; systemctl start vyrex-agent"
  for _ in $(seq 1 40); do
    n="$(ts "SELECT count(*) FROM telemetry_raw WHERE host_id='$name'" vyrex_sim_ts 2>/dev/null || echo 0)"
    [ "${n:-0}" -gt 0 ] && break; sleep 3
  done
  [ "${n:-0}" -gt 0 ] || { echo "no telemetry from $name" >&2; $VM_SSH "$name" "journalctl -u vyrex-agent -n 15 --no-pager" >&2; exit 1; }
  echo "$name: telemetry flowing ($n events), $($VM_SSH "$name" "journalctl -u vyrex-agent --no-pager | grep -o '\"procmon_mode\":\"[a-z]*\"' | tail -1")" ;;
run)
  name="$1"; label="$2"; shift 2
  python3 "$HERE/run_tests.py" --ssh "$VM_SSH $name" --recover "limactl stop -f $name; limactl start --tty=false $name" --out "$OUT/runlog-$label.json" "$@" ;;
finish)
  sleep "${SETTLE_S:-60}"
  pg "SELECT coalesce(json_agg(json_build_object('fingerprint',fingerprint,'host',asset_id,'severity',severity,'rule_id',rule_id,'title',title,'attack',attack)),'[]') FROM findings WHERE source_tool='sigma'" vyrex_sim > "$OUT/findings.json"
  ts "SELECT host_id, kind, count(*) FROM telemetry_raw GROUP BY 1,2 ORDER BY 1,2" vyrex_sim_ts > "$OUT/telemetry-counts.txt"
  "${DC[@]}" logs --no-color sintel 2>/dev/null | grep -E "rules run|failed|Traceback|Error" | sort | uniq -c | head -20 > "$OUT/detector.log" || true
  if [ "${KEEP:-0}" != 1 ]; then
    "${DC[@]}" down -v --remove-orphans >/dev/null 2>&1
    pg "DROP DATABASE IF EXISTS vyrex_sim WITH (FORCE)"; ts "DROP DATABASE IF EXISTS vyrex_sim_ts WITH (FORCE)"
    curl -s -X DELETE "localhost:9200/attacksim-v1" >/dev/null
    rm -r -f -- "${OUT:?}/.state"
  fi
  echo "findings: $(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$OUT/findings.json")" ;;
*) echo "unknown command $CMD" >&2; exit 2 ;;
esac
