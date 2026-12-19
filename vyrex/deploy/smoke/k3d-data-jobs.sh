#!/usr/bin/env bash
# The chart's data path on a live K3s cluster (k3d): do the scheduled jobs and the telemetry
# workers run as the chart ships them, with a random database password?
#
# Written after three defects that only show on a cluster (19 December 2026): no pod got
# TIMESCALE_PASSWORD, so workers and enrichment fell back to the development password; and
# feed-sync and the risk trainer wrote to folders on a read-only root filesystem.
#
# Real: the chart's CronJobs, workers Deployment, PVCs, ConfigMap and NetworkPolicies;
# deploy/databases/timescaledb.yaml; both databases over verify-full TLS.
# Adapted: image names, one worker replica, volume sizes, and feed-sync downloads KEV only
# (the smallest feed) from the internet. Not covered: OpenSearch and NATS (the worker is
# checked up to its TimescaleDB login and table; k3d-ingest-drain.sh covers the broker).
#
# Usage: bash deploy/smoke/k3d-data-jobs.sh [evidence-file]     (about 3 minutes)
# Requires: docker, k3d, kubectl, helm, openssl, python3, and the images below.
set -euo pipefail
CLUSTER="${CLUSTER:-soc-datajobs}"; NS=vyrex; CHART=deploy/helm/vyrex; OUT="${1:-}"
WORKERS_IMG="${WORKERS_IMG:-vyrex-workers:latest}"; ENRICH_IMG="${ENRICH_IMG:-vyrex-enrichment:latest}"
FEED_IMG="${FEED_IMG:-vyrex-feed-sync:latest}"; RISK_IMG="${RISK_IMG:-vyrex-risk-engine:latest}"
PG_IMG=postgres:16.15; TS_IMG=timescale/timescaledb:2.29.2-pg16
WORK="$(mktemp -d)"
cleanup() {
  if [ -z "${KEEP:-}" ]; then k3d cluster delete "${CLUSTER}" >/dev/null 2>&1 || true; fi
  docker image rm "k3d-local/${PG_IMG}" "k3d-local/${TS_IMG}" >/dev/null 2>&1 || true
  rm -rf "${WORK}"
}
trap cleanup EXIT
log() { echo "$@"; [ -n "${OUT}" ] && echo "$@" >>"${OUT}"; return 0; }
[ -n "${OUT}" ] && : >"${OUT}"
PASS=0; FAIL=0
check() {  # name expected actual
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); log "PASS  $1 (got $3)";
  else FAIL=$((FAIL+1)); log "FAIL  $1 (expected $2, got $3)"; fi
}
k() { kubectl --context "k3d-${CLUSTER}" -n "${NS}" "$@"; }

echo "==> certificates"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=vyrex-internal-ca" \
  -keyout "${WORK}/ca.key" -out "${WORK}/ca.crt" 2>/dev/null
for n in soc-pg-rw timescaledb; do
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$n" -keyout "${WORK}/$n.key" -out "${WORK}/$n.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s\n' "$n" >"${WORK}/$n.ext"
  openssl x509 -req -in "${WORK}/$n.csr" -CA "${WORK}/ca.crt" -CAkey "${WORK}/ca.key" -CAcreateserial \
    -days 2 -extfile "${WORK}/$n.ext" -out "${WORK}/$n.crt" 2>/dev/null
done

echo "==> k3d cluster ${CLUSTER}"
k3d cluster create "${CLUSTER}" --agents 0 --no-lb --k3s-arg "--disable=traefik@server:0" \
  --k3s-arg "--disable=metrics-server@server:0" --kubeconfig-switch-context=false --wait --timeout 240s >/dev/null
k3d image import -c "${CLUSTER}" "${WORKERS_IMG}" "${ENRICH_IMG}" "${FEED_IMG}" "${RISK_IMG}" >/dev/null
# k3d cannot import a multi-platform image of which only one platform is local: re-tag that one.
for i in "${PG_IMG}" "${TS_IMG}"; do
  echo "FROM $i" | docker build -q --provenance=false -t "k3d-local/$i" - >/dev/null
done
k3d image import -c "${CLUSTER}" "k3d-local/${PG_IMG}" "k3d-local/${TS_IMG}" >/dev/null
kubectl --context "k3d-${CLUSTER}" create namespace "${NS}" >/dev/null
PGPW="$(openssl rand -hex 16)"
k create secret generic soc-internal-ca --from-file=ca.crt="${WORK}/ca.crt" >/dev/null
k create secret tls pg-tls --cert="${WORK}/soc-pg-rw.crt" --key="${WORK}/soc-pg-rw.key" >/dev/null
k create secret tls soc-timescale-tls --cert="${WORK}/timescaledb.crt" --key="${WORK}/timescaledb.key" >/dev/null
k create secret generic soc-nats-tls --from-file=ca.crt="${WORK}/ca.crt" >/dev/null
k create secret generic soc-db --from-literal=POSTGRES_USER=soc --from-literal=username=soc \
  --from-literal=POSTGRES_PASSWORD="${PGPW}" --from-literal=password="${PGPW}" >/dev/null
k create secret generic soc-audit --from-literal=AUDIT_HMAC_KEY="$(openssl rand -hex 32)" >/dev/null
k create secret generic soc-opensearch --from-literal=OPENSEARCH_USER=none --from-literal=OPENSEARCH_PASSWORD=none >/dev/null
k create secret generic soc-nats --from-literal=NATS_URL_WORKERS=nats://none:4222 >/dev/null

echo "==> databases: Postgres stand-in for CloudNativePG, TimescaleDB from its manifest"
sed -e "s#registry.soc.local/#k3d-local/#" -e "s#storage: 50Gi#storage: 1Gi#" deploy/databases/timescaledb.yaml | k apply -f - >/dev/null
k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: { name: pg, labels: { app: pg } }
spec:
  containers:
    - name: postgres
      image: k3d-local/${PG_IMG}
      imagePullPolicy: IfNotPresent
      command: ["bash", "-c", "install -o postgres -m 600 /tls/tls.key /tmp/k && install -o postgres /tls/tls.crt /tmp/c && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_key_file=/tmp/k -c ssl_cert_file=/tmp/c"]
      env:
        - { name: POSTGRES_USER, value: soc }
        - { name: POSTGRES_DB, value: soc_central }
        - name: POSTGRES_PASSWORD
          valueFrom: { secretKeyRef: { name: soc-db, key: password } }
      readinessProbe: { exec: { command: ["pg_isready", "-h", "127.0.0.1", "-U", "soc", "-d", "soc_central"] }, periodSeconds: 2 }
      volumeMounts: [{ name: tls, mountPath: /tls, readOnly: true }]
  volumes: [{ name: tls, secret: { secretName: pg-tls } }]
---
apiVersion: v1
kind: Service
metadata: { name: soc-pg-rw }
spec: { selector: { app: pg }, ports: [{ port: 5432 }] }
YAML

helm template soc "${CHART}" -n "${NS}" --set workers.replicas=1 --set 'jobs.feedSync.args={--feeds,kev}' \
  --set jobs.feedSync.cache.storage=100Mi --set jobs.riskEngine.models.storage=100Mi >"${WORK}/rendered.yaml"
python3 - "${WORK}/rendered.yaml" "${WORK}/subset.yaml" "${WORKERS_IMG}" "${ENRICH_IMG}" "${FEED_IMG}" "${RISK_IMG}" <<'PY'
import re, sys
docs = re.split(r"^---\s*$", open(sys.argv[1]).read(), flags=re.M)
imgs = dict(zip(("vyrex-workers", "vyrex-enrichment", "vyrex-feed-sync", "vyrex-risk-engine"), sys.argv[3:]))
def kind(d, k): return re.search(rf"^kind: {k}\s*$", d, re.M)
def named(d, n): return re.search(rf"^  name: soc-vyrex-{n}\s*$", d, re.M)
keep = []
for d in docs:
    if kind(d, "(NetworkPolicy|ServiceAccount|ConfigMap)") \
       or kind(d, "PersistentVolumeClaim") and named(d, "(feeds-cache|models)") \
       or kind(d, "CronJob") and named(d, "(feed-sync|enrichment|risk-train|risk-score)") \
       or kind(d, "Deployment") and named(d, "workers"):
        for name, img in imgs.items():
            d = re.sub(rf"image: \S*{name}\S*", f"image: {img}", d)
        if kind(d, "(CronJob|Deployment)"):
            assert "readOnlyRootFilesystem: true" in d, "chart output changed: adapt this script"
        keep.append(d)
assert sum(bool(kind(d, "CronJob")) for d in keep) == 4
open(sys.argv[2], "w").write("\n---\n".join(keep))
PY
k apply -f "${WORK}/subset.yaml" >/dev/null
k wait --for=condition=Ready pod/pg --timeout=240s >/dev/null
k rollout status statefulset/timescaledb --timeout=240s >/dev/null || { k describe pod timescaledb-0 | tail -20; k logs timescaledb-0 --tail=30; exit 1; }
sql() { k exec pg -- psql -U soc -d soc_central -Atc "$1"; }
ts() { k exec timescaledb-0 -- sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" psql -U soc -d soc_telemetry -Atc "$1"' _ "$1"; }
run_job() {  # cronjob-suffix [run-tag] -> Complete|Failed, log in $WORK/<name>.log
  local s="" j="t-$1${2:-}"
  k create job "$j" --from="cronjob/soc-vyrex-$1" >/dev/null
  for _ in $(seq 1 90); do
    s="$(k get job "$j" -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type}{" "}{end}')"
    case "$s" in *Complete*) s=Complete; break ;; *Failed*) s=Failed; break ;; esac
    sleep 2
  done
  k logs "job/$j" >"${WORK}/$1.log" 2>&1 || true
  [ "$s" = Complete ] || { echo "--- $1 log" >&2; tail -8 "${WORK}/$1.log" >&2; }
  echo "${s:-Timeout}"
}

log "k3d data-path check, $(date -u +%Y-%m-%dT%H:%MZ)"
echo "==> telemetry workers"
for _ in $(seq 1 60); do k logs deploy/soc-vyrex-workers 2>/dev/null | grep -q "timescaledb ready" && break; sleep 2; done
check "worker signs in to TimescaleDB and creates the telemetry table" 1 "$(ts "select count(*) from pg_tables where tablename='telemetry_raw'")"
check "TimescaleDB refuses a login without TLS" "reject" \
  "$(k exec timescaledb-0 -- sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=disable psql -h 127.0.0.1 -U soc -d soc_telemetry -Atc "select 1" 2>&1 | grep -o reject | head -1')"
ts "insert into telemetry_raw (ingested_at, collected_at, event_id, agent_id, host_id, hostname, kind, payload) values (now(), now(), gen_random_uuid(), 'a1', 'k3d-host-1', 'k3d-host-1', 'system_info', '{}')" >/dev/null

echo "==> scheduled jobs"
# First, as on a fresh install: the weekly feed-sync has not run yet.
check "enrichment job, before any feed" Complete "$(run_job enrichment)"
check "enrichment read TimescaleDB and wrote the host to Postgres" 1 "$(sql "select count(*) from assets where host_id='k3d-host-1'")"
check "feed-sync job (KEV, online)" Complete "$(run_job feed-sync)"
check "KEV entries were stored" yes "$([ "$(sql 'select count(*) from kev')" -gt 1000 ] && echo yes || echo no)"
check "enrichment job again, after the feed" Complete "$(run_job enrichment -2)"
check "risk-train job" Complete "$(run_job risk-train)"
check "risk-score job" Complete "$(run_job risk-score)"
check "the scorer found the trainer's model in the shared volume" 0 "$(grep -c 'no model found' "${WORK}/risk-score.log" || true)"
k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: { name: look }
spec:
  restartPolicy: Never
  securityContext: { runAsUser: 10001, fsGroup: 10001 }
  containers:
    - name: look
      image: ${ENRICH_IMG}
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "ls /f /m"]
      volumeMounts: [{ name: f, mountPath: /f }, { name: m, mountPath: /m }]
  volumes:
    - { name: f, persistentVolumeClaim: { claimName: soc-vyrex-feeds-cache } }
    - { name: m, persistentVolumeClaim: { claimName: soc-vyrex-models } }
YAML
k wait --for=jsonpath='{.status.phase}'=Succeeded pod/look --timeout=90s >/dev/null || true
LS="$(k logs look 2>/dev/null || true)"
check "the feed cache outlives its job" 1 "$(echo "${LS}" | grep -cx 'kev.json' || true)"
check "the model outlives its job" 1 "$(echo "${LS}" | grep -cx 'risk_model.json' || true)"
log "${PASS} passed, ${FAIL} failed"
[ "${FAIL}" = 0 ]
