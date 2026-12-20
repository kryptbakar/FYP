#!/usr/bin/env bash
# NFR-SEC-06 (e): is every connection to OpenSearch encrypted and verified, as the chart ships it?
#
# Real: the chart's workers Deployment, retention CronJob, ConfigMap and NetworkPolicies; the broker
# with deploy/nats/nats.conf (TLS, per-service users); deploy/databases/timescaledb.yaml; the API
# image's own health check and log search; OpenSearch 2.18.0 with its security plugin.
# OpenSearch's certificate comes from a SECOND CA, as when the operator generates it, so the
# bundle in soc-internal-ca must carry both (opensearch-cluster.yaml says so).
# Adapted: one OpenSearch node without the operator (three nodes of 2-4 GB do not fit a laptop), one
# worker replica, image names, volume sizes.
#
# Usage: bash deploy/smoke/k3d-opensearch-tls.sh [evidence-file]
# Requires: docker, k3d, kubectl, helm, openssl, htpasswd, python3 and about 2.5 GB of free Docker
# memory (stop the demo's OpenSearch first on an 8 GB machine).
set -euo pipefail
CLUSTER="${CLUSTER:-soc-ostls}"; NS=vyrex; CHART=deploy/helm/vyrex; OUT="${1:-}"
WORKERS_IMG="${WORKERS_IMG:-vyrex-workers:latest}"; API_IMG="${API_IMG:-vyrex-api:latest}"
WORK="$(mktemp -d)"
. "$(dirname "$0")/lib/datastores.sh"
cleanup() {
  if [ -z "${KEEP:-}" ]; then k3d cluster delete "${CLUSTER}" >/dev/null 2>&1 || true; fi
  data_images_rm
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

echo "==> certificates: internal CA, and a separate CA for OpenSearch"
data_certs

echo "==> k3d cluster ${CLUSTER}"
data_images &
k3d cluster create "${CLUSTER}" --agents 0 --no-lb --k3s-arg "--disable=traefik@server:0" \
  --k3s-arg "--disable=metrics-server@server:0" --kubeconfig-switch-context=false --wait --timeout 240s >/dev/null
wait
k3d image import -c "${CLUSTER}" "${WORKERS_IMG}" "${API_IMG}" "${DATA_IMAGES[@]}" >/dev/null

kubectl --context "k3d-${CLUSTER}" create namespace "${NS}" >/dev/null
data_secrets

echo "==> broker, databases, OpenSearch"
data_stores
k apply -f - >/dev/null <<YAML
# The API's own code (health check, log search) with the chart's ConfigMap, Secrets and CA mount.
apiVersion: v1
kind: Pod
metadata: { name: api-code, labels: { app.kubernetes.io/part-of: vyrex } }
spec:
  securityContext: { runAsUser: 10001, runAsNonRoot: true }
  containers:
    - name: api
      image: ${API_IMG}
      imagePullPolicy: IfNotPresent
      command: ["sleep", "3600"]
      envFrom: [{ configMapRef: { name: soc-vyrex-config } }, { secretRef: { name: soc-db } }, { secretRef: { name: soc-opensearch } }]
      volumeMounts: [{ name: ca, mountPath: /etc/vyrex/ca, readOnly: true }]
  volumes: [{ name: ca, secret: { secretName: soc-internal-ca } }]
YAML
data_wait

echo "==> the chart's workers and retention job"
helm template soc "${CHART}" -n "${NS}" --set workers.replicas=1 >"${WORK}/rendered.yaml"
python3 - "${WORK}/rendered.yaml" "${WORK}/subset.yaml" "${WORKERS_IMG}" "${API_IMG}" <<'PY'
import re, sys
docs = re.split(r"^---\s*$", open(sys.argv[1]).read(), flags=re.M)
imgs = dict(zip(("vyrex-workers", "vyrex-api"), sys.argv[3:]))
def is_(d, kind, name="") : return re.search(rf"^kind: {kind}\s*$", d, re.M) and re.search(rf"^  name: soc-vyrex{name}", d, re.M)
keep = [d for d in docs if is_(d, "NetworkPolicy") or is_(d, "ServiceAccount") or is_(d, "ConfigMap", "-config")
        or is_(d, "Deployment", "-workers") or is_(d, "CronJob", "-retention")]
for name, img in imgs.items():
    keep = [re.sub(rf"image: \S*{name}\S*", f"image: {img}", d) for d in keep]
text = "\n---\n".join(keep)
assert text.count("kind: CronJob") == 1 and text.count("kind: Deployment") == 1
assert 'OPENSEARCH_SCHEME: "https"' in text and "OPENSEARCH_CA_FILE: /etc/vyrex/ca/ca.crt" in text
open(sys.argv[2], "w").write(text)
PY
k apply -f "${WORK}/subset.yaml" >/dev/null
k wait --for=condition=Ready pod/api-code --timeout=120s >/dev/null
k rollout status deploy/soc-vyrex-workers --timeout=180s >/dev/null

api() { k exec api-code -- env "${2:-_=}" python -c "$1" 2>&1 | tail -1; }
HEALTH='import asyncio; from app.routers.health import _check_opensearch as c; print(asyncio.run(c())[0])'

log "k3d OpenSearch TLS check, $(date -u +%Y-%m-%dT%H:%MZ)"
echo "==> the server"
check "plain HTTP on 9200 gets no answer" "000 exit 52" "$(code http://soc-opensearch:9200/)"
check "HTTPS without credentials is refused" "401 exit 0" "$(code --cacert config/certs/ca.crt https://soc-opensearch:9200/)"
check "TLS 1.1 is refused" "000 exit 35" "$(code --cacert config/certs/ca.crt --tls-max 1.1 https://soc-opensearch:9200/)"

echo "==> the workers write over verified HTTPS"
for _ in $(seq 1 60); do k logs deploy/soc-vyrex-workers 2>/dev/null | grep -q "timescaledb ready" && break; sleep 2; done
EID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
k exec deploy/soc-vyrex-workers -- env NEPW="${NEPW}" EID="${EID}" python -c '
import asyncio, json, os, ssl
from datetime import datetime, timezone
import nats
async def main():
    nc = await nats.connect("tls://soc-nats:4222", user="ingest-edge", password=os.environ["NEPW"],
                            tls=ssl.create_default_context(cafile="/nats-ca/ca.crt"), inbox_prefix=b"_INBOX_edge")
    doc = {"schema_version": "1.0", "event_id": os.environ["EID"], "agent_id": "tls-1",
           "host": {"host_id": "tls-host", "hostname": "tls-host"}, "kind": "system_info",
           "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "payload": {"metric": "tls", "value": 1.0}}
    print((await nc.jetstream().publish("telemetry.v1.system_info", json.dumps(doc).encode())).seq)
    await nc.close()
asyncio.run(main())' >/dev/null
N=0; for _ in $(seq 1 30); do N="$(osq 'telemetry-v1/_count?q=event_id:%22'"${EID}"'%22' | python3 -c 'import json,sys; print(json.load(sys.stdin).get("count",0))' || echo 0)"; [ "$N" = 1 ] && break; sleep 2; done
check "an event sent through the broker reached OpenSearch" 1 "$N"

echo "==> the API reads over verified HTTPS"
check "API health check" True "$(api "${HEALTH}")"
check "API log search finds the event" "${EID}" \
  "$(api 'from app.routers.insights import _os_search as s; print(s("", "system_info", 60, 5)["hits"]["hits"][0]["_source"]["event_id"])')"
check "API refuses the server when its CA is not in the bundle" False "$(api "${HEALTH}" OPENSEARCH_CA_FILE=/etc/vyrex/ca/internal-only.crt)"

echo "==> the retention job deletes over verified HTTPS"
check "API schema for the audit chain" ok "$(api 'from app.schema import ensure_schema; ensure_schema(); print("ok")')"
osq 'telemetry-v1/_doc/old?refresh=true' PUT '{"event_id":"old","kind":"system_info","ingested_at":"2020-01-01T00:00:00Z"}' >/dev/null
k create job t-retention --from=cronjob/soc-vyrex-retention >/dev/null
k wait --for=condition=Complete job/t-retention --timeout=120s >/dev/null 2>&1 || k logs job/t-retention --tail=15 || true
check "retention job" 1 "$(k get job t-retention -o jsonpath='{.status.succeeded}')"
check "the 2020 event is gone and today's is kept" "404 200" \
  "$(k exec opensearch -- sh -c 'for q in telemetry-v1/_doc/old "telemetry-v1/_count"; do curl -s -o /dev/null -w "%{http_code} " --cacert config/certs/ca.crt -u "admin:$PW" "https://soc-opensearch:9200/$q"; done' | sed 's/ $//')"
check "events left in the index" 1 "$(osq telemetry-v1/_count | python3 -c 'import json,sys; print(json.load(sys.stdin)["count"])')"
log "${PASS} passed, ${FAIL} failed"
[ "${FAIL}" = 0 ]
