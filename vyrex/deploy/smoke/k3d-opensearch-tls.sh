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
PG_IMG=postgres:16.15; TS_IMG=timescale/timescaledb:2.29.2-pg16; NATS_IMG=nats:2.10
OS_IMG=opensearchproject/opensearch:2.18.0
WORK="$(mktemp -d)"
cleanup() {
  if [ -z "${KEEP:-}" ]; then k3d cluster delete "${CLUSTER}" >/dev/null 2>&1 || true; fi
  docker image rm "k3d-local/${PG_IMG}" "k3d-local/${TS_IMG}" "k3d-local/${NATS_IMG}" "k3d-local/${OS_IMG}" >/dev/null 2>&1 || true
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
ca() { openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$2" -keyout "${WORK}/$1.key" -out "${WORK}/$1.crt" 2>/dev/null; }
leaf() {  # name ca
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "${WORK}/$1.key" -out "${WORK}/$1.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s,DNS:%s.%s.svc\n' "$1" "$1" "${NS}" >"${WORK}/$1.ext"
  openssl x509 -req -in "${WORK}/$1.csr" -CA "${WORK}/$2.crt" -CAkey "${WORK}/$2.key" -CAcreateserial \
    -days 2 -extfile "${WORK}/$1.ext" -out "${WORK}/$1.crt" 2>/dev/null
}
ca ca vyrex-internal-ca; ca osca opensearch-operator-ca
leaf soc-pg-rw ca; leaf timescaledb ca; leaf soc-nats ca; leaf soc-opensearch osca
cat "${WORK}/ca.crt" "${WORK}/osca.crt" >"${WORK}/bundle.crt"

echo "==> k3d cluster ${CLUSTER}"
# k3d cannot import a multi-platform image of which only one platform is local: re-tag that one.
for i in "${PG_IMG}" "${TS_IMG}" "${NATS_IMG}" "${OS_IMG}"; do
  echo "FROM $i" | docker build -q --provenance=false -t "k3d-local/$i" - >/dev/null &
done
k3d cluster create "${CLUSTER}" --agents 0 --no-lb --k3s-arg "--disable=traefik@server:0" \
  --k3s-arg "--disable=metrics-server@server:0" --kubeconfig-switch-context=false --wait --timeout 240s >/dev/null
wait
k3d image import -c "${CLUSTER}" "${WORKERS_IMG}" "${API_IMG}" "k3d-local/${PG_IMG}" "k3d-local/${TS_IMG}" \
  "k3d-local/${NATS_IMG}" "k3d-local/${OS_IMG}" >/dev/null

PGPW="$(openssl rand -hex 16)"; OSPW="$(openssl rand -hex 16)"; NWPW="$(openssl rand -hex 16)"; NEPW="$(openssl rand -hex 16)"
HASH="$(printf '%s' "${OSPW}" | htpasswd -niBC 12 admin | cut -d: -f2 | tr -d '\r\n')"
cat >"${WORK}/opensearch.yml" <<YML
cluster.name: soc-opensearch
network.host: 0.0.0.0
discovery.type: single-node
plugins.security.ssl.transport.pemcert_filepath: certs/tls.crt
plugins.security.ssl.transport.pemkey_filepath: certs/tls.key
plugins.security.ssl.transport.pemtrustedcas_filepath: certs/ca.crt
plugins.security.ssl.http.enabled: true
plugins.security.ssl.http.pemcert_filepath: certs/tls.crt
plugins.security.ssl.http.pemkey_filepath: certs/tls.key
plugins.security.ssl.http.pemtrustedcas_filepath: certs/ca.crt
plugins.security.nodes_dn: ["CN=soc-opensearch"]
plugins.security.allow_default_init_securityindex: true
YML
cat >"${WORK}/internal_users.yml" <<YML
_meta: { type: "internalusers", config_version: 2 }
admin: { hash: "${HASH}", reserved: true, backend_roles: ["admin"] }
YML
kubectl --context "k3d-${CLUSTER}" create namespace "${NS}" >/dev/null
{
  k create secret generic soc-internal-ca --from-file=ca.crt="${WORK}/bundle.crt" --from-file=internal-only.crt="${WORK}/ca.crt"
  k create secret tls pg-tls --cert="${WORK}/soc-pg-rw.crt" --key="${WORK}/soc-pg-rw.key"
  k create secret tls soc-timescale-tls --cert="${WORK}/timescaledb.crt" --key="${WORK}/timescaledb.key"
  k create secret generic soc-nats-tls --from-file=ca.crt="${WORK}/ca.crt" --from-file=nats.crt="${WORK}/soc-nats.crt" --from-file=nats.key="${WORK}/soc-nats.key"
  k create secret generic os-tls --from-file=ca.crt="${WORK}/osca.crt" --from-file=tls.crt="${WORK}/soc-opensearch.crt" --from-file=tls.key="${WORK}/soc-opensearch.key"
  k create secret generic os-config --from-file="${WORK}/opensearch.yml" --from-file="${WORK}/internal_users.yml"
  k create secret generic soc-db --from-literal=POSTGRES_USER=soc --from-literal=username=soc \
    --from-literal=POSTGRES_PASSWORD="${PGPW}" --from-literal=password="${PGPW}"
  k create secret generic soc-audit --from-literal=AUDIT_HMAC_KEY="$(openssl rand -hex 32)"
  k create secret generic soc-opensearch --from-literal=OPENSEARCH_USER=admin --from-literal=OPENSEARCH_PASSWORD="${OSPW}" \
    --from-literal=username=admin --from-literal=password="${OSPW}"
  k create secret generic soc-nats --from-literal=NATS_URL_WORKERS="tls://workers:${NWPW}@soc-nats:4222" \
    --from-literal=NATS_USER=operator --from-literal=NATS_PASSWORD="$(openssl rand -hex 16)" \
    --from-literal=NATS_EDGE_PASSWORD="${NEPW}" --from-literal=NATS_WORKERS_PASSWORD="${NWPW}" \
    --from-literal=NATS_SENSOR_PASSWORD="$(openssl rand -hex 16)" --from-literal=NATS_WAZUH_PASSWORD="$(openssl rand -hex 16)"
  k create configmap nats-conf --from-file=deploy/nats/nats.conf
} >/dev/null

echo "==> broker, databases, OpenSearch"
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
---
apiVersion: v1
kind: Pod
metadata: { name: nats, labels: { app: nats } }
spec:
  containers:
    - name: nats
      image: k3d-local/${NATS_IMG}
      imagePullPolicy: IfNotPresent
      args: ["-c", "/conf/nats.conf"]
      envFrom: [{ secretRef: { name: soc-nats } }]
      volumeMounts: [{ name: conf, mountPath: /conf }, { name: certs, mountPath: /certs }]
  volumes: [{ name: conf, configMap: { name: nats-conf } }, { name: certs, secret: { secretName: soc-nats-tls } }]
---
apiVersion: v1
kind: Service
metadata: { name: soc-nats }
spec: { selector: { app: nats }, ports: [{ port: 4222 }] }
---
apiVersion: v1
kind: Pod
metadata: { name: opensearch, labels: { app: opensearch } }
spec:
  enableServiceLinks: false
  containers:
    - name: opensearch
      image: k3d-local/${OS_IMG}
      imagePullPolicy: IfNotPresent
      env:
        - { name: DISABLE_INSTALL_DEMO_CONFIG, value: "true" }
        - { name: DISABLE_PERFORMANCE_ANALYZER_AGENT_CLI, value: "true" }
        - { name: OPENSEARCH_JAVA_OPTS, value: "-Xms512m -Xmx512m" }
        - name: PW
          valueFrom: { secretKeyRef: { name: soc-opensearch, key: password } }
      volumeMounts:
        - { name: tls, mountPath: /usr/share/opensearch/config/certs }
        - { name: conf, mountPath: /usr/share/opensearch/config/opensearch.yml, subPath: opensearch.yml }
        - { name: conf, mountPath: /usr/share/opensearch/config/opensearch-security/internal_users.yml, subPath: internal_users.yml }
      readinessProbe:
        exec: { command: ["sh", "-c", "curl -sf --cacert config/certs/ca.crt --resolve soc-opensearch:9200:127.0.0.1 -u admin:\$PW https://soc-opensearch:9200/_cluster/health"] }
        periodSeconds: 3
        timeoutSeconds: 5
  volumes: [{ name: tls, secret: { secretName: os-tls } }, { name: conf, secret: { secretName: os-config } }]
---
apiVersion: v1
kind: Service
metadata: { name: soc-opensearch }
spec: { selector: { app: opensearch }, ports: [{ port: 9200 }] }
---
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
k wait --for=condition=Ready pod/pg pod/nats pod/opensearch --timeout=300s >/dev/null || { k get pods; k logs opensearch --tail=30; exit 1; }
k rollout status statefulset/timescaledb --timeout=240s >/dev/null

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

osq() { k exec opensearch -- sh -c 'curl -s --cacert config/certs/ca.crt -u "admin:$PW" -H "Content-Type: application/json" "https://soc-opensearch:9200/$1" ${2:+-X "$2"} ${3:+-d "$3"}' _ "$@"; }
code() { k exec opensearch -- sh -c 'curl -s -o /dev/null -w "%{http_code}" "$@"; echo " exit $?"' _ "$@" 2>/dev/null; }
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
