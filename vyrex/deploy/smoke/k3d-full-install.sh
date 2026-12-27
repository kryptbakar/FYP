#!/usr/bin/env bash
# NFR-QUA-07: (a) the chart deploys on a 3-node K3s cluster, (b) `make demo` passes against it.
#
# Real: `helm install` of the whole chart with its default replicas, network policies, security
# contexts and production settings, pulled from a mirror registry that answers for
# registry.soc.local; plus the orchestrator and the model server; deploy/databases/
# timescaledb.yaml, deploy/nats/nats.conf and the SSO middleware of deploy/identity/; mTLS ingest;
# verified TLS on every store; then scripts/demo.sh with DEMO_TARGET=k8s.
# Adapted to a laptop: the three nodes are containers on one machine; Postgres and OpenSearch run
# as single pods without their operators; the SSO proxy is a stand-in that admits requests carrying
# a test header; a 135M-parameter model and a CPU-only Ollama image replace the real ones (so this
# says nothing about verdict quality); small volumes.
#
# Usage: bash deploy/smoke/k3d-full-install.sh [evidence-file]      KEEP=1 leaves the cluster up
#        IMAGES_OF=<compose project> takes the images of another copy of the stack
# Requires: docker, k3d, kubectl, helm, openssl, htpasswd, python3, the vyrex-* images built for
# this machine's processor (FEED_IMG overrides feed-sync), deploy/ollama-model built, and about
# 4 GB of free Docker memory: on an 8 GB machine stop the Compose stack first (docker compose stop).
set -euo pipefail
CLUSTER="${CLUSTER:-soc-full}"; NS=vyrex; CHART=deploy/helm/vyrex; OUT="${1:-}"; PORT="${PORT:-18443}"
REG=registry.soc.local; TAG=1.0.0
SERVICES=(api console ingest-edge workers enrichment feed-sync risk-engine investigation-orchestrator intel-enricher)
OLLAMA_IMG="${OLLAMA_IMG:-alpine/ollama:0.40.25}"; MODEL="${MODEL:-smollm2:135m}"
MODEL_IMG="${MODEL_IMG:-vyrex-ollama-model:smollm2-135m}"; NGINX=nginx:1.27-alpine; PRODUCER=vyrex-fake-producer:k3d
WORK="$(mktemp -d)"; DATA_REG="${REG}"
. "$(dirname "$0")/lib/datastores.sh"
MIRROR="k3d-${CLUSTER}-mirror"; MPORT="${MPORT:-15555}"; TAGGED=()
mirror() { docker tag "$1" "localhost:${MPORT}/$2"; TAGGED+=("localhost:${MPORT}/$2"); }   # source image, name in the mirror
cleanup() {
  if [ -z "${KEEP:-}" ]; then k3d cluster delete "${CLUSTER}" >/dev/null 2>&1 || true; k3d registry delete "${MIRROR}" >/dev/null 2>&1 || true; fi
  data_images_rm; docker image rm ${TAGGED[@]+"${TAGGED[@]}"} "k3d-local/${OLLAMA_IMG}" "k3d-local/${NGINX}" "${PRODUCER}" >/dev/null 2>&1 || true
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
T0=$(date +%s); t() { echo "    [$(( $(date +%s) - T0 )) s]"; }

echo "==> certificates and images"
data_certs
leaf soc-vyrex-api ca; leaf soc-vyrex-ingest-edge ca; leaf soc.internal ca
openssl req -newkey rsa:2048 -nodes -subj "/CN=agent-001" -keyout "${WORK}/agent.key" -out "${WORK}/agent.csr" 2>/dev/null
printf 'extendedKeyUsage=clientAuth\n' >"${WORK}/agent.ext"
openssl x509 -req -in "${WORK}/agent.csr" -CA "${WORK}/ca.crt" -CAkey "${WORK}/ca.key" -CAcreateserial -days 2 \
  -extfile "${WORK}/agent.ext" -out "${WORK}/agent.crt" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "${WORK}/command_signing.key" 2>/dev/null
data_images &
for i in "${OLLAMA_IMG}" "${NGINX}"; do echo "FROM $i" | docker build -q --provenance=false -t "k3d-local/$i" - >/dev/null & done
docker build -q --provenance=false -f tools/fake-producer/Dockerfile -t "${PRODUCER}" . >/dev/null &
# a run that was interrupted, or kept with KEEP=1, leaves these behind
k3d cluster delete "${CLUSTER}" >/dev/null 2>&1 || true; k3d registry delete "${MIRROR}" >/dev/null 2>&1 || true
k3d registry create "${CLUSTER}-mirror" --port "127.0.0.1:${MPORT}" >/dev/null
wait
for s in "${SERVICES[@]}"; do
  src="${IMAGES_OF:-vyrex}-$s:latest"; [ "$s" = feed-sync ] && src="${FEED_IMG:-$src}"
  mirror "$src" "vyrex-$s:${TAG}"
done
mirror "k3d-local/${OLLAMA_IMG}" ollama/ollama:smoke; mirror "${MODEL_IMG}" vyrex-ollama-model:smoke
mirror "k3d-local/${NGINX}" nginx:smoke; mirror "${PRODUCER}" "${PRODUCER}"
for i in "${PG_IMG}" "${TS_IMG}" "${NATS_IMG}" "${OS_IMG}"; do mirror "k3d-local/$i" "$i"; done
printf '%s\n' ${TAGGED[@]+"${TAGGED[@]}"} | xargs -P 4 -n 1 docker push -q >/dev/null
cat >"${WORK}/registries.yaml" <<YML
mirrors:
  registry.soc.local: { endpoint: ["http://${MIRROR}:5000"] }
YML
t

echo "==> k3d cluster ${CLUSTER}: 1 server + 2 agents, with Traefik"
k3d cluster create "${CLUSTER}" --agents 2 -p "${PORT}:443@loadbalancer" \
  --registry-use "${MIRROR}:5000" --registry-config "${WORK}/registries.yaml" \
  --k3s-arg "--disable=metrics-server@server:0" --kubeconfig-switch-context=false --wait --timeout 300s >/dev/null; t

echo "==> secrets, stores, SSO stand-in"
kubectl --context "k3d-${CLUSTER}" create namespace "${NS}" >/dev/null
data_secrets
ORCHPW="$(openssl rand -hex 16)"; TOKEN="$(openssl rand -hex 16)"; HMAC="$(openssl rand -hex 32)"
{
  k create secret tls soc-api-tls --cert="${WORK}/soc-vyrex-api.crt" --key="${WORK}/soc-vyrex-api.key"
  k create secret tls vyrex-tls --cert="${WORK}/soc.internal.crt" --key="${WORK}/soc.internal.key"
  k create secret generic soc-ingest-tls --from-file=ca.crt="${WORK}/ca.crt" \
    --from-file=server.crt="${WORK}/soc-vyrex-ingest-edge.crt" --from-file=server.key="${WORK}/soc-vyrex-ingest-edge.key"
  k create secret generic demo-agent --from-file=ca.crt="${WORK}/ca.crt" \
    --from-file=agent-001.crt="${WORK}/agent.crt" --from-file=agent-001.key="${WORK}/agent.key"
  k create secret generic soc-ingest --from-literal=INGEST_AGENT_TOKEN="${TOKEN}"
  k create secret generic soc-signing-key --from-file=command_signing.key="${WORK}/command_signing.key"
  k delete secret soc-audit
  k create secret generic soc-audit --from-literal=AUDIT_HMAC_KEY="${HMAC}"
  k create secret generic soc-command-signing --from-literal=AUDIT_HMAC_KEY="${HMAC}" \
    --from-literal=MFA_KEY="$(openssl rand -base64 32 | tr '+/' '-_')"
  k create secret generic soc-proxy --from-literal=PROXY_SHARED_SECRET="$(openssl rand -hex 16)"
  k create secret generic soc-db-orchestrator --from-literal=POSTGRES_USER=vyrex_orchestrator --from-literal=POSTGRES_PASSWORD="${ORCHPW}"
} >/dev/null
data_stores
for _ in $(seq 1 150); do kubectl --context "k3d-${CLUSTER}" get crd middlewares.traefik.io >/dev/null 2>&1 && break; sleep 2; done
python3 - deploy/identity/oauth2-proxy.yaml >"${WORK}/sso.yaml" <<'PY'
import re, sys   # the Service and the Middleware as shipped; the proxy itself is the stand-in below
docs = re.split(r"^---\s*$", open(sys.argv[1]).read(), flags=re.M)
print("\n---\n".join(d for d in docs if re.search(r"^kind: (Service|Middleware)\s*$", d, re.M)))
PY
k apply -f "${WORK}/sso.yaml" >/dev/null
k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: ConfigMap
metadata: { name: sso-stub }
data:
  default.conf: |
    map \$http_x_test_sso \$who { default ""; "${TOKEN}" "demo-admin"; }
    server {
      listen 4180;
      location / {
        if (\$who = "") { return 401; }
        add_header X-Auth-Request-User \$who always;
        add_header X-Auth-Request-Groups "soc-admin" always;
        return 202;
      }
    }
---
apiVersion: v1
kind: Pod
metadata: { name: sso-stub, labels: { app: soc-oauth2-proxy } }
spec:
  containers:
    - name: nginx
      image: ${REG}/nginx:smoke
      imagePullPolicy: IfNotPresent
      volumeMounts: [{ name: conf, mountPath: /etc/nginx/conf.d }]
  volumes: [{ name: conf, configMap: { name: sso-stub } }]
YAML
data_wait; t

echo "==> helm install (the whole chart)"
if ! helm install soc "${CHART}" --kube-context "k3d-${CLUSTER}" -n "${NS}" --wait --timeout 3m \
  --set orchestrator.enabled=true --set orchestrator.model="${MODEL}" \
  --set ollama.enabled=true --set ollama.imageTag=smoke --set ollama.modelImageTag=smoke --set ollama.storage=1Gi \
  --set ollama.resources.requests.cpu=100m --set ollama.resources.requests.memory=256Mi --set ollama.resources.limits.memory=1Gi \
  --set jobs.feedSync.cache.storage=200Mi --set jobs.riskEngine.models.storage=200Mi >"${WORK}/install.log" 2>&1; then
  tail -5 "${WORK}/install.log"; k get pods -o wide
  for p in $(k get pods --field-selector=status.phase!=Succeeded -o name); do
    k get "$p" -o jsonpath='{.status.containerStatuses[*].ready}' | grep -q false && { echo "--- $p"; k logs "$p" --all-containers --tail=12 || true; }
  done
  # which backing store the API says it is missing
  k exec deploy/soc-vyrex-api -- python -c "import ssl,urllib.request,urllib.error
try: r=urllib.request.urlopen('https://127.0.0.1:8000/health/ready',context=ssl._create_unverified_context(),timeout=10)
except urllib.error.HTTPError as e: r=e
print(r.read().decode())" || true
  log "FAIL  helm install"; exit 1
fi; t

log "k3d full install, $(date -u +%Y-%m-%dT%H:%MZ), k3s $(k version -o json | python3 -c 'import json,sys;print(json.load(sys.stdin)["serverVersion"]["gitVersion"])')"
check "nodes ready" 3 "$(k get nodes --no-headers | grep -c ' Ready ')"
check "helm release status" deployed "$(helm status soc --kube-context "k3d-${CLUSTER}" -n "${NS}" -o json | python3 -c 'import json,sys;print(json.load(sys.stdin)["info"]["status"])')"
check "deployments with every replica ready" "6 of 6" \
  "$(k get deploy -o json | python3 -c 'import json,sys; d=json.load(sys.stdin)["items"]; print(sum(x["status"].get("readyReplicas",0)==x["spec"]["replicas"] for x in d),"of",len(d))')"
check "workers run on all three nodes" 3 "$(k get pods -l app.kubernetes.io/component=workers -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort -u | wc -l | tr -d ' ')"

URL="https://soc.internal:${PORT}"
C=(--cacert "${WORK}/ca.crt" --resolve "soc.internal:${PORT}:127.0.0.1")
for _ in $(seq 1 30); do [ "$(curl -s -o /dev/null -w '%{http_code}' "${C[@]}" "${URL}/")" = 401 ] && break; sleep 2; done
check "the console without a sign-in" 401 "$(curl -s -o /dev/null -w '%{http_code}' "${C[@]}" "${URL}/")"
check "the console after sign-in" 200 "$(curl -s -o /dev/null -w '%{http_code}' "${C[@]}" -H "X-Test-SSO: ${TOKEN}" "${URL}/")"

echo "==> make demo against the cluster"
if KUBE_CONTEXT="k3d-${CLUSTER}" DEMO_TARGET=k8s DEMO_PG_POD=pg DEMO_URL="${URL}" DEMO_PRODUCER_IMAGE="${REG}/${PRODUCER}" \
   DEMO_CURL_OPTS="${C[*]} -H X-Test-SSO:${TOKEN}" make -s demo >"${WORK}/demo.log" 2>&1; then D=passed; else D=failed; fi
sed 's/^/      /' "${WORK}/demo.log"; [ -n "${OUT}" ] && sed 's/^/      /' "${WORK}/demo.log" >>"${OUT}"
check "make demo" passed "$D"; t

echo "==> investigation through the chart's orchestrator and model server"
check "orchestrator signs in as the least-privilege role" vyrex_orchestrator \
  "$(k exec deploy/soc-vyrex-investigation-orchestrator -- python -c '
from orchestrator.config import settings as s; import psycopg
print(psycopg.connect(s.postgres_dsn).execute("select current_user").fetchone()[0])' 2>&1 | tail -1)"
check "the superuser password is not in its environment" 0 \
  "$(k exec deploy/soc-vyrex-investigation-orchestrator -- env | grep -c -F "${PGPW}" || true)"
REACH='import urllib.request,sys
try: print(urllib.request.urlopen("http://soc-vyrex-ollama:11434/", timeout=5).status)
except OSError: print("refused")'
check "orchestrator reaches the model server" 200 "$(k exec deploy/soc-vyrex-investigation-orchestrator -- python -c "${REACH}")"
check "another pod cannot" refused "$(k exec deploy/soc-vyrex-workers -- python -c "${REACH}")"
FID="$(k exec pg -- psql -U soc -d soc_central -Atc 'select id from findings order by risk_score desc nulls last limit 1')"
IID="$(curl -s "${C[@]}" -H "X-Test-SSO: ${TOKEN}" -H 'Content-Type: application/json' -d "{\"subject_type\":\"finding\",\"subject_id\":${FID:-0}}" \
  "${URL}/api/investigations" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("investigation_id"))' || true)"
ST=""; for _ in $(seq 1 90); do
  ST="$(k exec pg -- psql -U soc -d soc_central -Atc "select status from investigations where investigation_id='${IID}'" 2>/dev/null || true)"
  case "${ST}" in queued|running|pending|"") sleep 2 ;; *) break ;; esac
done
log "      investigation ${IID}: ${ST}"
check "the model server answered the orchestrator" yes \
  "$(k logs deploy/soc-vyrex-ollama --tail=400 2>/dev/null | grep -q 'POST.*"/api/chat"\|POST.*"/api/generate"' && echo yes || echo no)"
check "the investigation reached an end state" yes "$(case "${ST}" in ""|queued|running|pending) echo no ;; *) echo yes ;; esac)"
check "no pod restarted" 0 "$(k get pods -l app.kubernetes.io/part-of=vyrex -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.restartCount}{"\n"}{end}{end}' | awk '{s+=$1} END {print s+0}')"
log "${PASS} passed, ${FAIL} failed, $(( $(date +%s) - T0 )) s"
[ "${FAIL}" = 0 ]
