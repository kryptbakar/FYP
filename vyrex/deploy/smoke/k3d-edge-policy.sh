#!/usr/bin/env bash
# FR-SEC-09 + FR-AIR-03, exercised on a live K3s cluster (k3d) instead of a dry run.
#
# What the chart promises, and what this script checks with real packets:
#   1. agents.soc.internal/v1/ reaches the API with NO single sign-on in front
#      (agents carry their own mTLS/key auth; FR-AIR-03).
#   2. everything else on agents.soc.internal is not routed (404).
#   3. the operator host soc.internal sits behind the soc-oidc forward-auth middleware
#      (a stub that always answers 401 stands in for oauth2-proxy).
#   4. Traefik reaches the API over HTTPS, verifying it against the internal CA
#      (ServersTransport + serversscheme=https on the Service).
#   5. FR-SEC-09: a pod with no VYREX labels cannot open a connection to the API pod;
#      a console-labelled pod can; Traefik (kube-system) can (proven by check 1).
#
# The chart's own Ingress, Service, ServersTransport and NetworkPolicy objects are applied
# unchanged (rendered by helm). Only the Deployments are swapped for small nginx stubs that
# carry the same pod labels, so the test needs ~300 MB rather than the whole stack.
#
# Requires: docker, k3d, kubectl, helm, openssl. Uses local images nginx:1.27-alpine and
# curlimages/curl:8.11.1 (imported into the cluster, so no registry pulls for the stubs).
set -euo pipefail

CLUSTER="${CLUSTER:-soc-policy}"
NS=vyrex
CHART="deploy/helm/vyrex"
PORT="${PORT:-18443}"
OUT="${1:-}"
NGINX=nginx:1.27-alpine
CURL=curlimages/curl:8.11.1
WORK="$(mktemp -d)"

cleanup() { [ -n "${KEEP:-}" ] && { echo "KEEP set: cluster ${CLUSTER} left running"; rm -rf "${WORK}"; return; }; k3d cluster delete "${CLUSTER}" >/dev/null 2>&1 || true; rm -rf "${WORK}"; }
trap cleanup EXIT

log() { echo "$@"; [ -n "${OUT}" ] && echo "$@" >>"${OUT}"; return 0; }
[ -n "${OUT}" ] && : >"${OUT}"
PASS=0; FAIL=0
check() {  # name expected actual
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); log "PASS  $1 (got $3)";
  else FAIL=$((FAIL+1)); log "FAIL  $1 (expected $2, got $3)"; fi
}

echo "==> certificates (internal CA, API serving cert, ingress cert)"
cd "${WORK}"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=vyrex-internal-ca" \
  -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=soc-vyrex-api.vyrex.svc" \
  -keyout api.key -out api.csr 2>/dev/null
printf "subjectAltName=DNS:soc-vyrex-api.vyrex.svc,DNS:soc-vyrex-api.vyrex.svc.cluster.local,DNS:soc-vyrex-api\n" >api.ext
openssl x509 -req -in api.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
  -extfile api.ext -out api.crt 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=soc.internal" \
  -addext "subjectAltName=DNS:soc.internal,DNS:agents.soc.internal" \
  -keyout tls.key -out tls.crt 2>/dev/null
cd - >/dev/null

echo "==> k3d cluster ${CLUSTER} (k3s Traefik + embedded NetworkPolicy controller)"
k3d cluster create "${CLUSTER}" --agents 0 --wait --timeout 240s \
  -p "${PORT}:443@loadbalancer" >/dev/null
# Import the stub images when the local store allows it (Docker Desktop's containerd store can
# hold multi-arch indexes k3d cannot export); otherwise the node pulls them.
k3d image import -c "${CLUSTER}" "${NGINX}" "${CURL}" >/dev/null 2>&1 || echo "    (image import failed; the node will pull)"
kubectl create namespace "${NS}" >/dev/null
kubectl -n "${NS}" create secret generic soc-internal-ca --from-file=ca.crt="${WORK}/ca.crt" >/dev/null
kubectl -n "${NS}" create secret tls soc-api-tls --cert="${WORK}/api.crt" --key="${WORK}/api.key" >/dev/null
kubectl -n "${NS}" create secret tls vyrex-tls --cert="${WORK}/tls.crt" --key="${WORK}/tls.key" >/dev/null

echo "==> waiting for Traefik CRDs"
for _ in $(seq 1 100); do
  kubectl get crd serverstransports.traefik.io middlewares.traefik.io >/dev/null 2>&1 \
    && kubectl -n kube-system get deploy traefik >/dev/null 2>&1 && break
  sleep 3
done
kubectl -n kube-system rollout status deploy/traefik --timeout=300s >/dev/null

echo "==> apply the chart's Ingress / Service / ServersTransport / NetworkPolicy objects"
helm template soc "${CHART}" -n "${NS}" >"${WORK}/rendered.yaml"
python3 - "${WORK}/rendered.yaml" "${WORK}/subset.yaml" <<'EOF'
import sys, re
docs = re.split(r"^---\s*$", open(sys.argv[1]).read(), flags=re.M)
keep = [d for d in docs
        if re.search(r"^kind: (Ingress|NetworkPolicy|ServersTransport)\s*$", d, re.M)
        or (re.search(r"^kind: Service\s*$", d, re.M)
            and re.search(r"name: soc-vyrex-(api|console)\s*$", d, re.M))]
open(sys.argv[2], "w").write("\n---\n".join(keep))
print(f"    {len(keep)} chart objects selected")
EOF
kubectl -n "${NS}" apply -f "${WORK}/subset.yaml" >/dev/null

echo "==> stub workloads with the chart's pod labels"
kubectl -n "${NS}" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ConfigMap
metadata: { name: stub-conf }
data:
  api.conf: |
    server {
      listen 8000 ssl;
      ssl_certificate /tls/tls.crt; ssl_certificate_key /tls/tls.key;
      location / { default_type text/plain; return 200 "api-stub \$request_uri\n"; }
    }
  console.conf: |
    server { listen 8080; location / { default_type text/plain; return 200 "console-stub\n"; } }
  auth.conf: |
    server { listen 8080; location / { return 401; } }
---
apiVersion: v1
kind: Pod
metadata:
  name: api
  labels: { app.kubernetes.io/name: vyrex, app.kubernetes.io/instance: soc,
            app.kubernetes.io/component: api, app.kubernetes.io/part-of: vyrex }
spec:
  containers:
    - name: nginx
      image: ${NGINX}
      imagePullPolicy: IfNotPresent
      ports: [{ containerPort: 8000 }]
      volumeMounts:
        - { name: conf, mountPath: /etc/nginx/conf.d/default.conf, subPath: api.conf }
        - { name: tls, mountPath: /tls, readOnly: true }
  volumes:
    - { name: conf, configMap: { name: stub-conf } }
    - { name: tls, secret: { secretName: soc-api-tls } }
---
apiVersion: v1
kind: Pod
metadata:
  name: console
  labels: { app.kubernetes.io/name: vyrex, app.kubernetes.io/instance: soc,
            app.kubernetes.io/component: console, app.kubernetes.io/part-of: vyrex }
spec:
  containers:
    - name: nginx
      image: ${NGINX}
      imagePullPolicy: IfNotPresent
      volumeMounts: [{ name: conf, mountPath: /etc/nginx/conf.d/default.conf, subPath: console.conf }]
  volumes: [{ name: conf, configMap: { name: stub-conf } }]
---
apiVersion: v1
kind: Pod
metadata: { name: oidc-stub, labels: { app: oidc-stub } }
spec:
  containers:
    - name: nginx
      image: ${NGINX}
      imagePullPolicy: IfNotPresent
      volumeMounts: [{ name: conf, mountPath: /etc/nginx/conf.d/default.conf, subPath: auth.conf }]
  volumes: [{ name: conf, configMap: { name: stub-conf } }]
---
apiVersion: v1
kind: Service
metadata: { name: oidc-stub }
spec: { selector: { app: oidc-stub }, ports: [{ port: 8080 }] }
---
# Stand-in for the oauth2-proxy forward-auth the operator deploys (deploy/README).
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata: { name: soc-oidc }
spec:
  forwardAuth: { address: "http://oidc-stub.${NS}.svc:8080/" }
EOF
kubectl -n "${NS}" wait --for=condition=Ready pod/api pod/console pod/oidc-stub --timeout=300s >/dev/null
sleep 8   # let Traefik pick up the routes and kube-router program the policy

code() {  # host path -> HTTP status seen from the host, through Traefik
  curl -sk -o /dev/null -w '%{http_code}' --max-time 10 \
    --resolve "$1:${PORT}:127.0.0.1" "https://$1:${PORT}$2" || echo 000
}
incluster() {  # pod-name labels [url] -> HTTP status of a direct in-cluster connection
  local name="$1" labels="$2" url="${3:-https://soc-vyrex-api.${NS}.svc:8000/v1/ping}"
  kubectl -n "${NS}" run "${name}" --image="${CURL}" --image-pull-policy=IfNotPresent \
    --labels="${labels}" --restart=Never --command -- sh -c \
    "for i in 1 2 3 4 5 6; do c=\$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 5 '${url}'); \
     [ \"\$c\" != 000 ] && break; sleep 2; done; echo \$c" >/dev/null
  # The policy controller allow-lists a new pod's IP on its next sync, so the probe retries for
  # ~40 s; a denied probe is denied on every attempt.
  kubectl -n "${NS}" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/${name}" --timeout=120s >/dev/null 2>&1 || true
  local out; out="$(kubectl -n "${NS}" logs "${name}" 2>/dev/null || true)"
  echo "${out:-000}"
}

log "# k3d edge + policy check ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
log "k3s $(kubectl version -o json | python3 -c 'import json,sys;print(json.load(sys.stdin)["serverVersion"]["gitVersion"])'), traefik $(kubectl -n kube-system get deploy traefik -o jsonpath='{.spec.template.spec.containers[0].image}')"
log ""
check "agents host /v1/ reaches the API without SSO (FR-AIR-03)" 200 "$(code agents.soc.internal /v1/ping)"
body="$(curl -sk --max-time 10 --resolve "agents.soc.internal:${PORT}:127.0.0.1" "https://agents.soc.internal:${PORT}/v1/ping" || true)"
check "agents host response came from the API pod over verified HTTPS" "api-stub /v1/ping" "${body}"
check "agents host does not route the console (/)" 404 "$(code agents.soc.internal /)"
check "agents host does not route non-/v1 API paths" 404 "$(code agents.soc.internal /findings)"
check "operator host is behind the oidc middleware" 401 "$(code soc.internal /)"
check "operator host /v1/ is also behind the oidc middleware" 401 "$(code soc.internal /v1/ping)"
# Control: the same unlabelled probe CAN reach a pod no policy restricts, so a 000 below is
# the policy dropping the connection, not DNS or the probe itself failing.
check "control: unlabelled pod reaches the console Service" 200 \
  "$(incluster probe-control run=probe "http://soc-vyrex-console.${NS}.svc:8080/")"
check "unlabelled pod cannot reach the API (FR-SEC-09)" 000 "$(incluster probe-unlabelled run=probe)"
check "console-labelled pod can reach the API" 200 \
  "$(incluster probe-console app.kubernetes.io/name=vyrex,app.kubernetes.io/instance=soc,app.kubernetes.io/component=console)"
check "the console pod itself reaches the API" "api-stub /v1/ping" \
  "$(kubectl -n "${NS}" exec console -- wget -qO- -T 5 --no-check-certificate "https://soc-vyrex-api.${NS}.svc:8000/v1/ping" 2>/dev/null || echo blocked)"
check "pod labelled like Traefik but outside kube-system cannot reach the API" 000 \
  "$(incluster probe-fake-traefik app.kubernetes.io/name=traefik)"
log ""
log "${PASS} passed, ${FAIL} failed"
[ "${FAIL}" -eq 0 ]
