#!/usr/bin/env bash
# FR-AIR-03 end to end on a live K3s cluster (k3d): an enrolled agent fetches a SIGNED command
# through the agents' HTTPS route, runs it and reports back; a caller without that agent's
# credential gets nothing.
#
# k3d-edge-policy.sh checks the same route with an nginx stub in place of the API. Here the API
# is real: the chart's own Deployment in production mode (read-only root filesystem, HTTPS
# serving certificate, signing key mounted from its Secret, MFA enforced), reached through the
# chart's own Ingress, ServersTransport and NetworkPolicy, with Postgres over verify-full TLS.
# The agent is the real binary, built from agent/, in a container OUTSIDE the cluster.
#
# Adapted from the chart, and only this: image name, one replica, and the readiness path
# (/health instead of /health/ready, which also needs OpenSearch and NATS). The approver
# accounts are inserted with a role grant two days old, because a new approver does not count
# for 24 hours (FR-SEC-05); everything after that goes through the API.
#
# Usage: bash deploy/smoke/k3d-agent-command.sh [evidence-file]
# Requires: docker, k3d, kubectl, helm, openssl, python3. Local images: vyrex-api:latest,
# postgres:16.15, debian:bookworm, golang:1.26-alpine.
set -euo pipefail

CLUSTER="${CLUSTER:-soc-agentcmd}"
NS=vyrex
CHART="deploy/helm/vyrex"
OUT="${1:-}"
API_IMG=vyrex-api:latest
PG_IMG=postgres:16.15
HOST=agents.soc.internal
AGENT=agent-k3d
WORK="$(mktemp -d)"

cleanup() {
  docker rm -f "${CLUSTER}-agent" "${CLUSTER}-noca" >/dev/null 2>&1 || true
  if [ -z "${KEEP:-}" ]; then k3d cluster delete "${CLUSTER}" >/dev/null 2>&1 || true; fi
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
issue() {  # name CN SAN-list
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$2" -keyout "${WORK}/$1.key" -out "${WORK}/$1.csr" 2>/dev/null
  printf 'subjectAltName=%s\n' "$3" >"${WORK}/$1.ext"
  openssl x509 -req -in "${WORK}/$1.csr" -CA "${WORK}/ca.crt" -CAkey "${WORK}/ca.key" -CAcreateserial \
    -days 2 -extfile "${WORK}/$1.ext" -out "${WORK}/$1.crt" 2>/dev/null
}

echo "==> certificates, signing key, agent binary"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=vyrex-internal-ca" \
  -keyout "${WORK}/ca.key" -out "${WORK}/ca.crt" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=some-other-ca" \
  -keyout /dev/null -out "${WORK}/other-ca.crt" 2>/dev/null
issue api soc-vyrex-api "DNS:soc-vyrex-api.${NS}.svc,DNS:soc-vyrex-api.${NS}.svc.cluster.local,DNS:soc-vyrex-api,DNS:localhost"
issue pg soc-pg-rw "DNS:soc-pg-rw"
issue agent "${AGENT}" "DNS:${AGENT}"
issue edge soc.internal "DNS:soc.internal,DNS:${HOST}"
docker run --rm -v "${PWD}/agent:/src:ro" -v vyrex-gomod:/go/pkg/mod -v "${WORK}:/out" -w /src \
  golang:1.26-alpine sh -c 'CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /out/agentbin .' &
BUILD=$!
docker run --rm -v "${WORK}:/out" --entrypoint python --user 0 "${API_IMG}" -c '
import base64
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
k = Ed25519PrivateKey.generate()
open("/out/command_signing.key", "wb").write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))
open("/out/command_signing.pub.b64", "w").write(
    base64.b64encode(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).decode())'

echo "==> k3d cluster ${CLUSTER}"
k3d cluster create "${CLUSTER}" --agents 0 --wait --timeout 240s >/dev/null
k3d image import -c "${CLUSTER}" "${API_IMG}" >/dev/null
k3d image import -c "${CLUSTER}" "${PG_IMG}" >/dev/null 2>&1 || echo "    (${PG_IMG}: import failed; the node will pull it)"
wait "${BUILD}"
kubectl create namespace "${NS}" >/dev/null
PGPW="$(openssl rand -hex 16)"
k() { kubectl -n "${NS}" "$@"; }
k create secret generic soc-internal-ca --from-file=ca.crt="${WORK}/ca.crt" >/dev/null
k create secret tls soc-api-tls --cert="${WORK}/api.crt" --key="${WORK}/api.key" >/dev/null
k create secret tls vyrex-tls --cert="${WORK}/edge.crt" --key="${WORK}/edge.key" >/dev/null
k create secret tls pg-tls --cert="${WORK}/pg.crt" --key="${WORK}/pg.key" >/dev/null
# The Secrets deploy/vault/external-secrets.yaml would create, with the same names and keys.
k create secret generic soc-signing-key --from-file=command_signing.key="${WORK}/command_signing.key" >/dev/null
k create secret generic soc-command-signing --from-literal=MFA_KEY="$(openssl rand -hex 32)" \
  --from-literal=AUDIT_HMAC_KEY="$(openssl rand -hex 32)" >/dev/null
k create secret generic soc-db --from-literal=POSTGRES_USER=soc --from-literal=username=soc \
  --from-literal=POSTGRES_PASSWORD="${PGPW}" --from-literal=password="${PGPW}" >/dev/null
k create secret generic soc-opensearch --from-literal=OPENSEARCH_USER=none \
  --from-literal=OPENSEARCH_PASSWORD="$(openssl rand -hex 16)" >/dev/null

for _ in $(seq 1 100); do
  kubectl get crd serverstransports.traefik.io middlewares.traefik.io >/dev/null 2>&1 \
    && kubectl -n kube-system get deploy traefik >/dev/null 2>&1 && break
  sleep 2
done

echo "==> the chart's API objects + Postgres over TLS"
helm template soc "${CHART}" -n "${NS}" --set api.replicas=1 >"${WORK}/rendered.yaml"
python3 - "${WORK}/rendered.yaml" "${WORK}/subset.yaml" "${API_IMG}" <<'PY'
import re, sys
docs = re.split(r"^---\s*$", open(sys.argv[1]).read(), flags=re.M)
def kind(d, k): return re.search(rf"^kind: {k}\s*$", d, re.M)
def named(d, n): return re.search(rf"^  name: {n}\s*$", d, re.M)
keep = []
for d in docs:
    if kind(d, "(NetworkPolicy|ServersTransport|ServiceAccount|ConfigMap)") or kind(d, "Ingress"):
        keep.append(d)
    elif kind(d, "Service") and named(d, "soc-vyrex-api"):
        keep.append(d)
    elif kind(d, "Deployment") and named(d, "soc-vyrex-api"):
        d, n = re.subn(r"image: \S*vyrex-api\S*", f"image: {sys.argv[3]}", d)
        d, m = re.subn(r"path: /health/ready", "path: /health", d)
        assert (n, m) == (1, 1), "chart output changed: adapt this script"
        for needed in ("readOnlyRootFilesystem: true", "mountPath: /keys", "--ssl-certfile"):
            assert needed in d, f"chart output lacks {needed}"
        keep.append(d)
open(sys.argv[2], "w").write("\n---\n".join(keep))
PY
k apply -f "${WORK}/subset.yaml" >/dev/null
k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: { name: pg, labels: { app: pg } }
spec:
  containers:
    - name: postgres
      image: ${PG_IMG}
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
kubectl -n kube-system rollout status deploy/traefik --timeout=300s >/dev/null
k wait --for=condition=Ready pod/pg --timeout=240s >/dev/null
if ! k rollout status deploy/soc-vyrex-api --timeout=180s >/dev/null; then
  echo "API did not become ready:"; k get pods; k logs deploy/soc-vyrex-api --tail=30 || true; exit 1
fi
api_py() { k exec -i deploy/soc-vyrex-api -- python - "$@"; }
sql() { k exec pg -- psql -U soc -d soc_central -Atc "$1"; }

echo "==> request and approve a quarantine through the API (two approvers, each with a second factor)"
cat >"${WORK}/approve.py" <<'PY'
import base64, json, os, ssl, sys, time, urllib.error, urllib.request
import psycopg
from app import mfa
from app.config import settings
from app.routers.auth import _hash
ctx = ssl.create_default_context(cafile="/etc/vyrex/ca/ca.crt")
def call(method, path, body=None, tok=None):
    r = urllib.request.Request("https://localhost:8000" + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + tok} if tok else {})})
    try:
        with urllib.request.urlopen(r, context=ctx, timeout=15) as f: return f.status, json.load(f)
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")
pw = {}
with psycopg.connect(settings.postgres_dsn) as c:
    for u, role in (("ann", "analyst"), ("bo", "approver"), ("cy", "approver")):
        salt, pw[u] = os.urandom(16).hex(), os.urandom(12).hex()
        c.execute("INSERT INTO users (username, password_hash, salt, role, role_granted_at) "
                  "VALUES (%s,%s,%s,%s, now() - interval '2 days')", (u, _hash(pw[u], salt), salt, role))
def login(u, factor):
    body = {"username": u, "password": pw[u]}
    if factor:
        _, e = call("POST", "/auth/mfa/enroll", body)
        s = e["secret"]; raw = base64.b32decode(s + "=" * (-len(s) % 8)); step = mfa.step_at()
        st, _ = call("POST", "/auth/mfa/confirm", {**body, "otp": mfa.hotp(raw, step)})
        assert st == 200, ("confirm", st)
        body["otp"] = mfa.hotp(raw, step + 1)      # a code is accepted once: use the next one
    st, d = call("POST", "/auth/login", body); assert st == 200, ("login", u, st, d)
    return d["token"]
ann, bo, cy = login("ann", False), login("bo", True), login("cy", True)
st, inc = call("POST", "/incidents", {"title": "k3d agent command check", "severity": "high"}, ann); assert st < 300, (st, inc)
st, act = call("POST", f"/incidents/{inc['id']}/actions",
               {"agent_id": sys.argv[1], "action_type": "file_quarantine", "params": {"path": sys.argv[2]}}, ann)
assert st < 300, (st, act)
st1, a1 = call("POST", f"/actions/{act['id']}/approve", {}, bo)
st2, a2 = call("POST", f"/actions/{act['id']}/approve", {}, cy)
print(act["id"], st1, a1.get("status"), st2, a2.get("status"), a2.get("signed"), a2.get("verified_identities"), ann)
PY
# The node itself: k3s publishes Traefik on its port 443 (k3d's load balancer is not mapped here).
LB="$(docker inspect -f "{{(index .NetworkSettings.Networks \"k3d-${CLUSTER}\").IPAddress}}" "k3d-${CLUSTER}-server-0")"
# Enrol first: the API refuses to sign for an agent without a valid credential (FR-RSP-07).
TOKEN="$(k exec deploy/soc-vyrex-api -- python -m app.agent_auth enroll "${AGENT}" 2>/dev/null | grep -o 'vxa_[A-Za-z0-9_-]*' | head -1)"
OTHER="$(k exec deploy/soc-vyrex-api -- python -m app.agent_auth enroll agent-other 2>/dev/null | grep -o 'vxa_[A-Za-z0-9_-]*' | head -1)"
read -r ACTION S1 R1 S2 R2 SIGNED VERIFIED HUMAN < <(api_py "${AGENT}" /srv/dropper.bin <"${WORK}/approve.py" || echo "0 x x x x x x x")

log "# FR-AIR-03: signed command to an enrolled agent through the agents' HTTPS route ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
log "k3s $(kubectl version -o json | python3 -c 'import json,sys;print(json.load(sys.stdin)["serverVersion"]["gitVersion"])'); API: the chart's Deployment, SOC_ENV=$(k get cm soc-vyrex-config -o jsonpath='{.data.SOC_ENV}')"
log ""
check "first approval leaves the action pending" "200 pending_approval" "${S1} ${R1}"
check "second approver completes the quorum; the API signs" "200 approved True True" "${S2} ${R2} ${SIGNED} ${VERIFIED}"

poll() {  # [credential] -> status of the agent poll through the ingress, verified against the site CA
  docker run --rm --network "k3d-${CLUSTER}" --add-host "${HOST}:${LB}" -v "${WORK}/ca.crt:/ca.crt:ro" \
    curlimages/curl:8.11.1 -s -o /dev/null -w '%{http_code}' --max-time 15 --cacert /ca.crt \
    ${1:+-H "Authorization: Bearer $1"} "https://${HOST}/v1/agents/${AGENT}/commands" || true
}
for _ in $(seq 1 20); do [ "$(poll)" = 401 ] && break; sleep 2; done   # Traefik picks the route up
check "no credential: refused" 401 "$(poll)"
check "unknown credential: refused" 401 "$(poll vxa_not-a-real-credential)"
check "an analyst's own session token: refused" 401 "$(poll "${HUMAN}")"
check "another enrolled agent's credential: refused" 403 "$(poll "${OTHER}")"
check "the command is still waiting for its own agent" approved "$(sql "SELECT status FROM response_actions WHERE id=${ACTION}")"

run_agent() {  # container-name CA-path
  docker run -d --name "$1" --network "k3d-${CLUSTER}" --add-host "${HOST}:${LB}" \
    -v "${WORK}/agentbin:/agent:ro" -v "${WORK}/agent.crt:/certs/agent.crt:ro" -v "${WORK}/agent.key:/certs/agent.key:ro" -v "${WORK}/ca.crt:/certs/site-ca.crt:ro" -v "${WORK}/other-ca.crt:/certs/other-ca.crt:ro" \
    -v "${WORK}/command_signing.pub.b64:/certs/command_signing.pub.b64:ro" \
    -e AGENT_ID="${AGENT}" -e AGENT_HOST_ID=lab-host -e AGENT_API_TOKEN="${TOKEN}" \
    -e API_URL="https://${HOST}" -e CA_CERT="$2" -e CLIENT_CERT=/certs/agent.crt -e CLIENT_KEY=/certs/agent.key -e RESPONSE_ENABLED=true -e RESPONSE_POLL_SEC=2 \
    -e ENABLE_NETWORK=false -e ENABLE_OSQUERY=false -e ENABLE_FIM=false \
    -e ENABLE_RUNTIME=false -e ENABLE_PROCMON=false -e ENABLE_DEVICE=false \
    debian:bookworm bash -c 'mkdir -p /quarantine /var/lib/vyrex-agent; echo payload >/srv/dropper.bin; exec /agent' >/dev/null
}
run_agent "${CLUSTER}-noca" /certs/other-ca.crt
sleep 10
check "an agent that trusts another CA never connects: the command is still waiting" approved "$(sql "SELECT status FROM response_actions WHERE id=${ACTION}")"
docker rm -f "${CLUSTER}-noca" >/dev/null

run_agent "${CLUSTER}-agent" /certs/site-ca.crt
for _ in $(seq 1 30); do [ "$(sql "SELECT status FROM response_actions WHERE id=${ACTION}")" = completed ] && break; sleep 2; done
check "the enrolled agent fetched, verified and ran it, and reported" completed \
  "$(sql "SELECT status FROM response_actions WHERE id=${ACTION}")"
check "the file is gone from its place on the endpoint" gone \
  "$(docker exec "${CLUSTER}-agent" sh -c '[ -e /srv/dropper.bin ] && echo there || echo gone')"
check "and is in the quarantine folder" 1 \
  "$(docker exec "${CLUSTER}-agent" sh -c 'grep -rl payload /quarantine | wc -l' | tr -d ' ')"
check "audit trail of the action" "requested,approved,approved,signed,dispatched,completed" \
  "$(sql "SELECT string_agg(event, ',' ORDER BY seq) FROM action_audit WHERE action_id=${ACTION}")"

log ""
log "${PASS} passed, ${FAIL} failed"
if [ "${FAIL}" -gt 0 ]; then docker logs "${CLUSTER}-agent" 2>&1 | tail -15; exit 1; fi
