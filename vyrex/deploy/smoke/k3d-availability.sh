#!/usr/bin/env bash
# NFR-REL-04 (API availability through pod and node loss) + NFR-QUA-07 (multi-node), measured on
# a live 3-node K3s cluster (k3d: 1 server + 2 agents).
#
# The chart's own api Deployment and PodDisruptionBudget are applied: same labels, replica count,
# topologySpreadConstraints, eviction tolerations and PDB. Only the container is adapted so it runs
# without the rest of the stack: the real vyrex-api:latest image over plain HTTP against a
# throwaway Postgres. The readiness probe is /health, because /health/ready also needs OpenSearch
# and NATS, which this drill does not deploy.
#
# The server node is tainted CriticalAddonsOnly, so the api replicas can only land on the two
# agents. Postgres and the probe tolerate the taint and stay on the server, which is never killed.
# A probe pod calls the api Service 5 times a second throughout, and these faults are injected:
#   1. graceful pod delete           (kubectl delete pod)
#   2. node drain                    (kubectl drain: honours the PDB)
#   3. rolling restart               (every replica replaced; preStop drain delay)
#   4. hard node loss                (docker stop of the agent container: no warning, no drain)
# The result is every failed request and how long each disruption lasted.
#
# Requires: docker, k3d, kubectl, helm, python3. Local images: vyrex-api:latest, postgres:16,
# curlimages/curl:8.11.1.
set -euo pipefail

CLUSTER="${CLUSTER:-soc-ha}"
NS=vyrex
CHART="deploy/helm/vyrex"
OUT="${1:-}"
API_IMG=vyrex-api:latest
PG_IMG=postgres:16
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
mark() { echo "$(date +%s) $1" >>"${WORK}/marks"; echo "    [$(date +%H:%M:%S)] $1"; }
api_nodes() { kubectl -n "${NS}" get pod -l app.kubernetes.io/component=api \
  --field-selector=status.phase=Running -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort; }
wait_api() { kubectl -n "${NS}" rollout status deploy/soc-vyrex-api --timeout=300s >/dev/null; }

echo "==> k3d cluster ${CLUSTER}: 1 server (tainted CriticalAddonsOnly) + 2 agents"
k3d cluster create "${CLUSTER}" --agents 2 --wait --timeout 300s \
  --k3s-arg "--disable=traefik@server:0" \
  --k3s-arg "--node-taint=CriticalAddonsOnly=true:NoExecute@server:0" >/dev/null
# One import per image: a multi-arch index (Docker Desktop's containerd store) fails the whole
# batch. The api image is local-only, so its import must succeed; the others may be pulled.
k3d image import -c "${CLUSTER}" "${API_IMG}" >/dev/null
for img in "${PG_IMG}" "${CURL}"; do
  k3d image import -c "${CLUSTER}" "${img}" >/dev/null 2>&1 || echo "    (${img}: import failed; nodes will pull it)"
done
kubectl create namespace "${NS}" >/dev/null
SERVER="k3d-${CLUSTER}-server-0"

echo "==> the chart's api Deployment + PodDisruptionBudget, container adapted to run standalone"
helm template soc "${CHART}" -n "${NS}" >"${WORK}/rendered.yaml"
python3 - "${WORK}/rendered.yaml" "${WORK}/api.yaml" "${API_IMG}" <<'EOF'
import sys, re
docs = re.split(r"^---\s*$", open(sys.argv[1]).read(), flags=re.M)
dep = next(d for d in docs if re.search(r"^kind: Deployment\s*$", d, re.M)
           and re.search(r"^  name: soc-vyrex-api\s*$", d, re.M))
pdb = next(d for d in docs if re.search(r"^kind: PodDisruptionBudget\s*$", d, re.M)
           and re.search(r"^  name: soc-vyrex-api\s*$", d, re.M))
head, rest = dep.split("      containers:\n", 1)
# The chart's preStop drain delay is kept too (it is what the rollout phase measures).
m = re.search(r"^          lifecycle:\n(?:^            .*\n)+", rest, re.M)
assert m, "chart output lacks the preStop lifecycle block"
lifecycle = m.group(0)
# The chart's pod-level spec (labels, replicas, securityContext, topologySpreadConstraints,
# tolerations) is kept verbatim; the service account is not deployed here.
head = head.replace("      serviceAccountName: soc-vyrex\n", "")
for needed in ("topologySpreadConstraints:", "tolerationSeconds:", "replicas: 2"):
    assert needed in head, f"chart output lacks {needed}"
container = f"""      enableServiceLinks: false
      containers:
        - name: api
          image: {sys.argv[3]}
          imagePullPolicy: IfNotPresent
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          command: ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
{lifecycle.rstrip()}
          ports: [{{ containerPort: 8000 }}]
          env:
            - {{ name: POSTGRES_HOST, value: postgres }}
            - {{ name: POSTGRES_PASSWORD, value: soc }}
          livenessProbe:
            httpGet: {{ path: /health, port: 8000 }}
            initialDelaySeconds: 10
          readinessProbe:
            httpGet: {{ path: /health, port: 8000 }}
            initialDelaySeconds: 5
            periodSeconds: 5
"""
svc = """apiVersion: v1
kind: Service
metadata: { name: api }
spec:
  selector: { app.kubernetes.io/name: vyrex, app.kubernetes.io/instance: soc, app.kubernetes.io/component: api }
  ports: [{ port: 8000, targetPort: 8000 }]
"""
open(sys.argv[2], "w").write(head + container + "\n---\n" + pdb + "\n---\n" + svc)
print("    chart Deployment (replicas 2, spread, tolerations, preStop) + PDB selected")
EOF

kubectl -n "${NS}" apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: postgres }
spec:
  replicas: 1
  selector: { matchLabels: { app: postgres } }
  template:
    metadata: { labels: { app: postgres } }
    spec:
      nodeName: ${SERVER}
      tolerations: [{ key: CriticalAddonsOnly, operator: Exists }]
      containers:
        - name: postgres
          image: ${PG_IMG}
          imagePullPolicy: IfNotPresent
          env:
            - { name: POSTGRES_USER, value: soc }
            - { name: POSTGRES_PASSWORD, value: soc }
            - { name: POSTGRES_DB, value: soc_central }
            - { name: PGDATA, value: /var/lib/postgresql/data/pgdata }
          readinessProbe:
            exec: { command: ["pg_isready", "-U", "soc", "-d", "soc_central"] }
            periodSeconds: 3
---
apiVersion: v1
kind: Service
metadata: { name: postgres }
spec: { selector: { app: postgres }, ports: [{ port: 5432 }] }
EOF
kubectl -n "${NS}" rollout status deploy/postgres --timeout=300s >/dev/null
kubectl -n "${NS}" apply -f "${WORK}/api.yaml" >/dev/null
wait_api

log "# k3d availability drill ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
log "k3s $(kubectl version -o json | python3 -c 'import json,sys;print(json.load(sys.stdin)["serverVersion"]["gitVersion"])'), nodes: $(kubectl get nodes --no-headers | wc -l | tr -d ' ')"
log ""
check "three nodes Ready (NFR-QUA-07)" 3 "$(kubectl get nodes --no-headers | awk '$2=="Ready"' | wc -l | tr -d ' ')"
check "api replicas on two different nodes (topologySpreadConstraints)" 2 "$(api_nodes | uniq | wc -l | tr -d ' ')"

echo "==> probe: 5 requests/s to the api Service for the whole drill"
kubectl -n "${NS}" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: { name: probe }
spec:
  nodeName: ${SERVER}
  tolerations: [{ key: CriticalAddonsOnly, operator: Exists }]
  restartPolicy: Never
  containers:
    - name: probe
      image: ${CURL}
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c"]
      args:
        - |
          while [ ! -f /tmp/stop ]; do
            c=\$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 http://api.${NS}.svc:8000/health)
            echo "\$(date +%s) \$c"
            sleep 0.2
          done
EOF
kubectl -n "${NS}" wait --for=condition=Ready pod/probe --timeout=120s >/dev/null
sleep 20; mark baseline-end

echo "==> fault 1: graceful delete of one api pod"
victim="$(kubectl -n "${NS}" get pod -l app.kubernetes.io/component=api -o jsonpath='{.items[0].metadata.name}')"
mark pod-delete
kubectl -n "${NS}" delete pod "${victim}" --wait=false >/dev/null
sleep 3; wait_api; mark pod-recovered
sleep 15

echo "==> fault 2: drain an agent (PDB minAvailable 1 must hold)"
node="$(api_nodes | head -1)"
mark drain
kubectl drain "${node}" --ignore-daemonsets --delete-emptydir-data --timeout=240s >/dev/null 2>&1
wait_api; mark drain-done
check "drain completed with both replicas Running on the remaining agent" 2 \
  "$(api_nodes | grep -cv "^${node}$" || true)"
kubectl uncordon "${node}" >/dev/null
sleep 15

echo "==> fault 3: rolling restart (both replicas replaced, preStop drain delay)"
mark rollout
kubectl -n "${NS}" rollout restart deploy/soc-vyrex-api >/dev/null; wait_api
sleep 15

echo "==> re-spread: delete one replica from the doubled node; the spread constraint places it"
# ScheduleAnyway is a preference: during the rollout's surge the old pod still counted, so
# both new replicas may share a node. A single replacement is placed on the empty agent.
mark respread
for _ in 1 2 3; do
  [ "$(api_nodes | uniq | wc -l | tr -d ' ')" = 2 ] && break
  dup="$(api_nodes | uniq -d | head -1)"
  pod="$(kubectl -n "${NS}" get pod -l app.kubernetes.io/component=api --field-selector "spec.nodeName=${dup}" -o jsonpath='{.items[0].metadata.name}')"
  kubectl -n "${NS}" delete pod "${pod}" >/dev/null; sleep 3; wait_api
done
check "replicas spread over both agents again before the node kill" 2 "$(api_nodes | uniq | wc -l | tr -d ' ')"
sleep 15

echo "==> fault 4: hard loss of an agent node (docker stop, no drain)"
dead="$(api_nodes | head -1)"
mark node-kill
docker stop -t 0 "${dead}" >/dev/null
# Wait until a replacement replica is Running and Ready on the surviving agent.
t0=$(date +%s); replaced=""
while [ $(( $(date +%s) - t0 )) -lt 300 ]; do
  ready="$(kubectl -n "${NS}" get pod -l app.kubernetes.io/component=api -o json | python3 -c "
import json,sys
n=0
for p in json.load(sys.stdin)['items']:
    if p['spec'].get('nodeName')=='${dead}' or p['metadata'].get('deletionTimestamp'): continue
    if any(c['type']=='Ready' and c['status']=='True' for c in p['status'].get('conditions',[])): n+=1
print(n)")"
  [ "${ready}" -ge 2 ] && { replaced=1; break; }
  sleep 2
done
mark node-recovered
sleep 15
kubectl -n "${NS}" exec probe -- touch /tmp/stop
sleep 2
kubectl -n "${NS}" logs probe >"${WORK}/probe.log"
NODE_NR="$(kubectl get node "${dead}" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')"
check "killed node reported NotReady/Unknown" yes "$([ "${NODE_NR}" != True ] && echo yes || echo no)"
check "replacement replica Ready on the surviving agent" 1 "${replaced:-0}"

python3 - "${WORK}/probe.log" "${WORK}/marks" "${WORK}/summary" <<'EOF' | tee -a "${OUT:-/dev/null}"
import sys
probe = [(int(t), c) for t, c in (l.split() for l in open(sys.argv[1]) if l.strip())]
marks = [(int(t), n) for t, n in (l.split() for l in open(sys.argv[2]))]
m = dict((n, t) for t, n in marks)
phases = [("baseline", probe[0][0], m["pod-delete"]),
          ("1 graceful pod delete", m["pod-delete"], m["drain"]),
          ("2 node drain (PDB)", m["drain"], m["rollout"]),
          ("3 rolling restart", m["rollout"], m["respread"]),
          ("re-spread (one pod delete)", m["respread"], m["node-kill"]),
          ("4 hard node loss", m["node-kill"], probe[-1][0] + 1)]
print("")
print("| phase | requests | failed | failure rate | failed window (s) |")
print("|---|---:|---:|---:|---:|")
out = {}
for name, a, b in phases:
    rs = [(t, c) for t, c in probe if a <= t < b]
    bad = [t for t, c in rs if c != "200"]
    win = (max(bad) - min(bad) + 1) if bad else 0
    out[name] = (len(rs), len(bad), win)
    print(f"| {name} | {len(rs)} | {len(bad)} | {100*len(bad)/max(len(rs),1):.1f}% | {win} |")
rec = m["node-recovered"] - m["node-kill"]
print("")
print(f"hard node loss: replacement replica Ready {rec} s after the kill")
open(sys.argv[3], "w").write(" ".join(str(out[p[0]][1]) for p in phases) + f" {rec}\n")
EOF
read -r F0 F1 F2 F3 F4 F5 REC <"${WORK}/summary"
log ""
check "no failed requests at baseline" 0 "${F0}"
check "no failed requests through a graceful pod delete" 0 "${F1}"
check "no failed requests through the node drain (PDB)" 0 "${F2}"
check "no failed requests through a rolling restart" 0 "${F3}"
log ""
log "hard node loss: ${F5} failed requests, replacement Ready after ${REC} s (re-spread step: ${F4} failed)"
[ -n "${OUT}" ] && cp "${WORK}/probe.log" "$(dirname "${OUT}")/probe.log"

log ""
log "${PASS} passed, ${FAIL} failed"
[ "${FAIL}" -eq 0 ]
