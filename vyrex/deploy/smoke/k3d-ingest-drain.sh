#!/usr/bin/env bash
# NFR-REL-04 fit criterion, measured: "a node drained on the lab cluster loses 0 accepted
# events". Also a rolling restart and a hard node loss, on the same steady load.
#
# 3-node K3s (k3d: 1 tainted server + 2 agents). NATS JetStream and the sender run on the
# server, which is never disturbed. The chart's own ingest-edge Deployment, Service and
# PodDisruptionBudget are applied: 2 replicas, spread across the agents, PDB, preStop drain
# delay, readiness on /ready (503 until the broker connection is up).
#
# The container is adapted to lab mode, as the NFR-PERF-08 load test runs it: the real
# vyrex-ingest-edge image, plain HTTP, no agent token. Broker auth/TLS and agent mTLS are
# covered by their own checks, and are not what this drill is about.
#
# deploy/smoke/ingest-sender.py posts 200 events/s, as 10 agents in batches of 20, for the
# whole run. The edge acknowledges an event only after JetStream has stored it. So:
#   lost   = events the edge acknowledged that are missing from the stream. Must be 0.
#   failed = events in requests that failed. A real agent keeps them in its spool and
#            re-sends them, so they are delayed, not lost; they are reported per phase.
#
# Requires: docker, k3d, kubectl, helm, python3. Local images: vyrex-ingest-edge, nats:2.10,
# python:3.12-slim.
set -euo pipefail

CLUSTER="${CLUSTER:-soc-ingest}"
NS=vyrex
CHART="deploy/helm/vyrex"
OUT="${1:-}"
EDGE_IMG=vyrex-ingest-edge:latest
NATS_IMG=nats:2.10
PY_IMG=python:3.12-slim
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
SEL=app.kubernetes.io/component=ingest-edge
edge_nodes() { kubectl -n "${NS}" get pod -l "${SEL}" --field-selector=status.phase=Running \
  -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort; }
wait_edge() { kubectl -n "${NS}" rollout status deploy/soc-vyrex-ingest-edge --timeout=300s >/dev/null; }

echo "==> k3d cluster ${CLUSTER}: 1 server (tainted CriticalAddonsOnly) + 2 agents"
k3d cluster create "${CLUSTER}" --agents 2 --wait --timeout 300s \
  --k3s-arg "--disable=traefik@server:0" \
  --k3s-arg "--node-taint=CriticalAddonsOnly=true:NoExecute@server:0" >/dev/null
k3d image import -c "${CLUSTER}" "${EDGE_IMG}" >/dev/null
for img in "${NATS_IMG}" "${PY_IMG}"; do
  k3d image import -c "${CLUSTER}" "${img}" >/dev/null 2>&1 || echo "    (${img}: import failed; nodes will pull it)"
done
kubectl create namespace "${NS}" >/dev/null
SERVER="k3d-${CLUSTER}-server-0"

echo "==> NATS JetStream on the server node"
kubectl -n "${NS}" apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: nats }
spec:
  replicas: 1
  selector: { matchLabels: { app: nats } }
  template:
    metadata: { labels: { app: nats } }
    spec:
      nodeName: ${SERVER}
      tolerations: [{ key: CriticalAddonsOnly, operator: Exists }]
      containers:
        - name: nats
          image: ${NATS_IMG}
          imagePullPolicy: IfNotPresent
          args: ["-js", "-sd", "/data", "-m", "8222"]
          readinessProbe: { httpGet: { path: /healthz, port: 8222 }, periodSeconds: 3 }
---
apiVersion: v1
kind: Service
metadata: { name: nats }
spec:
  selector: { app: nats }
  ports: [{ name: client, port: 4222 }, { name: monitor, port: 8222 }]
EOF
kubectl -n "${NS}" rollout status deploy/nats --timeout=300s >/dev/null

echo "==> the chart's ingest-edge Deployment + Service + PDB, container in lab mode"
helm template soc "${CHART}" -n "${NS}" >"${WORK}/rendered.yaml"
python3 - "${WORK}/rendered.yaml" "${WORK}/edge.yaml" "${EDGE_IMG}" <<'EOF'
import sys, re
docs = re.split(r"^---\s*$", open(sys.argv[1]).read(), flags=re.M)
def one(kind):
    return next(d for d in docs if re.search(rf"^kind: {kind}\s*$", d, re.M)
                and re.search(r"^  name: soc-vyrex-ingest-edge\s*$", d, re.M))
dep, svc, pdb = one("Deployment"), one("Service"), one("PodDisruptionBudget")
head, rest = dep.split("      containers:\n", 1)
head = head.replace("      serviceAccountName: soc-vyrex\n", "")
for needed in ("topologySpreadConstraints:", "tolerationSeconds:", "replicas: 2"):
    assert needed in head, f"chart output lacks {needed}"
def block(key):   # a 10-space-indented key and its deeper-indented lines, verbatim
    m = re.search(rf"^          {key}:.*\n(?:^           .*\n)*", rest, re.M)
    assert m, f"chart container lacks {key}"
    return m.group(0)
kept = "".join(block(k) for k in ("lifecycle", "ports", "readinessProbe", "livenessProbe"))
container = f"""      enableServiceLinks: false
      containers:
        - name: ingest-edge
          image: {sys.argv[3]}
          imagePullPolicy: IfNotPresent
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          env:
            - {{ name: NATS_URL, value: "nats://nats:4222" }}
            - {{ name: INGEST_ADDR, value: ":8443" }}
            - {{ name: INGEST_HEALTH_ADDR, value: ":8081" }}
            - {{ name: INGEST_TLS_ENABLED, value: "false" }}
            - {{ name: INGEST_AGENT_TOKEN, value: "" }}
            - {{ name: SOC_ENV, value: development }}
{kept}"""
open(sys.argv[2], "w").write(head + container + "\n---\n" + svc + "\n---\n" + pdb)
print("    chart Deployment (replicas 2, spread, tolerations, preStop, probes) + Service + PDB")
EOF
kubectl -n "${NS}" apply -f "${WORK}/edge.yaml" >/dev/null
wait_edge

log "# k3d ingest drain drill ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
log "k3s $(kubectl version -o json | python3 -c 'import json,sys;print(json.load(sys.stdin)["serverVersion"]["gitVersion"])'), nodes: $(kubectl get nodes --no-headers | wc -l | tr -d ' ')"
log ""
check "ingest-edge replicas on two different agents" 2 "$(edge_nodes | uniq | wc -l | tr -d ' ')"

echo "==> sender: 200 events/s for the whole drill"
kubectl -n "${NS}" create configmap sender --from-file=sender.py=deploy/smoke/ingest-sender.py >/dev/null
kubectl -n "${NS}" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: { name: sender }
spec:
  nodeName: ${SERVER}
  tolerations: [{ key: CriticalAddonsOnly, operator: Exists }]
  restartPolicy: Never
  containers:
    - name: sender
      image: ${PY_IMG}
      imagePullPolicy: IfNotPresent
      command: ["python", "-u", "/s/sender.py"]
      env:
        - { name: EDGE, value: "http://soc-vyrex-ingest-edge.${NS}.svc:8443/v1/telemetry" }
        - { name: NATS_MONITOR, value: "http://nats.${NS}.svc:8222/jsz?streams=true" }
      volumeMounts: [{ name: s, mountPath: /s }]
  volumes: [{ name: s, configMap: { name: sender } }]
EOF
kubectl -n "${NS}" wait --for=condition=Ready pod/sender --timeout=180s >/dev/null
sleep 20; mark baseline-end

echo "==> fault 1: drain an agent hosting an ingest-edge replica (PDB minAvailable 1)"
node="$(edge_nodes | head -1)"
mark drain
kubectl drain "${node}" --ignore-daemonsets --delete-emptydir-data --timeout=240s >/dev/null 2>&1
wait_edge; mark drain-done
check "drain completed, both replicas Running on the other agent" 2 "$(edge_nodes | grep -cv "^${node}$" || true)"
kubectl uncordon "${node}" >/dev/null
sleep 15

echo "==> fault 2: rolling restart of ingest-edge"
mark rollout
kubectl -n "${NS}" rollout restart deploy/soc-vyrex-ingest-edge >/dev/null; wait_edge
sleep 15

echo "==> re-spread: one replica per agent before the node kill"
mark respread
for _ in 1 2 3; do
  [ "$(edge_nodes | uniq | wc -l | tr -d ' ')" = 2 ] && break
  dup="$(edge_nodes | uniq -d | head -1)"
  pod="$(kubectl -n "${NS}" get pod -l "${SEL}" --field-selector "spec.nodeName=${dup}" -o jsonpath='{.items[0].metadata.name}')"
  kubectl -n "${NS}" delete pod "${pod}" >/dev/null; sleep 3; wait_edge
done
check "replicas spread over both agents before the node kill" 2 "$(edge_nodes | uniq | wc -l | tr -d ' ')"
sleep 15

echo "==> fault 3: hard loss of an agent node (docker stop, no drain)"
dead="$(edge_nodes | head -1)"
mark node-kill
docker stop -t 0 "${dead}" >/dev/null
t0=$(date +%s); replaced=""
while [ $(( $(date +%s) - t0 )) -lt 300 ]; do
  ready="$(kubectl -n "${NS}" get pod -l "${SEL}" -o json | python3 -c "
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
check "replacement replica Ready on the surviving agent" 1 "${replaced:-0}"
sleep 15
mark end

kubectl -n "${NS}" exec sender -- touch /tmp/stop
for _ in $(seq 1 60); do kubectl -n "${NS}" logs sender 2>/dev/null | grep -q '^SUMMARY ' && break; sleep 2; done
kubectl -n "${NS}" logs sender >"${WORK}/sender.log"

python3 - "${WORK}/sender.log" "${WORK}/marks" "${WORK}/summary" <<'EOF' | tee -a "${OUT:-/dev/null}"
import json, sys
reqs, summary = [], None
for line in open(sys.argv[1]):
    if line.startswith("T "):
        _, t, n, acc, ok = line.split()
        reqs.append((float(t), int(n), int(acc), ok == "1"))
    elif line.startswith("SUMMARY "):
        summary = json.loads(line[8:])
m = dict((n, int(t)) for t, n in (l.split() for l in open(sys.argv[2])))
phases = [("baseline", 0, m["drain"]), ("1 node drain (PDB)", m["drain"], m["rollout"]),
          ("2 rolling restart", m["rollout"], m["respread"]),
          ("re-spread (one pod delete)", m["respread"], m["node-kill"]),
          ("3 hard node loss", m["node-kill"], 10**12)]
print("")
print("| phase | events sent | accepted | failed (re-sent by a real agent) | failed window (s) |")
print("|---|---:|---:|---:|---:|")
fails = []
for name, a, b in phases:
    rs = [r for r in reqs if a <= r[0] < b]
    bad = [r for r in rs if not r[3]]
    win = round(max(r[0] for r in bad) - min(r[0] for r in bad) + 1) if bad else 0
    failed = sum(r[1] - r[2] for r in bad)
    fails.append(failed)
    print(f"| {name} | {sum(r[1] for r in rs)} | {sum(r[2] for r in rs)} | {failed} | {win} |")
print("")
print(f"totals: sent {summary['sent']}, accepted {summary['accepted']}, stored in JetStream "
      f"{summary['stored']}, LOST {summary['lost']}, failed {summary['failed']}")
open(sys.argv[3], "w").write(" ".join(map(str, fails)) +
    f" {summary['accepted']} {summary['stored']} {summary['lost']}\n")
EOF
read -r F0 F1 F2 F3 F4 ACC STORED LOST <"${WORK}/summary"
log ""
check "accepted events lost across all faults (NFR-REL-04)" 0 "${LOST}"
check "every accepted event is in the stream (stored >= accepted)" yes "$([ "${STORED}" -ge "${ACC}" ] && echo yes || echo no)"
check "no failed requests at baseline" 0 "${F0}"
check "no failed requests through the node drain" 0 "${F1}"
check "no failed requests through the rolling restart" 0 "${F2}"
log ""
log "hard node loss: ${F4} events failed (delayed: an agent re-sends them), 0 accepted events may be lost"
[ -n "${OUT}" ] && gzip -c "${WORK}/sender.log" >"$(dirname "${OUT}")/sender.log.gz"

log ""
log "${PASS} passed, ${FAIL} failed"
[ "${FAIL}" -eq 0 ]
