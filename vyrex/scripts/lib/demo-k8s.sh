# `DEMO_TARGET=k8s make demo`: how scripts/demo.sh reaches a platform installed from the chart.
# The steps and assertions are the same; only the way to run a job or a query changes.
#
#   KUBE_CONTEXT         kubectl context                          (default: the current one)
#   KUBE_NS, RELEASE     namespace and Helm release               (vyrex, soc)
#   DEMO_URL             the console through the ingress          (https://soc.internal)
#   DEMO_CURL_OPTS       e.g. --cacert, --resolve, a session cookie for the SSO proxy
#   DEMO_PRODUCER_IMAGE  the fake-producer image, which the chart does not ship
#   DEMO_PG_POD          the Postgres primary                     (default: CloudNativePG's label)
# Needs secret `demo-agent` (ca.crt, agent-001.crt, agent-001.key): a client certificate from the
# agent CA, because the demo events go through the real mTLS edge. Delete it after the demo.
NS="${KUBE_NS:-vyrex}"; REL="${RELEASE:-soc}-vyrex"
CONSOLE="${DEMO_URL:-https://soc.internal}"; API="$CONSOLE/api"
k()   { kubectl ${KUBE_CONTEXT:+--context "$KUBE_CONTEXT"} -n "$NS" "$@"; }
PG_POD="${DEMO_PG_POD:-$(k get pod -l cnpg.io/instanceRole=primary -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)}"
[ -n "$PG_POD" ] || fail "no Postgres primary found: set DEMO_PG_POD"
# shellcheck disable=SC2086  # DEMO_CURL_OPTS is a list of options
api()     { curl -fsS -m 30 ${DEMO_CURL_OPTS:-} "$API$1"; }
# shellcheck disable=SC2086
console() { curl -s -o /dev/null -w '%{http_code}' -m 30 ${DEMO_CURL_OPTS:-} "$CONSOLE$1"; }
psql_c()  { k exec "$PG_POD" -- psql -U "${POSTGRES_USER:-soc}" -d "${POSTGRES_DB:-soc_central}" -Atc "$1"; }

finish() {  # job-name: wait, print its log, return its result, remove it
  local s="" n="$1"
  for _ in $(seq 1 300); do
    s="$(k get job "$n" -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type}{" "}{end}')"
    case "$s" in *Complete*|*Failed*) break ;; esac
    sleep 1
  done
  k logs "job/$n" --tail=-1 || true
  k delete job "$n" --wait=false >/dev/null 2>&1 || true
  case "$s" in *Complete*) return 0 ;; *) return 1 ;; esac
}
job() {  # feed-sync|enrichment|risk-engine args...: the chart's CronJob, run once with these args
  local cron="$1" n; shift
  [ "$cron" = risk-engine ] && { [ "$1" = train ] && cron=risk-train || cron=risk-score; }
  n="demo-$cron-$(date +%s)"
  k create job "$n" --from="cronjob/$REL-$cron" --dry-run=client -o json \
    | python3 -c 'import json,sys
d = json.load(sys.stdin); d["spec"]["backoffLimit"] = 0
d["spec"]["template"]["spec"]["containers"][0]["args"] = sys.argv[1:]; json.dump(d, sys.stdout)' "$@" \
    | k apply -f - >/dev/null || return 1
  finish "$n"
}
producer() {  # script args...: the fake producer as a pod inside the cluster
  local n="demo-producer-$(date +%s)"
  python3 - "$n" "${DEMO_PRODUCER_IMAGE:?the fake-producer image}" "$REL" "$@" <<'PY' | k apply -f - >/dev/null || return 1
import json, sys
name, image, rel, *cmd = sys.argv[1:]
def secret(var, s, key): return {"name": var, "valueFrom": {"secretKeyRef": {"name": s, "key": key}}}
env = [{"name": k, "value": v} for k, v in {
    "INGEST_URL": f"https://{rel}-ingest-edge:8443/v1/telemetry", "AGENT_ID": "agent-001",
    "CA_CERT": "/certs/ca.crt", "CLIENT_CERT": "/certs/agent-001.crt", "CLIENT_KEY": "/certs/agent-001.key",
    "TIMESCALE_DSN": "host=timescaledb dbname=soc_telemetry user=soc",
    "OPENSEARCH_URL": "https://soc-opensearch:9200"}.items()]
env += [secret("INGEST_AGENT_TOKEN", "soc-ingest", "INGEST_AGENT_TOKEN"), secret("PGPASSWORD", "soc-db", "password")]
json.dump({"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": name}, "spec": {"backoffLimit": 0, "template": {
    "spec": {"restartPolicy": "Never", "automountServiceAccountToken": False,
             "containers": [{"name": "producer", "image": image, "imagePullPolicy": "IfNotPresent",
                             "command": ["python", *cmd], "env": env,
                             "envFrom": [{"configMapRef": {"name": f"{rel}-config"}}, {"secretRef": {"name": "soc-opensearch"}}],
                             "volumeMounts": [{"name": "agent", "mountPath": "/certs", "readOnly": True},
                                              {"name": "ca", "mountPath": "/etc/vyrex/ca", "readOnly": True}]}],
             "volumes": [{"name": "agent", "secret": {"secretName": "demo-agent"}},
                         {"name": "ca", "secret": {"secretName": "soc-internal-ca"}}]}}}}, sys.stdout)
PY
  finish "$n"
}
enrichment_pause()  { k patch cronjob "$REL-enrichment" -p '{"spec":{"suspend":true}}'; }
enrichment_resume() { k patch cronjob "$REL-enrichment" -p '{"spec":{"suspend":false}}'; }
start_stack() {
  step "1. every workload of the release is rolled out (nothing is installed or restarted)"
  local d
  for d in $(k get deploy -l "app.kubernetes.io/part-of=vyrex" -o name); do
    k rollout status "$d" --timeout=300s >/dev/null || fail "$d is not ready"
  done
  ok "$(k get deploy -l app.kubernetes.io/part-of=vyrex --no-headers | wc -l | tr -d ' ') deployments ready on $(k get nodes --no-headers | wc -l | tr -d ' ') nodes"
}
sealed() {
  local out
  out="$(k exec "deploy/$REL-workers" -- python -c '
import socket
try: socket.create_connection(("1.1.1.1", 443), 4); print("open")
except OSError: print("sealed")' 2>/dev/null)"
  [ "$out" = sealed ] || fail "a worker pod can open a connection to the internet (default-deny egress not enforced)"
  ok "a worker pod cannot reach the internet (default-deny egress enforced)"
}
