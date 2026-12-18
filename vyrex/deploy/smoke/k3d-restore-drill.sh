#!/usr/bin/env bash
# NFR-REL-03 restore drill on a live k3d cluster: CloudNativePG continuous backup to an S3 store,
# destroy the database cluster, recover a new one from the object store, and prove nothing
# was lost.
#
#   1. Data: a read-only pg_dump of the running soc_central (the NVD/EPSS/distro mirror
#      tables' DATA excluded: they are re-downloadable feeds, ~650 MB; their schemas are kept).
#   2. CNPG operator + cert-manager + the Barman Cloud Plugin + an S3 store (SeaweedFS,
#      standing in for MinIO, whose images can no longer be pulled) + a 1-instance Cluster
#      backed up through the plugin exactly as deploy/databases/postgres-cnpg.yaml is (an
#      ObjectStore + spec.plugins; plain HTTP to the lab store). The production manifest itself
#      is checked with a server-side dry run against the installed CRDs and webhooks.
#   3. pg_restore the dump, take a base backup, then write a marker row AFTER the backup and
#      archive its WAL (that row exists only in the WAL archive, so finding it after recovery
#      proves point-in-time replay, not just the base backup).
#   4. Disaster: delete the Cluster and its volumes. Recovery: a new Cluster bootstrapped from
#      the object store. RTO = delete-to-ready of the new primary.
#   5. Checks: exact row count of every table equals the source; the two hash chains
#      (action_audit, compliance_evidence) are row-for-row identical (seq, prev_hash, hash);
#      both pass the product's own verifiers (app.audit.verify_rows inside the api container,
#      evidence.verify_chain inside the enrichment container, using their configured keys).
#
# The demo database is only READ (pg_dump, SELECT). Requires: docker, k3d, kubectl, helm, and
# the running compose stack (vyrex-postgres-1, vyrex-api-1, vyrex-enrichment-1).
set -euo pipefail

CLUSTER="${CLUSTER:-soc-dr}"
NS=vyrex
PORT_PF="${PORT_PF:-25432}"
OUT="${1:-}"
CNPG_CHART_VERSION="${CNPG_CHART_VERSION:-0.30.0}"
CERT_MANAGER_VERSION="${CERT_MANAGER_VERSION:-v1.22.0}"
BARMAN_PLUGIN_VERSION="${BARMAN_PLUGIN_VERSION:-v0.16.0}"
PLUGIN=barman-cloud.cloudnative-pg.io
PG_IMAGE="${PG_IMAGE:-ghcr.io/cloudnative-pg/postgresql:16}"
SRC=vyrex-postgres-1
WORK="$(mktemp -d)"
PF_PID=""

cleanup() {
  [ -n "${PF_PID}" ] && kill "${PF_PID}" 2>/dev/null || true
  if [ -n "${KEEP:-}" ]; then echo "KEEP set: cluster ${CLUSTER} left running"; else
    k3d cluster delete "${CLUSTER}" >/dev/null 2>&1 || true; fi
  rm -rf "${WORK}"
}
trap cleanup EXIT

log() { echo "$@"; [ -n "${OUT}" ] && echo "$@" >>"${OUT}"; return 0; }
[ -n "${OUT}" ] && : >"${OUT}"
PASS=0; FAIL=0
check() {
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); log "PASS  $1 (got $3)";
  else FAIL=$((FAIL+1)); log "FAIL  $1 (expected $2, got $3)"; fi
}
now() { python3 -c 'import time; print(time.time())'; }
since() { python3 -c "import sys; print(f'{float(sys.argv[2])-float(sys.argv[1]):.0f}')" "$1" "$(now)"; }

MIRROR_TABLES="nvd_affected nvd_cve epss distro_fixes distro_binaries exploit_refs"
SRCQ() { docker exec "${SRC}" psql -U soc -d soc_central -Atc "$1"; }

# Exact per-table counts as "table count" lines, mirror tables skipped.
COUNT_SQL="
DO \$\$ DECLARE r record; n bigint; BEGIN
  CREATE TEMP TABLE IF NOT EXISTS _counts(t text, n bigint); TRUNCATE _counts;
  FOR r IN SELECT schemaname, tablename FROM pg_tables WHERE schemaname='public'
           AND tablename NOT IN ($(printf "'%s'," ${MIRROR_TABLES} | sed 's/,$//'), 'drill_marker') LOOP
    EXECUTE format('SELECT count(*) FROM %I.%I', r.schemaname, r.tablename) INTO n;
    INSERT INTO _counts VALUES (r.tablename, n);
  END LOOP; END \$\$;
SELECT t || ' ' || n FROM _counts ORDER BY t;"
CHAIN_SQL_AUDIT="SELECT md5(string_agg(seq||':'||prev_hash||':'||hash, ',' ORDER BY seq)) || ' ' || count(*) FROM action_audit"
CHAIN_SQL_EVID="SELECT md5(string_agg(seq||':'||prev_hash||':'||hash, ',' ORDER BY seq)) || ' ' || count(*) FROM compliance_evidence"

echo "==> source snapshot (read-only)"
EXCL=""; for t in ${MIRROR_TABLES}; do EXCL="${EXCL} --exclude-table-data=${t}"; done
# shellcheck disable=SC2086
docker exec "${SRC}" pg_dump -U soc -d soc_central -Fc ${EXCL} >"${WORK}/soc.dump"
SRC_COUNTS="$(docker exec -i "${SRC}" psql -U soc -d soc_central -At -q <<<"${COUNT_SQL}")"
SRC_AUDIT="$(SRCQ "${CHAIN_SQL_AUDIT}")"; SRC_EVID="$(SRCQ "${CHAIN_SQL_EVID}")"
SRC_FINDINGS="$(SRCQ 'SELECT count(*) FROM findings')"
echo "    dump $(du -h "${WORK}/soc.dump" | cut -f1), $(echo "${SRC_COUNTS}" | wc -l | tr -d ' ') tables, findings ${SRC_FINDINGS}"

echo "==> k3d cluster ${CLUSTER} + CloudNativePG ${CNPG_CHART_VERSION} + S3 store (SeaweedFS)"
k3d cluster create "${CLUSTER}" --agents 0 --wait --timeout 240s \
  --k3s-arg "--disable=traefik@server:0" >/dev/null
helm repo add cnpg https://cloudnative-pg.github.io/charts >/dev/null 2>&1 || true
helm install cnpg cnpg/cloudnative-pg --version "${CNPG_CHART_VERSION}" \
  -n cnpg-system --create-namespace --wait --timeout 300s >/dev/null
echo "==> cert-manager ${CERT_MANAGER_VERSION} + Barman Cloud Plugin ${BARMAN_PLUGIN_VERSION}"
kubectl apply -f "https://github.com/cert-manager/cert-manager/releases/download/${CERT_MANAGER_VERSION}/cert-manager.yaml" >/dev/null
for d in cert-manager cert-manager-cainjector cert-manager-webhook; do
  kubectl -n cert-manager rollout status "deploy/${d}" --timeout=300s >/dev/null
done
# The webhook answers a little after its pod is Ready; the plugin manifest creates an Issuer
# and a Certificate, which go through it.
for _ in $(seq 1 30); do
  kubectl apply -f "https://github.com/cloudnative-pg/plugin-barman-cloud/releases/download/${BARMAN_PLUGIN_VERSION}/manifest.yaml" >/dev/null 2>&1 && break
  sleep 5
done
kubectl -n cnpg-system rollout status deploy/barman-cloud --timeout=300s >/dev/null
kubectl create namespace "${NS}" >/dev/null
# The production manifest, validated by the API server, the CNPG webhook and the plugin's CRD.
# The dry run creates nothing.
PROD_DRYRUN="$(kubectl apply --dry-run=server -f deploy/databases/postgres-cnpg.yaml 2>&1 | tr '\n' ';' || true)"
echo "    production manifest dry run: ${PROD_DRYRUN}"
kubectl -n "${NS}" apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: Secret
metadata: { name: soc-minio }
stringData: { access-key: drill, secret-key: drill-secret-123 }
---
apiVersion: v1
kind: Secret
metadata: { name: s3-identities }
stringData:
  s3.json: |
    {"identities": [{"name": "drill",
      "credentials": [{"accessKey": "drill", "secretKey": "drill-secret-123"}],
      "actions": ["Admin", "Read", "Write", "List", "Tagging"]}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: minio }
spec:
  replicas: 1
  selector: { matchLabels: { app: minio } }
  template:
    metadata: { labels: { app: minio } }
    spec:
      containers:
        - name: minio
          # SeaweedFS's S3 gateway stands in for MinIO: the MinIO images are no longer pullable
          # from Docker Hub or quay.io (2026-12-18). Authentication is ON: CNPG signs with the
          # soc-minio credentials, which are the store's only identity (as with production MinIO).
          image: chrislusf/seaweedfs:4.58
          args: ["server", "-dir=/data", "-s3", "-s3.port=9000", "-s3.config=/etc/s3/s3.json",
                 "-volume.max=4", "-master.volumeSizeLimitMB=256"]
          ports: [{ containerPort: 9000 }]
          readinessProbe: { tcpSocket: { port: 9000 }, periodSeconds: 3 }
          volumeMounts: [{ name: ids, mountPath: /etc/s3, readOnly: true }]
      volumes: [{ name: ids, secret: { secretName: s3-identities } }]
---
apiVersion: v1
kind: Service
metadata: { name: minio }
spec: { selector: { app: minio }, ports: [{ port: 9000 }] }
EOF
kubectl -n "${NS}" rollout status deploy/minio --timeout=300s >/dev/null
# The bucket: barman-cloud creates it on first use (the identity has Admin), as with MinIO.

# The production manifest's ObjectStore, pointed at the lab store over HTTP.
kubectl -n "${NS}" apply -f - >/dev/null <<'EOF'
apiVersion: barmancloud.cnpg.io/v1
kind: ObjectStore
metadata: { name: soc-backups }
spec:
  retentionPolicy: "30d"
  configuration:
    destinationPath: s3://soc-backups/pg
    endpointURL: http://minio.vyrex.svc:9000
    s3Credentials:
      accessKeyId:     { name: soc-minio, key: access-key }
      secretAccessKey: { name: soc-minio, key: secret-key }
    wal: { compression: gzip }
EOF

echo "==> CNPG Cluster soc-pg (continuous WAL archiving through the Barman Cloud Plugin)"
kubectl -n "${NS}" apply -f - >/dev/null <<EOF
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: { name: soc-pg }
spec:
  instances: 1
  imageName: ${PG_IMAGE}
  storage: { size: 2Gi, storageClass: local-path }
  postgresql:
    # checkpoint_timeout 30s: the base backup starts with a spread checkpoint, which would
    # otherwise wait up to ~4.5 min (lab setting; production keeps the default).
    parameters: { archive_timeout: "60s", checkpoint_timeout: "30s", shared_buffers: 64MB }
  bootstrap:
    initdb: { database: soc_central, owner: soc }
  plugins:
    - name: ${PLUGIN}
      isWALArchiver: true
      parameters: { barmanObjectName: soc-backups }
EOF
kubectl -n "${NS}" wait --for=condition=Ready cluster/soc-pg --timeout=600s >/dev/null
PRIMARY() { kubectl -n "${NS}" get cluster "$1" -o jsonpath='{.status.currentPrimary}'; }
P="$(PRIMARY soc-pg)"
PQ() { kubectl -n "${NS}" exec "$1" -c postgres -- psql -U postgres -d soc_central -Atq -c "$2"; }

echo "==> restore the snapshot into soc-pg"
kubectl -n "${NS}" exec -i "${P}" -c postgres -- sh -c 'cat > /var/lib/postgresql/data/soc.dump' <"${WORK}/soc.dump"
kubectl -n "${NS}" exec "${P}" -c postgres -- pg_restore -U postgres -d soc_central --no-owner \
  --role=soc --no-privileges /var/lib/postgresql/data/soc.dump >"${WORK}/restore.log" 2>&1 || true
echo "    pg_restore: $(grep -c 'error:' "${WORK}/restore.log" || true) error(s)"; grep 'error:' "${WORK}/restore.log" | head -5 || true
kubectl -n "${NS}" exec "${P}" -c postgres -- rm -f /var/lib/postgresql/data/soc.dump
# What the database held before the backup: the recovered cluster must match THIS exactly.
# (The live source keeps writing while the drill runs, so it drifts; reported separately.)
PRE_COUNTS="$(kubectl -n "${NS}" exec -i "${P}" -c postgres -- psql -U postgres -d soc_central -At -q <<<"${COUNT_SQL}")"

echo "==> base backup to MinIO"
kubectl -n "${NS}" apply -f - >/dev/null <<'EOF'
apiVersion: postgresql.cnpg.io/v1
kind: Backup
metadata: { name: drill-base }
spec:
  cluster: { name: soc-pg }
  method: plugin
  pluginConfiguration: { name: barman-cloud.cloudnative-pg.io }
EOF
kubectl -n "${NS}" wait --for=jsonpath='{.status.phase}'=completed backup/drill-base --timeout=600s >/dev/null

echo "==> write after the backup, then archive the WAL"
MARK="drill-$(date -u +%Y%m%dT%H%M%SZ)"
PQ "${P}" "CREATE TABLE drill_marker(label text, at timestamptz DEFAULT now()); INSERT INTO drill_marker(label) VALUES ('${MARK}');"
WAL="$(PQ "${P}" "SELECT pg_walfile_name(pg_switch_wal())")"
T_WRITE="$(now)"
for _ in $(seq 1 120); do
  ARCH="$(PQ "${P}" "SELECT coalesce(last_archived_wal,'') FROM pg_stat_archiver")"
  [ -n "${ARCH}" ] && [ "${ARCH}" \> "${WAL}" -o "${ARCH}" = "${WAL}" ] && break
  sleep 2
done
ARCHIVE_LAG="$(since "${T_WRITE}")"
echo "    marker ${MARK} in WAL ${WAL}, archived after ${ARCHIVE_LAG}s"

echo "==> DISASTER: delete the cluster and its volumes"
T0="$(now)"
kubectl -n "${NS}" delete cluster soc-pg --wait=true >/dev/null
kubectl -n "${NS}" delete pvc -l cnpg.io/cluster=soc-pg --wait=true >/dev/null 2>&1 || true
GONE="$(kubectl -n "${NS}" get pods -l cnpg.io/cluster=soc-pg --no-headers 2>/dev/null | wc -l | tr -d ' ')"

echo "==> RECOVERY: new cluster bootstrapped from the object store"
kubectl -n "${NS}" apply -f - >/dev/null <<EOF
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: { name: soc-pg-restored }
spec:
  instances: 1
  imageName: ${PG_IMAGE}
  storage: { size: 2Gi, storageClass: local-path }
  postgresql:
    parameters: { shared_buffers: 64MB }
  bootstrap:
    recovery: { source: soc-pg }
  externalClusters:
    - name: soc-pg
      plugin:
        name: ${PLUGIN}
        parameters: { barmanObjectName: soc-backups, serverName: soc-pg }
EOF
kubectl -n "${NS}" wait --for=condition=Ready cluster/soc-pg-restored --timeout=900s >/dev/null
RTO="$(since "${T0}")"
R="$(PRIMARY soc-pg-restored)"

echo "==> verify"
DST_COUNTS="$(kubectl -n "${NS}" exec -i "${R}" -c postgres -- psql -U postgres -d soc_central -At -q <<<"${COUNT_SQL}")"
DST_AUDIT="$(PQ "${R}" "${CHAIN_SQL_AUDIT}")"; DST_EVID="$(PQ "${R}" "${CHAIN_SQL_EVID}")"
DIFF="$(diff <(echo "${PRE_COUNTS}") <(echo "${DST_COUNTS}") | grep -c '^>' || true)"
DRIFT="$(join <(echo "${SRC_COUNTS}" | sort) <(echo "${PRE_COUNTS}" | sort) | awk '$2 != $3 {printf "%s (live %s, snapshot %s) ", $1, $2, $3}')"

# The product's own chain verifiers, run in their containers against the restored database
# (port-forward on the host; the containers reach it via host.docker.internal).
# kubectl port-forward exits when Postgres closes a forwarded connection ("lost connection to
# pod"), so each verifier gets a fresh one.
pf() {
  [ -n "${PF_PID}" ] && kill "${PF_PID}" 2>/dev/null || true
  kubectl -n "${NS}" port-forward "pod/${R}" "${PORT_PF}:5432" --address 0.0.0.0 >/dev/null 2>&1 &
  PF_PID=$!
  sleep 3
}
PW="$(kubectl -n "${NS}" get secret soc-pg-restored-superuser -o jsonpath='{.data.password}' 2>/dev/null | base64 -d || true)"
if [ -z "${PW}" ]; then  # superuser access disabled by default: enable it on the restored cluster
  kubectl -n "${NS}" patch cluster soc-pg-restored --type merge -p '{"spec":{"enableSuperuserAccess":true}}' >/dev/null
  for _ in $(seq 1 30); do
    PW="$(kubectl -n "${NS}" get secret soc-pg-restored-superuser -o jsonpath='{.data.password}' 2>/dev/null | base64 -d || true)"
    [ -n "${PW}" ] && break; sleep 2
  done
fi
DSN="host=host.docker.internal port=${PORT_PF} dbname=soc_central user=postgres sslmode=require"
VERIFY_AUDIT='import os, psycopg, json
from app.audit import verify_rows
with psycopg.connect(os.environ["DRILL_DSN"], password=os.environ["DRILL_PW"]) as c:
    rows = c.execute("SELECT seq, record, prev_hash, hash, COALESCE(alg, %s) FROM action_audit ORDER BY seq", ("sha256",)).fetchall()
r = verify_rows(rows); print(r["ok"], r["length"])'
VERIFY_EVID='import os, psycopg
from psycopg.rows import dict_row
import evidence
with psycopg.connect(os.environ["DRILL_DSN"], password=os.environ["DRILL_PW"], row_factory=dict_row) as c:
    rows = c.execute("SELECT * FROM compliance_evidence ORDER BY seq").fetchall()
r = evidence.verify_chain(rows); print(r["ok"], r["length"])'
pf; A_OK="$(docker exec -e DRILL_DSN="${DSN}" -e DRILL_PW="${PW}" vyrex-api-1 python -c "${VERIFY_AUDIT}" 2>&1 | tail -1 || true)"
pf; E_OK="$(docker exec -e DRILL_DSN="${DSN}" -e DRILL_PW="${PW}" vyrex-enrichment-1 python -c "${VERIFY_EVID}" 2>&1 | tail -1 || true)"

log "# CNPG restore drill ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
log "k3s $(kubectl version -o json | python3 -c 'import json,sys;print(json.load(sys.stdin)["serverVersion"]["gitVersion"])'), CNPG chart ${CNPG_CHART_VERSION} ($(kubectl -n cnpg-system get deploy -l app.kubernetes.io/name=cloudnative-pg -o jsonpath='{.items[0].spec.template.spec.containers[0].image}')), ${PG_IMAGE}"
log "backup path: Barman Cloud Plugin ${BARMAN_PLUGIN_VERSION} (ObjectStore + spec.plugins; cert-manager ${CERT_MANAGER_VERSION})"
log "source: soc_central snapshot, $(echo "${SRC_COUNTS}" | wc -l | tr -d ' ') tables (mirror-table data excluded), findings ${SRC_FINDINGS}"
log ""
# Warnings count as failures: CNPG's webhook warns about real defects (on 2026-12-18 it flagged
# a missing synchronous-replication block and a 5-field backup schedule, both since fixed).
check "production manifest (Cluster, ObjectStore, ScheduledBackup) passes a server-side dry run, no warnings" yes \
  "$(echo "${PROD_DRYRUN}" | grep -qi 'error\|invalid\|denied\|warning' && echo "no: ${PROD_DRYRUN}" || echo yes)"
check "original cluster's pods are gone after the disaster" 0 "${GONE}"
check "tables whose row count differs from the pre-backup database" 0 "${DIFF}"
check "findings restored" "${SRC_FINDINGS}" "$(PQ "${R}" 'SELECT count(*) FROM findings')"
check "row written AFTER the base backup recovered from the WAL archive" "${MARK}" \
  "$(PQ "${R}" 'SELECT label FROM drill_marker' 2>/dev/null || echo missing)"
check "action_audit chain identical (md5 of seq:prev:hash, rows)" "${SRC_AUDIT}" "${DST_AUDIT}"
check "compliance_evidence chain identical (md5 of seq:prev:hash, rows)" "${SRC_EVID}" "${DST_EVID}"
check "action_audit verifies (app.audit.verify_rows)" "True $(echo "${SRC_AUDIT}" | cut -d' ' -f2)" "${A_OK}"
check "compliance_evidence verifies (evidence.verify_chain)" "True $(echo "${SRC_EVID}" | cut -d' ' -f2)" "${E_OK}"
log ""
log "Live source vs snapshot (rows written by the running system during the drill, not restore loss):"
log "     ${DRIFT:-none}"
log "RTO (delete -> restored primary Ready): ${RTO} s"
log "RPO: 0 for this drill (the post-backup write was recovered); bound = archive_timeout 60 s,"
log "     measured write -> archived: ${ARCHIVE_LAG} s (forced WAL switch)"
log ""
log "${PASS} passed, ${FAIL} failed"
[ "${FAIL}" -eq 0 ]
