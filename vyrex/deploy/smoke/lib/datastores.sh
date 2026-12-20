# Data stores for the k3d checks, sourced by them: Postgres (a stand-in for CloudNativePG),
# TimescaleDB from its manifest, NATS with deploy/nats/nats.conf, and one OpenSearch node with its
# security plugin. Everything speaks TLS; passwords are random. OpenSearch's certificate comes from
# a SECOND CA, as when its operator generates it, so soc-internal-ca carries both.
# The caller sets CLUSTER, NS, WORK and k().
PG_IMG=postgres:16.15; TS_IMG=timescale/timescaledb:2.29.2-pg16; NATS_IMG=nats:2.10
OS_IMG=opensearchproject/opensearch:2.18.0
DATA_REG="${DATA_REG:-k3d-local}"   # where the nodes find them: imported, or a mirror registry
DATA_IMAGES=("k3d-local/${PG_IMG}" "k3d-local/${TS_IMG}" "k3d-local/${NATS_IMG}" "k3d-local/${OS_IMG}")

ca() { openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$2" -keyout "${WORK}/$1.key" -out "${WORK}/$1.crt" 2>/dev/null; }
leaf() {  # name ca
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "${WORK}/$1.key" -out "${WORK}/$1.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s,DNS:%s.%s.svc\n' "$1" "$1" "${NS}" >"${WORK}/$1.ext"
  openssl x509 -req -in "${WORK}/$1.csr" -CA "${WORK}/$2.crt" -CAkey "${WORK}/$2.key" -CAcreateserial \
    -days 2 -extfile "${WORK}/$1.ext" -out "${WORK}/$1.crt" 2>/dev/null
}

data_certs() {
  ca ca vyrex-internal-ca; ca osca opensearch-operator-ca
  leaf soc-pg-rw ca; leaf timescaledb ca; leaf soc-nats ca; leaf soc-opensearch osca
  cat "${WORK}/ca.crt" "${WORK}/osca.crt" >"${WORK}/bundle.crt"
}
data_images() {
  # k3d cannot import a multi-platform image of which only one platform is local: re-tag that one.
  for i in "${PG_IMG}" "${TS_IMG}" "${NATS_IMG}" "${OS_IMG}"; do
    echo "FROM $i" | docker build -q --provenance=false -t "k3d-local/$i" - >/dev/null &
  done
  wait
}
data_images_rm() { docker image rm "${DATA_IMAGES[@]}" >/dev/null 2>&1 || true; }

data_secrets() {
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
    --from-literal=NATS_URL_EDGE="tls://ingest-edge:${NEPW}@soc-nats:4222" \
    --from-literal=NATS_USER=operator --from-literal=NATS_PASSWORD="\"$(openssl rand -hex 16)\"" \
    --from-literal=NATS_EDGE_PASSWORD="\"${NEPW}\"" --from-literal=NATS_WORKERS_PASSWORD="\"${NWPW}\"" \
    --from-literal=NATS_SENSOR_PASSWORD="\"$(openssl rand -hex 16)\"" --from-literal=NATS_WAZUH_PASSWORD="\"$(openssl rand -hex 16)\""
  k create configmap nats-conf --from-file=deploy/nats/nats.conf
} >/dev/null

}

data_stores() {
sed -e "s#registry.soc.local/#${DATA_REG}/#" -e "s#storage: 50Gi#storage: 1Gi#" deploy/databases/timescaledb.yaml | k apply -f - >/dev/null
k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: { name: pg, labels: { app: pg } }
spec:
  containers:
    - name: postgres
      image: ${DATA_REG}/${PG_IMG}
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
      image: ${DATA_REG}/${NATS_IMG}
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
      image: ${DATA_REG}/${OS_IMG}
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
YAML
}
data_wait() {
  k wait --for=condition=Ready pod/pg pod/nats pod/opensearch --timeout=300s >/dev/null || { k get pods; k logs opensearch --tail=30; exit 1; }
  k rollout status statefulset/timescaledb --timeout=240s >/dev/null
}
osq() { k exec opensearch -- sh -c 'curl -s --cacert config/certs/ca.crt -u "admin:$PW" -H "Content-Type: application/json" "https://soc-opensearch:9200/$1" ${2:+-X "$2"} ${3:+-d "$3"}' _ "$@"; }
code() { k exec opensearch -- sh -c 'curl -s -o /dev/null -w "%{http_code}" "$@"; echo " exit $?"' _ "$@" 2>/dev/null; }
