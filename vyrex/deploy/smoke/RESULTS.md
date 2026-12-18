# k3d live-apply, Velero DR drill, edge + NetworkPolicy, CNPG restore drill — executed results

These two items previously could only be lint/render-validated because they need a real
Kubernetes cluster. They were executed for real on a k3d (K3s-in-Docker) cluster on the dev
host. Reproduce with the scripts in this directory; tooling: k3d v5.7.5 (k3s v1.30.6), helm
v3.16.4, velero v1.15.0.

## 1. Live-apply of the Helm chart

```
k3d cluster create soc-smoke --agents 1        # 2 nodes Ready (server + agent), k3s v1.30.6
helm lint   deploy/helm/vyrex            # 0 failed
helm template soc deploy/helm/vyrex      # 4 Deployment, 4 CronJob, 4 NetworkPolicy, 3 Service, 1 Ingress, 1 SA, 1 ConfigMap
helm install soc deploy/helm/vyrex -n vyrex --dry-run=server
                                               # STATUS: pending-install, REVISION: 1
                                               # => every manifest validated by the LIVE API server (schema + admission)
```

### Real workloads (actual built images as running pods)

`live-workloads.yaml` deploys the real `vyrex-api` + `vyrex-console` images
(imported via `k3d image import`) plus a Postgres:

```
kubectl get pods -n soc-live
  api-...       1/1 Running
  console-...   1/1 Running
  postgres-...  1/1 Running

curl http://api:8000/health   -> {"status":"ok","uptime_seconds":18.3}
curl http://api:8000/tenants  -> [{"id":"default","name":"Default organization", ...}]
curl http://console:8080/     -> HTTP 200
```

`/tenants` returning the seeded org proves the **api connected to Postgres and
`schema.ensure_schema()` created + seeded the new multi-tenancy tables** on a real cluster.

> Gotcha found & fixed: a Service named `postgres` makes Kubernetes inject a legacy
> `POSTGRES_PORT=tcp://…:5432` env var that clobbered the pydantic `postgres_port` setting
> (CrashLoopBackOff). Fixed with `enableServiceLinks: false` on the api pod.

## 2. Velero backup → destroy → restore drill

MinIO (`minio.yaml`) is the S3 backup store; Velero installed with the AWS plugin against it.

```
velero backup create soc-live-backup --include-namespaces soc-live --wait
  Phase: Completed   Total items to be backed up: 63        # written to MinIO bucket 'velero'

kubectl delete namespace soc-live                            # DESTROY
kubectl get ns soc-live -> Error: namespaces "soc-live" not found

velero restore create soc-live-restore --from-backup soc-live-backup --wait
  Restore completed with status: Completed

kubectl get pods -n soc-live  -> api 1/1, console 1/1, postgres 1/1 Running (all restored)
curl http://api:8000/tenants  -> [{"id":"default","name":"Default organization"}]   # working restore
```

The app namespace was fully destroyed and brought back from the Velero backup, and the
restored api re-established its DB connection — a real disaster-recovery cycle, not a dry run.

## 3. Agents host, SSO split and API NetworkPolicy with real traffic (FR-AIR-03, FR-SEC-09)

`deploy/smoke/k3d-edge-policy.sh` (`make k3d-edge-policy`) applies the chart's own rendered
Ingresses, the api and console Services, the api ServersTransport and all five
NetworkPolicies to a k3s cluster. k3s supplies Traefik and its built-in NetworkPolicy
controller. The Deployments are replaced by nginx stubs with the same pod labels:

- an API stub serving HTTPS on 8000 with a certificate from a throwaway internal CA;
- a console stub;
- a forward-auth stub that always answers 401, standing in for oauth2-proxy behind `soc-oidc`.

Each check is a real HTTP request from the host through Traefik, or from a probe pod inside
the cluster. The run on 2026-12-18 (`eval/results/k3d-edge-policy-20261218/result.md`):

```
# k3d edge + policy check (2026-12-18T09:19:21Z)
k3s v1.36.4+k3s1, traefik rancher/mirrored-library-traefik:3.7.8

PASS  agents host /v1/ reaches the API without SSO (FR-AIR-03) (got 200)
PASS  agents host response came from the API pod over verified HTTPS (got api-stub /v1/ping)
PASS  agents host does not route the console (/) (got 404)
PASS  agents host does not route non-/v1 API paths (got 404)
PASS  operator host is behind the oidc middleware (got 401)
PASS  operator host /v1/ is also behind the oidc middleware (got 401)
PASS  control: unlabelled pod reaches the console Service (got 200)
PASS  unlabelled pod cannot reach the API (FR-SEC-09) (got 000)
PASS  console-labelled pod can reach the API (got 200)
PASS  the console pod itself reaches the API (got api-stub /v1/ping)
PASS  pod labelled like Traefik but outside kube-system cannot reach the API (got 000)

11 passed, 0 failed
```

What this establishes:

- The agents host serves only `/v1/`, with no SSO in front of it.
- Every path on the operator host, `/v1/` included, goes through forward-auth.
- Traefik reaches the API over HTTPS, with the API's certificate signed by the internal CA
  that the ServersTransport trusts.
- A pod in the namespace with no VYREX labels cannot open a TCP connection to the API.
- A pod that copies Traefik's label but runs outside `kube-system` cannot either: the
  policy's `namespaceSelector` and `podSelector` must both match.
- The control probe rules out a DNS or probe failure: the same unlabelled pod reaches the
  console, which no policy restricts.

Notes:

- k3s's policy controller (kube-router) allow-lists a new pod's IP on its next sync, so a
  fresh pod is refused for a few seconds. The probes retry for about 40 s.
- Not tested here:
  - that Traefik rejects an API certificate from a different CA;
  - agent credential checks behind `/v1/` (the stub does not authenticate; the API's own
    agent-auth tests cover that).

## 4. Database restore drill: CNPG continuous backup, destroy, recover (NFR-REL-03)

`deploy/smoke/k3d-restore-drill.sh` (`make k3d-restore-drill`):

1. Takes a **read-only** `pg_dump` of the running `soc_central`. Only the data of the six
   re-downloadable NVD/EPSS/distro mirror tables is left out (about 650 MB); their schemas
   are kept.
2. Installs CloudNativePG (chart 0.30.0, operator 1.31.0) on k3s. The Cluster uses the
   `barmanObjectStore` block of `deploy/databases/postgres-cnpg.yaml`, pointed at an
   S3 store with authentication on.
3. Loads the snapshot, records every table's row count, and takes a base backup.
4. Writes a marker row **after** the backup and archives its WAL.
5. Deletes the Cluster and its volumes.
6. Bootstraps a new Cluster from the object store.
7. Checks every table's count, compares both hash chains row for row, and runs the
   product's own chain verifiers against the recovered database:
   - `app.audit.verify_rows` inside the api container;
   - `evidence.verify_chain` inside the enrichment container.

```
# CNPG restore drill (2026-12-18T12:28:38Z)
k3s v1.36.4+k3s1, CNPG chart 0.30.0 (ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0), ghcr.io/cloudnative-pg/postgresql:16
source: soc_central snapshot, 54 tables (mirror-table data excluded), findings 1068

PASS  original cluster's pods are gone after the disaster (got 0)
PASS  tables whose row count differs from the pre-backup database (got 0)
PASS  findings restored (got 1068)
PASS  row written AFTER the base backup recovered from the WAL archive (got drill-20261218T122752Z)
PASS  action_audit chain identical (md5 of seq:prev:hash, rows) (got 56b54d345ab969580f7ccc3085c4a298 2)
PASS  compliance_evidence chain identical (md5 of seq:prev:hash, rows) (got 2fa27bb4c9bb3d5687ce57096077b83f 38115)
PASS  action_audit verifies (app.audit.verify_rows) (got True 2)
PASS  compliance_evidence verifies (evidence.verify_chain) (got True 38115)

Live source vs snapshot (rows written by the running system during the drill, not restore loss):
     none
RTO (delete -> restored primary Ready): 35 s
RPO: 0 for this drill (the post-backup write was recovered); bound = archive_timeout 60 s,
     measured write -> archived: 2 s (forced WAL switch)

8 passed, 0 failed
```

What this establishes:

- A destroyed database comes back from object storage alone, with every table complete.
- It is replayed to its last archived WAL, not merely to the base backup: the marker row
  exists only in the WAL archive.
- The two tamper-evident chains survive bit-for-bit and still verify.
- RTO is about 35 s for this 4 MB snapshot; it grows with the base backup's size.
- RPO is bounded by `archive_timeout` (60 s). A forced WAL switch archived in 2 s.

An earlier run compared against the *live* source instead and found 4 tables differing.
The running system keeps writing (access audit, agent runs) while the drill runs, so the
script now compares against the database as it was before the backup, and lists live drift
separately.

Two findings for production, from running it:

- **MinIO images can no longer be pulled.** On 2026-12-18 `minio/minio` (Docker Hub) and
  `quay.io/minio/minio` both refused the pull. The drill uses SeaweedFS 4.58's S3 gateway.
  `deploy/smoke/minio.yaml` and `docker-compose.tools.yml` still name MinIO, so a site must
  mirror a MinIO build it has licensed, or use another S3 store. CNPG needs only the S3 API.
- **CNPG's native Barman Cloud support is deprecated.** It is removed in CloudNativePG 1.32
  (the operator warns on every apply). `deploy/databases/postgres-cnpg.yaml` uses it, so it
  must move to the Barman Cloud Plugin before the operator is upgraded past 1.31. The drill
  pins chart 0.30.0 / operator 1.31.0.

## Teardown

```
k3d cluster delete soc-smoke
```
