# k3d live-apply, Velero DR drill, edge + NetworkPolicy, CNPG restore drill, availability + ingest drills — executed results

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

## 3. Agents host, SSO split and API NetworkPolicy with real traffic (FR-SEC-09; FR-AIR-03 route only)

The API here is an nginx stub and the 401s come from the SSO stub, so this shows the route and the
NetworkPolicy. FR-AIR-03 itself (an enrolled agent receives a signed command; no agent credential
gives 401) is not shown on a cluster yet.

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

PASS  agents host /v1/ reaches the API without SSO (FR-AIR-03) (got 200)   [route only: API is a stub]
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
2. Installs CloudNativePG (chart 0.30.0, operator 1.31.0), cert-manager v1.22.0 and the
   Barman Cloud Plugin v0.16.0 on k3s. The Cluster is backed up through the plugin exactly as
   `deploy/databases/postgres-cnpg.yaml` is: an `ObjectStore` plus `spec.plugins`, pointed at
   an S3 store with authentication on. The production manifest itself must pass a server-side
   dry run against the installed CRDs and webhooks with no warnings.
3. Loads the snapshot, records every table's row count, and takes a base backup.
4. Writes a marker row **after** the backup and archives its WAL.
5. Deletes the Cluster and its volumes.
6. Bootstraps a new Cluster from the object store.
7. Checks every table's count, compares both hash chains row for row, and runs the
   product's own chain verifiers against the recovered database:
   - `app.audit.verify_rows` inside the api container;
   - `evidence.verify_chain` inside the enrichment container.

```
# CNPG restore drill (2026-12-18T13:02:52Z)
k3s v1.36.4+k3s1, CNPG chart 0.30.0 (ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0), ghcr.io/cloudnative-pg/postgresql:16
backup path: Barman Cloud Plugin v0.16.0 (ObjectStore + spec.plugins; cert-manager v1.22.0)
source: soc_central snapshot, 54 tables (mirror-table data excluded), findings 1068

PASS  production manifest (Cluster, ObjectStore, ScheduledBackup) passes a server-side dry run, no warnings (got yes)
PASS  original cluster's pods are gone after the disaster (got 0)
PASS  tables whose row count differs from the pre-backup database (got 0)
PASS  findings restored (got 1068)
PASS  row written AFTER the base backup recovered from the WAL archive (got drill-20261218T130136Z)
PASS  action_audit chain identical (md5 of seq:prev:hash, rows) (got 56b54d345ab969580f7ccc3085c4a298 2)
PASS  compliance_evidence chain identical (md5 of seq:prev:hash, rows) (got 2fa27bb4c9bb3d5687ce57096077b83f 38115)
PASS  action_audit verifies (app.audit.verify_rows) (got True 2)
PASS  compliance_evidence verifies (evidence.verify_chain) (got True 38115)

Live source vs snapshot (rows written by the running system during the drill, not restore loss):
     none
RTO (delete -> restored primary Ready): 63 s
RPO: 0 for this drill (the post-backup write was recovered); bound = archive_timeout 60 s,
     measured write -> archived: 2 s (forced WAL switch)

9 passed, 0 failed
```

What this establishes:

- A destroyed database comes back from object storage alone, with every table complete.
- It is replayed to its last archived WAL, not merely to the base backup: the marker row
  exists only in the WAL archive.
- The two tamper-evident chains survive bit-for-bit and still verify.
- RTO is about 60 s for this 4 MB snapshot; it grows with the base backup's size. The
  in-tree `barmanObjectStore` path recovered the same data in 35 s
  (`eval/results/k3d-restore-drill-20261218/`). The difference is the plugin's sidecar, which
  every instance starts before Postgres.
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
- **CNPG's native Barman Cloud support is removed in CloudNativePG 1.32.** Done:
  `deploy/databases/postgres-cnpg.yaml` and the drill now use the Barman Cloud Plugin. The
  first plugin run's dry run of the production manifest (`run1-before-manifest-fixes.md` in
  `eval/results/k3d-restore-drill-plugin-20261218/`) raised two webhook warnings, and both
  were real defects:
  - **No synchronous replication.** The header promised synchronous replicas, but none were
    configured, so a primary failure could lose acknowledged commits. The Cluster now sets
    `synchronous: {method: any, number: 1}`.
  - **A 5-field backup schedule.** CNPG's cron has a leading seconds field, so the schedule
    is now `"0 0 2 * * *"`.

  The drill now counts any warning as a failure, and run 2 is clean.

## 5. API availability through pod and node loss (NFR-REL-04; NFR-QUA-07 node count only)

Only the API Deployment and its PDB were deployed. NFR-QUA-07 (the whole chart on 3 nodes and
`make demo` against it) is not shown.

`deploy/smoke/k3d-availability.sh` (`make k3d-availability`) builds a 3-node K3s cluster:
1 server plus 2 agents. The server is tainted, so the API can only run on the agents, and the
probe and Postgres stay on the server, which is never killed.

It applies the chart's own api Deployment and PodDisruptionBudget. The objects carry the
chart's replica count (2), topology spread, eviction tolerations and `preStop` drain delay.
Only the container is adapted, so it runs without the rest of the stack: the real
`vyrex-api:latest` image over plain HTTP against a throwaway Postgres, with `/health` as the
readiness probe. (`/health/ready` also wants OpenSearch and NATS, which are not deployed here.)

A probe pod calls the api Service 5 times a second, with a 1 s timeout, for the whole run.
Four faults are injected in turn: a graceful pod delete, a node drain, a rolling restart, and
a hard node loss (`docker stop` of an agent, with no warning and no drain).

```
# k3d availability drill (2026-12-18T12:42:15Z)
k3s v1.36.4+k3s1, nodes: 3

PASS  three nodes Ready (NFR-QUA-07) (got 3)
PASS  api replicas on two different nodes (topologySpreadConstraints) (got 2)
PASS  drain completed with both replicas Running on the remaining agent (got 2)
PASS  replicas spread over both agents again before the node kill (got 2)
PASS  killed node reported NotReady/Unknown (got yes)
PASS  replacement replica Ready on the surviving agent (got 1)

| phase | requests | failed | failure rate | failed window (s) |
|---|---:|---:|---:|---:|
| baseline | 93 | 0 | 0.0% | 0 |
| 1 graceful pod delete | 103 | 0 | 0.0% | 0 |
| 2 node drain (PDB) | 112 | 0 | 0.0% | 0 |
| 3 rolling restart | 131 | 0 | 0.0% | 0 |
| re-spread (one pod delete) | 121 | 0 | 0.0% | 0 |
| 4 hard node loss | 317 | 39 | 12.3% | 54 |

hard node loss: replacement replica Ready 92 s after the kill

PASS  no failed requests at baseline (got 0)
PASS  no failed requests through a graceful pod delete (got 0)
PASS  no failed requests through the node drain (PDB) (got 0)
PASS  no failed requests through a rolling restart (got 0)

hard node loss: 39 failed requests, replacement Ready after 92 s (re-spread step: 0 failed)

10 passed, 0 failed
```

What this establishes:

- **Planned disruptions cost nothing.** A pod delete, a node drain and a full rolling restart
  each completed with 0 failed requests out of about 470 probes. During the drain the PDB
  (`minAvailable: 1`) kept one replica serving while the other moved.
- **An unplanned node loss is bounded, not hidden.** For 54 s the Service kept sending part
  of the traffic to the dead pod's address: 39 of 317 requests failed. That is how long the
  control plane takes to mark the node NotReady (`node-monitor-grace-period`, 50 s by
  default) and drop its endpoints. After that every request succeeded on the surviving
  replica. A replacement replica was Ready 92 s after the kill, because the chart's
  `availability.evictAfterSeconds: 30` moves pods off an unreachable node instead of waiting
  Kubernetes' default 300 s.
- **The replicas really are on different nodes.** The spread constraint placed them on both
  agents at start-up, and again after a single replacement.

Two changes came from running it. The first run (`run1-no-prestop-unspread.md` in
`eval/results/k3d-availability-20261218/`) found both of them:

1. **4 failed requests during a rolling restart.** A terminating pod stopped listening before
   every node had removed it from the Service rules. The chart now gives the api, console
   and ingest-edge containers a 5 s `preStop` sleep (`availability.preStopSleepSeconds`).
   With it the rolling restart failed 0 requests.
2. **A rolling restart can leave both replicas on one node.** The spread constraint is
   `ScheduleAnyway`, a preference, and during the surge the old pod still counts. In that run
   the node kill took out both replicas: 107 failed requests and 91 s of full outage. The
   drill now re-spreads by deleting one replica, which the scheduler places on the empty node.
   For a hard guarantee, run at least 3 nodes with `availability.whenUnsatisfiable:
   DoNotSchedule`. That setting cannot be used with 2 agents: a drain would then have nowhere
   to put the evicted pod, and the PDB would block it.

To shrink the 54 s window, lower the controller manager's `node-monitor-grace-period` (in K3s:
`--kube-controller-manager-arg=node-monitor-grace-period=20s`). The cost is that a slow or
briefly partitioned node gets evicted sooner.

## 6. Telemetry through a node drain: 0 accepted events lost (NFR-REL-04)

NFR-REL-04's fit criterion is "a node drained on the lab cluster loses 0 accepted events".
`deploy/smoke/k3d-ingest-drain.sh` (`make k3d-ingest-drain`) measures exactly that, on the
same 3-node layout as §5.

The cluster runs NATS JetStream and a sender on the untouched server node. It applies the
chart's ingest-edge Deployment, Service and PDB: 2 replicas spread across the agents, a
`preStop` drain delay, and readiness on `/ready`, which stays 503 until the broker
connection is up. The real `vyrex-ingest-edge` image runs in the load test's lab mode
(plain HTTP, no agent token).

`deploy/smoke/ingest-sender.py` posts 200 events/s, as 10 agents in batches of 20, for the
whole run. The edge acknowledges an event only after JetStream has stored it. An event that
was acknowledged but is missing from the stream is therefore lost; one in a failed request
is still in the agent's spool (FR-AGT-01(d)) and gets re-sent.

```
# k3d ingest drain drill (2026-12-18T13:48:13Z)
k3s v1.36.4+k3s1, nodes: 3

PASS  ingest-edge replicas on two different agents (got 2)
PASS  drain completed, both replicas Running on the other agent (got 2)
PASS  replicas spread over both agents before the node kill (got 2)
PASS  replacement replica Ready on the surviving agent (got 1)

| phase | events sent | accepted | failed (re-sent by a real agent) | failed window (s) |
|---|---:|---:|---:|---:|
| baseline | 3940 | 3940 | 0 | 0 |
| 1 node drain (PDB) | 4200 | 4200 | 0 | 0 |
| 2 rolling restart | 3600 | 3600 | 0 | 0 |
| re-spread (one pod delete) | 4800 | 4800 | 0 | 0 |
| 3 hard node loss | 19040 | 17780 | 1260 | 50 |

totals: sent 35580, accepted 34320, stored in JetStream 34320, LOST 0, failed 1260

PASS  accepted events lost across all faults (NFR-REL-04) (got 0)
PASS  every accepted event is in the stream (stored >= accepted) (got yes)
PASS  no failed requests at baseline (got 0)
PASS  no failed requests through the node drain (got 0)
PASS  no failed requests through the rolling restart (got 0)

hard node loss: 1260 events failed (delayed: an agent re-sends them), 0 accepted events may be lost

9 passed, 0 failed
```

- **Drain: 0 accepted events lost and 0 failed requests**, out of 4,200 events sent during
  the drain. The PDB kept one replica serving while the other moved. The rolling restart
  and the re-spread step also failed 0 requests.
- **Across the whole run, including a hard node loss: 34,320 events accepted and 34,320
  stored, so none lost.** The node loss failed 1,260 events over 50 s, until the control
  plane dropped the dead pod's endpoint (§5 explains the window). Those events were never
  acknowledged, so the agent's spool re-sends them: they arrive late, not never.

Found while writing the drill: the chart's ingest-edge had **no readiness or liveness
probes**, although the image serves `/ready` and `/health` on a plain port precisely so
that probes need no client certificate. Without a readiness probe, a new replica receives
agent traffic before its broker connection is up. Both probes are now in the chart, and the
console also gained a liveness probe.

## 7. The data path as the chart ships it (19 December 2026)

`make k3d-data-jobs` runs the chart's own CronJobs, workers Deployment, volumes and network
policies against Postgres and `deploy/databases/timescaledb.yaml`, with a random password and
`verify-full` TLS. Raw output: `eval/results/k3d-data-jobs-20261219.txt` (12 passed, 0 failed).

Four defects, all invisible on Compose, were found by writing it:

1. **No pod received `TIMESCALE_PASSWORD`.** Workers and enrichment fell back to the
   development password, so with a real one no telemetry would have been stored and no finding
   produced. The chart now passes it, and both services refuse to start in production on a
   missing or default password.
2. **feed-sync and the risk trainer wrote to a read-only root filesystem** and failed. Each has
   a volume now; the scorer reads the trainer's model from the same one.
3. **Enrichment crashed until the first weekly feed-sync**, because only feed-sync creates the
   mirror tables. It now assesses hosts and compliance without them, says that packages are not
   matched, and closes no finding on the strength of an empty mirror.
4. **TimescaleDB had no manifest for K3s.**

Not covered: OpenSearch and NATS (the worker is checked up to its TimescaleDB login and table),
and a full `helm install`.

## Teardown

```
k3d cluster delete soc-smoke
```
