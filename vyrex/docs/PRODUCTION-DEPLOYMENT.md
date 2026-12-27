# Production deployment — running VYREX in a real organisation

This is the operator's guide: what hardware and OS you need, how the network is
laid out, how to get software into an air-gapped site, how to roll out agents and
sensors across a real estate, and how to run it day to day. The single-laptop
`make up` in the README is the demo; this is the real thing.

> Two supported footprints: **(A) single-node Docker Compose** for a pilot or a
> small site (up to a few hundred endpoints), and **(B) air-gapped K3s** with the
> Helm chart (`deploy/helm/vyrex`) for a production, HA deployment. Start with A
> for a pilot, graduate to B.

---

## 1. Do I need Linux? What hardware?

**The VYREX server stack is Linux-only** (it is Docker/Kubernetes and Linux
containers). Use **Ubuntu 22.04 LTS** or **RHEL/Rocky 9** — both are what
government sites standardise on. macOS/Windows work only for the *demo* via Docker
Desktop; do not run production on them.

**Endpoint agents run on Linux.** The Go agent reads `/proc`, the kernel's audit stream and
systemd, on x86-64 and ARM. It also builds on macOS, for development only: most collectors
find nothing there. It does not build for Windows (checked 2026-12-27); Windows hosts are later
work, and until then VYREX sees them only through network sensors and scanners.

### Server sizing (starting points — confirm with docs/BENCHMARKS.md on your hardware)

| Footprint | Endpoints | CPU | RAM | Disk | Notes |
|---|---|---|---|---|---|
| Pilot (Compose) | ≤ 100 | 4 cores | 16 GB | 200 GB SSD | OpenSearch is the RAM hog; give it ≥ 4 GB heap |
| Small site (Compose) | ≤ 500 | 8 cores | 32 GB | 1 TB SSD | Add sensor/scanner profiles as needed |
| Production (K3s) | 500–5 000 | 3+ nodes × 8 cores | 3+ × 32 GB | NVMe + backup volume | Workers/OpenSearch scale horizontally |

Disk is driven by telemetry retention: derive GB/day from BENCHMARKS §3 (rows/day
× row size) and set the TimescaleDB retention policy to fit your budget. SSD/NVMe
is required — OpenSearch and Timescale are I/O-bound.

**Network sensor caveat:** Suricata/Zeek need to *see* traffic. In production
that means a **SPAN/mirror port** or a network TAP feeding the sensor host NIC in
promiscuous mode. Plan this with the network team before deployment — it is the
one requirement you cannot satisfy in software.

---

## 2. Network architecture

```
                         ┌─────────────────── Air-gapped site ───────────────────┐
   Endpoints ──agent/mTLS──▶  ingest-edge ─▶ NATS ─▶ workers ─▶ [PG|Timescale|OpenSearch]
   (Win/Lin/mac)                                                        │
   SPAN/TAP ──────────────▶  Suricata/Zeek ─▶ sensor-bridge ─▶ NATS ────┤
   Scanners (Trivy/Nuclei) ─────────────────▶ enrichment ──────────────┤
                                                                        ▼
   Analysts ──OIDC/TLS──▶  console + API + Grafana   ◀── Keycloak (SSO), Vault (secrets)
                                                                        │
   ┌── DMZ / staging host (the ONLY box that ever touches the internet) │
   │   feed-sync + mirror-sync ── pull NVD/EPSS/KEV + tool feeds ── then carry inside
   └────────────────────────────────────────────────────────────────────┘
```

Rules:

- **One egress point.** Only `feed-sync` (and the staging-host `mirror-sync`) ever
  reach the internet, and only to fetch the vulnerability/tool feeds. Everything
  else is sealed. In K3s this is enforced by NetworkPolicy; prove it with
  `make airgap-verify` (NFR1). See docs/AIRGAP.md.
- **Segment the analyst plane** from the data plane; analysts reach only the
  console/API/Grafana, never the stores directly.
- **Agents dial in** to ingest-edge over mTLS on 8443 — endpoints never expose a
  listening port to VYREX, so the blast radius of the SOC is minimal.

---

## 3. Getting software into an air-gapped site

You cannot `docker pull` inside the gap, so everything travels in one signed folder.

1. **On a connected staging host** (same CPU type as the target):
   ```bash
   make feeds-sync FULL=1 && make mirror-sync    # vulnerability lists, scanner databases, rules
   python services/feed-sync/cache_auth.py ...   # sign the lists once (docs/AIRGAP.md, section 3)
   BUNDLE_SIGNING_KEY=cosign.key make bundle     # images, lists, model, run files, signatures
   ```
2. **Carry** `dist/vyrex-bundle` across the gap on approved media. The two public keys (cosign's and
   the one for the lists) go another way, not on the same disk.
3. **On the air-gapped server**, in the bundle's folder:
   ```bash
   VYREX_BUNDLE_PUBKEY=/path/cosign.pub FEED_SIGNING_PUBKEY=RW... \
   SERVER_NAMES="10.0.0.5 vyrex.lab" bash install.sh /opt/vyrex
   ```
   It checks the signature and every file, loads the images, unpacks the lists and the model, makes
   `.env` with new random passwords and the certificates, starts everything **cut off from the
   internet** and ends with the check that proves it (docs/AIRGAP.md, section 4).
   The machine needs Docker with Compose, `openssl` and `python3`.
4. **Updates** repeat the loop. For the lists alone: `make feeds-load`.

Tried on 2026-12-27 from a small signed bundle in an empty folder, without the repository: 76 seconds
from the first command to a sealed VYREX without the AI analyst and n8n, and 18 of 18 programs sealed
with them. Before that day the bundle did not carry the files the programs mount, and the installer
started them unsealed. A full bundle with all images has not been installed yet (step `cut-install`).

> **Supply-chain controls (FR-AIR-02, `tools/airgap/supplychain.sh`).**
>
> The bundler:
>
> - pins every image to its content digest (`IMAGES.lock`);
> - re-scans every image and **fails on a fixable CRITICAL finding** unless a dated waiver
>   in `tools/airgap/vuln-waivers.txt` covers it (`SCAN-REPORT.md`);
> - writes a CycloneDX SBOM per image (`sbom/`);
> - **cosign-signs `SHA256SUMS`**, which lists every file including the model weights, so
>   one signature covers everything. Use `BUNDLE_SIGNING_KEY` plus `COSIGN_PASSWORD`, and
>   keep the private key offline.
>
> The installer refuses a bundle in any of these cases:
>
> - the bundle is unsigned;
> - it is signed by any key other than the site's (`VYREX_BUNDLE_PUBKEY`, received out of
>   band);
> - a file was altered or added;
> - an image lacks an SBOM;
> - the model weights do not match their recorded SHA-256;
> - an image tag loads to a digest other than the locked one.
>
> Before running anything from the bundle, check its signature by hand with your own
> `openssl`. That check covers `install.sh` itself (commands in its header). `make
> airgap-supplychain-test` runs 18 negative tests against these controls.

---

## 4. Bring-up checklist (Compose footprint)

```bash
# 0. Prereqs: Docker Engine + Compose plugin on Ubuntu 22.04
# 1. Secrets & PKI — DO NOT ship the dev defaults
make env                        # .env with new random passwords; the web ports listen on this machine only
make certs                      # generate the mTLS PKI (per-agent certs)
# 2. Core stack
make up
make feeds-seed                 # offline NVD/EPSS/KEV mirror
make assess                     # host state -> findings + compliance
make risk-train && make risk-score   # train + score (composite + ML + SHAP)
# 3. Turn on the tools you need (each is an opt-in profile)
docker compose -f docker-compose.yml -f docker-compose.tools.yml --profile sensors  up -d
docker compose -f docker-compose.yml -f docker-compose.tools.yml --profile scanners up -d
docker compose -f docker-compose.yml -f docker-compose.tools.yml --profile hostmon  up -d
docker compose -f docker-compose.yml -f docker-compose.tools.yml --profile intel    up -d
# 4. Verify the gap and health
make airgap-verify
curl -s localhost:8000/health/ready
```

Tool profiles: `sensors` (Suricata/Zeek), `scanners` (Trivy/Nuclei), `hostmon`
(Wazuh/Falco), `intel` (MISP/OpenCTI/Sigma). Enable only what the site will
actually feed with data — an enabled sensor with no traffic is just overhead.

### Harden before go-live (do not skip)

- [ ] Change every default password/secret in `.env`; move secrets to Vault (K3s).
- [ ] **API authentication is enforced.** It is automatic when `SOC_ENV=production`
      (or set `API_AUTH_REQUIRED=true`); the `auth_guard` middleware then requires a
      principal (Keycloak/oauth2-proxy header or a local session token) + RBAC on every
      non-public route. Verify: an unauthenticated `GET /findings` returns 401.
- [ ] TLS on the console/API ingress (not plain :3001/:8000).
- [ ] K3s: `soc-internal-ca`, `soc-api-tls`, `soc-timescale-tls` created, `deploy/databases/` applied; `make k3d-data-jobs` passes; K3s installed with `--flannel-backend=wireguard-native` (NFR-SEC-06 table in §5).
- [ ] Set TimescaleDB/OpenSearch retention to fit disk (BENCHMARKS §3).
- [ ] Configure Velero/`deploy/backup` for the stores; test a restore.
- [ ] Run `make airgap-verify` and the security-review skill; fix findings.
- [ ] Run one attack-simulation (VALIDATION-ATTACK-SIM.md) as an acceptance test.
- [ ] **Second factor for admins and approvers (FR-SEC-04).** Set `MFA_KEY` (`openssl rand
      -hex 32`); each admin/approver enrols with `POST /auth/mfa/enroll` + `/auth/mfa/confirm`
      (any authenticator app, works offline) and signs in with the code. Approvals from a
      session without a second factor are refused. For Keycloak users, require OTP for the
      SOC Admins and SOC Approvers groups in the realm.
- [ ] **No password hash below policy (FR-SEC-06 c).** Hashes are upgraded at sign-in, so an
      account that never signs in keeps a weak or legacy one; the API logs the count at
      startup. `python -m app.passwords weak-hashes` lists them (usernames and parameters,
      never a hash; exit 1 if any). `--force-reset` retires those hashes: the digest is
      replaced by a marker that nothing verifies against, the user's sessions end, sign-in
      answers 403 "ask an administrator", and it is audited. An administrator then sets a
      new password with `python -m app.passwords set-password <username>` (read from stdin).
      In K3s: `kubectl exec deploy/<release>-vyrex-api -- python -m app.passwords weak-hashes`.
- [ ] **One time source (NFR-SEC-05).** Every server and monitored host follows the site's
      internal NTP server (chrony/systemd-timesyncd; the air gap has no public pool) and
      stays within 5 s of it. Signed commands carry an issue time and agents refuse them
      outside a 2-minute skew window, so a drifting host cannot be contained. The agent
      sends its clock on every poll; the console's sidebar shows "clocks N skewed" and
      `GET /fleet/clock` lists any agent more than `CLOCK_SKEW_FLAG_S` (60 s) off.

---

## 5. Production footprint (K3s)

For HA and horizontal scale, deploy the Helm chart:

```bash
# air-gapped K3s cluster, images loaded into the local registry (see deploy/)
helm install vyrex deploy/helm/vyrex -f deploy/helm/vyrex/values.yaml
```

What K3s adds over Compose (see deploy/ and PHASE-8-NOTES):

- **Keycloak** for OIDC SSO + RBAC across the console/API.
- **HashiCorp Vault** for secrets + PKI (issues/rotates the mTLS certs).
- **CNPG / OpenSearch operators** for replicated, backed-up stores.
- **Velero** for scheduled backup/restore.
- **NetworkPolicy** to enforce the single-egress air gap in the platform itself.
- **ArgoCD** for GitOps deploys inside the gap.
- Horizontal scale-out of stateless workers — the throughput lever for large estates.

Validate the chart before a real cluster with `make k3d-smoke` (throwaway k3d).

**Availability (NFR-REL-04).** Every multi-replica component (api, console, ingest-edge,
workers) gets these from the chart's `availability.*` values:

- spread across nodes (`topologySpreadConstraints` on `kubernetes.io/hostname`);
- a PodDisruptionBudget with `minAvailable: 1`;
- a 5 s `preStop` drain delay on the HTTP-facing pods;
- eviction from an unreachable node after 30 s, instead of the default 300 s.

`make k3d-availability` measures this for the api on a 3-node k3d cluster (deploy/smoke/RESULTS.md §5).
It deploys only the chart's api Deployment and PodDisruptionBudget; the full chart and
`make demo` have not been run on a cluster.
A pod delete, a node drain and a rolling restart each lost 0 requests. A hard node loss failed
some requests for 54 s, until the node was marked NotReady, and a replacement replica was Ready
in 92 s. Use at least 3 worker nodes and `availability.whenUnsatisfiable: DoNotSchedule` for a
hard spread guarantee.

On the telemetry path, `make k3d-ingest-drain` (RESULTS.md §6) drains a node under 200
events/s. **0 accepted events were lost**, including through a hard node loss: 34,320
accepted and 34,320 in JetStream. Events in requests that failed during the node loss stay
in the agents' spools and are re-sent.

### Encryption in transit, hop by hop (NFR-SEC-06)

Every hop that carries telemetry, commands, credentials or queries is encrypted in the K3s
footprint. One secret, `soc-internal-ca` (key `ca.crt`), holds the CA bundle that verifies
the internal servers; the chart mounts it at `/etc/vyrex/ca/ca.crt` in every pod that opens
a connection (`tls.internalCA` in `values.yaml`).

| # | Hop | Carries | Protection | Where it is set |
|---|-----|---------|-----------|-----------------|
| 1 | Analyst browser → Traefik | sessions, everything on screen | HTTPS (+ OIDC forward-auth) | `ingress.tls`, `deploy/identity/` |
| 2 | Agent → Traefik (agents host) | command polls, results, hunts | HTTPS, optional client-cert mTLS | `ingress.agents` |
| 3 | Agent → ingest-edge | telemetry | mTLS + bearer token | `make certs`, `ingest-edge.yaml` |
| 4 | ingest-edge / workers → NATS | telemetry | TLS, broker CA verified | `deploy/nats/nats.conf`, `NATS_CA_FILE` |
| 4b | workers, enrichment, API → TimescaleDB | raw telemetry | TLS `verify-full`; the server rejects non-TLS logins | `deploy/databases/timescaledb.yaml` (secret `soc-timescale-tls`, SAN `timescaledb`) |
| 5 | Console nginx → API | every API call | HTTPS, verified against the internal CA | `tls.api`, `API_SCHEME`/`API_SSL_VERIFY`/`API_CA_FILE` |
| 6 | Traefik → API (`/v1/` agent route) | agent commands and results | HTTPS, verified (`ServersTransport`) | `templates/api.yaml` |
| 7 | API, workers, jobs, orchestrator → Postgres | all case data, credentials | TLS `verify-full`; the server rejects non-TLS logins | `tls.postgresSslMode` (libpq `PGSSLMODE`), CNPG `pg_hba` |
| 8 | API, workers → OpenSearch | events, queries | HTTPS, CA verified, basic auth | `OPENSEARCH_SCHEME/CA_FILE/USER/PASSWORD`; checked by `deploy/smoke/k3d-opensearch-tls.sh` |
| 9 | Postgres replicas, OpenSearch nodes | replication | TLS (operator-issued certs) | CNPG, `security.tls.transport` |
| 10 | Postgres → MinIO, Velero → MinIO | backups (every row, secrets) | HTTPS, CA verified | `postgres-cnpg.yaml` `endpointCA`, `velero-schedule.yaml` |
| 11 | feed-sync → mirror | public feed data in | HTTPS (the one egress) | `services/feed-sync` |
| 12 | Traefik → console, Traefik → oauth2-proxy, orchestrator → Ollama | pages, auth checks, LLM prompts | pod network; see below | CNI |

Row 12 are plain HTTP between pods: nginx on the console, oauth2-proxy and Ollama have no
TLS listener in this setup. Install K3s with `--flannel-backend=wireguard-native` so that
**all** pod traffic between nodes is encrypted by WireGuard; traffic between pods on the same
node never leaves the host. With that flag no hop on this table crosses a wire in clear text.

Certificates the internal CA must issue: the API (`tls.api.secretName`, SANs
`<release>-vyrex-api` and `<release>-vyrex-api.<ns>.svc`), Postgres if you do not use CNPG's own CA
(`soc-pg-rw`, `soc-pg-rw.<ns>.svc`), OpenSearch if not operator-generated, MinIO. If a
server keeps an operator-generated CA, append that CA's `ca.crt` to the `soc-internal-ca`
bundle.

**Compose footprint (one host).** Container-to-container traffic stays on one host's Docker
bridge and never crosses a wire, so it is not given TLS. The hops that do leave the host are
the analyst's browser (put the TLS reverse proxy in front of the console: checklist in §4) and
the agents (mTLS to ingest-edge). A site that splits services across machines should use the
K3s chart, which encrypts every hop above.

### Retention and encryption at rest (NFR-SEC-04)

**Retention.** Raw telemetry is kept for `retention.days` (default 90) and then purged by the
chart's `retention` CronJob (03:30 daily; `services/api/app/retention.py`). It drops whole
TimescaleDB chunks of `telemetry_raw` older than the cut-off, deletes the old rows left in the
chunk that straddles it, and deletes the matching documents from the OpenSearch telemetry
index. Findings, investigations, both audit chains and compliance evidence are not telemetry
and are never touched. Each run, including one that fails, appends a `retention_purge` (or
`retention_purge_failed`) record to the action-audit chain with the cut-off and the counts
removed, so purging is in the same tamper-evident history as every action. Preview without
deleting: `python -m app.retention --dry-run` (also audited). On the Compose footprint run it
in the API image with `TIMESCALE_DSN` set to the telemetry database.

**Encryption at rest is a property of the volume, not of VYREX.** No database here encrypts
its own files, so encrypt the disks underneath them:

| Footprint | How |
|---|---|
| Compose, one host | LUKS2 on the partition that holds Docker's data root (`/var/lib/docker`), unlocked at boot by TPM2 (`systemd-cryptenroll --tpm2-device=auto`) or a passphrase at the console |
| K3s, `local-path` volumes | the same LUKS2 partition under `/var/lib/rancher/k3s/storage` on every node that holds data |
| K3s, a CSI driver | a StorageClass with encryption on (e.g. Longhorn `encrypted: "true"` with a per-volume key Secret); set `global.storageClass` and the `storageClass` lines in `deploy/databases/*.yaml` to it |
| Backups | MinIO server-side encryption (`MINIO_KMS_SECRET_KEY`), or encrypt the bucket's disk as above |

Verify after install: `lsblk -f` shows `crypto_LUKS` under the data path, or the PVs' StorageClass
has encryption enabled. Vault holds the secrets (passwords, signing and HMAC keys) in its own
encrypted storage; they are not on these volumes in clear.

### Audit-chain anchors (FR-SEC-08)

Both audit chains are keyed and append-only, but a database superuser holding the HMAC key
could still rebuild one that verifies from genesis. Daily checkpoints, signed by an auditor
whose key never enters the cluster, are what catch that (`services/api/app/anchors.py`,
`anchors/README.md`).

1. **Write the daily checkpoint.** Turn on the chart's CronJob:
   `--set auditAnchor.checkpoint.enabled=true` (schedule `auditAnchor.checkpoint.schedule`,
   default 00:15). It runs `python -m app.anchors checkpoint <stagingPath>` in the API image
   and writes `checkpoint-<UTC time>.json` (each chain's head seq, hash and length; no
   secrets) to the `<release>-vyrex-anchor-staging` PVC, or to `auditAnchor.checkpoint.existingClaim`.
   The job has the database credentials only: no audit HMAC key, no command-signing key, and
   no auditor key. Those are the API's full `soc-db` credentials, although the job only reads
   the two chain heads. Hardening still to do: a read-only role with SELECT on `action_audit`
   and `compliance_evidence` (as `soc-db-orchestrator` does for the orchestrator).
2. **The auditor collects and signs it** on their own machine:
   `python3 tools/audit-anchor/anchor.py sign <file> <secret>` or `minisign -Sm <file>`.
   To collect from the PVC, start a short-lived pod that mounts it (the API image is already
   in the mirror) and copy the file out:
   ```bash
   kubectl -n vyrex run anchor-collect --restart=Never --image=registry.soc.local/vyrex-api:<tag> \
     --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":10001},
       "containers":[{"name":"anchor-collect","image":"registry.soc.local/vyrex-api:<tag>",
         "command":["sleep","600"],"volumeMounts":[{"name":"s","mountPath":"/staging","readOnly":true}]}],
       "volumes":[{"name":"s","persistentVolumeClaim":{"claimName":"<release>-vyrex-anchor-staging"}}]}}'
   kubectl -n vyrex wait --for=condition=Ready pod/anchor-collect
   kubectl -n vyrex cp anchor-collect:/staging ./checkpoints
   kubectl -n vyrex delete pod anchor-collect
   ```
   On a `local-path` PVC the files are also on the node under `/var/lib/rancher/k3s/storage`.
3. **The signed pair goes to write-once media** mounted read-only into the API at
   `AUDIT_ANCHOR_DIR`, with the auditor's public key in `AUDIT_ANCHOR_PUBKEY`. The chart does
   not mount that media yet; add it per site (the Compose footprint uses
   `AUDIT_ANCHOR_HOST_DIR`).
4. **Alert on a missed day.** The API exports, at `/metrics`:

   | Metric | Meaning |
   |---|---|
   | `vyrex_audit_anchor_stale{chain}` | 1 if no signed checkpoint covers the chain within `AUDIT_ANCHOR_MAX_AGE_H` (26 h) |
   | `vyrex_audit_anchor_age_hours{chain}` | hours since that chain's latest signed checkpoint |
   | `vyrex_audit_anchor_invalid_files` | checkpoint files without a valid auditor signature (unsigned or forged) |
   | `vyrex_audit_anchor_configured` | 0 if no auditor key is pinned, i.e. nothing is anchored |

   With the Prometheus Operator, `--set auditAnchor.alert.enabled=true` installs a
   PrometheusRule with three alerts (`VyrexAuditAnchorStale`, `VyrexAuditAnchorInvalidFile`,
   `VyrexAuditAnchorNotConfigured`; add `auditAnchor.alert.ruleLabels` to match your rule
   selector). With a plain Prometheus, the same expressions go in a rule file:
   `max by (chain) (vyrex_audit_anchor_stale) == 1` for 30 m,
   `max(vyrex_audit_anchor_invalid_files) > 0`, `max(vyrex_audit_anchor_configured) == 0`.
   Without Prometheus, poll `GET /response/audit/verify` and `GET /compliance/evidence/verify`
   and alert when `anchor.stale` is true or `ok` is false.

---

## 6. Agent rollout across the estate

1. Build the Linux agents from `agent/` (x86-64, ARM). Sign the release —
   reproducible build + cosign-signed `SHA256SUMS` (D-048); endpoints verify
   fail-closed before install.
2. Issue each endpoint a **client certificate** from the PKI (Vault PKI in K3s).
   The agent authenticates to ingest-edge with mTLS + a bearer token.
3. Distribute with your existing configuration management (Ansible or similar); the systemd
   unit and the installer are in `agent/packaging/`.
4. Confirm telemetry lands (console Telemetry view / `/api/telemetry/recent`)
   before declaring an endpoint onboarded.
5. **Command and hunt channel (FR-AIR-03).** Enrol each agent
   (`python -m app.agent_auth enroll <agent-id> <host>` or `POST /agents/{id}/credentials`)
   and set the agent's `API_URL=https://agents.soc.internal` (chart value `ingress.agents.host`).
   That host carries ONLY `/v1/` and is not behind the analysts' SSO; every call needs
   the agent's own credential (a client without one gets 401). Optionally require a
   client certificate as well: `ingress.agents.clientCASecret`. The API itself accepts
   connections only from the console and the ingress controller (FR-SEC-09). `make k3d-edge-policy`
   (deploy/smoke/RESULTS.md §3) checks the agents-host route and that NetworkPolicy with real
   traffic on k3d, but with an nginx stub in place of the API.
   `deploy/smoke/k3d-agent-command.sh` runs the real API and agent: the enrolled agent fetches and
   executes a signed command, and a call without its credential gets 401 (FR-AIR-03).
6. **First administrator (K3s).** On first boot one API pod creates `admin` and logs the path of the
   password file. Read it once: `kubectl -n vyrex exec <that pod> -- cat /tmp/vyrex-initial-admin-password`,
   then change it. The file is lost with the pod. Vault needs `soc/mfa` (`key`) and `soc/audit`.

---

## 7. Day-2 operations

| Task | How |
|---|---|
| Health / readiness | `curl /health` · `/health/ready`; Grafana "API metrics" dashboard |
| Feed updates (K3s) | chart `jobs.feedSync`: online weekly into the `<release>-vyrex-feeds-cache` PVC, or at an air-gap site `--from-cache` from a read-only volume with the carried, signed cache (`jobs.feedSync.cache.*` in `values.yaml`) |
| Feed updates (Compose) | re-run `mirror-sync` on staging, carry in, `docker load`, `feeds-sync` |
| Model retraining | fold analyst feedback → `make risk-train` (monthly cadence, D-notes) |
| Availability drill | `make k3d-availability` after changing node counts or the `availability.*` values: planned disruptions should lose 0 requests (deploy/smoke/RESULTS.md §5) |
| Backups | Velero schedule (K3s) / `deploy/backup` (Compose); CNPG WAL archive for PITR through the Barman Cloud Plugin (needs cert-manager; `deploy/databases/postgres-cnpg.yaml`); **test restores** (`make k3d-restore-drill`: RTO ~60 s, RPO <= 60 s on the drill data, deploy/smoke/RESULTS.md §4) |
| Capacity watch | BENCHMARKS harnesses periodically; watch worker lag + disk growth |
| Incident response | analyst-driven, signed containment with two-person approval (D-028) |
| Audit integrity | verify the hash-chained audit + compliance evidence chain |
| Audit-chain anchors | chart `auditAnchor.checkpoint.*` (off by default): the daily unsigned checkpoint lands on the `<release>-vyrex-anchor-staging` PVC; the auditor collects, signs and files it on write-once media; alert on `vyrex_audit_anchor_stale` (§5 "Audit-chain anchors") |
| Weak password hashes | `python -m app.passwords weak-hashes [--force-reset]`; the API logs the count at startup (§4 hardening) |
| Telemetry retention | chart `retention.*` (on by default): raw telemetry older than 90 days purged daily from TimescaleDB and OpenSearch, each run on the audit chain; findings and audit records kept (§5 "Retention and encryption at rest") |
| Weekly posture report | chart `reports.*` (on by default): Mondays 06:00, `findings.csv` + `report.html` per date on the `<release>-vyrex-reports` PVC. Create the `soc-reporter` Secret for a **viewer** account first (command in `values.yaml`); without it the job fails at sign-in. The API's NetworkPolicy admits the job's `reporter` pods; the job verifies the API's certificate against the internal CA |

---

## 8. Sizing worksheet (fill per site)

- Endpoints: ____  × events/endpoint/min: ____ = ingest rate ____ /sec
- Compare against measured B1 sustained rate → worker replicas needed: ____
- Retention days: ____ × GB/day (BENCHMARKS §3): ____ = telemetry disk: ____ GB
- Sensors in scope (SPAN available?): ____  Scanners: ____  Hostmon: ____
- Footprint decision: Compose (pilot) / K3s (production): ____

Take these numbers from a real BENCHMARKS run on representative hardware — do not
guess them in a proposal.
