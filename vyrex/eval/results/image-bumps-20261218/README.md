# Third-party image bumps that unblock the bundle gate (2026-12-18)

**Follows on from:** `../airgap-supplychain-20261218/` (FR-AIR-02 (d)).

## Why this exists

On the dev stack, 9 third-party images have 104 fixable CRITICAL findings, so a full `make bundle`
fails its own vulnerability gate. This folder works out which bumps clear the findings, then
tests whether each one still works with VYREX. The decision table below is the result.

## What changed, and what did not

**Not changed:** no image pin in the compose files and nothing in the demo stack. Taking a bump
is the owner's call.

**Two config fixes were applied** (details under "Air-gap finding"):
- Grafana's phone-home settings are turned off.
- The empty provisioning directories that Grafana 12 expects now exist.

**How to reproduce:** `make image-bump-compat`. It uses throwaway containers and volumes
(prefix `vyrexcompat`) and only reads the live stack.

**Result:** 38 of 38 checks pass. Raw output is in `result.md` and `detail.log`.

## Decision table

| Image now | Proposed | Fixable CRITICAL (now → proposed) | Size of change | Compatibility evidence | What remains |
|---|---|---:|---|---|---|
| `postgres:16.15` | `postgres:16.16` | 13 → 1 | patch release | API, workers, enrichment and feeds suites (454 tests) pass on the old image. The same volume is then upgraded in place, a marker row survives, and the same suites pass again. | `gosu` (Go stdlib), see "Waivers" |
| `timescale/timescaledb:2.29.2-pg16` | `2.29.3-pg16` | 3 → 1 | patch release, plus `ALTER EXTENSION timescaledb UPDATE` in each database | Upgraded in place with the step above (2.29.2 → 2.29.3). A hypertable marker survives and the suites pass. | `gosu`, as above |
| `nats:2.10` | `nats:2.15.4` | 1 → 0 | minor (2.10 → 2.15) | `deploy/nats/nats.conf` per-service permission suite passes 26/26 over TLS. The isolated ingest pipeline loses nothing: 4,000 events at 200/s and 20,000 at 1,000/s, p95 43 ms and 50 ms. | none |
| `grafana/grafana:11.4.0` | `12.4.17` | 7 → 0 | major (11 → 12) | Repo provisioning gives 3/3 dashboards and 4/4 datasources with **no network**, and 0 error lines in the log. | none |
| `n8nio/n8n:2.35.4` | `2.50.16` | 44 → 0 | minor (2.35 → 2.50) | A copy of the live n8n data, with the repo's 11 workflows imported on 2.35.4, migrates in place on 2.50.16: 11/11 workflows, exported intact. No network. | none |
| `opensearchproject/opensearch:2.18.0` | **`3.10.1`**, or `2.19.9` | 7 → **0** (or 2) | major (or minor) | For both versions, a 2.18.0 index made with the workers' own mapping is readable after an in-place upgrade. VYREX's real request shapes work: the log search (`query_string` on `*`, sort on `ingested_at`), the Sigma aggregation down to `payload.remote_ip.keyword` and `remote_port`, the retention purge (`HEAD`, `_count`, `_delete_by_query`), and a fresh index. | 2.19.9 keeps two `bcprov` jar findings |
| `zeek/zeek:7.0` | `tools/airgap/patched/zeek` (7.0.11 + Debian updates) | 21 → 0 | rebuild per bundle | Same `conn.log` on the test pcap as upstream. | upstream 7.0.11 and 8.2.2 still have 21 and 17 |
| `projectdiscovery/nuclei:v3.11.1` | `tools/airgap/patched/nuclei` (+ Alpine updates) | 7 → 0 | rebuild per bundle | The binary runs offline and validates a template. | no newer upstream release exists |
| `jasonish/suricata:7.0` | `tools/airgap/patched/suricata` (7.0.17 + AlmaLinux updates) | 1 → 0 | rebuild per bundle | Same alerts on the test pcap (2) as upstream. | upstream 7.0.17 still has 1 |

**With the proposed set** (OpenSearch 3.10.1):
- the gate drops from **104 findings in 9 blocking images to 2 findings in 2 images** (the first
  report's 107 included 3 in `vyrex-console`, which were fixed then);
- both remaining findings are the same `gosu` binary;
- with the two proposed waivers accepted, a full bundle passes the gate.

**Why the smaller in-line patch bumps were not chosen:** they do not clear the findings.

| Smaller bump | Still has |
|---|---|
| `nats:2.10.29` | a Go stdlib finding in `nats-server` itself |
| `grafana:11.6.16` | 2 findings |
| `n8n:2.35.7` | the same 44 |
| `zeek:7.0.11` | the same 21 |

See `candidate-scans.md` for every candidate scanned.

## The rest of a full bundle: lab-profile images

A full `make bundle` takes every compose profile. That adds 10 lab images (threat intel, host
monitoring, runtime, scanners) that the dev laptop never pulls, so the first gate run did not
see them. Their registry copies were scanned too (`candidate-scans.md`):

| Image now | Fixable CRITICAL | Best candidate | Then | Notes |
|---|---:|---|---:|---|
| `ghcr.io/misp/misp-docker/misp-core:v2.5.53` | 0 | keep | 0 | |
| `rabbitmq:3.13-management` | 0 | keep | 0 | |
| `redis:7.4.12-alpine` | 0 | keep | 0 | |
| `aquasec/trivy:0.58.0` (scanner server) | 5 | `0.77.0` | 0 | **Tested here:** with no network it reads the mirrored vulnerability DB, and `enrichment`'s `parse_trivy` reads its report into the same findings as 0.58's. |
| `elasticsearch:8.15.3` (OpenCTI's store) | 7 | `8.19.26` (same major) | 0 | 9.6.0 is also clean, but OpenCTI 6.x pins Elasticsearch 8. |
| `falcosecurity/falco:0.39.0` | 28 | `0.45.2` | 0 | Needs the lab kernel to run. The JSON event format is checked by the sensor-bridge fixtures. |
| `mariadb:11.8.10` (MISP's DB) | 1 | none newer | 1 | `gosu` again, same reasoning as Postgres. |
| `pgsty/minio:RELEASE.2026-08-04…` | 3 | none newer | 3 | `amqp091-go` inside the MinIO binary, used only for AMQP bucket notifications, which VYREX does not configure. |
| `opencti/platform:6.4.1` | 24 | `6.9.29` | 14 | Remaining findings are in OpenCTI's own npm dependencies (SAML, cross-spawn, …) plus Alpine libraries. The platform, worker and connectors must move together. |
| `wazuh/wazuh-manager:4.9.2` | 10 | `4.14.11` | 9 | Remaining findings are in Wazuh's embedded Python packages and Go stdlib. Only upstream can fix them. |

**Whole bundle today:** 104 + 78 = **182** fixable criticals in 16 images.

**With every clean candidate above:** 2 + 1 + 3 + 14 + 9 = **29**. These sit in `gosu` ×3 and
MinIO's AMQP library, which the proposed waivers can cover, and in OpenCTI and Wazuh, which
only upstream can fix.

**For OpenCTI and Wazuh there are two honest options:**
- add dated waivers and accept the risk, or
- leave those profiles out of the air-gapped bundle until upstream fixes them. `bundle.sh` already
  supports this, for example `PROFILES="tools sensors scanners runtime agent feeds ml agentic"`
  with `intel` and `hostmon` left out. `MANIFEST.txt` records which profiles went in.

**Not tested on this laptop:** OpenCTI, MISP, Wazuh and Elasticsearch need several GB of RAM
together. Their bumps belong with the lab run (plan items 20–22).

## Waivers (proposed, NOT active)

`tools/airgap/vuln-waivers.txt` ends with two commented-out lines for CVE-2025-68121, one for
each image's `gosu`.

`gosu` is what the official entrypoint runs once, as root, to drop to the `postgres` user
before starting the server. It opens no socket and reads no untrusted input. Upstream has not
rebuilt it.

Remove the leading `#` to accept a waiver. It expires on 2027-03-31.

## Air-gap finding: Grafana phoned home

With no network, Grafana 11.4.0, the image the demo runs today, logged 8 errors at start-up.
Each was a call it tried to make to the internet:
- update check;
- plugin-update check;
- plugin signing keys;
- Angular detector patterns;
- a background install of "preinstalled" plugins from grafana.com (four plugins on 12.x).

None of this is visible on a connected laptop. Inside the gap it means failed outbound calls,
which `tools/airgap/verify-egress.sh` would flag.

**Fixes applied:**
- `docker-compose.yml` now turns these calls off (`GF_ANALYTICS_*`,
  `GF_PLUGINS_PREINSTALL_DISABLED`, `GF_PLUGINS_PUBLIC_KEY_RETRIEVAL_DISABLED`, the news feed,
  and the dynamic Angular patterns toggle).
- `grafana/provisioning/{alerting,plugins}/` exist, so Grafana no longer logs that they are
  missing.

**After the fixes:**
- Grafana 12.4.17 logs **0 errors**.
- 11.4.0 logs only its own `xychart already registered` bug, which 12.x fixes.
- The live Grafana was recreated with the new settings and serves HTTP 200.

## Not covered here (check when bumping)

- **OpenSearch 3 with the security plugin on.** Production runs it through the operator with
  TLS (`deploy/databases/opensearch-cluster.yaml`). These tests ran with security off, as in
  the compose stack.
- **Grafana 12 inside the console's iframe** (the Dashboards view). Provisioning and the API
  were tested; the UI was not.
- **Running n8n workflows end to end.** Their nodes call the API and mailpit. Import, migration
  and export were tested.
- **The Helm chart and CNPG pins.** These were not re-pinned; the chart uses its own Postgres
  operator image.

## How to apply a bump (owner)

1. Change the tag in `docker-compose.yml`, `docker-compose.n8n.yml` or
   `docker-compose.tools.yml`.
2. Run `docker compose up -d <service>`.
3. For TimescaleDB only, run `psql -X -c "ALTER EXTENSION timescaledb UPDATE"` in every
   database that has the extension: `soc_telemetry` and the test databases.
4. For the patched tool images, point the service at `build: tools/airgap/patched/<name>`, or
   let `bundle.sh` build them on the staging host.
5. Re-run `make image-bump-compat`, then a full `make bundle`.
