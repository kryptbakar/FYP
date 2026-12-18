# Image bump compatibility (2026-12-18T15:54:39Z)

Sections: db nats grafana n8n opensearch tools gate. Throwaway containers only; details in detail.log.


## Postgres postgres:16.15 -> postgres:16.16, TimescaleDB timescale/timescaledb:2.29.2-pg16 -> timescale/timescaledb:2.29.3-pg16 (in place)

PASS  old images healthy
PASS  old: workers suite (19 passed in 1.09s)
PASS  old: enrichment suite (100 passed in 33.84s)
PASS  old: feeds suite (58 passed in 1.85s)
PASS  old: api suite (277 passed, 2 skipped in 54.80s)
PASS  new images healthy on the old volumes
      postgres now: 16.16 (Debian 16.16-1.pgdg13+1)
PASS  ALTER EXTENSION timescaledb UPDATE in every database (2.29.2 -> 2.29.3)
PASS  postgres marker row survived
PASS  timescale hypertable marker survived
PASS  new: workers suite (19 passed in 0.51s)
PASS  new: enrichment suite (100 passed in 30.93s)
PASS  new: feeds suite (58 passed in 0.70s)
PASS  new: api suite (277 passed, 2 skipped in 10.21s)

## NATS nats:2.15.4: deploy/nats/nats.conf permissions

PASS  per-service permission suite on nats:2.15.4 (26 passed in 55.00s)

## NATS nats:2.15.4: isolated ingest pipeline (edge -> JetStream -> workers -> Timescale)

      rate 200/s: accepted 4000, stored 4000, lost 0, p95 42.7 ms
      rate 1000/s: accepted 20000, stored 20000, lost 0, p95 50.3 ms
PASS  pipeline through nats:2.15.4: 0 lost

## Grafana: repo provisioning with no network

PASS  grafana/grafana:11.4.0: 3/3 dashboards and 4/4 datasources provisioned
      grafana/grafana:11.4.0: 2 error lines in the log (no network: anything that phones home logs an error)
        1 plugins.initialization: Could not initialize plugin
        1 plugins.registration: Could not register plugin
PASS  grafana/grafana:12.4.17: 3/3 dashboards and 4/4 datasources provisioned
      grafana/grafana:12.4.17: 0 error lines in the log (no network: anything that phones home logs an error)

## n8n n8nio/n8n:2.35.4 -> n8nio/n8n:2.50.16: a copy of the live data, upgraded in place, no network

PASS  n8nio/n8n:2.35.4 on a copy of the live data: 0 live + 11 repo workflows
PASS  n8nio/n8n:2.50.16 migrated the same volume in place: 11/11 workflows
PASS  n8nio/n8n:2.50.16: an imported workflow exports intact

## OpenSearch opensearchproject/opensearch:2.18.0 -> each candidate, in place, no network

      opensearchproject/opensearch:2.19.9 reports version 2.19.9
PASS  opensearchproject/opensearch:2.19.9 reads opensearchproject/opensearch:2.18.0's index (2 docs)
PASS  opensearchproject/opensearch:2.19.9: term query on host.hostname + ip range still work
PASS  opensearchproject/opensearch:2.19.9: log search (query_string on *, term kind, range + sort on ingested_at)
PASS  opensearchproject/opensearch:2.19.9: Sigma aggregation host -> payload.remote_ip.keyword -> remote_port
PASS  opensearchproject/opensearch:2.19.9: retention purge (HEAD, _count, _delete_by_query refresh+conflicts)
PASS  opensearchproject/opensearch:2.19.9: the workers' mapping creates a fresh index
      opensearchproject/opensearch:3.10.1 reports version 3.10.1
PASS  opensearchproject/opensearch:3.10.1 reads opensearchproject/opensearch:2.18.0's index (2 docs)
PASS  opensearchproject/opensearch:3.10.1: term query on host.hostname + ip range still work
PASS  opensearchproject/opensearch:3.10.1: log search (query_string on *, term kind, range + sort on ingested_at)
PASS  opensearchproject/opensearch:3.10.1: Sigma aggregation host -> payload.remote_ip.keyword -> remote_port
PASS  opensearchproject/opensearch:3.10.1: retention purge (HEAD, _count, _delete_by_query refresh+conflicts)
PASS  opensearchproject/opensearch:3.10.1: the workers' mapping creates a fresh index

## Patched sensor and scanner images (tools/airgap/patched)

PASS  build vyrex-patched-zeek
PASS  build vyrex-patched-nuclei
PASS  build vyrex-patched-suricata
PASS  zeek: same conn.log on the test pcap (1 records)
PASS  suricata: same alerts on the test pcap (2)
PASS  nuclei: patched binary runs and validates a template offline

## The bundle's vulnerability gate over the proposed set

      images: 10; fixable critical findings: 4 (waived 0); images blocking: 3
      | `postgres:16.16` | 1 | 0 | CVE-2025-68121(stdlib)  |
      | `timescale/timescaledb:2.29.3-pg16` | 1 | 0 | CVE-2025-68121(stdlib)  |
      | `nats:2.15.4` | 0 | 0 | none |
      | `grafana/grafana:12.4.17` | 0 | 0 | none |
      | `n8nio/n8n:2.50.16` | 0 | 0 | none |
      | `opensearchproject/opensearch:2.19.9` | 2 | 0 | CVE-2025-14813(org.bouncycastle:bcprov-jdk15to18) CVE-2026-8763(org.bouncycastle:bcprov-jdk15to18)  |
      | `opensearchproject/opensearch:3.10.1` | 0 | 0 | none |
      | `vyrex-patched-zeek:compat` | 0 | 0 | none |
      | `vyrex-patched-nuclei:compat` | 0 | 0 | none |
      | `vyrex-patched-suricata:compat` | 0 | 0 | none |

0 failure(s)
