# Vulnerability gate (2026-12-18T16:01:42Z, aquasec/trivy:0.58.1)

Fails the bundle on a CRITICAL finding with a fixed version available, unless a
current waiver in tools/airgap/vuln-waivers.txt covers it.

| image | fixable critical | waived | blocking |
|---|---:|---:|---|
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

images: 10; fixable critical findings: 4 (waived 0); images blocking: 3
