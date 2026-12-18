# Vulnerability gate (2026-12-18T13:23:59Z, aquasec/trivy:0.58.1)

Fails the bundle on a CRITICAL finding with a fixed version available, unless a
current waiver in tools/airgap/vuln-waivers.txt covers it.

| image | fixable critical | waived | blocking |
|---|---:|---:|---|
| `axllent/mailpit:v1.30.7` | 0 | 0 | none |
| `grafana/grafana:11.4.0` | 7 | 0 | CVE-2026-31789(libcrypto3) CVE-2026-31789(libssl3) GHSA-r277-6w6q-xmqw(github.com/getkin/kin-openapi) CVE-2026-33815(github.com/jackc/pgx/v5) CVE-2026-33816(github.com/jackc/pgx/v5) CVE-2026-33186(google.golang.org/grpc) CVE-2025-68121(stdlib)  |
| `jasonish/suricata:7.0` | 1 | 0 | CVE-2026-114406(ca-certificates)  |
| `n8nio/n8n:2.35.4` | 44 | 0 | CVE-2026-111497(brotli-libs) CVE-2026-123158(openssh) CVE-2026-60002(openssh) CVE-2026-123158(openssh-client-common) CVE-2026-60002(openssh-client-common) CVE-2026-123158(openssh-client-default) CVE-2026-60002(openssh-client-default) CVE-2026-123158(openssh-keygen) CVE-2026-60002(openssh-keygen) CVE-2026-123158(openssh-server) CVE-2026-60002(openssh-server) CVE-2026-123158(openssh-server-common) CVE-2026-60002(openssh-server-common) CVE-2026-123158(openssh-sftp-server) CVE-2026-60002(openssh-sftp-server) CVE-2026-102829(@simple-git/argv-parser) CVE-2026-137199(cross-spawn) CVE-2026-106445(handlebars) CVE-2026-106446(handlebars) CVE-2026-126837(mongodb) CVE-2026-90711(proxy-addr) CVE-2026-102422(shell-quote) CVE-2026-102828(simple-git) CVE-2026-100721(vm2) CVE-2026-47686(vm2) CVE-2026-47698(vm2) CVE-2026-92934(vm2) CVE-2026-92935(vm2) CVE-2026-92938(vm2) CVE-2026-92939(vm2) CVE-2026-92940(vm2) CVE-2026-92941(vm2) CVE-2026-92944(vm2) CVE-2026-92946(vm2) CVE-2026-92947(vm2) CVE-2026-92948(vm2) CVE-2026-92951(vm2) CVE-2026-92953(vm2) CVE-2026-92954(vm2) CVE-2026-92955(vm2) CVE-2026-92956(vm2) CVE-2026-92957(vm2) CVE-2026-93605(vm2) GHSA-m5w8-4gq2-6f8x(vm2)  |
| `nats:2.10` | 1 | 0 | CVE-2025-68121(stdlib)  |
| `ollama/ollama:0.32.14` | 0 | 0 | none |
| `opensearchproject/opensearch:2.18.0` | 7 | 0 | CVE-2025-0851(ai.djl:api) CVE-2026-75595(io.netty:netty-handler) CVE-2026-8763(org.bouncycastle:bc-fips) CVE-2025-14813(org.bouncycastle:bcprov-jdk15to18) CVE-2026-8763(org.bouncycastle:bcprov-jdk15to18) CVE-2025-14813(org.bouncycastle:bcprov-jdk18on) CVE-2026-8763(org.bouncycastle:bcprov-jdk18on)  |
| `postgres:16.15` | 13 | 0 | CVE-2026-13221(libperl5.40) CVE-2026-42496(libperl5.40) CVE-2026-8376(libperl5.40) CVE-2026-13221(perl) CVE-2026-42496(perl) CVE-2026-8376(perl) CVE-2026-13221(perl-base) CVE-2026-42496(perl-base) CVE-2026-8376(perl-base) CVE-2026-13221(perl-modules-5.40) CVE-2026-42496(perl-modules-5.40) CVE-2026-8376(perl-modules-5.40) CVE-2025-68121(stdlib)  |
| `projectdiscovery/nuclei:v3.11.1` | 7 | 0 | CVE-2026-111497(brotli-libs) CVE-2026-135736(ffmpeg-libavcodec) CVE-2026-135736(ffmpeg-libavformat) CVE-2026-135736(ffmpeg-libavutil) CVE-2026-135736(ffmpeg-libswresample) CVE-2026-115490(mbedtls3) CVE-2026-116375(mbedtls3)  |
| `timescale/timescaledb:2.29.2-pg16` | 3 | 0 | CVE-2025-68121(stdlib) CVE-2026-33815(github.com/jackc/pgx/v5) CVE-2026-33816(github.com/jackc/pgx/v5)  |
| `vyrex-agent` | 0 | 0 | none |
| `vyrex-api` | 0 | 0 | none |
| `vyrex-console` | 3 | 0 | CVE-2026-111497(brotli-libs) CVE-2026-31789(libcrypto3) CVE-2026-31789(libssl3)  |
| `vyrex-enrichment` | 0 | 0 | none |
| `vyrex-fake-producer` | 0 | 0 | none |
| `vyrex-feed-sync` | 0 | 0 | none |
| `vyrex-ingest-edge` | 0 | 0 | none |
| `vyrex-intel-enricher` | 0 | 0 | none |
| `vyrex-investigation-orchestrator` | 0 | 0 | none |
| `vyrex-risk-engine` | 0 | 0 | none |
| `vyrex-sensor-bridge` | 0 | 0 | none |
| `vyrex-wazuh-bridge` | 0 | 0 | none |
| `vyrex-workers` | 0 | 0 | none |
| `zeek/zeek:7.0` | 21 | 0 | CVE-2026-111497(libbrotli1) CVE-2026-33845(libgnutls30) CVE-2026-42010(libgnutls30) CVE-2026-48930(libnode108) CVE-2026-13221(libperl5.36) CVE-2026-42496(libperl5.36) CVE-2026-8376(libperl5.36) CVE-2026-31789(libssl3) CVE-2026-48930(nodejs) CVE-2026-31789(openssl) CVE-2026-13221(perl) CVE-2026-42496(perl) CVE-2026-8376(perl) CVE-2026-13221(perl-base) CVE-2026-42496(perl-base) CVE-2026-8376(perl-base) CVE-2026-13221(perl-modules-5.36) CVE-2026-42496(perl-modules-5.36) CVE-2026-8376(perl-modules-5.36) CVE-2026-42284(python3-git) CVE-2026-78676(python3-git)  |

images: 24; fixable critical findings: 107 (waived 0); images blocking: 10
