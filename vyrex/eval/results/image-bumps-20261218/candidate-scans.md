# Candidate scans (2026-12-18, aquasec/trivy:0.58.1, CRITICAL, fixable only, registry copies, linux/arm64)

image | fixable critical | findings

postgres:16.16|1|CVE-2025-68121(stdlib)
nats:2.10.29|1|CVE-2025-68121(stdlib)
nats:2.15.4|0|
jasonish/suricata:7.0.17|1|CVE-2026-114406(ca-certificates)
grafana/grafana:11.6.16|2|CVE-2026-111497(brotli-libs) GHSA-r277-6w6q-xmqw(github.com/getkin/kin-openapi)
grafana/grafana:12.4.17|0|
timescale/timescaledb:2.29.3-pg16|1|CVE-2025-68121(stdlib)
timescale/timescaledb:2.32.3-pg16|1|CVE-2025-68121(stdlib)
n8nio/n8n:2.35.7|44|CVE-2026-111497(brotli-libs) CVE-2026-123158(openssh) CVE-2026-60002(openssh) CVE-2026-123158(openssh-client-common) CVE-2026-60002(openssh-client-common) CVE-2026-123158(openssh-client-default) CVE-2026-60002(openssh-client-default) CVE-2026-123158(openssh-keygen) CVE-2026-60002(openssh-keygen) CVE-2026-123158(openssh-server) CVE-2026-60002(openssh-server) CVE-2026-123158(openssh-server-common) CVE-2026-60002(openssh-server-common) CVE-2026-123158(openssh-sftp-server) CVE-2026-60002(openssh-sftp-server) CVE-2026-102829(@simple-git/argv-parser) CVE-2026-137199(cross-spawn) CVE-2026-106445(handlebars) CVE-2026-106446(handlebars) CVE-2026-126837(mongodb) CVE-2026-90711(proxy-addr) CVE-2026-102422(shell-quote) CVE-2026-102828(simple-git) CVE-2026-100721(vm2) CVE-2026-47686(vm2) CVE-2026-47698(vm2) CVE-2026-92934(vm2) CVE-2026-92935(vm2) CVE-2026-92938(vm2) CVE-2026-92939(vm2) CVE-2026-92940(vm2) CVE-2026-92941(vm2) CVE-2026-92944(vm2) CVE-2026-92946(vm2) CVE-2026-92947(vm2) CVE-2026-92948(vm2) CVE-2026-92951(vm2) CVE-2026-92953(vm2) CVE-2026-92954(vm2) CVE-2026-92955(vm2) CVE-2026-92956(vm2) CVE-2026-92957(vm2) CVE-2026-93605(vm2) GHSA-m5w8-4gq2-6f8x(vm2)
n8nio/n8n:2.50.16|0|
zeek/zeek:7.0.11|21|CVE-2026-111497(libbrotli1) CVE-2026-33845(libgnutls30) CVE-2026-42010(libgnutls30) CVE-2026-48930(libnode108) CVE-2026-13221(libperl5.36) CVE-2026-42496(libperl5.36) CVE-2026-8376(libperl5.36) CVE-2026-31789(libssl3) CVE-2026-48930(nodejs) CVE-2026-31789(openssl) CVE-2026-13221(perl) CVE-2026-42496(perl) CVE-2026-8376(perl) CVE-2026-13221(perl-base) CVE-2026-42496(perl-base) CVE-2026-8376(perl-base) CVE-2026-13221(perl-modules-5.36) CVE-2026-42496(perl-modules-5.36) CVE-2026-8376(perl-modules-5.36) CVE-2026-42284(python3-git) CVE-2026-78676(python3-git)
zeek/zeek:8.2.2|17|CVE-2026-111497(libbrotli1) CVE-2026-48930(libnode115) CVE-2026-13221(libperl5.40) CVE-2026-42496(libperl5.40) CVE-2026-8376(libperl5.40) CVE-2026-48930(nodejs) CVE-2026-13221(perl) CVE-2026-42496(perl) CVE-2026-8376(perl) CVE-2026-13221(perl-base) CVE-2026-42496(perl-base) CVE-2026-8376(perl-base) CVE-2026-13221(perl-modules-5.40) CVE-2026-42496(perl-modules-5.40) CVE-2026-8376(perl-modules-5.40) CVE-2026-42284(python3-git) CVE-2026-78676(python3-git)
opensearchproject/opensearch:2.19.9|2|CVE-2025-14813(org.bouncycastle:bcprov-jdk15to18) CVE-2026-8763(org.bouncycastle:bcprov-jdk15to18)
projectdiscovery/nuclei:v3.11.1|7|CVE-2026-111497(brotli-libs) CVE-2026-135736(ffmpeg-libavcodec) CVE-2026-135736(ffmpeg-libavformat) CVE-2026-135736(ffmpeg-libavutil) CVE-2026-135736(ffmpeg-libswresample) CVE-2026-115490(mbedtls3) CVE-2026-116375(mbedtls3)
opensearchproject/opensearch:3.10.1|0|

## OS-updated derived images (tools/airgap/patched, local build)

vyrex-patched-zeek|0|
vyrex-patched-nuclei|0|
vyrex-patched-suricata|0|
