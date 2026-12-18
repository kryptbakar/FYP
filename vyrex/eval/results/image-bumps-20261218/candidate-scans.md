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

## Lab-profile images (in a full bundle, not run on the dev laptop)

Current tags:

aquasec/trivy:0.58.0 (linux/arm64)|5|CVE-2026-31789(libcrypto3) CVE-2026-31789(libssl3) CVE-2025-21613(github.com/go-git/go-git/v5) CVE-2026-33186(google.golang.org/grpc) CVE-2025-68121(stdlib)
docker.elastic.co/elasticsearch/elasticsearch:8.15.3 (linux/arm64)|7|CVE-2026-75595(io.netty:netty-handler) CVE-2025-66516(org.apache.tika:tika-core) CVE-2025-54988(org.apache.tika:tika-parser-pdf-module) CVE-2025-66516(org.apache.tika:tika-parser-pdf-module) CVE-2026-8763(org.bouncycastle:bc-fips) CVE-2025-14813(org.bouncycastle:bcprov-jdk18on) CVE-2026-8763(org.bouncycastle:bcprov-jdk18on)
falcosecurity/falco:0.39.0 (linux/arm64)|28|CVE-2026-111497(libbrotli1) CVE-2026-33845(libgnutls30) CVE-2026-42010(libgnutls30) CVE-2026-2781(libnss3) CVE-2026-13221(libperl5.36) CVE-2026-42496(libperl5.36) CVE-2026-8376(libperl5.36) CVE-2026-31789(libssl-dev) CVE-2026-31789(libssl3) CVE-2024-56171(libxml2) CVE-2024-47685(linux-libc-dev) CVE-2025-39682(linux-libc-dev) CVE-2026-139281(linux-libc-dev) CVE-2026-23112(linux-libc-dev) CVE-2026-43037(linux-libc-dev) CVE-2026-98432(linux-libc-dev) CVE-2026-99083(linux-libc-dev) CVE-2026-99362(linux-libc-dev) CVE-2026-31789(openssl) CVE-2026-13221(perl) CVE-2026-42496(perl) CVE-2026-8376(perl) CVE-2026-13221(perl-base) CVE-2026-42496(perl-base) CVE-2026-8376(perl-base) CVE-2026-13221(perl-modules-5.36) CVE-2026-42496(perl-modules-5.36) CVE-2026-8376(perl-modules-5.36)
ghcr.io/misp/misp-docker/misp-core:v2.5.53 (linux/amd64)|0|
mariadb:11.8.10 (linux/arm64)|1|CVE-2025-68121(stdlib)
opencti/platform:6.4.1 (linux/arm64)|24|CVE-2026-31789(libcrypto3) CVE-2026-31789(libssl3) CVE-2024-56171(libxml2) CVE-2025-54369(@node-saml/node-saml) CVE-2025-54419(@node-saml/node-saml) CVE-2025-54419(@node-saml/passport-saml) CVE-2026-137199(cross-spawn) CVE-2026-25896(fast-xml-parser) CVE-2025-7783(form-data) CVE-2026-41242(protobufjs) CVE-2026-90711(proxy-addr) CVE-2025-9288(sha.js) CVE-2026-9277(shell-quote) CVE-2026-59873(tar) CVE-2026-104848(tinypool) CVE-2026-104849(tinypool) CVE-2026-140097(vite) CVE-2025-24964(vitest) CVE-2026-47429(vitest) CVE-2025-29774(xml-crypto) CVE-2025-29775(xml-crypto) CVE-2026-144304(certifi) CVE-2025-68121(stdlib) CVE-2024-24790(stdlib)
pgsty/minio:RELEASE.2026-08-04T00-00-00Z (linux/arm64)|3|CVE-2026-77405(github.com/rabbitmq/amqp091-go) CVE-2026-77408(github.com/rabbitmq/amqp091-go) CVE-2026-77411(github.com/rabbitmq/amqp091-go)
rabbitmq:3.13-management (linux/arm64)|0|
redis:7.4.12-alpine (linux/arm64)|0|
wazuh/wazuh-manager:4.9.2 (linux/arm64)|10|CVE-2026-102268(PyJWT) CVE-2026-63374(anyio) CVE-2026-144304(certifi) CVE-2025-43859(h11) CVE-2026-33186(google.golang.org/grpc) CVE-2022-23806(stdlib) CVE-2023-24538(stdlib) CVE-2023-24540(stdlib) CVE-2024-24790(stdlib) CVE-2025-68121(stdlib)

Candidates:

aquasec/trivy:0.77.0 (linux/arm64)|0|
elasticsearch:9.6.0 (linux/arm64)|0|
falcosecurity/falco:0.45.2 (linux/arm64)|0|
opencti/platform:6.9.29 (linux/arm64)|14|CVE-2026-111497(brotli-libs) CVE-2026-31789(libcrypto3) CVE-2026-31789(libssl3) CVE-2026-137199(cross-spawn) CVE-2026-41242(protobufjs) CVE-2026-90711(proxy-addr) CVE-2026-9277(shell-quote) CVE-2026-59873(tar) CVE-2026-104848(tinypool) CVE-2026-104849(tinypool) CVE-2026-140097(vite) CVE-2026-47429(vitest) CVE-2026-63374(anyio) CVE-2026-144304(certifi)
wazuh/wazuh-manager:4.14.11 (linux/arm64)|9|CVE-2026-102268(PyJWT) CVE-2026-63374(anyio) CVE-2026-144304(certifi) CVE-2026-33186(google.golang.org/grpc) CVE-2022-23806(stdlib) CVE-2023-24538(stdlib) CVE-2023-24540(stdlib) CVE-2024-24790(stdlib) CVE-2025-68121(stdlib)
elasticsearch:8.19.26 (linux/arm64)|0|

Where the remaining findings are (current tags):

mariadb:11.8.10 usr/local/bin/gosu CVE-2025-68121 (newest 11.8.x)
pgsty/minio:RELEASE.2026-08-04 usr/bin/minio github.com/rabbitmq/amqp091-go v1.10.0 -> 1.13.0 (newest release)
