# FR-AIR-02 supply-chain controls: results (2026-12-18)

## 1. Negative tests: `result.md` (`make airgap-supplychain-test`)

**18 of 18 pass.** The test harness builds a small but real bundle with the same functions
that `bundle.sh` uses: two images, a stand-in model volume, `IMAGES.lock`, CycloneDX SBOMs,
`SHA256SUMS` and a cosign signature. It then runs the real `install.sh` (`VERIFY_ONLY=1`)
against each case below.

The installer refuses each of these, with a specific reason:

- an unsigned bundle;
- no trusted key given;
- the image archive swapped and the checksums re-made (refused by both the openssl and the
  cosign verifier);
- the bundle re-signed with an attacker's key;
- a file added after signing;
- a correctly signed lock that names the wrong digest;
- a missing SBOM;
- model weights whose hash differs from the manifest.

The intact bundle installs through both verifiers.

The vulnerability gate:

- blocks `alpine:3.12` (CVE-2022-37434, zlib, fixable);
- lets that finding through under a current waiver;
- blocks it again under an expired waiver, or a waiver written for another image;
- refuses to treat an empty scan as clean.

## 2. The gate on the real stack: `stack-scan-before.md`

The 24 stack images present on the dev host were scanned. The other 10 (MISP, OpenCTI,
Wazuh, Elasticsearch, Falco, RabbitMQ, MariaDB, Redis, MinIO, Trivy) are lab-profile images
that are not pulled on this laptop.

**Result: 107 fixable CRITICAL findings in 10 images, so today's full bundle would fail
the gate.**

| image | fixable critical | owner action |
|---|---:|---|
| n8nio/n8n:2.35.4 | 44 | bump n8n (openssh, brotli, ...) |
| zeek/zeek:7.0 | 21 | bump Zeek (gnutls, node, brotli, ...) |
| postgres:16.15 | 13 | newer 16.x (perl, ...) |
| grafana/grafana:11.4.0 | 7 | bump Grafana (openssl, pgx, grpc, Go stdlib) |
| opensearchproject/opensearch:2.18.0 | 7 | bump OpenSearch (netty, bouncycastle, djl) |
| projectdiscovery/nuclei:v3.11.1 | 7 | bump nuclei (ffmpeg, brotli) |
| timescale/timescaledb:2.29.2-pg16 | 3 | bump (pgx, Go stdlib) |
| nats:2.10 | 1 | newer 2.10.x / 2.11 (Go stdlib) |
| jasonish/suricata:7.0 | 1 | rebuild/bump (ca-certificates) |
| **vyrex-console** | 3 | **fixed**: `apk upgrade` in the Dockerfile; rescan shows 0 |

VYREX's own 13 images are now all clean. The 9 third-party images need version bumps.
Those change the running demo stack, so they are left for the owner: either bump each one
and re-run the demo, or add dated waivers with reasons to `tools/airgap/vuln-waivers.txt`.

Dev-host note: Docker Desktop's containerd image store cannot export some multi-arch pulls.
For those images the gate scans the registry copy pinned by the image's own RepoDigest and
platform, which is the same content. A Linux staging host exports them directly.

## 3. Follow-up: which bumps clear the gate (2026-12-18)

`../image-bumps-20261218/README.md` tests the bumps and patched images that clear 102 of
the 104 third-party findings (the console's 3 were fixed above), each on throwaway containers against VYREX's own config and suites
(`make image-bump-compat`). The decision table there is for the owner; no pin has changed.
It also scans the 10 lab-profile images a full bundle adds (78 more findings).
