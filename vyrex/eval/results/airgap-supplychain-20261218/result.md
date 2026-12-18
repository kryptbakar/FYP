# FR-AIR-02 supply-chain tests (2026-12-18T13:44:07Z)
cosign v2.5.0, trivy 0.58.1; images: alpine:3 alpine:3.20; vulnerable sample: alpine:3.12

## (a) signature and digest
PASS  intact bundle installs (openssl verifier) (pass)
PASS  intact bundle installs (cosign verifier) (pass)
PASS  no trusted key given -> refused (refused)
      reason: no trusted public key: set VYREX_BUNDLE_PUBKEY to the key you received out of band
PASS  unsigned bundle -> refused (refused)
      reason: bundle is not signed (SHA256SUMS.sig missing): refusing
PASS  image archive swapped, checksums re-made -> refused (openssl) (refused)
      reason: SIGNATURE INVALID (openssl): bundle was altered or signed by another key
PASS  image archive swapped, checksums re-made -> refused (cosign) (refused)
PASS  re-signed with an attacker's key -> refused (refused)
      reason: SIGNATURE INVALID (openssl): bundle was altered or signed by another key
PASS  file added after signing -> refused (refused)
      reason: files not covered by the signature: config/postinstall.sh
PASS  lock names a different digest (signed) -> refused after load (refused)
      reason: DIGEST MISMATCH alpine:3: locked sha256:0000000000000000000000000000000000000000000000000000000000000000, loaded sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

## (b) SBOMs
PASS  every image has a CycloneDX SBOM with components (2)
PASS  an image without an SBOM (signed) -> refused (refused)
      reason: no SBOM for alpine:3.20

## (c) model weights
PASS  weights differ from the manifest's sha256 (signed) -> refused (refused)
      reason: MODEL WEIGHTS REFUSED: sha256 fb229cf2c9d3b45569a763f760eba566a6e31beaaac53b3712feae739552c1a1 does not match the manifest's f3f476e8c29aefb793c5e79656e1a906d5e8570d6948d785d1c492d14505e73f

## (d) vulnerability gate
PASS  clean images pass the gate (pass)
PASS  fixable CRITICAL (alpine:3.12) blocks the bundle (blocked)
      | `alpine:3.12` | 1 | 0 | CVE-2022-37434(zlib)  |
PASS  the same finding under a current waiver passes (pass)
PASS  an expired waiver no longer counts (blocked)
PASS  a waiver for another image does not apply (blocked)
PASS  an empty image list does not count as a clean scan (blocked)

18 passed, 0 failed
