#!/usr/bin/env bash
# FR-AIR-02 (a)-(d): negative tests for the offline bundle's supply-chain controls.
#
# Builds a small but real bundle with the same functions bundle.sh uses
# (tools/airgap/supplychain.sh): two images, a stand-in model volume, IMAGES.lock, SBOMs,
# SHA256SUMS and a cosign signature. Then it runs the real install.sh (VERIFY_ONLY=1) against
# a series of tampered or defective copies, and checks the vulnerability gate.
#
#   (a) signature / digest: unsigned, no trusted key, payload swapped with re-made checksums,
#       re-signed by another key, a file slipped in after signing, a lock naming the wrong
#       digest. Each must be refused; the intact bundle must pass, with both verifiers
#       (openssl, and cosign when it is installed).
#   (b) SBOMs: every image has a CycloneDX SBOM; a bundle missing one is refused.
#   (c) model weights whose hash differs from the manifest are refused.
#   (d) the gate blocks an image with a fixable CRITICAL finding (alpine:3.12, zlib
#       CVE-2022-37434), passes it under a current waiver, blocks it again once the waiver
#       expires, and passes a clean image.
#
# Needs docker and network for the first run (cosign + trivy images, trivy DB). Usage:
#   bash tools/airgap/test-supplychain.sh [RESULT_FILE]
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
ROOT="$PWD"
OUTF="${1:-}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export COSIGN_PASSWORD="test-only-$$"
. tools/airgap/supplychain.sh

IMAGES=(alpine:3 alpine:3.20)
VULN=alpine:3.12
for i in "${IMAGES[@]}" "$VULN"; do docker image inspect "$i" >/dev/null 2>&1 || docker pull -q "$i" >/dev/null; done

log() { echo "$@"; [ -n "$OUTF" ] && echo "$@" >>"$OUTF"; return 0; }
[ -n "$OUTF" ] && : >"$OUTF"
PASS=0; FAIL=0
check() {  # name expected(pass|refused) actual
  if [ "$2" = "$3" ]; then PASS=$((PASS + 1)); log "PASS  $1 ($3)"
  else FAIL=$((FAIL + 1)); log "FAIL  $1 (expected $2, got $3)"; fi
}

echo "==> keys: the site's trusted key pair, and an attacker's"
mkdir -p "$WORK/keys" "$WORK/evil"
for d in keys evil; do
  docker run --rm -u "$(id -u):$(id -g)" -e COSIGN_PASSWORD -v "$WORK/$d":/k -w /k \
    "$COSIGN_IMAGE" generate-key-pair >/dev/null 2>&1
done
PUB="$WORK/keys/cosign.pub"

echo "==> scanning + SBOMs (once; copied into every variant)"
mkdir -p "$WORK/base"
sc_lock "$WORK/base" "${IMAGES[@]}"
sc_scan_gate "$WORK/base" "${IMAGES[@]}" >/dev/null 2>&1 || true
sc_sbom "$WORK/base" "${IMAGES[@]}"
docker save "${IMAGES[@]}" | gzip -1 >"$WORK/base/images.tar.gz"

sums() { ( cd "$1" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig -print0 | sort -z \
           | xargs -0 shasum -a 256 >SHA256SUMS ); }

build() {  # NAME [defect-fn] -> a bundle as bundle.sh lays it out, signed with the site key
  local b="$WORK/$1"
  rm -rf "$b"; mkdir -p "$b/volumes" "$b/config"
  cp -R "$WORK/base/." "$b/"
  # stand-in for the LLM weights volume
  mkdir -p "$WORK/model"; head -c 65536 /dev/urandom >"$WORK/model/weights.gguf"
  tar czf "$b/volumes/vyrex_ollamadata.tar.gz" -C "$WORK/model" .
  {
    echo "VYREX offline bundle (test)"
    echo "images=${#IMAGES[@]}"
    echo "ollama_volume_sha256=$(_sc_sha256 "$b/volumes/vyrex_ollamadata.tar.gz")"
  } >"$b/MANIFEST.txt"
  cp tools/airgap/install.sh tools/airgap/supplychain.sh "$b/"
  [ -n "${2:-}" ] && "$2" "$b"        # a defect introduced BEFORE signing (builder error)
  sums "$b"
  sc_sign "$b" "$WORK/keys/cosign.key" >/dev/null
  echo "$b"
}

install_verdict() {  # BUNDLE [PUBKEY] -> pass | refused ; log tail kept for the report
  local b="$1" pub="${2-$PUB}" rc=0
  ( cd "$b" && VERIFY_ONLY=1 VYREX_BUNDLE_PUBKEY="$pub" bash ./install.sh ) >"$b.log" 2>&1 || rc=$?
  if [ "$rc" -eq 0 ] && grep -q "VERIFY_ONLY: bundle verified" "$b.log"; then echo pass; else echo refused; fi
}
reason() { grep -m1 -E '^!!|REFUSED' "$1.log" | sed 's/^!! *//' || true; }

log "# FR-AIR-02 supply-chain tests ($(date -u +%FT%TZ))"
log "cosign ${COSIGN_IMAGE##*:}, trivy ${TRIVY_IMAGE##*:}; images: ${IMAGES[*]}; vulnerable sample: ${VULN}"
log ""
log "## (a) signature and digest"

G="$(build good)"
check "intact bundle installs (openssl verifier)" pass "$(install_verdict "$G")"
grep -q "signature OK (openssl" "$G.log" || { FAIL=$((FAIL + 1)); log "FAIL  openssl verifier was not the one used"; }

# The cosign CLI path, via a wrapper that runs the pinned cosign image.
mkdir -p "$WORK/bin"
cat >"$WORK/bin/cosign" <<WRAP
#!/usr/bin/env bash
exec docker run --rm -v "$WORK":"$WORK" -w "\$PWD" "$COSIGN_IMAGE" "\$@"
WRAP
chmod +x "$WORK/bin/cosign"
v="$(PATH="$WORK/bin:$PATH" install_verdict "$G")"
check "intact bundle installs (cosign verifier)" pass "$v"
grep -q "signature OK (cosign)" "$G.log" || { FAIL=$((FAIL + 1)); log "FAIL  cosign verifier was not the one used"; }

check "no trusted key given -> refused" refused "$(install_verdict "$G" "")"
log "      reason: $(reason "$G")"

B="$(build unsigned)"; rm -f "$B/SHA256SUMS.sig"
check "unsigned bundle -> refused" refused "$(install_verdict "$B")"; log "      reason: $(reason "$B")"

# Attacker swaps the image archive for other content and re-makes SHA256SUMS to match.
B="$(build swapped)"; docker save "$VULN" | gzip -1 >"$B/images.tar.gz"; sums "$B"
check "image archive swapped, checksums re-made -> refused (openssl)" refused "$(install_verdict "$B")"
log "      reason: $(reason "$B")"
v="$(PATH="$WORK/bin:$PATH" install_verdict "$B")"
check "image archive swapped, checksums re-made -> refused (cosign)" refused "$v"

# ... and re-signs with a key of their own.
B="$(build resigned)"; docker save "$VULN" | gzip -1 >"$B/images.tar.gz"; sums "$B"
sc_sign "$B" "$WORK/evil/cosign.key" >/dev/null
check "re-signed with an attacker's key -> refused" refused "$(install_verdict "$B")"
log "      reason: $(reason "$B")"

B="$(build extra)"; echo "#!/bin/sh" >"$B/config/postinstall.sh"
check "file added after signing -> refused" refused "$(install_verdict "$B")"; log "      reason: $(reason "$B")"

wrong_digest() { sed -i.bak '1s/sha256:[0-9a-f]*/sha256:0000000000000000000000000000000000000000000000000000000000000000/' "$1/IMAGES.lock"; rm -f "$1/IMAGES.lock.bak"; }
B="$(build wrongdigest wrong_digest)"
check "lock names a different digest (signed) -> refused after load" refused "$(install_verdict "$B")"
log "      reason: $(reason "$B")"

log ""
log "## (b) SBOMs"
n=0; ok=0
for f in "$G"/sbom/*.cdx.json; do
  n=$((n + 1))
  python3 - "$f" <<'PY' && ok=$((ok + 1))
import json, sys
d = json.load(open(sys.argv[1]))
sys.exit(0 if d.get("bomFormat") == "CycloneDX" and len(d.get("components", [])) > 0 else 1)
PY
done
check "every image has a CycloneDX SBOM with components" "${#IMAGES[@]}" "$ok"
no_sbom() { rm -f "$1"/sbom/alpine_3.20.cdx.json; }
B="$(build nosbom no_sbom)"
check "an image without an SBOM (signed) -> refused" refused "$(install_verdict "$B")"; log "      reason: $(reason "$B")"

log ""
log "## (c) model weights"
other_weights() { head -c 65536 /dev/urandom >"$WORK/model/weights.gguf"; tar czf "$1/volumes/vyrex_ollamadata.tar.gz" -C "$WORK/model" .; }
B="$(build badmodel other_weights)"
check "weights differ from the manifest's sha256 (signed) -> refused" refused "$(install_verdict "$B")"
log "      reason: $(reason "$B")"

log ""
log "## (d) vulnerability gate"
gate() {  # waivers-file image... -> pass | blocked
  mkdir -p "$WORK/gate"
  if WAIVERS="$1" sc_scan_gate "$WORK/gate" "${@:2}" >/dev/null 2>&1; then echo pass; else echo blocked; fi
}
: >"$WORK/none.txt"
check "clean images pass the gate" pass "$(gate "$WORK/none.txt" "${IMAGES[@]}")"
check "fixable CRITICAL ($VULN) blocks the bundle" blocked "$(gate "$WORK/none.txt" "$VULN")"
log "      $(grep -F "$VULN" "$WORK/gate/SCAN-REPORT.md")"
echo "CVE-2022-37434 alpine:3.12 2099-12-31 test waiver, owner: test" >"$WORK/waive.txt"
check "the same finding under a current waiver passes" pass "$(gate "$WORK/waive.txt" "$VULN")"
echo "CVE-2022-37434 alpine:3.12 2020-01-01 expired waiver, owner: test" >"$WORK/expired.txt"
check "an expired waiver no longer counts" blocked "$(gate "$WORK/expired.txt" "$VULN")"
echo "CVE-2022-37434 nginx 2099-12-31 waiver for another image, owner: test" >"$WORK/other.txt"
check "a waiver for another image does not apply" blocked "$(gate "$WORK/other.txt" "$VULN")"
check "an empty image list does not count as a clean scan" blocked "$(gate "$WORK/none.txt")"

log ""
log "${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ]
