# shellcheck shell=bash
# =====================================================================
# FR-AIR-02 supply-chain controls for the offline bundle, shared by bundle.sh (build side),
# install.sh (install side) and test-supplychain.sh (the negative tests). Source it; it
# defines functions only.
#
# Build side (connected staging host), in this order:
#   sc_lock      OUT img...   IMAGES.lock: every image pinned to its content digest (image ID)
#   sc_scan_gate OUT img...   re-scan every image; FAIL on a fixable CRITICAL finding unless a
#                             current waiver in tools/airgap/vuln-waivers.txt covers it
#   sc_sbom      OUT img...   a CycloneDX SBOM per image -> sbom/
#   (bundle.sh writes images, volumes, manifest and SHA256SUMS)
#   sc_sign      OUT KEY      cosign signature over SHA256SUMS -> SHA256SUMS.sig
#
# SHA256SUMS lists every file in the bundle: the images, the model volume, the lock and the
# SBOMs. Signing it therefore signs all of them. The signature is checked against a public
# key the site received OUT OF BAND. A key carried inside the bundle would prove nothing: a
# tamperer would replace it too.
#
# Install side (inside the gap, before anything is loaded):
#   sc_verify_signature DIR PUBKEY   cosign if installed, else openssl: same ECDSA-P256/SHA-256
#   sc_verify_contents  DIR          SHA256SUMS, an SBOM for every locked image, model hash
#   sc_verify_loaded    DIR          after docker load: each tag resolves to the locked digest
# Each prints the reason and returns non-zero on failure; callers abort.
#
# Tools run as containers on the build side (no host installs). Pin with COSIGN_IMAGE and
# TRIVY_IMAGE. Trivy's vulnerability DB is cached in the TRIVY_CACHE volume.
# =====================================================================

COSIGN_IMAGE="${COSIGN_IMAGE:-ghcr.io/sigstore/cosign/cosign:v2.5.0}"
TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:0.58.1}"
TRIVY_CACHE="${TRIVY_CACHE:-vyrex-bundle-trivy-cache}"
SC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WAIVERS="${WAIVERS:-$SC_DIR/vuln-waivers.txt}"

_sc_safe() { printf '%s' "$1" | tr '/:@' '___'; }   # image ref -> file name

_sc_trivy() {  # trivy against the local Docker daemon's images
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
    -v "${TRIVY_CACHE}:/root/.cache/trivy" "${TRIVY_IMAGE}" "$@"
}

# Scan a LOCAL image; if the daemon cannot export it (Docker Desktop's containerd store keeps
# only one platform of a multi-arch pull, and the export then fails), scan the registry copy
# pinned by the image's own RepoDigest and platform: the same content by construction.
_sc_trivy_image() {  # trivy-args... IMAGE
  local img="${@: -1}"
  local n=$(($# - 1))
  local args=("${@:1:$n}")
  _sc_trivy image "${args[@]}" "$img" 2>/dev/null && return 0
  local rd plat
  rd="$(docker image inspect --format '{{index .RepoDigests 0}}' "$img" 2>/dev/null || true)"
  plat="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$img" 2>/dev/null || true)"
  [ -n "$rd" ] || return 1
  case "$plat" in /|"") plat="$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')" ;; esac
  echo "    ($img: local export failed; scanning the registry copy pinned at $rd, $plat)" >&2
  _sc_trivy image --image-src remote --platform "$plat" "${args[@]}" "$rd"
}

sc_lock() {  # OUT img... -> OUT/IMAGES.lock  ("<ref> <sha256:image-id>" per line)
  local out="$1"; shift
  : >"$out/IMAGES.lock"
  local img id
  for img in "$@"; do
    id="$(docker image inspect --format '{{.Id}}' "$img")" || { echo "!! cannot inspect $img" >&2; return 1; }
    printf '%s %s\n' "$img" "$id" >>"$out/IMAGES.lock"
  done
  echo "    locked $# image(s) to their content digests"
}

# Waiver lines: CVE-ID  IMAGE-SUBSTRING  YYYY-MM-DD(expiry)  reason...
# A waiver past its expiry no longer counts, so accepted risk is re-decided, not forgotten.
_sc_waived() {  # cve image -> 0 if a current waiver covers it
  local cve="$1" img="$2" today; today="$(date -u +%F)"
  [ -f "$WAIVERS" ] || return 1
  awk -v c="$cve" -v i="$img" -v t="$today" '
    /^[[:space:]]*(#|$)/ { next }
    $1 == c && index(i, $2) > 0 && $3 >= t { found = 1 }
    END { exit found ? 0 : 1 }' "$WAIVERS"
}

sc_scan_gate() {  # OUT img... -> OUT/SCAN-REPORT.md; non-zero on any unwaived fixable CRITICAL
  local out="$1"; shift
  [ "$#" -gt 0 ] || { echo "!! vulnerability gate given no images: refusing to pass an empty scan" >&2; return 1; }
  local img json blocked=0 total=0 waived=0
  {
    echo "# Vulnerability gate ($(date -u +%FT%TZ), ${TRIVY_IMAGE})"
    echo ""
    echo "Fails the bundle on a CRITICAL finding with a fixed version available, unless a"
    echo "current waiver in tools/airgap/vuln-waivers.txt covers it."
    echo ""
    echo "| image | fixable critical | waived | blocking |"
    echo "|---|---:|---:|---|"
  } >"$out/SCAN-REPORT.md"
  for img in "$@"; do
    # vuln scanner only (the secret scanner walks every large binary and is not what this
    # gate decides on); a scan that fails BLOCKS, fail-closed, and the rest still get scanned.
    local found=0 w=0 blocking=""
    if ! json="$(_sc_trivy_image --quiet --scanners vuln --timeout 30m --severity CRITICAL \
                 --ignore-unfixed --format json "$img")"; then
      echo "| \`$img\` | ? | 0 | SCAN FAILED |" >>"$out/SCAN-REPORT.md"
      echo "    BLOCK $img: scan failed" >&2
      blocked=$((blocked + 1)); continue
    fi
    while read -r cve pkg; do
      [ -n "$cve" ] || continue
      found=$((found + 1))
      if _sc_waived "$cve" "$img"; then w=$((w + 1)); else blocking="${blocking}${cve}(${pkg}) "; fi
    done < <(printf '%s' "$json" | python3 -c '
import json, sys
seen = set()
for r in json.load(sys.stdin).get("Results") or []:
    for v in r.get("Vulnerabilities") or []:
        k = (v["VulnerabilityID"], v["PkgName"])
        if k not in seen:
            seen.add(k); print(*k)')
    total=$((total + found)); waived=$((waived + w))
    echo "| \`$img\` | $found | $w | ${blocking:-none} |" >>"$out/SCAN-REPORT.md"
    if [ -n "$blocking" ]; then
      blocked=$((blocked + 1))
      echo "    BLOCK $img: $blocking" >&2
    fi
  done
  echo "" >>"$out/SCAN-REPORT.md"
  echo "images: $#; fixable critical findings: $total (waived $waived); images blocking: $blocked" >>"$out/SCAN-REPORT.md"
  echo "    scanned $# image(s): $total fixable critical finding(s), $waived waived, $blocked image(s) blocking"
  [ "$blocked" -eq 0 ]
}

sc_sbom() {  # OUT img... -> OUT/sbom/<image>.cdx.json
  local out="$1"; shift
  mkdir -p "$out/sbom"
  local img f
  for img in "$@"; do
    f="$out/sbom/$(_sc_safe "$img").cdx.json"
    _sc_trivy_image --quiet --timeout 30m --format cyclonedx "$img" >"$f" && [ -s "$f" ] \
      || { echo "!! SBOM failed for $img" >&2; rm -f "$f"; return 1; }
  done
  echo "    $# SBOM(s) (CycloneDX)"
}

sc_sign() {  # OUT KEY -> OUT/SHA256SUMS.sig (KEY: cosign private key; COSIGN_PASSWORD in env)
  local out="$1" key="$2"
  [ -f "$key" ] || { echo "!! signing key not found: $key" >&2; return 1; }
  local kd; kd="$(cd "$(dirname "$key")" && pwd)"
  docker run --rm -u "$(id -u):$(id -g)" -e COSIGN_PASSWORD \
    -v "$(cd "$out" && pwd)":/b -v "$kd":/k:ro "$COSIGN_IMAGE" \
    sign-blob --yes --tlog-upload=false --key "/k/$(basename "$key")" \
    --output-signature /b/SHA256SUMS.sig /b/SHA256SUMS >/dev/null 2>&1 \
    || { echo "!! signing failed" >&2; return 1; }
  echo "    signed SHA256SUMS (cosign, offline key)"
}

sc_verify_signature() {  # DIR PUBKEY
  local dir="$1" pub="$2"
  [ -n "$pub" ] && [ -f "$pub" ] || {
    echo "!! no trusted public key: set VYREX_BUNDLE_PUBKEY to the key you received out of band" >&2
    return 1; }
  [ -f "$dir/SHA256SUMS" ] && [ -f "$dir/SHA256SUMS.sig" ] || {
    echo "!! bundle is not signed (SHA256SUMS.sig missing): refusing" >&2; return 1; }
  if command -v cosign >/dev/null 2>&1; then
    cosign verify-blob --key "$pub" --insecure-ignore-tlog \
      --signature "$dir/SHA256SUMS.sig" "$dir/SHA256SUMS" >/dev/null 2>&1 \
      || { echo "!! SIGNATURE INVALID (cosign): bundle was altered or signed by another key" >&2; return 1; }
    echo "    signature OK (cosign)"
  else
    # cosign signs SHA-256 with ECDSA P-256 and writes the DER signature base64-encoded, so
    # openssl, present on every install host, checks the same signature with no extra tool.
    local der; der="$(mktemp)"
    if ! base64 -d <"$dir/SHA256SUMS.sig" >"$der" 2>/dev/null \
       || ! openssl dgst -sha256 -verify "$pub" -signature "$der" "$dir/SHA256SUMS" >/dev/null 2>&1; then
      rm -f "$der"
      echo "!! SIGNATURE INVALID (openssl): bundle was altered or signed by another key" >&2
      return 1
    fi
    rm -f "$der"
    echo "    signature OK (openssl, cosign key)"
  fi
}

_sc_sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

sc_verify_contents() {  # DIR: checksums, SBOM coverage, model hash
  local dir="$1"
  ( cd "$dir" && if command -v sha256sum >/dev/null 2>&1; then sha256sum -c SHA256SUMS --quiet; \
                 else shasum -a 256 -c SHA256SUMS --quiet; fi ) \
    || { echo "!! INTEGRITY CHECK FAILED: a file does not match the signed SHA256SUMS" >&2; return 1; }
  # Every file must be listed: a file added after signing is not covered by the signature.
  local unlisted
  unlisted="$(cd "$dir" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig | sed 's|^\./||' | sort \
              | comm -23 - <(sed 's/^[0-9a-f]*  *\**//; s|^\./||' SHA256SUMS | sort))"
  [ -z "$unlisted" ] || { echo "!! files not covered by the signature: $unlisted" >&2; return 1; }
  echo "    integrity OK (every file listed and matching)"
  [ -f "$dir/IMAGES.lock" ] || { echo "!! IMAGES.lock missing" >&2; return 1; }
  local img id missing=0 n=0
  while read -r img id; do
    n=$((n + 1))
    [ -s "$dir/sbom/$(_sc_safe "$img").cdx.json" ] || { echo "!! no SBOM for $img" >&2; missing=$((missing + 1)); }
  done <"$dir/IMAGES.lock"
  [ "$missing" -eq 0 ] || return 1
  echo "    SBOM present for $n/$n images"
  local want have vol="$dir/volumes/vyrex_ollamadata.tar.gz"
  want="$(sed -n 's/^ollama_volume_sha256=//p' "$dir/MANIFEST.txt" 2>/dev/null)"
  if [ -f "$vol" ]; then
    have="$(_sc_sha256 "$vol")"
    [ -n "$want" ] && [ "$want" = "$have" ] || {
      echo "!! MODEL WEIGHTS REFUSED: sha256 $have does not match the manifest's ${want:-<none>}" >&2
      return 1; }
    echo "    model weights sha256 OK"
  fi
}

sc_verify_loaded() {  # DIR: after docker load, each locked tag must resolve to its digest
  local dir="$1" img id have bad=0
  while read -r img id; do
    have="$(docker image inspect --format '{{.Id}}' "$img" 2>/dev/null || true)"
    if [ "$have" != "$id" ]; then
      echo "!! DIGEST MISMATCH $img: locked $id, loaded ${have:-<absent>}" >&2
      bad=$((bad + 1))
    fi
  done <"$dir/IMAGES.lock"
  [ "$bad" -eq 0 ] || return 1
  echo "    every image matches its locked digest"
}
