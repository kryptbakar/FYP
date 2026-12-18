#!/usr/bin/env bash
# =====================================================================
# VYREX offline installer — INSTALL side (run INSIDE the air-gapped site).
#
# Consumes a bundle produced by bundle.sh. Verifies integrity, loads images, restores
# the feed/tool mirror volumes, and brings the core stack up — with NO internet access.
#
# Usage (from the unpacked bundle directory):
#   bash install.sh [TARGET_DIR]     # default TARGET_DIR=./vyrex-run
#
# Fails closed (FR-AIR-02): nothing is loaded unless
#   - the cosign signature over SHA256SUMS verifies against the site's trusted public key
#     (VYREX_BUNDLE_PUBKEY, received out of band, never taken from the bundle);
#   - every file matches SHA256SUMS and none is unlisted;
#   - every image has an SBOM;
#   - the model weights match their recorded SHA-256.
# After loading, every image tag must resolve to the digest in IMAGES.lock.
# VERIFY_ONLY=1 stops after these checks (used by tools/airgap/test-supplychain.sh).
#
# STEP 0, BY HAND, BEFORE RUNNING THIS SCRIPT. This script and supplychain.sh arrive inside
# the bundle, so a tampered bundle could carry a tampered verifier. Check the signature with
# your own tools and the key you were given; both scripts are listed in SHA256SUMS, so this
# also proves they are the ones that were signed:
#   base64 -d SHA256SUMS.sig > /tmp/sums.der
#   openssl dgst -sha256 -verify /path/to/trusted/cosign.pub -signature /tmp/sums.der SHA256SUMS
#   sha256sum -c SHA256SUMS
# =====================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${1:-./vyrex-run}"
cd "$HERE"
# shellcheck source=supplychain.sh
. "$HERE/supplychain.sh"

echo "==> 1. verify the bundle: signature, integrity, SBOMs, model hash (FR-AIR-02)"
sc_verify_signature "$HERE" "${VYREX_BUNDLE_PUBKEY:-}" || { echo "REFUSED: signature" >&2; exit 1; }
sc_verify_contents "$HERE" || { echo "REFUSED: contents" >&2; exit 1; }
[ -f MANIFEST.txt ] && cat MANIFEST.txt

echo "==> 2. load images (offline)"
# Accept either form. Bundles built before the archive was compressed carry images.tar,
# and an installer that only understood the new name would refuse a bundle that is
# otherwise perfectly valid — on the far side of a gap, where it cannot be rebuilt.
if [ -f images.tar.gz ]; then
  gzip -dc images.tar.gz | docker load
elif [ -f images.tar ]; then
  docker load -i images.tar
else
  echo "!! no images.tar.gz or images.tar in this bundle" >&2
  exit 1
fi
sc_verify_loaded "$HERE" || { echo "REFUSED: an image does not match its locked digest" >&2; exit 1; }
if [ -n "${VERIFY_ONLY:-}" ]; then echo "VERIFY_ONLY: bundle verified and images loaded; stopping."; exit 0; fi

echo "==> 3. restore mirror volumes"
if [ -d volumes ]; then
  for f in volumes/*.tar.gz; do
    [ -e "$f" ] || continue
    v="$(basename "$f" .tar.gz)"
    docker volume create "$v" >/dev/null
    docker run --rm -v "$v":/v -v "$PWD/volumes":/in alpine:3 \
      sh -c "cd /v && tar xzf /in/$(basename "$f")" && echo "    restored $v"
  done
fi

echo "==> 4. stage run config"
mkdir -p "$TARGET"
cp -r config/* "$TARGET"/ 2>/dev/null || true
cd "$TARGET"
[ -f .env ] || { cp .env.example .env; echo "    created .env from example — EDIT SECRETS before production"; }

echo "==> 5. bring up the core stack + automation/LLM overlay (no internet needed)"
# The n8n overlay carries n8n, mailpit and ollama. Restoring vyrex_ollamadata in step 3
# is only half the job — without this overlay the weights sit in a volume nothing mounts.
COMPOSE_ARGS=(-f docker-compose.yml)
[ -f docker-compose.n8n.yml ] && COMPOSE_ARGS+=(-f docker-compose.n8n.yml)
# `agentic` must be named explicitly or the investigation orchestrator never starts: a
# profile keeps a service out of a bare `up -d`, so the LLM would be running with nothing
# driving it. Deliberately NOT starting the rest:
#   tools/sensors/scanners/intel  heavy, and they compete with the LLM for RAM
#   feeds/ml/agent                one-shots (restart: "no"), run on a schedule instead
# Their images are still in the bundle, so the commands printed in step 8 work offline.
docker compose "${COMPOSE_ARGS[@]}" --profile agentic up -d

echo "==> 6. wait for readiness"
API="http://localhost:${API_PORT:-8000}"
for _ in $(seq 1 60); do
  curl -fsS "$API/health/ready" >/dev/null 2>&1 && break || sleep 3
done
curl -fsS "$API/health/ready" && echo || { echo "readiness not reached — check 'docker compose logs'"; exit 1; }

echo "==> 7. verify the LLM arrived with the bundle (a pull here would have no route)"
if docker ps --format '{{.Names}}' | grep -qx 'vyrex-ollama'; then
  WANT="$(sed -n 's/^ollama_model=//p' "$HERE/MANIFEST.txt" 2>/dev/null || true)"
  WANT="${WANT:-llama3.2:3b}"
  if docker exec vyrex-ollama ollama list 2>/dev/null | grep -q "${WANT%%:*}"; then
    echo "    LLM present offline: $WANT"
    # Presence is not identity. A tag can point at different weights on the staging host
    # than it did when the bundle was built, so match the DIGEST recorded at build time —
    # otherwise "which exact weights produced this verdict?" is unanswerable after a
    # sneakernet transfer, which is precisely when it is hardest to reconstruct.
    WANT_DIGEST="$(sed -n 's/^ollama_digest=//p' "$HERE/MANIFEST.txt" 2>/dev/null || true)"
    HAVE_DIGEST="$(docker exec vyrex-ollama ollama list 2>/dev/null \
                   | awk -v m="$WANT" '$1==m {print $2; exit}')"
    if [ -n "$WANT_DIGEST" ] && [ "$WANT_DIGEST" != "$HAVE_DIGEST" ]; then
      # FR-AIR-02(c): refused, not warned. Other weights than the bundle's mean verdicts
      # nobody benchmarked; stop the analyst rather than run it on unknown weights.
      echo "!! MODEL REFUSED: digest mismatch." >&2
      echo "      bundle recorded: $WANT_DIGEST" >&2
      echo "      installed here : ${HAVE_DIGEST:-<none>}" >&2
      docker stop vyrex-ollama >/dev/null 2>&1 || true
      exit 1
    elif [ -n "$WANT_DIGEST" ]; then
      echo "    digest verified: $HAVE_DIGEST"
    fi
    [ -s "$HERE/MODEL-LICENSE.txt" ] && \
      echo "    licence shipped with the weights: MODEL-LICENSE.txt"
  else
    echo "    WARNING: '$WANT' is not in the local Ollama store. The AI analyst will fail," >&2
    echo "    and it CANNOT be fetched from inside the gap. Re-bundle with the model volume." >&2
  fi
else
  echo "    (ollama not running — AI analyst unavailable in this install)"
fi

echo "==> 8. verify the investigation orchestrator is running"
# The LLM and the orchestrator fail independently: ollama can be up with nothing driving
# it (step 7 would still pass), so check the consumer too.
if docker compose "${COMPOSE_ARGS[@]}" --profile agentic ps --status running \
     --format '{{.Service}}' 2>/dev/null | grep -q 'investigation-orchestrator'; then
  echo "    orchestrator running — investigations will be picked up from the outbox"
else
  echo "    WARNING: investigation-orchestrator is not running. Investigations will queue" >&2
  echo "    forever with no consumer. Check: docker compose --profile agentic logs" >&2
fi

echo "==> DONE. VYREX is up. Load the offline feed mirror if not already: make feeds-seed"
echo "    Console: http://localhost:${CONSOLE_PORT:-3001}   API docs: $API/docs"
echo "    On-demand profiles (images are in this bundle, no network needed):"
echo "      docker compose --profile ml    run --rm risk-engine score   # composite + ML scoring"
echo "      docker compose --profile intel run --rm intel-enricher      # ATT&CK / IOC / Sigma"
echo "      docker compose --profile tools up -d                        # heavy sensor stack"
echo "    REMINDER: set SOC_ENV=production (or API_AUTH_REQUIRED=true) + strong secrets before go-live."
