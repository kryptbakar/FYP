#!/usr/bin/env bash
# Real-kernel test of host isolation and release (FR-RSP-06 / FR-RSP-08).
# Runs agent/isolate_lab_test.go in a PRIVILEGED throwaway container on the compose network:
# the nftables rules live in that container's own network namespace, never on the host.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
NET="${VYREX_NET:-vyrex_default}"
docker run --rm --privileged --network "$NET" -v "$ROOT/agent:/src" -w /src \
  -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false -e LAB_API_URL="${LAB_API_URL:-http://api:8000}" \
  golang:1.26-alpine sh -c "apk add -q nftables >/dev/null && nft --version && go test -count=1 -v -tags nftlab -run TestRealIsolation ./..."
