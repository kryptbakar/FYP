#!/usr/bin/env bash
# Real-kernel test of host isolation and release (FR-RSP-06 / FR-RSP-08), and of the two actions
# VYREX may take by itself: a timed address block and a session pause (D-083).
# Two throwaway containers on their own Docker network: a lab server (command channel and
# mutual-TLS ingest) and a PRIVILEGED agent container. The nftables rules live in the agent
# container's network namespace, never on the host, and the running VYREX stack is not used.
# Usage: bash scripts/lab/isolate-lab.sh [result-file]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-/dev/null}"
ID="vyrex-isolab-$$"
IMG=golang:1.26-alpine
cleanup() {
  docker stop -t 1 "$ID-server" >/dev/null 2>&1 || true
  docker network rm "$ID" >/dev/null 2>&1 || true
  docker volume rm "$ID" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker network create "$ID" >/dev/null
docker volume create "$ID" >/dev/null
docker run --rm -v "$ROOT/agent:/src:ro" -v "$ID:/lab" -v vyrex-gomod:/go/pkg/mod -w /src \
  -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false "$IMG" go test -c -tags nftlab -o /lab/lab.test .
docker run -d --rm --name "$ID-server" --network "$ID" --network-alias labserver -v "$ID:/lab" \
  -e LAB_SERVER_DIR=/lab "$IMG" /lab/lab.test -test.run TestLabServer -test.timeout 5m >/dev/null
docker run --rm --privileged --network "$ID" -v "$ID:/lab" -e LAB_AGENT_DIR=/lab "$IMG" sh -ec '
  apk add -q nftables >/dev/null
  for _ in $(seq 1 50); do [ -e /lab/ready ] && break; sleep 0.2; done
  echo "kernel $(uname -r), $(nft --version)"
  /lab/lab.test -test.v -test.count=1 -test.run "TestReal(Isolation|Block|Pause)"' 2>&1 | tee "$OUT"
