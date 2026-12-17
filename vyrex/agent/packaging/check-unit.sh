#!/bin/sh
# FR-AGT-02 (a): score the agent's systemd unit offline (no systemd on the build host needed)
# and fail if its exposure is above 4.0. Runs in a throwaway Debian container.
#   agent/packaging/check-unit.sh            # prints the full table and the verdict
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
MAX=${MAX_EXPOSURE:-4.0}
docker run --rm -e MAX="$MAX" -v "$HERE:/p:ro" debian:trixie sh -c '
  apt-get update -qq >/dev/null && apt-get install -y -qq systemd >/dev/null 2>&1
  cp /p/vyrex-agent.service /etc/systemd/system/
  out=$(systemd-analyze security --offline=true /etc/systemd/system/vyrex-agent.service 2>&1)
  echo "$out"
  score=$(echo "$out" | sed -n "s/.*Overall exposure level for vyrex-agent.service: \([0-9.]*\).*/\1/p")
  awk -v s="$score" -v m="$MAX" "BEGIN { if (s == \"\" || s > m) { print \"FAIL: exposure \" s \" > \" m; exit 1 } print \"PASS: exposure \" s \" <= \" m }"'
