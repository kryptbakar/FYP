#!/usr/bin/env bash
# user_disable / user_enable on real accounts with a real sshd (FR-RSP-08 a3).
# Runs agent/account_lab_test.go as root in a throwaway Debian container: the accounts exist
# only there. Usage: bash scripts/lab/account-lab.sh [result-file]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-/dev/null}"
docker run --rm --cpus 2 --memory 1500m -v "$ROOT/agent:/src:ro" -v vyrex-gomod:/go/pkg/mod -w /src \
  -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false golang:1.26-bookworm sh -ec '
    apt-get update -qq >/dev/null && apt-get install -y -qq openssh-server >/dev/null 2>&1
    for u in mallory waslocked hasexpiry; do useradd -m -s /bin/sh "$u"; echo "$u:lab-$u" | chpasswd; done
    usermod -L waslocked; usermod -e 2030-01-01 hasexpiry
    ssh-keygen -q -t ed25519 -N "" -f /tmp/key
    for u in mallory waslocked hasexpiry; do
      install -d -m 700 -o "$u" "/home/$u/.ssh"
      install -m 600 -o "$u" /tmp/key.pub "/home/$u/.ssh/authorized_keys"
    done
    mkdir -p /run/sshd && /usr/sbin/sshd -o UsePAM=yes
    echo "Debian $(cat /etc/debian_version), $(ssh -V 2>&1), UsePAM yes"
    LAB_SSH_KEY=/tmp/key go test -count=1 -v -tags accountlab -run TestRealAccount .
  ' 2>&1 | tee "$OUT"
