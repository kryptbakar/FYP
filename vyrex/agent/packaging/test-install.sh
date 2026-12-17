#!/bin/sh
# FR-AGT-02 (b) test: a signed binary installs; unsigned, one-byte-altered, wrong-key and
# swapped-signature binaries are refused and leave nothing behind. Runs in a container.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
docker run --rm -v "$HERE:/p:ro" debian:trixie sh -c '
  set -eu
  apt-get update -qq >/dev/null && apt-get install -y -qq openssl >/dev/null 2>&1
  cd /tmp && cp -r /p pk && cd pk
  sh sign-agent.sh genkey /keys >/dev/null; sh sign-agent.sh genkey /evil >/dev/null
  head -c 2000000 /dev/urandom > vyrex-agent; cp vyrex-agent other-agent; echo x >> other-agent
  sh sign-agent.sh sign /keys/agent-release.key vyrex-agent >/dev/null
  export AGENT_RELEASE_PUB=/keys/agent-release.pub NO_SYSTEMCTL=1
  pass=0; fail=0
  expect() { want=$1; name=$2; shift 2; rm -rf /root_$name; mkdir /root_$name
    if DESTDIR=/root_$name sh install-agent.sh "$@" >/tmp/o 2>&1; then got=ok; else got=refused; fi
    left=$(find /root_$name -type f | wc -l)
    if [ "$got" = "$want" ] && { [ $want = ok ] || [ "$left" = 0 ]; }; then pass=$((pass+1)); echo "ok   $name: $got"
    else fail=$((fail+1)); echo "FAIL $name: got $got, files left $left"; cat /tmp/o; fi; }
  expect ok      signed      vyrex-agent
  cp vyrex-agent unsigned; expect refused unsigned unsigned
  cp vyrex-agent altered; cp vyrex-agent.sig altered.sig; printf "\001" | dd of=altered bs=1 seek=1000 conv=notrunc 2>/dev/null
  expect refused altered-1-byte altered
  sh sign-agent.sh sign /evil/agent-release.key other-agent >/dev/null; expect refused wrong-key other-agent
  expect refused swapped-sig other-agent vyrex-agent.sig
  AGENT_RELEASE_PUB=/nope expect refused no-pinned-key vyrex-agent
  test -x /root_signed/usr/local/bin/vyrex-agent && cmp -s vyrex-agent /root_signed/usr/local/bin/vyrex-agent
  test -f /root_signed/etc/systemd/system/vyrex-agent.service
  echo "$pass passed, $fail failed"; [ $fail = 0 ]'
