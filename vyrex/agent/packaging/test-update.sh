#!/bin/sh
# FR-AGT-02 (c) test: agent updates from signed releases, inside a container with NO network
# (--network none; the test proves it cannot resolve or reach anything). The good path uses
# the real agent binary from the vyrex-agent image. Checks:
#   updates 1.0.0 -> 1.1.0 (real binary) -> 1.2.0
#   refused: replay of 1.1.0, same version again, RELEASE altered, binary swapped,
#            release signed by another key, incomplete release
#   a release that fails its health check is rolled back to the previous binary
# Every refused case must leave the installed binary and version byte-for-byte unchanged.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
IMG=vyrex-agent-pkgtest:local
# The test image is debian:trixie + openssl, built once WITH network; the test runs without.
docker image inspect "$IMG" >/dev/null 2>&1 || printf 'FROM debian:trixie\nRUN apt-get update -qq && apt-get install -y -qq openssl >/dev/null && rm -rf /var/lib/apt/lists/*\n' \
  | docker build -q -t "$IMG" - >/dev/null
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
CID=$(docker create vyrex-agent); docker cp "$CID:/usr/local/bin/agent" "$WORK/real-agent" >/dev/null; docker rm "$CID" >/dev/null

docker run --rm --network none -v "$HERE:/p:ro" -v "$WORK/real-agent:/real-agent:ro" "$IMG" sh -c '
  set -eu
  pass=0; fail=0
  ok()  { pass=$((pass+1)); echo "ok   $1"; }
  bad() { fail=$((fail+1)); echo "FAIL $1"; }
  if getent hosts deb.debian.org >/dev/null 2>&1 || (exec 3<>/dev/tcp/1.1.1.1/443) 2>/dev/null; then
    bad "container has network"; else ok "no network in the container (no DNS, no route)"; fi
  cd /tmp && cp -r /p pk && cd pk
  sh sign-agent.sh genkey /keys >/dev/null; sh sign-agent.sh genkey /evil >/dev/null
  export AGENT_RELEASE_PUB=/keys/agent-release.pub NO_SYSTEMCTL=1 DESTDIR=/host HEALTH_CMD=true
  mk() { printf "#!/bin/sh\necho agent %s\n" "$1" > /tmp/bin-$1; chmod +x /tmp/bin-$1
         sh sign-agent.sh release ${3:-/keys/agent-release.key} ${2:-/tmp/bin-$1} $1 /rel/$1 >/dev/null; }
  mk 1.0.0; mk 1.1.0 /real-agent; mk 1.2.0; mk 1.3.0; mk 1.4.0 "" /evil/agent-release.key; mk 1.5.0
  snap() { echo "$(sha256sum /host/usr/local/bin/vyrex-agent | cut -c1-16) $(cat /host/etc/vyrex/agent-version)"; }
  expect() { want=$1; name=$2; rel=$3; before=$(snap 2>/dev/null || echo none)
    if sh update-agent.sh "$rel" >/tmp/o 2>&1; then got=ok; else got=refused; fi
    after=$(snap 2>/dev/null || echo none)
    if [ "$got" = "$want" ] && { [ "$want" = ok ] || [ "$before" = "$after" ]; }; then
      ok "$name: $got ($(grep -m1 -E "REFUSED|updated|rolled" /tmp/o))"
    else bad "$name: got $got (before $before, after $after)"; cat /tmp/o; fi; }

  expect ok      "first install 1.0.0"                  /rel/1.0.0
  expect ok      "update to 1.1.0 (real agent binary)"  /rel/1.1.0
  cmp -s /real-agent /host/usr/local/bin/vyrex-agent && ok "installed binary is the real agent, byte for byte" || bad "installed binary differs"
  expect refused "replay of 1.1.0 (same version)"       /rel/1.1.0
  expect ok      "update to 1.2.0"                      /rel/1.2.0
  expect refused "downgrade to validly signed 1.0.0"    /rel/1.0.0
  cp -r /rel/1.3.0 /rel/altered; sed -i "s/agent_version=1.3.0/agent_version=9.9.9/" /rel/altered/RELEASE
  expect refused "RELEASE edited to claim 9.9.9"        /rel/altered
  cp -r /rel/1.3.0 /rel/swapped; cp /tmp/bin-1.0.0 /rel/swapped/vyrex-agent
  expect refused "binary swapped, RELEASE intact"       /rel/swapped
  expect refused "release signed by another key"        /rel/1.4.0
  cp -r /rel/1.3.0 /rel/partial; rm /rel/partial/RELEASE.sig
  expect refused "release without RELEASE.sig"          /rel/partial
  before=$(snap)
  if HEALTH_CMD=false sh update-agent.sh /rel/1.3.0 >/tmp/o 2>&1; then bad "unhealthy update reported success"
  elif [ "$(snap)" = "$before" ]; then ok "unhealthy 1.3.0 rolled back to 1.2.0 ($(grep -m1 rolled /tmp/o))"
  else bad "rollback left $(snap), expected $before"; cat /tmp/o; fi
  expect ok      "update to 1.3.0 once healthy"         /rel/1.3.0
  echo "$pass passed, $fail failed"; [ $fail = 0 ]'
