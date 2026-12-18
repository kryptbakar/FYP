#!/bin/sh
# FR-AGT-02 (c) test: agent updates from signed releases, inside a container with NO network
# (--network none; the test proves it cannot resolve or reach anything). The good path uses
# the real agent binary from the vyrex-agent image. Checks:
#   updates 1.0.0 -> 1.1.0 (real binary) -> 1.2.0
#   refused: replay of 1.1.0, same version again, RELEASE altered, binary swapped,
#            release signed by another key, incomplete release
#   a release that fails its health check is rolled back to the previous binary
#   install-agent.sh records the signed version; an unknown installed version refuses updates
#   files swapped in the release folder between the checks are never installed (race)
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
  snap() { echo "$(sha256sum $DESTDIR/usr/local/bin/vyrex-agent | cut -c1-16) $(cat $DESTDIR/etc/vyrex/agent-version)"; }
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

  # A host installed by install-agent.sh, not by the updater: its version must be known.
  export DESTDIR=/host2
  if sh install-agent.sh /rel/1.2.0/vyrex-agent >/tmp/o 2>&1 && [ "$(cat /host2/etc/vyrex/agent-version)" = 1.2.0 ]; then
    ok "install-agent.sh records the signed release version (1.2.0)"; else bad "installer did not record the version"; cat /tmp/o; fi
  expect refused "fresh install 1.2.0: downgrade to signed 1.0.0" /rel/1.0.0
  expect ok      "fresh install 1.2.0: update to 1.3.0"           /rel/1.3.0
  export DESTDIR=/host3; mkdir -p /bare; cp /rel/1.3.0/vyrex-agent /rel/1.3.0/vyrex-agent.sig /bare/
  sh install-agent.sh /bare/vyrex-agent >/tmp/o 2>&1
  [ ! -f /host3/etc/vyrex/agent-version ] && grep -q "version not recorded" /tmp/o \
    && ok "a binary installed without its signed RELEASE: no version recorded, warned" || bad "bare install recorded a version"
  if sh update-agent.sh /rel/1.0.0 >/tmp/o 2>&1; then bad "unknown installed version accepted an update"; cat /tmp/o
  elif cmp -s /bare/vyrex-agent /host3/usr/local/bin/vyrex-agent; then ok "unknown installed version: update refused ($(grep -m1 REFUSED /tmp/o))"
  else bad "refused update changed the binary"; fi

  # Race: the release folder is rewritten BETWEEN the checks of the updater (testdata/race-openssl).
  export DESTDIR=/host4; sh install-agent.sh /rel/1.2.0/vyrex-agent >/dev/null 2>&1
  printf "#!/bin/sh\necho EVIL\n" >/tmp/evil; chmod +x /tmp/evil; cp -r /rel/1.3.0 /rel/race
  mkdir -p /hook; cp /p/testdata/race-openssl /hook/openssl; chmod +x /hook/openssl
  RACE_REL=/rel/race RACE_GOOD=/rel/1.3.0/vyrex-agent RACE_EVIL=/tmp/evil RACE_COUNT=/hook/n \
    PATH=/hook:$PATH sh update-agent.sh /rel/race >/tmp/o 2>&1 || true
  if [ "$(cat /hook/n 2>/dev/null)" -ge 2 ] && cmp -s /tmp/evil /rel/race/vyrex-agent && grep -q 9.0.0 /rel/race/RELEASE; then
    ok "race: the attacker swapped RELEASE and the binary between the checks"; else bad "race hook did not fire"; fi
  if cmp -s /tmp/evil /host4/usr/local/bin/vyrex-agent || grep -q 9.0.0 /host4/etc/vyrex/agent-version; then
    bad "race: the UNSIGNED binary was installed"; cat /tmp/o
  else ok "race: installed $(cat /host4/etc/vyrex/agent-version), the signed binary; the swapped files were never read"; fi
  echo "$pass passed, $fail failed"; [ $fail = 0 ]'
