#!/bin/sh
# FR-AGT-02 (c): update an installed VYREX agent from a signed release directory (made by
# `sign-agent.sh release`), with no network. The release can travel inside the signed offline
# bundle (tools/airgap/bundle.sh).
#
#   sudo ./update-agent.sh <release-dir>
#
# Refused, with the running agent left exactly as it was:
#   - RELEASE (version + binary sha256) not signed by the PINNED release key;
#   - a binary whose sha256 differs from RELEASE, or whose own signature fails;
#   - a version not newer than the installed one (an old, validly signed binary with known
#     bugs would otherwise be a perfectly signed downgrade);
#   - an installed agent whose version was never recorded.
# After the swap the agent is restarted and checked. If the check fails, the previous binary
# is put back and restarted, and the update reports failure.
#
#   AGENT_RELEASE_PUB  pinned release public key (default /etc/vyrex/agent-release.pub)
#   DESTDIR            operate under this root (tests); default /
#   NO_SYSTEMCTL=1     do not call systemctl (tests)
#   HEALTH_CMD         post-restart check; default: the unit is active 10 s after restart
set -eu
REL=${1:?usage: update-agent.sh <release-dir>}
PUB=${AGENT_RELEASE_PUB:-/etc/vyrex/agent-release.pub}
ROOT=${DESTDIR:-}
BINDIR="$ROOT/usr/local/bin"
STATE="$ROOT/etc/vyrex/agent-version"

refuse() { echo "REFUSED: $*" >&2; echo "the installed agent was not changed" >&2; exit 1; }
verify() { openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin -in "$1" -sigfile "$2" >/dev/null 2>&1; }
sha() { openssl dgst -sha256 "$1" | sed 's/.*= //'; }

command -v openssl >/dev/null || refuse "openssl is needed to verify the release"
[ -f "$PUB" ] || refuse "no pinned release key at $PUB"
# Work on a PRIVATE copy: every check and the install read the same bytes. Reading the release
# folder more than once let anyone who can write to it swap RELEASE or the binary between
# checks (verify one file, install another).
SRC=$REL
REL=$(mktemp -d); chmod 700 "$REL"
trap 'rm -rf "$REL"' EXIT
for f in RELEASE RELEASE.sig vyrex-agent vyrex-agent.sig; do
  [ -f "$SRC/$f" ] || refuse "release is incomplete: $f missing"
  cp "$SRC/$f" "$REL/$f"
done
verify "$REL/RELEASE" "$REL/RELEASE.sig" || refuse "RELEASE is not signed by the pinned release key"
NEW=$(sed -n 's/^agent_version=//p' "$REL/RELEASE")
WANT=$(sed -n 's/^binary_sha256=//p' "$REL/RELEASE")
printf '%s' "$NEW" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || refuse "RELEASE has no valid agent_version"
[ "$(sha "$REL/vyrex-agent")" = "$WANT" ] || refuse "the binary does not match the signed RELEASE"
verify "$REL/vyrex-agent" "$REL/vyrex-agent.sig" || refuse "the binary's own signature fails"

if [ -f "$STATE" ]; then OLD=$(cat "$STATE")
elif [ -f "$BINDIR/vyrex-agent" ]; then
  # Unknown installed version: treating it as 0.0.0 would accept any signed downgrade.
  refuse "the installed agent has no recorded version ($STATE); reinstall it with install-agent.sh from its signed release folder"
else OLD=0.0.0   # nothing installed yet
fi
# newer = sorts last under version order and is not equal
if [ "$NEW" = "$OLD" ] || [ "$(printf '%s\n%s\n' "$OLD" "$NEW" | sort -V | tail -1)" != "$NEW" ]; then
  refuse "version $NEW is not newer than the installed $OLD (downgrade or replay)"
fi
echo "release $NEW verified (installed: $OLD)"

# Stage, re-verify the staged copy, keep the current binary for rollback, then swap.
install -d -m 0755 "$BINDIR" "$ROOT/etc/vyrex"
TMP="$BINDIR/.vyrex-agent.new"
install -m 0755 "$REL/vyrex-agent" "$TMP"
[ "$(sha "$TMP")" = "$WANT" ] || { rm -f "$TMP"; refuse "the staged copy changed after verification"; }
[ -f "$BINDIR/vyrex-agent" ] && cp -p "$BINDIR/vyrex-agent" "$BINDIR/vyrex-agent.prev"
mv -f "$TMP" "$BINDIR/vyrex-agent"

restart() { [ "${NO_SYSTEMCTL:-0}" = 1 ] || systemctl restart vyrex-agent; }
healthy() {
  if [ -n "${HEALTH_CMD:-}" ]; then sh -c "$HEALTH_CMD"
  else sleep 10; systemctl is-active --quiet vyrex-agent; fi
}
restart || true
if healthy; then
  echo "$NEW" >"$STATE"
  echo "updated vyrex-agent $OLD -> $NEW"
  exit 0
fi
echo "health check FAILED after updating to $NEW: rolling back" >&2
if [ -f "$BINDIR/vyrex-agent.prev" ]; then
  mv -f "$BINDIR/vyrex-agent.prev" "$BINDIR/vyrex-agent"
  restart || true
  echo "rolled back to $OLD" >&2
fi
exit 1
