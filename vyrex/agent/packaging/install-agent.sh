#!/bin/sh
# FR-AGT-02 (b): install the VYREX agent ONLY if its binary carries a valid signature from the
# pinned release key. An unsigned, altered or wrongly-signed binary is refused and nothing on
# the host is changed.
#
#   sudo ./install-agent.sh <vyrex-agent> [<vyrex-agent.sig>]
#
#   AGENT_RELEASE_PUB  pinned release public key (default /etc/vyrex/agent-release.pub),
#                      provisioned out of band; it is never taken from beside the binary.
#   DESTDIR            install under this root (tests, image builds); default /
#   NO_SYSTEMCTL=1     do not reload/enable the unit (tests, image builds)
set -eu
BIN=${1:?usage: install-agent.sh <vyrex-agent> [<signature>]}
SIG=${2:-$BIN.sig}
PUB=${AGENT_RELEASE_PUB:-/etc/vyrex/agent-release.pub}
ROOT=${DESTDIR:-}
HERE=$(cd "$(dirname "$0")" && pwd)

refuse() { echo "REFUSED: $*" >&2; echo "nothing was installed" >&2; exit 1; }

command -v openssl >/dev/null || refuse "openssl is needed to verify the agent's signature"
[ -f "$PUB" ] || refuse "no pinned release key at $PUB (provision it out of band first)"
[ -f "$BIN" ] || refuse "no agent binary at $BIN"
[ -f "$SIG" ] || refuse "the agent binary is unsigned (no $SIG)"
openssl pkey -pubin -in "$PUB" -noout 2>/dev/null || refuse "$PUB is not a public key"
if ! openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin -in "$BIN" -sigfile "$SIG" >/dev/null 2>&1; then
  refuse "signature check FAILED: $BIN is altered, or not signed by the pinned release key"
fi
FP=$(openssl pkey -pubin -in "$PUB" -outform DER | openssl dgst -sha256 | sed 's/.*= //')
echo "signature OK (release key sha256:$FP)"

# Copy to a temporary name first, re-verify the COPY, then rename: the file that runs is the
# file that was checked, even if the source changes in between.
install -d -m 0755 "$ROOT/usr/local/bin" "$ROOT/etc/systemd/system"
TMP="$ROOT/usr/local/bin/.vyrex-agent.new"
install -m 0755 "$BIN" "$TMP"
if ! openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin -in "$TMP" -sigfile "$SIG" >/dev/null 2>&1; then
  rm -f "$TMP"; refuse "the copied binary no longer matches its signature"
fi
mv -f "$TMP" "$ROOT/usr/local/bin/vyrex-agent"
[ -n "$ROOT" ] || command -v nft >/dev/null || echo "WARNING: nft is missing, so this host can neither block an address nor be isolated: apt-get install nftables" >&2
install -m 0644 "$HERE/vyrex-agent.service" "$ROOT/etc/systemd/system/vyrex-agent.service"
install -d -m 0700 "$ROOT/etc/vyrex"
# Record the version (update-agent.sh's downgrade check needs it) from a signed RELEASE beside
# the binary, if it names THIS binary. Otherwise record nothing: updates are then refused
# until the agent is reinstalled from its signed release folder.
STATE="$ROOT/etc/vyrex/agent-version"
RD=$(dirname "$BIN")
rm -f "$STATE"
if [ -f "$RD/RELEASE" ] && [ -f "$RD/RELEASE.sig" ] \
   && openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin -in "$RD/RELEASE" -sigfile "$RD/RELEASE.sig" >/dev/null 2>&1 \
   && [ "$(sed -n 's/^binary_sha256=//p' "$RD/RELEASE")" = "$(openssl dgst -sha256 "$ROOT/usr/local/bin/vyrex-agent" | sed 's/.*= //')" ]; then
  V=$(sed -n 's/^agent_version=//p' "$RD/RELEASE")
  if printf '%s' "$V" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then echo "$V" >"$STATE"; echo "recorded agent version $V"; fi
fi
[ -f "$STATE" ] || echo "WARNING: no signed RELEASE for this binary beside it: version not recorded; signed updates will be refused until it is" >&2
echo "installed $ROOT/usr/local/bin/vyrex-agent and the hardened unit"
if [ "${NO_SYSTEMCTL:-0}" != 1 ]; then
  systemctl daemon-reload && systemctl enable --now vyrex-agent
fi
