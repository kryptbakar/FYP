#!/bin/sh
# FR-SEC-07 (c): re-enrol an installed agent OUT OF BAND after a key compromise.
#
#   sudo ./rekey-agent.sh <kit-dir>
#
# Why not the in-band rollover (key_trust / key_retire, agent/keyset.go)? It is right for a
# SCHEDULED rotation, but not once the command key K1 is stolen. With K1 the attacker can sign
# key_trust(K3) for a key of their own, which agents persist and keep trusting through any
# later rollover, and key_retire(K2) to kill the defenders' new key on every agent. Only an
# operator on the host can reset what the agent trusts. This script does that:
#
#   * pins ONLY the kit's command key(s), and clears every key added in-band;
#   * retires, permanently, every key the agent trusted or knew before that is not re-pinned
#     (old pinned file + in-band added + already retired + the kit's retire.pub), so a key the
#     defenders never saw (K3) is dead too;
#   * optionally installs a new CA, client certificate and key (mTLS to ingest-edge), and a new
#     per-agent credential (AGENT_API_TOKEN, from `python -m app.agent_auth enroll`);
#   * restarts, checks the agent, and puts every file back if the check fails.
#
# Kit directory (prepared on the admin workstation, carried to the host):
#   command_keys.pub   REQUIRED  new pinned command key(s), base64 Ed25519, one per line
#   retire.pub         optional  extra keys to retire (e.g. the stolen key, if not pinned here)
#   ca.crt agent.crt agent.key   optional, all three together: new mTLS identity
#   agent_api_token    optional  new per-agent credential (vxa_...)
#
# Paths come from /etc/vyrex/agent.env (SERVER_PUBKEY, AGENT_STATE_DIR, CA_CERT, CLIENT_CERT,
# CLIENT_KEY), with the agent's own defaults. A kit that fails any check changes nothing.
#
#   DESTDIR      operate under this root (tests); default /
#   NO_SYSTEMCTL=1  do not call systemctl (tests)
#   HEALTH_CMD   post-restart check; default: the unit is active 10 s after restart
set -eu
KIT=${1:?usage: rekey-agent.sh <kit-dir>}
ROOT=${DESTDIR:-}
ENVF="$ROOT/etc/vyrex/agent.env"

refuse() { echo "REFUSED: $*" >&2; echo "the agent was not changed" >&2; exit 1; }
command -v openssl >/dev/null || refuse "openssl is needed to check the kit"
[ -f "$ENVF" ] || refuse "no agent configuration at $ENVF"
[ -f "$KIT/command_keys.pub" ] || refuse "kit has no command_keys.pub"

envval() { v=$(sed -n "s/^$1=//p" "$ENVF" | tail -1); echo "${v:-$2}"; }
PUBF="$ROOT$(envval SERVER_PUBKEY /certs/command_signing.pub.b64)"
STATED="$ROOT$(envval AGENT_STATE_DIR /var/lib/vyrex-agent)"
CAF="$ROOT$(envval CA_CERT /certs/ca.crt)"
CRTF="$ROOT$(envval CLIENT_CERT /certs/agent-001.crt)"
KEYF="$ROOT$(envval CLIENT_KEY /certs/agent-001.key)"
STATEF="$STATED/command_keys.json"

keys_in() { [ -f "$1" ] && grep -v '^[[:space:]]*#' "$1" | tr -d ' \t\r' | grep . || true; }
is_ed25519() { [ "$(printf '%s' "$1" | openssl base64 -d -A 2>/dev/null | wc -c | tr -d ' ')" = 32 ] &&
               printf '%s' "$1" | grep -Eq '^[A-Za-z0-9+/]{43}=$'; }
state_keys() { [ -f "$STATEF" ] && grep -oE '"[A-Za-z0-9+/]{43}="' "$STATEF" | tr -d '"' || true; }

# ---- check the kit -------------------------------------------------------------------------
NEW=$(keys_in "$KIT/command_keys.pub")
[ -n "$NEW" ] || refuse "command_keys.pub holds no key"
for k in $NEW $(keys_in "$KIT/retire.pub"); do
  is_ed25519 "$k" || refuse "not a base64 Ed25519 public key: $(printf '%.12s' "$k")..."
done
OLD_RETIRED=$( { [ -f "$STATEF" ] && sed -n 's/.*"retired":\[\([^]]*\)\].*/\1/p' "$STATEF" | tr ',' '\n' | tr -d '"'; } || true)
for k in $NEW; do
  for r in $OLD_RETIRED $(keys_in "$KIT/retire.pub"); do
    [ "$k" = "$r" ] && refuse "kit pins a key that is retired ($(printf '%.12s' "$k")...): a retired key is never trusted again"
  done
done
IDENT=0
if [ -f "$KIT/agent.crt" ] || [ -f "$KIT/agent.key" ] || [ -f "$KIT/ca.crt" ]; then
  for f in ca.crt agent.crt agent.key; do [ -f "$KIT/$f" ] || refuse "kit has a partial identity: $f missing"; done
  openssl verify -CAfile "$KIT/ca.crt" "$KIT/agent.crt" >/dev/null 2>&1 || refuse "agent.crt is not signed by the kit's ca.crt"
  [ "$(openssl x509 -in "$KIT/agent.crt" -noout -pubkey 2>/dev/null | openssl sha256)" = \
    "$(openssl pkey -in "$KIT/agent.key" -pubout 2>/dev/null | openssl sha256)" ] || refuse "agent.key does not belong to agent.crt"
  IDENT=1
fi
TOKEN=""
if [ -f "$KIT/agent_api_token" ]; then
  TOKEN=$(tr -d ' \t\r\n' < "$KIT/agent_api_token")
  printf '%s' "$TOKEN" | grep -Eq '^vxa_[A-Za-z0-9_-]{20,}$' || refuse "agent_api_token is not a VYREX agent credential (vxa_...)"
fi

# Everything the agent knew, minus what is re-pinned, becomes retired.
RETIRE=$(printf '%s\n' $(keys_in "$PUBF") $(state_keys) $(keys_in "$KIT/retire.pub") | grep . | sort -u |
         while read -r k; do echo "$NEW" | grep -qxF "$k" || echo "$k"; done)
echo "kit verified: pin $(echo "$NEW" | wc -l | tr -d ' ') key(s), retire $(echo "$RETIRE" | grep -c . || true), identity $([ $IDENT = 1 ] && echo new || echo kept), credential $([ -n "$TOKEN" ] && echo new || echo kept)"

# ---- back up, stop, replace ----------------------------------------------------------------
BK="$ROOT/etc/vyrex/rekey-backup-$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 "$BK"
for f in "$ENVF" "$PUBF" "$STATEF" "$CAF" "$CRTF" "$KEYF"; do
  [ -f "$f" ] && cp -p "$f" "$BK/$(printf '%s' "$f" | tr '/' '_')"
done
restore() {
  for f in "$ENVF" "$PUBF" "$STATEF" "$CAF" "$CRTF" "$KEYF"; do
    b="$BK/$(printf '%s' "$f" | tr '/' '_')"
    if [ -f "$b" ]; then cp -p "$b" "$f"; else rm -f "$f"; fi
  done
}
systemctl_() { [ "${NO_SYSTEMCTL:-0}" = 1 ] || systemctl "$@"; }
systemctl_ stop vyrex-agent

atomic() {  # src dest mode
  install -d -m 0700 "$(dirname "$2")"
  install -m "$3" "$1" "$2.rekey.tmp" && mv -f "$2.rekey.tmp" "$2"
}
TMPS=$(mktemp -d)
{ printf '{"added":[],"retired":['
  first=1; for k in $RETIRE; do [ $first = 1 ] || printf ','; printf '"%s"' "$k"; first=0; done
  printf ']}\n'; } > "$TMPS/state"
printf '# pinned by rekey-agent.sh %s\n%s\n' "$(date -u +%FT%TZ)" "$NEW" > "$TMPS/pub"
atomic "$TMPS/state" "$STATEF" 0600
atomic "$TMPS/pub" "$PUBF" 0644
if [ $IDENT = 1 ]; then
  atomic "$KIT/ca.crt" "$CAF" 0644; atomic "$KIT/agent.crt" "$CRTF" 0644; atomic "$KIT/agent.key" "$KEYF" 0600
fi
if [ -n "$TOKEN" ]; then
  grep -v '^AGENT_API_TOKEN=' "$ENVF" > "$TMPS/env" || true
  echo "AGENT_API_TOKEN=$TOKEN" >> "$TMPS/env"
  atomic "$TMPS/env" "$ENVF" 0600
fi
rm -rf "$TMPS"

healthy() {
  if [ -n "${HEALTH_CMD:-}" ]; then sh -c "$HEALTH_CMD"
  else sleep 10; systemctl is-active --quiet vyrex-agent; fi
}
systemctl_ start vyrex-agent
if healthy; then
  echo "re-enrolled: trusts only the kit's key(s); $(echo "$RETIRE" | grep -c . || true) key(s) retired permanently; backup $BK"
  exit 0
fi
echo "the re-keyed agent failed its health check: restoring the previous configuration" >&2
systemctl_ stop vyrex-agent || true
restore
systemctl_ start vyrex-agent || true
echo "rolled back (backup kept at $BK); the host still trusts the OLD keys: fix the kit and re-run" >&2
exit 1
