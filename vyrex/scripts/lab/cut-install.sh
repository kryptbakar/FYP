#!/usr/bin/env bash
# FR-AIR-02 on a real cut: install the signed bundle while this server cannot reach the internet.
#   sudo -E bash scripts/lab/cut-install.sh BUNDLE_DIR TRUSTED_COSIGN_PUB [TARGET_DIR]
# The cut is one nftables table of our own that drops new traffic to public addresses, from the
# host and from containers. Private addresses and connections already open (your SSH) keep
# working. The table is removed at the end, and by a timer after CUT_MAX_MIN (90) minutes even
# if this script is killed.
set -euo pipefail
BUNDLE="$(cd "${1:?bundle directory}" && pwd)"; PUB="$(realpath "${2:?trusted cosign public key}")"
TARGET="$(realpath -m "${3:-./vyrex-cut-run}")"
T=vyrex_cut
[ "$(id -u)" = 0 ] || { echo "needs root for the firewall table" >&2; exit 2; }
[ -e "$TARGET" ] && { echo "$TARGET exists: choose a new folder" >&2; exit 2; }
[ -z "$(docker ps -q --filter label=com.docker.compose.project=vyrex)" ] || { echo "a vyrex stack is running: stop it first, this must be a fresh install" >&2; exit 2; }
nft list table inet $T >/dev/null 2>&1 && { echo "table $T exists: another cut is active" >&2; exit 2; }
uncut() { nft delete table inet $T 2>/dev/null || true; }
trap uncut EXIT
systemd-run --quiet --on-active="${CUT_MAX_MIN:-90}m" nft delete table inet $T
reach() { curl -s -o /dev/null -m 6 https://api.first.org || curl -s -o /dev/null -m 6 https://1.1.1.1; }
reach && echo "before_cut=reachable" || { echo "before_cut=unreachable (already offline, so the cut cannot be shown to work)"; }
nft -f - <<NFT
table inet $T {
  set local4 { type ipv4_addr; flags interval; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 } }
  set local6 { type ipv6_addr; flags interval; elements = { ::1, fc00::/7, fe80::/10, ff00::/8 } }
  chain cut { ct state established,related accept; ip daddr @local4 accept; ip6 daddr @local6 accept; counter drop; }
  chain out { type filter hook output priority -10; policy accept; jump cut; }
  chain fwd { type filter hook forward priority -10; policy accept; jump cut; }
}
NFT
if reach; then echo "cut=failed"; exit 1; fi
echo "cut=1"
start=$(date +%s)
(cd "$BUNDLE" && VYREX_BUNDLE_PUBKEY="$PUB" bash install.sh "$TARGET")
echo "installed=1"
curl -fsS "http://localhost:${API_PORT:-8000}/health/ready" >/dev/null && echo "ready=1"
echo "install_s=$(( $(date +%s) - start ))"
echo "blocked_packets=$(nft list chain inet $T cut | sed -n 's/.*counter packets \([0-9]*\).*/\1/p') (anything that tried to leave during the install)"
