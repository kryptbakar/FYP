#!/usr/bin/env bash
# Generate a dev PKI for mutual TLS between agents and ingest-edge.
#   certs/ca.crt           — dev CA (trust anchor)
#   certs/server.{crt,key} — ingest-edge server cert (SAN: ingest-edge, localhost)
#   certs/agent-001.{crt,key} — an agent client cert (CN = agent-001)
#   certs/nats.{crt,key}   — NATS broker server cert (SAN: nats, localhost) — broker TLS
#
# Idempotent: an existing CA is kept, and only MISSING certs are issued from it (so adding a
# cert to this script does not invalidate the ones already deployed). --force regenerates all.
#
# For agents on other machines:
#   SERVER_NAMES="10.0.0.5 vyrex.lab" bash scripts/gen-certs.sh   names and addresses agents dial;
#                          only the ingest-edge certificate is issued again (then restart ingest-edge)
#   bash scripts/gen-certs.sh agent laptop-1 [laptop-2 ...]       one client certificate per machine
#
# DEV ONLY. Real deployments issue short-lived certs from Vault/an internal CA.
# certs/ is gitignored — never commit private keys.
set -euo pipefail

# On Windows/git-bash, MSYS rewrites args that look like paths (e.g. the openssl
# "-subj /O=.../CN=..." string). Disable that conversion so the DN is passed verbatim.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

DIR="$(cd "$(dirname "$0")/.." && pwd)/certs"
mkdir -p "$DIR"
cd "$DIR"

DAYS=825

FORCE=0; [ "${1:-}" = "--force" ] && FORCE=1
SAN="DNS:ingest-edge, DNS:localhost, IP:127.0.0.1"
for n in ${SERVER_NAMES:-}; do
  case "$n" in
    *[!A-Za-z0-9.:-]*) echo "not a host name or address: $n" >&2; exit 2 ;;
    *:*) SAN="$SAN, IP:$n" ;;                                   # IPv6
    *[!0-9.]*) SAN="$SAN, DNS:$n" ;;
    *) SAN="$SAN, IP:$n" ;;
  esac
done
need() { [ "$FORCE" = 1 ] || [ ! -f "$1" ]; }

if need ca.crt; then
  echo "[*] CA"
  openssl genrsa -out ca.key 4096 2>/dev/null
  openssl req -x509 -new -nodes -key ca.key -sha256 -days "$DAYS" \
    -subj "/O=SOC Central/CN=SOC Central Dev CA" -out ca.crt 2>/dev/null
  FORCE=1   # a new CA invalidates every cert it did not sign
fi

issue() {  # $1 file stem, $2 CN, $3 extfile contents
  [ -f ca.key ] || { echo "ca.key missing: cannot issue $1 (run with --force to rebuild the PKI)" >&2; exit 1; }
  openssl genrsa -out "$1.key" 2048 2>/dev/null
  openssl req -new -key "$1.key" -subj "/O=SOC Central/CN=$2" -out "$1.csr" 2>/dev/null
  printf '%s\n' "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days "$DAYS" -sha256 -extfile "$1.ext" -out "$1.crt" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}

if [ "${1:-}" = agent ]; then
  shift; [ $# -gt 0 ] || { echo "usage: gen-certs.sh agent <name> [<name> ...]" >&2; exit 2; }
  for a in "$@"; do
    case "$a" in ""|-*|*[!A-Za-z0-9.-]*) echo "an agent name has only letters, digits, dots and dashes: $a" >&2; exit 2 ;; esac
    [ ! -f "$a.crt" ] || { echo "$a.crt exists already: kept"; continue; }
    issue "$a" "$a" "extendedKeyUsage = clientAuth"
    chmod 600 "$a.key"
    echo "[+] certs/$a.crt and certs/$a.key: copy them with certs/ca.crt to that machine (AGENT_ID=$a)"
  done
  rm -f ca.srl
  exit 0
fi

# Asked for a name the present certificate does not carry: issue it again, from the same CA.
if [ -n "${SERVER_NAMES:-}" ] && [ -f server.crt ]; then
  have="$(openssl x509 -in server.crt -noout -ext subjectAltName | sed 's/IP Address:/IP:/g')"
  for n in ${SERVER_NAMES}; do
    printf '%s\n' "$have" | tr -d ' ' | tr ',' '\n' | grep -qxiE "(DNS|IP):$(printf '%s' "$n" | sed 's/\./\\./g')" || { rm -f server.crt; break; }
  done
fi

if need server.crt; then
  echo "[*] server cert (ingest-edge): $SAN"
  issue server ingest-edge "subjectAltName = $SAN
extendedKeyUsage = serverAuth"
fi

if need agent-001.crt; then
  echo "[*] agent client cert (CN=agent-001)"
  issue agent-001 agent-001 "extendedKeyUsage = clientAuth"
fi

if need nats.crt; then
  # Broker TLS (deploy/nats/nats.conf). Before it, every service's NATS password and every
  # telemetry message crossed the network in clear.
  echo "[*] NATS broker server cert (SAN: nats)"
  issue nats nats "subjectAltName = DNS:nats, DNS:localhost, IP:127.0.0.1
extendedKeyUsage = serverAuth"
fi

if need command_signing.key; then
  echo "[*] Ed25519 command-signing keypair (active-response, Phase 6)"
  openssl genpkey -algorithm ed25519 -out command_signing.key 2>/dev/null
  # Raw 32-byte public key (last 32 bytes of the DER SPKI), base64 — what the Go agent verifies against.
  openssl pkey -in command_signing.key -pubout -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\n' > command_signing.pub.b64
fi

if need receipt_signing.key; then
  # D5: signs numbers in reports, many a minute. Never the command key: a key used that often
  # must not also be able to isolate a host (app/receipts.py refuses the command key).
  echo "[*] Ed25519 receipt-signing key (provenance receipts)"
  openssl genpkey -algorithm ed25519 -out receipt_signing.key 2>/dev/null
fi

rm -f ./*.csr ./*.ext ca.srl
chmod 600 ./*.key 2>/dev/null || true
chmod 644 ./*.crt 2>/dev/null || true

echo "[+] wrote:"
ls -1 "$DIR"
