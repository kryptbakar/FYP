#!/bin/sh
# FR-AGT-02 (b), release side: sign an agent binary with the release key (Ed25519, OpenSSL 3).
#   sign-agent.sh genkey <dir>                 -> <dir>/agent-release.key (keep offline), .pub
#   sign-agent.sh sign <release.key> <binary>  -> <binary>.sig
# The .pub is pinned on each host out of band (/etc/vyrex/agent-release.pub); a signature that
# travels with the binary proves nothing unless the key that checks it did not.
set -eu
case "${1:-}" in
  genkey)
    umask 077; mkdir -p "$2"
    openssl genpkey -algorithm ed25519 -out "$2/agent-release.key"
    openssl pkey -in "$2/agent-release.key" -pubout -out "$2/agent-release.pub"
    echo "release key: $2/agent-release.key (offline!)  public: $2/agent-release.pub"
    openssl pkey -pubin -in "$2/agent-release.pub" -outform DER | openssl dgst -sha256 | sed 's/.*= /fingerprint sha256:/' ;;
  sign)
    openssl pkeyutl -sign -inkey "$2" -rawin -in "$3" -out "$3.sig"
    echo "signed: $3.sig" ;;
  *) echo "usage: $0 genkey <dir> | sign <release.key> <binary>" >&2; exit 2 ;;
esac
