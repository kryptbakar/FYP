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
  release)
    # FR-AGT-02 (c): an update release for update-agent.sh, carried into the gap (for example
    # inside the signed offline bundle). Directory <out>: vyrex-agent, vyrex-agent.sig, and
    # RELEASE (version + binary sha256) with RELEASE.sig. The signed version is what lets a
    # host refuse an OLDER, validly signed binary.
    #   sign-agent.sh release <release.key> <binary> <version> <out-dir>
    key=$2; bin=$3; ver=$4; out=$5
    printf '%s' "$ver" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "version must be X.Y.Z" >&2; exit 2; }
    mkdir -p "$out"
    cp "$bin" "$out/vyrex-agent"
    openssl pkeyutl -sign -inkey "$key" -rawin -in "$out/vyrex-agent" -out "$out/vyrex-agent.sig"
    { echo "agent_version=$ver"
      echo "binary_sha256=$(openssl dgst -sha256 "$out/vyrex-agent" | sed 's/.*= //')"
      echo "built_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"; } >"$out/RELEASE"
    openssl pkeyutl -sign -inkey "$key" -rawin -in "$out/RELEASE" -out "$out/RELEASE.sig"
    echo "release $ver: $out" ;;
  *) echo "usage: $0 genkey <dir> | sign <release.key> <binary> | release <release.key> <binary> <X.Y.Z> <out-dir>" >&2; exit 2 ;;
esac
