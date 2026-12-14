#!/usr/bin/env python3
"""The AUDITOR's side of anchoring VYREX's audit chains (FR-SEC-08).

Run on the auditor's own machine, never on a VYREX host: the secret key must stay out of
the operators' reach, or anchoring proves nothing. The standard `minisign` tool does the
same job (`minisign -G`, `minisign -Sm checkpoint-….json`); this script is for auditors
without it. Needs only Python 3 and the `cryptography` package.

    python3 anchor.py keygen  auditor.secret.json auditor.pub   # once; give auditor.pub to the site
    python3 anchor.py show    checkpoint-….json                  # read what you are about to sign
    python3 anchor.py sign    checkpoint-….json auditor.secret.json
    python3 anchor.py verify  checkpoint-….json auditor.pub

Before signing, compare the heads in the checkpoint with what you observed (for example the
API's /response/audit/verify and /compliance/evidence/verify at the time). Then put the checkpoint and
its .minisig on write-once media that the site mounts read-only at AUDIT_ANCHOR_DIR.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def keygen(secret: Path, public: Path) -> None:
    sk = Ed25519PrivateKey.generate()
    kid = os.urandom(8)
    pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    fd = os.open(secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"key_id": kid.hex(), "ed25519_private_pem": sk.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()}, f)
    public.write_text(f"untrusted comment: minisign public key {kid[::-1].hex().upper()} (VYREX auditor)\n"
                      f"{base64.b64encode(b'Ed' + kid + pk).decode()}\n")
    print(f"key id {kid[::-1].hex().upper()}: keep {secret} offline; give {public} to the site (AUDIT_ANCHOR_PUBKEY)")


def sign(checkpoint: Path, secret: Path) -> None:
    data = json.loads(secret.read_text())
    sk = serialization.load_pem_private_key(data["ed25519_private_pem"].encode(), password=None)
    msg = checkpoint.read_bytes()
    cp = json.loads(msg)
    if cp.get("kind") != "vyrex-audit-checkpoint":
        raise SystemExit("not a VYREX audit checkpoint")
    sig = sk.sign(hashlib.blake2b(msg, digest_size=64).digest())
    trusted = f"vyrex audit checkpoint {cp['created_at']} signed by the auditor"
    out = checkpoint.with_name(checkpoint.name + ".minisig")
    out.write_text("untrusted comment: VYREX audit anchor\n"
                   f"{base64.b64encode(b'ED' + bytes.fromhex(data['key_id']) + sig).decode()}\n"
                   f"trusted comment: {trusted}\n"
                   f"{base64.b64encode(sk.sign(sig + trusted.encode())).decode()}\n")
    print(f"signed: {out}")


def verify(checkpoint: Path, public: Path) -> None:
    line = [ln for ln in public.read_text().splitlines() if ln and not ln.startswith("untrusted")][0]
    raw = base64.b64decode(line)
    pub = Ed25519PublicKey.from_public_bytes(raw[10:])
    lines = checkpoint.with_name(checkpoint.name + ".minisig").read_text().splitlines()
    blob, trusted, gsig = base64.b64decode(lines[1]), lines[2][len("trusted comment: "):], base64.b64decode(lines[3])
    if blob[2:10] != raw[2:10]:
        raise SystemExit("signed by a different key")
    msg = checkpoint.read_bytes()
    try:
        pub.verify(blob[10:], hashlib.blake2b(msg, digest_size=64).digest() if blob[:2] == b"ED" else msg)
        pub.verify(gsig, blob[10:] + trusted.encode())
    except InvalidSignature:
        raise SystemExit("INVALID signature") from None
    print("OK:", trusted)


def show(checkpoint: Path) -> None:
    cp = json.loads(checkpoint.read_text())
    print(f"site {cp.get('site')} at {cp['created_at']}")
    for chain, h in sorted(cp["chains"].items()):
        print(f"  {chain:22s} seq {h['seq']:>8}  length {h['length']:>8}  head {h['head_hash']}")


if __name__ == "__main__":
    a = sys.argv[1:]
    cmds = {"keygen": (keygen, 2), "sign": (sign, 2), "verify": (verify, 2), "show": (show, 1)}
    if not a or a[0] not in cmds or len(a) - 1 != cmds[a[0]][1]:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    cmds[a[0]][0](*[Path(x) for x in a[1:]])
