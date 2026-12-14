"""Verify minisign signatures (Ed25519) against a pinned public key.

Used for audit-chain anchors (FR-SEC-08): the auditor signs checkpoints with the standard
`minisign` tool, or tools/audit-anchor/anchor.py, on their own machine. Both of minisign's
forms are accepted: prehashed (`ED`, BLAKE2b-512 of the message, the default) and legacy
(`Ed`, the raw message). Same format as services/feed-sync/cache_auth.py.
"""
from __future__ import annotations

import base64
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class BadSignature(Exception):
    pass


def _b64(line: str) -> bytes:
    try:
        return base64.b64decode(line.strip(), validate=True)
    except ValueError as e:
        raise BadSignature(f"malformed base64: {e}") from e


def load_public_key(text: str) -> tuple[bytes, Ed25519PublicKey]:
    lines = [ln for ln in (text or "").strip().splitlines()
             if ln.strip() and not ln.startswith("untrusted comment:")]
    if len(lines) != 1:
        raise BadSignature("not a minisign public key")
    raw = _b64(lines[0])
    if len(raw) != 42 or raw[:2] != b"Ed":
        raise BadSignature("not an Ed25519 minisign public key")
    return raw[2:10], Ed25519PublicKey.from_public_bytes(raw[10:])


def key_id_hex(key_id: bytes) -> str:
    return key_id[::-1].hex().upper()


def verify(message: bytes, sig_text: str, pubkey_text: str) -> str:
    """Return the trusted comment if `sig_text` is a valid signature by the pinned key."""
    key_id, pub = load_public_key(pubkey_text)
    lines = (sig_text or "").splitlines()
    if len(lines) < 4 or not lines[0].startswith("untrusted comment:") or not lines[2].startswith("trusted comment: "):
        raise BadSignature("not in minisign signature format")
    blob, trusted, global_sig = _b64(lines[1]), lines[2][len("trusted comment: "):], _b64(lines[3])
    if len(blob) != 74 or len(global_sig) != 64:
        raise BadSignature("wrong signature length")
    alg, sig_key, sig = blob[:2], blob[2:10], blob[10:]
    if sig_key != key_id:
        raise BadSignature(f"signed by key {key_id_hex(sig_key)}, not the pinned key {key_id_hex(key_id)}")
    if alg == b"ED":
        signed = hashlib.blake2b(message, digest_size=64).digest()
    elif alg == b"Ed":
        signed = message
    else:
        raise BadSignature(f"unknown algorithm {alg!r}")
    try:
        pub.verify(sig, signed)
        pub.verify(global_sig, sig + trusted.encode())
    except InvalidSignature as e:
        raise BadSignature("signature does not verify against the pinned key") from e
    return trusted
