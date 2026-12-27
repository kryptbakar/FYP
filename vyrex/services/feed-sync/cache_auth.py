"""Authentic, rollback-protected feed-cache import (FR-VIN-05).

The per-feed ``*.sha256`` files (integrity.py) catch accidental corruption, but not an
attacker: whoever can change a feed file can recompute its checksum beside it. Nor do they
stop an old, genuine cache being replayed to hide everything added to KEV since. So a
cache that crosses the gap now carries:

* ``MANIFEST.json`` — every file's SHA-256 and size, and each feed's ``as_of`` time (when the
  staging host fetched it);
* ``MANIFEST.json.minisig`` — an Ed25519 signature over the manifest in **minisign** format,
  made on the staging host with a key that never enters the gap. Inside, it is checked
  against a PINNED public key (``FEED_SIGNING_PUBKEY``). Signatures made with the real
  ``minisign -S`` tool verify too (both its prehashed ``ED`` and legacy ``Ed`` forms).

Import is refused (``CacheRejected``, nothing loaded) when:

1. any file in the cache is not an allow-listed type (feed JSON, its checksum, the manifest,
   the signature; nothing else, no symlinks, no other folders) — FR-VIN-05 (c);
2. the signature is missing, malformed, made by another key, or does not verify — (a);
3. a file is missing, unlisted, or differs from the manifest;
4. a feed's ``as_of`` is older than the one already imported (rollback) — (b). The same
   cache imported twice is allowed; it changes nothing;
5. a feed holds only changes (``base_as_of``) and this site is older than the state they
   start from: an update in between was missed.

Keys (the secret stays on the staging host, never inside):
    python cache_auth.py keygen   <secret.json> <public.pub>
    python cache_auth.py manifest <cache_dir>     # a cache built before manifests: feeds dated by file time
    python cache_auth.py sign     <cache_dir> <secret.json>
    python cache_auth.py verify   <cache_dir> <public.pub>
(`sync.py` online writes the manifest itself, and signs it when FEED_SIGNING_KEY_FILE is set.)
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MANIFEST = "MANIFEST.json"
SIGNATURE = "MANIFEST.json.minisig"
NVD_DIR = "nvd-full"
# Exactly what a cache may contain. Anything else aborts the import (c).
_TOP = re.compile(r"^(?:[a-z][a-z0-9_]{0,31}\.(?:json|sha256)|MANIFEST\.json|MANIFEST\.json\.minisig)$")
_NVD = re.compile(r"^page-\d{7}\.(?:json|sha256)$")


class CacheRejected(Exception):
    """The carried cache must not be imported. Always fail closed."""


# ----------------------------------------------------------------- minisign format ---
def _b64(line: str) -> bytes:
    try:
        return base64.b64decode(line.strip(), validate=True)
    except ValueError as e:
        raise CacheRejected(f"malformed base64 in key or signature: {e}") from e


def load_public_key(text: str) -> tuple[bytes, Ed25519PublicKey]:
    """A minisign public key (with or without its 'untrusted comment' line) → (key id, key)."""
    lines = [ln for ln in text.strip().splitlines() if ln.strip() and not ln.startswith("untrusted comment:")]
    if len(lines) != 1:
        raise CacheRejected("the pinned feed-signing public key is not a minisign public key")
    raw = _b64(lines[0])
    if len(raw) != 42 or raw[:2] != b"Ed":
        raise CacheRejected("the pinned feed-signing public key is not an Ed25519 minisign key")
    return raw[2:10], Ed25519PublicKey.from_public_bytes(raw[10:])


def verify_minisig(message: bytes, sig_text: str, key_id: bytes, pub: Ed25519PublicKey) -> str:
    """Verify a minisign signature; returns its trusted comment. Raises CacheRejected."""
    lines = sig_text.splitlines()
    if len(lines) < 4 or not lines[0].startswith("untrusted comment:") or not lines[2].startswith("trusted comment: "):
        raise CacheRejected("the manifest signature is not in minisign format")
    sig_blob, trusted, global_sig = _b64(lines[1]), lines[2][len("trusted comment: "):], _b64(lines[3])
    if len(sig_blob) != 74 or len(global_sig) != 64:
        raise CacheRejected("the manifest signature has the wrong length")
    alg, sig_key_id, sig = sig_blob[:2], sig_blob[2:10], sig_blob[10:]
    if sig_key_id != key_id:
        raise CacheRejected(f"the manifest was signed by key {sig_key_id[::-1].hex().upper()}, "
                            f"not the pinned key {key_id[::-1].hex().upper()}")
    if alg == b"ED":
        signed = hashlib.blake2b(message, digest_size=64).digest()
    elif alg == b"Ed":
        signed = message
    else:
        raise CacheRejected(f"unknown minisign signature algorithm {alg!r}")
    try:
        pub.verify(sig, signed)
        pub.verify(global_sig, sig + trusted.encode())
    except InvalidSignature as e:
        raise CacheRejected("the manifest signature does not verify against the pinned key") from e
    return trusted


def keygen(secret_path: Path, public_path: Path) -> str:
    sk = Ed25519PrivateKey.generate()
    key_id = os.urandom(8)
    pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pem = sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption()).decode()
    fd = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"key_id": key_id.hex(), "ed25519_private_pem": pem}, f)
    kid = key_id[::-1].hex().upper()
    public_path.write_text(f"untrusted comment: minisign public key {kid}\n"
                           f"{base64.b64encode(b'Ed' + key_id + pk).decode()}\n")
    return kid


def sign_bytes(message: bytes, secret_path: Path, trusted_comment: str) -> str:
    data = json.loads(Path(secret_path).read_text())
    key_id = bytes.fromhex(data["key_id"])
    sk = serialization.load_pem_private_key(data["ed25519_private_pem"].encode(), password=None)
    sig = sk.sign(hashlib.blake2b(message, digest_size=64).digest())          # prehashed "ED"
    global_sig = sk.sign(sig + trusted_comment.encode())
    return ("untrusted comment: signature from vyrex feed-sync staging key\n"
            f"{base64.b64encode(b'ED' + key_id + sig).decode()}\n"
            f"trusted comment: {trusted_comment}\n"
            f"{base64.b64encode(global_sig).decode()}\n")


# ---------------------------------------------------------------------- manifest ---
def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _scan(cache_dir: Path) -> list[str]:
    """Relative paths of every file, refusing anything outside the allow-list (c)."""
    out = []
    for p in sorted(cache_dir.rglob("*")):
        rel = p.relative_to(cache_dir).as_posix()
        if p.is_symlink():
            raise CacheRejected(f"'{rel}' is a symbolic link; a cache holds plain files only")
        if p.is_dir():
            if rel != NVD_DIR:
                raise CacheRejected(f"unexpected folder '{rel}' in the cache")
            continue
        parent, _, name = rel.rpartition("/")
        ok = _NVD.match(name) if parent == NVD_DIR else (not parent and _TOP.match(name))
        if not ok:
            raise CacheRejected(f"'{rel}' is not an allowed cache file type (feed .json, .sha256, "
                                "the manifest or its signature); import aborted")
        out.append(rel)
    return out


def write_manifest(cache_dir: Path, refreshed: dict[str, str]) -> dict:
    """(Re)write MANIFEST.json over every cache file; `refreshed` maps feed → as_of for the
    feeds fetched in this run. Feeds not refreshed keep their earlier as_of."""
    cache_dir = Path(cache_dir)
    old = {}
    if (cache_dir / MANIFEST).exists():
        old = json.loads((cache_dir / MANIFEST).read_text()).get("feeds", {})
    feeds = {**old, **{f: {"as_of": t} for f, t in refreshed.items()}}
    files = {rel: {"sha256": _sha256(cache_dir / rel), "size": (cache_dir / rel).stat().st_size}
             for rel in _scan(cache_dir) if rel not in (MANIFEST, SIGNATURE)}
    manifest = {"version": 1, "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "feeds": feeds, "files": files}
    (cache_dir / MANIFEST).write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    sig = cache_dir / SIGNATURE
    if sig.exists():
        sig.unlink()                      # an old signature no longer covers this manifest
    return manifest


def sign_cache(cache_dir: Path, secret_path: Path) -> None:
    cache_dir = Path(cache_dir)
    msg = (cache_dir / MANIFEST).read_bytes()
    m = json.loads(msg)
    comment = f"vyrex feed cache {m['created_at']} feeds={','.join(sorted(m['feeds']))}"
    (cache_dir / SIGNATURE).write_text(sign_bytes(msg, secret_path, comment))


def verify_cache(cache_dir: Path, pubkey_text: str, imported_as_of: dict[str, str] | None = None) -> dict:
    """Check the carried cache before ANY of it is parsed; returns the manifest or raises."""
    cache_dir = Path(cache_dir)
    present = _scan(cache_dir)                                                   # (c) first
    if MANIFEST not in present:
        raise CacheRejected("no MANIFEST.json in the cache; build it on the staging host")
    if SIGNATURE not in present:
        raise CacheRejected("MANIFEST.json is not signed (no MANIFEST.json.minisig); refusing to import")
    key_id, pub = load_public_key(pubkey_text)
    msg = (cache_dir / MANIFEST).read_bytes()
    verify_minisig(msg, (cache_dir / SIGNATURE).read_text(), key_id, pub)       # (a)
    manifest = json.loads(msg)
    listed = manifest.get("files", {})
    actual = {rel for rel in present if rel not in (MANIFEST, SIGNATURE)}
    if actual - set(listed):
        raise CacheRejected(f"file(s) not in the signed manifest: {', '.join(sorted(actual - set(listed))[:5])}")
    if set(listed) - actual:
        raise CacheRejected(f"file(s) in the signed manifest are missing: {', '.join(sorted(set(listed) - actual)[:5])}")
    for rel in sorted(actual):
        p = cache_dir / rel
        if p.stat().st_size != listed[rel]["size"] or _sha256(p) != listed[rel]["sha256"]:
            raise CacheRejected(f"'{rel}' differs from the signed manifest; possible tampering")
    for feed, meta in (manifest.get("feeds") or {}).items():                    # (b)
        have = (imported_as_of or {}).get(feed)
        if have and _ts(meta["as_of"]) < _ts(have):
            raise CacheRejected(f"rollback refused: the cache's '{feed}' feed is from {meta['as_of']}, "
                                f"older than the {have} already imported")
        # A weekly update (tools/optical/pack) holds only what changed since base_as_of. Applied to
        # an older site it would leave stale rows in place that nobody would notice.
        base = meta.get("base_as_of")
        if base and imported_as_of is not None and (not have or _ts(have) < _ts(base)):
            raise CacheRejected(f"an update was missed: this '{feed}' update starts from {base}, but this site has "
                                f"{have or 'none'}. Import the missing update or a full cache first")
    return manifest


def _ts(s: str) -> datetime:
    t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _cli(argv: list[str]) -> int:
    try:
        if argv[:1] == ["keygen"] and len(argv) == 3:
            print("key id", keygen(Path(argv[1]), Path(argv[2])))
        elif argv[:1] == ["manifest"] and len(argv) == 2:
            d = Path(argv[1])
            dated = {p.stem: datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).isoformat(timespec="seconds")
                     for p in d.glob("*.json") if p.name != MANIFEST}
            pages = sorted((d / NVD_DIR).glob("page-*.json"), key=lambda p: p.stat().st_mtime)
            if pages:
                dated["nvd-full"] = datetime.fromtimestamp(pages[-1].stat().st_mtime, timezone.utc).isoformat(timespec="seconds")
            m = write_manifest(d, dated)
            print("manifest:", len(m["files"]), "files;", ", ".join(f"{k} {v['as_of']}" for k, v in sorted(m["feeds"].items())))
        elif argv[:1] == ["sign"] and len(argv) == 3:
            if not (Path(argv[1]) / MANIFEST).exists():      # a cache from before the manifest existed
                _cli(["manifest", argv[1]])
            sign_cache(Path(argv[1]), Path(argv[2]))
            print("signed", Path(argv[1]) / SIGNATURE)
        elif argv[:1] == ["verify"] and len(argv) == 3:
            m = verify_cache(Path(argv[1]), Path(argv[2]).read_text())
            print("OK:", len(m["files"]), "files;", ", ".join(f"{k} as of {v['as_of']}" for k, v in sorted(m["feeds"].items())))
        else:
            print(__doc__.split("Keys (")[1], file=sys.stderr)
            return 2
    except CacheRejected as e:
        print(f"REJECTED: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
