"""FR-VIN-05: a carried feed cache is imported only when authentic and not a rollback.

Fit criterion: (a) a cache with a valid manifest but a missing or wrong signature is
refused; (b) replaying last week's cache is refused, naming the older feed date; (c) a file
of any type outside the allow-list aborts the import. Pure: temporary folders only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cache_auth as CA  # noqa: E402
import integrity  # noqa: E402


def _cache(tmp: Path, as_of: str = "2026-12-14T09:00:00+00:00") -> Path:
    d = tmp / "cache"
    (d / "nvd-full").mkdir(parents=True)
    for name, rows in (("kev", [{"cve_id": "CVE-2026-0001"}]), ("epss", [{"cve_id": "CVE-2026-0001", "epss": 0.4}])):
        (d / f"{name}.json").write_text(json.dumps(rows))
        integrity.write_manifest(d, name, rows)
    (d / "nvd-full" / "page-0000000.json").write_text("[]")
    integrity.write_manifest(d / "nvd-full", "page-0000000", [])
    CA.write_manifest(d, {"kev": as_of, "epss": as_of, "nvd-full": as_of})
    return d


@pytest.fixture()
def keys(tmp_path):
    sk, pk = tmp_path / "staging.secret.json", tmp_path / "feed.pub"
    CA.keygen(sk, pk)
    return sk, pk.read_text()


def test_a_signed_cache_verifies(tmp_path, keys):
    sk, pub = keys
    d = _cache(tmp_path)
    CA.sign_cache(d, sk)
    m = CA.verify_cache(d, pub, {})
    assert set(m["feeds"]) == {"kev", "epss", "nvd-full"} and len(m["files"]) == 6


# ------------------------------------------------------------------ (a)
def test_an_unsigned_manifest_is_refused(tmp_path, keys):
    d = _cache(tmp_path)
    with pytest.raises(CA.CacheRejected, match="not signed"):
        CA.verify_cache(d, keys[1], {})


def test_a_signature_by_another_key_is_refused(tmp_path, keys):
    other_sk, other_pk = tmp_path / "other.json", tmp_path / "other.pub"
    CA.keygen(other_sk, other_pk)
    d = _cache(tmp_path)
    CA.sign_cache(d, other_sk)
    with pytest.raises(CA.CacheRejected, match="not the pinned key"):
        CA.verify_cache(d, keys[1], {})


def test_a_forged_signature_with_the_right_key_id_is_refused(tmp_path, keys):
    """Same key id as the pinned key, signature bytes from another key."""
    sk, pub = keys
    d = _cache(tmp_path)
    CA.sign_cache(d, sk)
    lines = (d / CA.SIGNATURE).read_text().splitlines()
    blob = bytearray(base64.b64decode(lines[1]))
    blob[10:74] = bytes(64)
    lines[1] = base64.b64encode(bytes(blob)).decode()
    (d / CA.SIGNATURE).write_text("\n".join(lines) + "\n")
    with pytest.raises(CA.CacheRejected, match="does not verify"):
        CA.verify_cache(d, pub, {})


def test_an_edited_manifest_breaks_the_signature(tmp_path, keys):
    sk, pub = keys
    d = _cache(tmp_path)
    CA.sign_cache(d, sk)
    m = json.loads((d / CA.MANIFEST).read_text())
    m["feeds"]["kev"]["as_of"] = "2030-01-01T00:00:00+00:00"       # try to dodge the rollback check
    (d / CA.MANIFEST).write_text(json.dumps(m, indent=1, sort_keys=True) + "\n")
    with pytest.raises(CA.CacheRejected, match="does not verify"):
        CA.verify_cache(d, pub, {})


def test_a_feed_file_changed_with_its_checksum_recomputed_is_refused(tmp_path, keys):
    """The attack the per-feed .sha256 alone could not stop."""
    sk, pub = keys
    d = _cache(tmp_path)
    CA.sign_cache(d, sk)
    rows = [{"cve_id": "CVE-2026-0001"}, {"cve_id": "CVE-1999-9999"}]
    (d / "kev.json").write_text(json.dumps(rows))
    integrity.write_manifest(d, "kev", rows)
    with pytest.raises(CA.CacheRejected, match="differs from the signed manifest"):
        CA.verify_cache(d, pub, {})


def test_missing_and_unlisted_files_are_refused(tmp_path, keys):
    sk, pub = keys
    d = _cache(tmp_path)
    CA.sign_cache(d, sk)
    (d / "epss.json").unlink()
    with pytest.raises(CA.CacheRejected, match="missing"):
        CA.verify_cache(d, pub, {})
    d2 = _cache(tmp_path / "two")
    CA.sign_cache(d2, sk)
    (d2 / "extra.json").write_text("[]")
    with pytest.raises(CA.CacheRejected, match="not in the signed manifest"):
        CA.verify_cache(d2, pub, {})


# ------------------------------------------------------------------ (b)
def test_replaying_last_weeks_cache_is_refused_naming_the_date(tmp_path, keys):
    sk, pub = keys
    d = _cache(tmp_path, as_of="2026-12-07T09:00:00+00:00")
    CA.sign_cache(d, sk)
    with pytest.raises(CA.CacheRejected, match=r"rollback refused: the cache's '(kev|epss|nvd-full)' feed is from 2026-12-07"):
        CA.verify_cache(d, pub, {"kev": "2026-12-14T09:00:00+00:00"})


def test_the_same_or_a_newer_cache_is_accepted(tmp_path, keys):
    sk, pub = keys
    d = _cache(tmp_path, as_of="2026-12-14T09:00:00+00:00")
    CA.sign_cache(d, sk)
    CA.verify_cache(d, pub, {"kev": "2026-12-14T09:00:00+00:00"})
    CA.verify_cache(d, pub, {"kev": "2026-12-01T00:00:00+00:00"})


def test_feeds_not_refreshed_keep_their_earlier_date(tmp_path):
    d = _cache(tmp_path, as_of="2026-12-01T00:00:00+00:00")
    m = CA.write_manifest(d, {"kev": "2026-12-14T00:00:00+00:00"})
    assert m["feeds"]["kev"]["as_of"].startswith("2026-12-14") and m["feeds"]["epss"]["as_of"].startswith("2026-12-01")


# ------------------------------------------------------------------ (c)
@pytest.mark.parametrize("name", ["evil.sh", "kev.json.exe", "README.txt", ".hidden", "Kev.JSON", "x.tar"])
def test_a_file_outside_the_allow_list_aborts(tmp_path, keys, name):
    sk, pub = keys
    d = _cache(tmp_path)
    CA.sign_cache(d, sk)
    (d / name).write_text("payload")
    same = name == "Kev.JSON" and "Kev.JSON" not in os.listdir(d)      # a disk that ignores case overwrote kev.json
    with pytest.raises(CA.CacheRejected, match="differs from the signed" if same else "not an allowed cache file type"):
        CA.verify_cache(d, pub, {})


def test_symlinks_and_other_folders_abort(tmp_path, keys):
    sk, pub = keys
    d = _cache(tmp_path)
    CA.sign_cache(d, sk)
    (d / "kev2.json").symlink_to(d / "kev.json")
    with pytest.raises(CA.CacheRejected, match="symbolic link"):
        CA.verify_cache(d, pub, {})
    d2 = _cache(tmp_path / "two")
    CA.sign_cache(d2, sk)
    (d2 / "payloads").mkdir()
    with pytest.raises(CA.CacheRejected, match="unexpected folder"):
        CA.verify_cache(d2, pub, {})


# ------------------------------------------------------------------ minisign format
def test_signatures_use_the_minisign_prehashed_format(tmp_path, keys):
    sk, pub = keys
    d = _cache(tmp_path)
    CA.sign_cache(d, sk)
    lines = (d / CA.SIGNATURE).read_text().splitlines()
    assert lines[0].startswith("untrusted comment:") and lines[2].startswith("trusted comment: vyrex feed cache")
    blob = base64.b64decode(lines[1])
    assert blob[:2] == b"ED" and len(blob) == 74
    pk_raw = base64.b64decode(pub.splitlines()[1])
    assert pk_raw[:2] == b"Ed" and pk_raw[2:10] == blob[2:10]          # same key id


def test_a_legacy_Ed_signature_over_the_raw_message_verifies(tmp_path, keys):
    """minisign's legacy (non-prehashed) form, built by hand with the same key."""
    from cryptography.hazmat.primitives import serialization
    sk_path, pub = keys
    data = json.loads(sk_path.read_text())
    sk = serialization.load_pem_private_key(data["ed25519_private_pem"].encode(), password=None)
    msg = b'{"hello": 1}\n'
    sig = sk.sign(msg)
    trusted = "legacy"
    text = ("untrusted comment: x\n" + base64.b64encode(b"Ed" + bytes.fromhex(data["key_id"]) + sig).decode() +
            f"\ntrusted comment: {trusted}\n" + base64.b64encode(sk.sign(sig + trusted.encode())).decode() + "\n")
    kid, pk = CA.load_public_key(pub)
    assert CA.verify_minisig(msg, text, kid, pk) == "legacy"
    assert hashlib.blake2b(msg, digest_size=64).digest() != msg      # (the two forms really differ)


def test_a_malformed_pinned_key_is_refused():
    with pytest.raises(CA.CacheRejected):
        CA.load_public_key("untrusted comment: nope\nnot-base64!!\n")
