"""FR-SEC-07 (a), server side: key_trust/key_retire are known, two-person action types that
need a real Ed25519 public key, a site's action allow-list cannot block them, and the signing
key is re-read when its file changes, so step 2 of a rollover needs no API restart."""
from __future__ import annotations

import asyncio
import base64
import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi import HTTPException

from app import signing
from app.config import settings
from app.routers import response as R


def _write_key(path) -> str:
    k = Ed25519PrivateKey.generate()
    path.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    return base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw,
                                                        serialization.PublicFormat.Raw)).decode()


def test_key_lifecycle_actions_are_known_and_survive_an_allow_list(monkeypatch):
    assert {"key_trust", "key_retire"} <= R.KNOWN
    monkeypatch.setattr(settings, "response_allowed_actions", "process_kill")
    assert R.allowed_actions() == {"process_kill", "key_trust", "key_retire"}


@pytest.mark.parametrize("bad", [None, "", "abc", base64.b64encode(b"x" * 31).decode(), "!!!!"])
def test_key_trust_needs_a_real_public_key(bad):
    a = R.ActionIn(agent_id="agent-001", action_type="key_trust", params={"pubkey": bad})
    with pytest.raises(HTTPException) as e:
        asyncio.run(R.request_action(1, a, who="alice"))
    assert e.value.status_code == 400 and "pubkey" in e.value.detail


def test_signing_key_is_hot_reloaded(tmp_path, monkeypatch):
    p = tmp_path / "command_signing.key"
    pub1 = _write_key(p)
    monkeypatch.setattr(signing, "KEY_PATH", str(p))
    signing._cache.clear()
    msg, sig, pub = signing.sign_command({"action_id": 1})
    assert pub == pub1
    pub2 = _write_key(p)                               # step 2 of a rollover: replace the file
    os.utime(p, ns=(os.stat(p).st_mtime_ns + 10**9,) * 2)
    msg, sig, pub = signing.sign_command({"action_id": 2})
    assert pub == pub2 != pub1
    Ed25519PublicKey.from_public_bytes(base64.b64decode(pub2)).verify(base64.b64decode(sig), msg.encode())
    p.write_text("not a key")                          # a broken replacement stops signing...
    os.utime(p, ns=(os.stat(p).st_mtime_ns + 2 * 10**9,) * 2)
    with pytest.raises(Exception):
        signing.sign_command({"action_id": 3})          # ...it never falls back to the old key
    signing._cache.clear()
