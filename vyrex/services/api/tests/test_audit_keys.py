"""FR-SEC-07: the audit chains' HMAC key can be rotated, and a compromised key retired.

Reproduced first on the code before this change: with one unnamed key, setting a new
AUDIT_HMAC_KEY made verify fail at the FIRST keyed record ("record tampered"), so the key could
never be rotated (test_changing_the_key_without_rotation_breaks_history keeps that behaviour
on record). The rest checks that rotation keeps history verifying while a stolen retired key
cannot extend or quietly rewrite the chain.

Chains are built in memory (verify_rows is pure). The rotation CLI test reads the throwaway
database's real chain but never appends to it.
"""
from __future__ import annotations

import json
import os
import stat

import pytest

from app import audit, audit_keys
from app.config import settings

A = "original-key-k0-held-outside-the-db"
B = "next-key-k1-held-outside-the-db"
C = "third-key-k2-held-outside-the-db"


def _use(monkeypatch, key, kid="", retired=None):
    monkeypatch.setattr(settings, "audit_hmac_key", key)
    monkeypatch.setattr(settings, "audit_hmac_key_id", kid)
    monkeypatch.setattr(settings, "audit_hmac_retired_keys", json.dumps(retired) if retired else "")


def _append(rows, alg, key, n=1, record=None):
    for _ in range(n):
        seq = len(rows) + 1
        prev = rows[-1][3] if rows else audit.GENESIS
        rec = record or {"action_id": seq, "event": "approved", "actor": "alice", "detail": {}, "ts": f"t{seq}"}
        rows.append((seq, rec, prev, audit._hash(prev, rec, alg, key), alg))
    return rows


def _rotated(monkeypatch, boundary=3, evidence_boundary=None):
    """3 records under k0, then the key rotated to k1 at `boundary`; 2 records under k1."""
    rows = _append([], "hmac-sha256", A, 3)
    _use(monkeypatch, B, "k1", [{"kid": "k0", "key": A, "audit_max_seq": boundary,
                                 "evidence_max_seq": evidence_boundary}])
    return _append(rows, "hmac-sha256:k1", B, 2)


def test_changing_the_key_without_rotation_breaks_history(monkeypatch):
    rows = _append([], "hmac-sha256", A, 3)
    _use(monkeypatch, B)                       # the only option before: overwrite the key
    out = audit.verify_rows(rows, legacy_max_seq=None)
    assert not out["ok"] and out["broken_at"] == 1 and out["reason"] == "record tampered"


def test_rotation_keeps_every_earlier_record_verifying(monkeypatch):
    rows = _rotated(monkeypatch)
    out = audit.verify_rows(rows, legacy_max_seq=None)
    assert out["ok"], out
    assert out["records_by_key"] == {"k0": 3, "k1": 2}
    assert audit.verify_rows(rows[:3], legacy_max_seq=None)["ok"]   # rotated with no new record yet


def test_the_writer_names_the_current_key(monkeypatch):
    _use(monkeypatch, B, "k1", [{"kid": "k0", "key": A, "audit_max_seq": 3, "evidence_max_seq": 0}])
    assert audit._current_alg() == "hmac-sha256:k1"
    _use(monkeypatch, A)
    assert audit._current_alg() == "hmac-sha256"         # k0 keeps the original label
    _use(monkeypatch, "")
    assert audit._current_alg() == "sha256"


def test_a_stolen_retired_key_cannot_extend_the_chain(monkeypatch):
    rows = _rotated(monkeypatch)
    forged = _append(list(rows), "hmac-sha256", A)       # attacker holds k0
    out = audit.verify_rows(forged, legacy_max_seq=None)
    assert not out["ok"] and out["broken_at"] == 6
    assert "beyond its pinned boundary" in out["reason"]


def test_a_stolen_retired_key_cannot_rewrite_history_unnoticed(monkeypatch):
    rows = _rotated(monkeypatch)
    # Rewrite record 2 with k0 and recompute 2..3 (all within k0's boundary): the first k1
    # record still commits to the ORIGINAL hash of record 3, and k1 is not stolen.
    forged = list(rows[:1])
    _append(forged, "hmac-sha256", A, 1, record={"action_id": 2, "event": "rejected", "actor": "mallory",
                                                    "detail": {}, "ts": "t2"})
    _append(forged, "hmac-sha256", A, 1, record=rows[2][1])
    forged += rows[3:]
    out = audit.verify_rows(forged, legacy_max_seq=None)
    assert not out["ok"] and out["broken_at"] == 4 and out["reason"] == "prev_hash mismatch"


def test_a_retired_key_after_a_newer_key_is_a_downgrade(monkeypatch):
    _use(monkeypatch, C, "k2", [{"kid": "k0", "key": A, "audit_max_seq": 3, "evidence_max_seq": 3},
                                {"kid": "k1", "key": B, "audit_max_seq": 5, "evidence_max_seq": 5}])
    rows = _append([], "hmac-sha256", A, 1)
    _append(rows, "hmac-sha256:k1", B, 1)
    _append(rows, "hmac-sha256", A, 1)          # seq 3 is within k0's boundary, but after k1
    out = audit.verify_rows(rows, legacy_max_seq=None)
    assert not out["ok"] and out["broken_at"] == 3 and "downgrade" in out["reason"]


def test_an_unknown_key_id_is_refused(monkeypatch):
    rows = _rotated(monkeypatch)
    _append(rows, "hmac-sha256:k9", "some-key-nobody-configured")
    out = audit.verify_rows(rows, legacy_max_seq=None)
    assert not out["ok"] and out["broken_at"] == 6 and "unknown key 'k9'" in out["reason"]


def test_boundaries_are_per_chain(monkeypatch):
    rows = _rotated(monkeypatch, boundary=3, evidence_boundary=None)
    assert audit.verify_rows(rows, legacy_max_seq=None, chain="audit")["ok"]
    out = audit.verify_rows(rows, legacy_max_seq=None, chain="evidence")
    assert not out["ok"] and "no pinned boundary for this chain" in out["reason"]
    rows2 = _rotated(monkeypatch, boundary=3, evidence_boundary=2)
    out = audit.verify_rows(rows2, legacy_max_seq=None, chain="evidence")
    assert not out["ok"] and out["broken_at"] == 3 and "beyond its pinned boundary (seq 2)" in out["reason"]


def test_the_legacy_downgrade_defence_still_holds_after_rotation(monkeypatch):
    rows = _rotated(monkeypatch)
    _append(rows, "sha256", None)
    out = audit.verify_rows(rows, legacy_max_seq=None)
    assert not out["ok"] and out["broken_at"] == 6 and "downgrade" in out["reason"]


@pytest.mark.parametrize("raw, msg", [
    ("{not json", "not JSON"),
    ('{"kid": "k0"}', "JSON list"),
    ('[{"kid": "K 0", "key": "long-enough-key"}]', "kid of"),
    ('[{"kid": "k0", "key": "short"}]', "too short"),
    ('[{"kid": "k0", "key": "long-enough-key", "audit_max_seq": -1}]', "non-negative"),
    ('[{"kid": "k0", "key": "long-enough-key", "audit_max_seq": true}]', "non-negative"),
    ('[{"kid": "k0", "key": "long-enough-key"}, {"kid": "k0", "key": "long-enough-key"}]', "twice"),
])
def test_malformed_retired_keys_are_rejected(raw, msg):
    with pytest.raises(ValueError, match=msg):
        audit_keys.parse_retired(raw)


# --------------------------------------------------------------- CLI on the real chain --
needs_db = pytest.mark.skipif(not settings.audit_hmac_key or os.environ.get("VYREX_NO_DB") == "1",
                              reason="needs the throwaway database and a configured key")


def _db_ok() -> bool:
    try:
        import psycopg
        with psycopg.connect(f"{settings.postgres_dsn} connect_timeout=2") as c:
            c.execute("SELECT 1")
        return True
    except Exception:
        return False


@needs_db
@pytest.mark.skipif(not _db_ok(), reason="no Postgres available")
def test_rotate_cli_retires_the_key_at_the_real_heads(tmp_path, monkeypatch, capsys):
    from app import schema
    schema.ensure_schema()
    audit.append(0, "rotation-test-before", "test")          # make sure the chain is not empty
    old_key, old_kid = settings.audit_hmac_key, audit_keys.current_kid()
    out = tmp_path / "rotation.env"
    assert audit_keys.main(["rotate", "--kid", "ktest", "--out", str(out)]) == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert old_key not in capsys.readouterr().out           # no secret on the terminal
    env = dict(line.split("=", 1) for line in out.read_text().splitlines() if not line.startswith("#"))
    assert env["AUDIT_HMAC_KEY_ID"] == "ktest" and env["AUDIT_HMAC_KEY"] != old_key
    retired = json.loads(env["AUDIT_HMAC_RETIRED_KEYS"])
    rows = audit.read_rows()
    assert retired[-1]["kid"] == old_kid and retired[-1]["audit_max_seq"] == rows[-1][0]

    # Restart with the new settings: history verifies, and a record under the new key joins it
    # (built in memory: the shared test chain must keep verifying for the other tests).
    _use(monkeypatch, env["AUDIT_HMAC_KEY"], "ktest", retired)
    assert audit.verify_rows(rows)["ok"]
    rows = _append([tuple(r) for r in rows], "hmac-sha256:ktest", env["AUDIT_HMAC_KEY"])
    res = audit.verify_rows(rows)
    assert res["ok"] and res["records_by_key"]["ktest"] == 1
    # A key id is never reused, and there must be a key to rotate from.
    assert audit_keys.main(["rotate", "--kid", old_kid, "--out", str(tmp_path / "x")]) == 2


@needs_db
@pytest.mark.skipif(not _db_ok(), reason="no Postgres available")
def test_rotate_cli_refuses_when_a_chain_does_not_verify(tmp_path, monkeypatch, capsys):
    from app import schema
    schema.ensure_schema()
    audit.append(0, "rotation-test-before", "test")
    monkeypatch.setattr(settings, "audit_hmac_key", "a-key-that-did-not-sign-this-chain")
    assert audit_keys.main(["rotate", "--kid", "kbad", "--out", str(tmp_path / "r.env")]) == 1
    assert "refusing to rotate" in capsys.readouterr().err
    assert not (tmp_path / "r.env").exists()
