"""FR-SEC-07: the compliance-evidence chain survives an audit-key rotation (same rules as the
API's app/audit_keys.py, which verifies this chain too). In-memory chains only."""
from __future__ import annotations

import json

import evidence

A = "original-key-k0-held-outside-the-db"
B = "next-key-k1-held-outside-the-db"


def _env(mp, key, kid="", retired=None):
    mp.setenv("AUDIT_HMAC_KEY", key)
    mp.setenv("AUDIT_HMAC_KEY_ID", kid)
    mp.setenv("AUDIT_HMAC_RETIRED_KEYS", json.dumps(retired) if retired else "")


def _append(rows, n=1, record=None):
    """Append as db._append_evidence_locked does: the CURRENT alg and key from the environment."""
    for _ in range(n):
        seq = len(rows) + 1
        prev = rows[-1]["hash"] if rows else evidence.GENESIS
        rec = record or {"rule_id": f"r{seq}", "status": "pass"}
        alg = evidence.current_alg()
        rows.append({"seq": seq, "record": rec, "prev_hash": prev,
                     "hash": evidence.record_hash(prev, rec, alg), "alg": alg})
    return rows


def _rotated(mp, boundary=3):
    _env(mp, A)
    rows = _append([], 3)
    _env(mp, B, "k1", [{"kid": "k0", "key": A, "audit_max_seq": 0, "evidence_max_seq": boundary}])
    return _append(rows, 2)


def test_the_writer_labels_records_with_the_current_key(monkeypatch):
    rows = _rotated(monkeypatch)
    assert [r["alg"] for r in rows] == ["hmac-sha256"] * 3 + ["hmac-sha256:k1"] * 2


def test_history_verifies_after_rotation(monkeypatch):
    rows = _rotated(monkeypatch)
    assert evidence.verify_chain(rows, legacy_max_seq=None)["ok"]


def test_overwriting_the_key_without_rotation_breaks_history(monkeypatch):
    _env(monkeypatch, A)
    rows = _append([], 3)
    _env(monkeypatch, B)
    out = evidence.verify_chain(rows, legacy_max_seq=None)
    assert not out["ok"] and out["broken_at"] == 1


def test_a_stolen_retired_key_cannot_extend_the_chain(monkeypatch):
    rows = _rotated(monkeypatch)
    prev = rows[-1]["hash"]
    rec = {"rule_id": "forged", "status": "pass"}
    rows.append({"seq": 6, "record": rec, "prev_hash": prev, "alg": "hmac-sha256",
                 "hash": evidence.record_hash(prev, rec, "hmac-sha256", A)})
    out = evidence.verify_chain(rows, legacy_max_seq=None)
    assert not out["ok"] and out["broken_at"] == 6 and "beyond its pinned boundary" in out["reason"]


def test_unknown_key_and_downgrade_are_refused(monkeypatch):
    rows = _rotated(monkeypatch)
    bad = [dict(r) for r in rows]
    bad[4]["alg"] = "hmac-sha256:k9"
    assert "unknown key 'k9'" in evidence.verify_chain(bad, legacy_max_seq=None)["reason"]
    # boundary 5 lets seq 4-5 pass the boundary check, so only the ordering rule can catch it
    _env(monkeypatch, B, "k1", [{"kid": "k0", "key": A, "evidence_max_seq": 5}])
    rows = _append(rows[:4], 0)
    prev = rows[-1]["hash"]
    rec = {"rule_id": "r5", "status": "pass"}
    rows.append({"seq": 5, "record": rec, "prev_hash": prev, "alg": "hmac-sha256",
                 "hash": evidence.record_hash(prev, rec, "hmac-sha256", A)})
    out = evidence.verify_chain(rows, legacy_max_seq=None)
    assert not out["ok"] and out["broken_at"] == 5 and "downgrade" in out["reason"]
