"""The action-audit hash chain (review fix D1.6).

Reproduced on the original code before the fix: 40 concurrent appends left 9 records
sharing a parent (verify() failed), and UPDATE of a past record was allowed. Also
covered: a key held outside the DB, and atomicity with the caller's transaction.

Tampering is tested on in-memory copies of the rows (verify_rows), never on the real
table — a corrupted chain could not be repaired, because the table is append-only.
DB-backed tests need Postgres and a throwaway database (scripts/test-live.sh).
"""
from __future__ import annotations

import asyncio
import copy
import threading

import psycopg
import pytest

from app import audit, db, schema
from app.config import settings

KEY = "test-hmac-key-held-outside-the-db"


def _db_available() -> bool:
    async def probe() -> bool:
        async with await psycopg.AsyncConnection.connect(
            f"{settings.postgres_dsn} connect_timeout=2"
        ) as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
        return True
    try:
        return asyncio.run(probe())
    except Exception:
        return False


needs_db = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


def _rows():
    with psycopg.connect(settings.postgres_dsn) as c:
        return c.execute("SELECT seq, record, prev_hash, hash, COALESCE(alg,'sha256') "
                         "FROM action_audit ORDER BY seq").fetchall()


def _forks() -> int:
    with psycopg.connect(settings.postgres_dsn) as c:
        return c.execute("SELECT count(*) FROM (SELECT prev_hash FROM action_audit "
                         "GROUP BY prev_hash HAVING count(*) > 1) x").fetchone()[0]


@pytest.fixture(autouse=True)
def _schema():
    if _db_available():
        schema.ensure_schema()


# ------------------------------------------------------------------ no forks ---
@needs_db
def test_concurrent_appends_do_not_fork_the_chain(monkeypatch):
    monkeypatch.setattr(settings, "audit_hmac_key", KEY)
    threads = [threading.Thread(target=audit.append, args=(900_000 + i, "approved", f"t{i}", {}))
               for i in range(40)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert _forks() == 0
    v = audit.verify()
    assert v["ok"], v


@needs_db
def test_concurrent_transactional_appends_do_not_fork_either(monkeypatch):
    monkeypatch.setattr(settings, "audit_hmac_key", KEY)

    async def one(i):
        async with db.transaction() as conn:
            await audit.append_tx(conn, 910_000 + i, "dispatched", "agent:x", {})

    async def many():
        await asyncio.gather(*[one(i) for i in range(25)])

    asyncio.run(many())
    assert _forks() == 0 and audit.verify()["ok"]


# ------------------------------------------------------------- append-only DB ---
@needs_db
@pytest.mark.parametrize("sql", [
    "UPDATE action_audit SET actor='nobody' WHERE seq=(SELECT min(seq) FROM action_audit)",
    "DELETE FROM action_audit WHERE seq=(SELECT min(seq) FROM action_audit)",
    "TRUNCATE action_audit",
])
def test_the_database_refuses_to_rewrite_history(sql, monkeypatch):
    monkeypatch.setattr(settings, "audit_hmac_key", KEY)
    audit.append(920_000, "approved", "x", {})              # make sure a row exists
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        with pytest.raises(psycopg.Error) as e:
            c.execute(sql)
    assert "append-only" in str(e.value)


# ---------------------------------------------------------- atomic with caller ---
@needs_db
def test_audit_record_rolls_back_with_the_callers_transaction(monkeypatch):
    monkeypatch.setattr(settings, "audit_hmac_key", KEY)
    before = len(_rows())

    async def failing_change():
        async with db.transaction() as conn:
            await audit.append_tx(conn, 930_000, "approved", "x", {})
            raise RuntimeError("the state change failed after the audit write")

    with pytest.raises(RuntimeError):
        asyncio.run(failing_change())
    assert len(_rows()) == before, "an audit record outlived the change it describes"


# ---------------------------------------------------------------- keyed chain ---
@needs_db
def test_records_are_keyed_and_a_keyless_rewrite_is_detected(monkeypatch):
    monkeypatch.setattr(settings, "audit_hmac_key", KEY)
    audit.append(940_000, "approved", "alice", {"approvals": 1})
    audit.append(940_000, "signed", "system", {"approvals": 2})
    rows = _rows()
    assert rows[-1][4] == "hmac-sha256"
    assert audit.verify_rows(rows)["ok"]

    # An attacker with DB write access but NOT the key edits a record, then recomputes
    # every later hash the only way they can: unkeyed SHA-256.
    forged = [list(r) for r in copy.deepcopy(rows)]
    i = len(forged) - 2
    forged[i][1] = {**forged[i][1], "actor": "mallory"}
    prev = forged[i][2]
    for r in forged[i:]:
        r[2] = prev
        r[3] = audit._hash(prev, r[1], "sha256")
        prev = r[3]
    out = audit.verify_rows(forged)
    assert not out["ok"] and out["reason"] == "record tampered"


@needs_db
def test_keyed_records_cannot_be_verified_without_the_key(monkeypatch):
    monkeypatch.setattr(settings, "audit_hmac_key", KEY)
    audit.append(950_000, "approved", "x", {})
    monkeypatch.setattr(settings, "audit_hmac_key", "")
    out = audit.verify()
    assert not out["ok"] and "AUDIT_HMAC_KEY" in out["reason"]


def test_legacy_unkeyed_records_still_verify_before_keyed_ones(monkeypatch):
    """Existing chains keep working: old sha256 rows, then keyed rows chained onto them."""
    monkeypatch.setattr(settings, "audit_hmac_key", KEY)
    rows, prev = [], audit.GENESIS
    for seq, alg in ((1, "sha256"), (2, "sha256"), (3, "hmac-sha256"), (4, "hmac-sha256")):
        rec = {"action_id": seq, "event": "approved", "actor": "a", "detail": {}, "ts": "t"}
        h = audit._hash(prev, rec, alg)
        rows.append((seq, rec, prev, h, alg))
        prev = h
    assert audit.verify_rows(rows, legacy_max_seq=2) == {
        "ok": True, "length": 4, "head_hash": prev, "keyed_records": 2, "unkeyed_records": 2}

    # Rewriting a LEGACY row is caught too: the first keyed record committed to its hash.
    bad = [list(r) for r in rows]
    bad[0][1] = {**bad[0][1], "actor": "mallory"}
    bad[0][3] = audit._hash(audit.GENESIS, bad[0][1], "sha256")
    bad[1][2] = bad[0][3]
    bad[1][3] = audit._hash(bad[0][3], bad[1][1], "sha256")
    assert not audit.verify_rows(bad)["ok"]


# ------------------------------------------------------- algorithm downgrade ----
# Found while hardening the compliance chain: verify accepted 'sha256' rows anywhere, so a
# forger without the key relabelled records 'sha256' and recomputed them, and verify said ok.
# (The keyless-rewrite test above kept the 'hmac-sha256' label, which a forger would not.)

def _keyed_chain(n=5):
    rows, prev = [], audit.GENESIS
    for seq in range(1, n + 1):
        rec = {"action_id": seq, "event": "approved", "actor": "alice", "detail": {}, "ts": "t"}
        h = audit._hash(prev, rec, "hmac-sha256")
        rows.append((seq, rec, prev, h, "hmac-sha256"))
        prev = h
    return rows


def _downgrade(rows, start_index, edit_seq):
    """Forger's rewrite: edit one record, relabel from start_index on as sha256, recompute."""
    out = [list(r) for r in copy.deepcopy(rows)]
    prev = out[start_index][2]
    for r in out[start_index:]:
        if r[0] == edit_seq:
            r[1] = {**r[1], "event": "rejected"}
        r[2], r[4] = prev, "sha256"
        r[3] = audit._hash(prev, r[1], "sha256")
        prev = r[3]
    return out


def test_relabelling_the_whole_chain_unkeyed_is_caught_by_the_legacy_pin(monkeypatch):
    monkeypatch.setattr(settings, "audit_hmac_key", KEY)
    rows = _keyed_chain()
    assert audit.verify_rows(rows, legacy_max_seq=0)["ok"]
    forged = _downgrade(rows, 0, edit_seq=3)
    out = audit.verify_rows(forged, legacy_max_seq=0)
    assert not out["ok"] and "legacy boundary" in out["reason"]


def test_relabelling_only_the_tail_is_a_downgrade_even_without_a_pin(monkeypatch):
    monkeypatch.setattr(settings, "audit_hmac_key", KEY)
    forged = _downgrade(_keyed_chain(), 2, edit_seq=4)
    out = audit.verify_rows(forged, legacy_max_seq=None)
    assert not out["ok"] and "downgrade" in out["reason"]


def test_production_requires_every_record_keyed_unless_legacy_rows_are_pinned(monkeypatch):
    monkeypatch.setattr(settings, "audit_hmac_key", KEY)
    monkeypatch.setattr(settings, "soc_env", "production")
    monkeypatch.setattr(settings, "audit_legacy_max_seq", None)
    assert not audit.verify_rows(_downgrade(_keyed_chain(), 0, edit_seq=2))["ok"]
    monkeypatch.setattr(settings, "audit_legacy_max_seq", 5)          # operator pinned 5 legacy rows
    assert audit.verify_rows(_downgrade(_keyed_chain(), 0, edit_seq=2))["ok"], \
        "a pin is an explicit statement that those rows predate the key"


def test_an_unpinned_unkeyed_chain_verifies_but_says_it_is_unprotected(monkeypatch):
    """Development, no pin: the residual risk is reported rather than hidden."""
    monkeypatch.setattr(settings, "audit_hmac_key", KEY)
    monkeypatch.setattr(settings, "soc_env", "development")
    out = audit.verify_rows(_downgrade(_keyed_chain(), 0, edit_seq=2), legacy_max_seq=None)
    assert out["ok"] and "not pinned" in out["warning"]


def test_the_compliance_chain_written_by_enrichment_verifies_in_the_api(monkeypatch):
    """Two services, one construction: enrichment writes, the API's /compliance verifies."""
    import importlib.util
    import pathlib
    path = pathlib.Path(__file__).resolve().parents[2] / "enrichment" / "evidence.py"
    spec = importlib.util.spec_from_file_location("enrichment_evidence", path)
    ev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ev)
    monkeypatch.setattr(settings, "audit_hmac_key", KEY)
    rows, prev = [], ev.GENESIS
    for seq, alg in ((1, "sha256"), (2, "hmac-sha256"), (3, "hmac-sha256")):
        rec = {"run_id": "r", "asset_id": "h", "rule_id": f"CIS-{seq}", "status": "fail"}
        h = ev.record_hash(prev, rec, alg, KEY)
        rows.append((seq, rec, prev, h, alg))
        prev = h
    out = audit.verify_rows(rows, legacy_max_seq=1)
    assert out["ok"] and out["keyed_records"] == 2
