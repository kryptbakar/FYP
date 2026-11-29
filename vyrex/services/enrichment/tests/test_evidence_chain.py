"""The compliance evidence hash chain: the same hardening as the action-audit chain (D1.6).

Reproduced against the previous code on a throwaway database before the fix:
  * 40 concurrent appends left 4 parents with two children each, and verify failed;
  * UPDATE of a past record was allowed;
  * a forger with DB access but no key flipped a record from "fail" to "pass", recomputed
    every later hash, and verify_chain said ok.

Tampering is tested on in-memory copies (verify_chain is pure). DB tests need a THROWAWAY
database in EV_TEST_DSN (scripts/test-live.sh enrichment) and are skipped otherwise.
"""
from __future__ import annotations

import copy
import os
import threading

import pytest

import evidence

KEY = "test-evidence-key-held-outside-the-db"
DSN = os.environ.get("EV_TEST_DSN", "")


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("AUDIT_HMAC_KEY", KEY)
    monkeypatch.delenv("EVIDENCE_LEGACY_MAX_SEQ", raising=False)
    monkeypatch.setenv("SOC_ENV", "development")


def _chain(algs):
    rows, prev = [], evidence.GENESIS
    for seq, alg in enumerate(algs, start=1):
        rec = {"run_id": "r1", "asset_id": "host-a", "rule_id": f"CIS-{seq}", "status": "fail"}
        h = evidence.record_hash(prev, rec, alg, KEY)
        rows.append({"seq": seq, "record": rec, "prev_hash": prev, "hash": h, "alg": alg})
        prev = h
    return rows


def _forge(rows, start, edit_seq, relabel):
    """A forger WITHOUT the key: flip one result to "pass", recompute from `start` on."""
    out = copy.deepcopy(rows)
    prev = out[start]["prev_hash"]
    for r in out[start:]:
        if r["seq"] == edit_seq:
            r["record"]["status"] = "pass"
        if relabel:
            r["alg"] = evidence.SHA256
        r["prev_hash"] = prev
        r["hash"] = evidence.record_hash(prev, r["record"], evidence.SHA256)
        prev = r["hash"]
    return out


# ----------------------------------------------------------------- pure -----
def test_a_keyed_chain_verifies_and_needs_the_key():
    rows = _chain(["hmac-sha256"] * 4)
    assert evidence.verify_chain(rows)["ok"]
    out = evidence.verify_chain(rows, key="")
    assert not out["ok"] and "AUDIT_HMAC_KEY" in out["reason"]
    assert not evidence.verify_chain(rows, key="a-different-key-entirely")["ok"]


def test_flipping_fail_to_pass_and_recomputing_without_the_key_is_caught():
    forged = _forge(_chain(["hmac-sha256"] * 4), 1, edit_seq=2, relabel=False)
    out = evidence.verify_chain(forged)
    assert not out["ok"] and "tampered" in out["reason"]


def test_relabelling_records_unkeyed_is_a_downgrade():
    out = evidence.verify_chain(_forge(_chain(["hmac-sha256"] * 4), 2, edit_seq=3, relabel=True))
    assert not out["ok"] and "downgrade" in out["reason"]


def test_relabelling_the_whole_chain_unkeyed_is_caught_by_the_pin(monkeypatch):
    forged = _forge(_chain(["hmac-sha256"] * 4), 0, edit_seq=2, relabel=True)
    monkeypatch.setenv("EVIDENCE_LEGACY_MAX_SEQ", "0")
    out = evidence.verify_chain(forged)
    assert not out["ok"] and "legacy boundary" in out["reason"]
    monkeypatch.delenv("EVIDENCE_LEGACY_MAX_SEQ")
    monkeypatch.setenv("SOC_ENV", "production")        # production default: every record keyed
    assert not evidence.verify_chain(forged)["ok"]


def test_without_a_pin_in_development_the_residual_risk_is_reported():
    out = evidence.verify_chain(_forge(_chain(["hmac-sha256"] * 3), 0, edit_seq=1, relabel=True))
    assert out["ok"] and "not pinned" in out["warning"]


def test_existing_unkeyed_chains_keep_verifying_and_the_key_protects_them(monkeypatch):
    rows = _chain(["sha256", "sha256", "hmac-sha256", "hmac-sha256"])
    monkeypatch.setenv("EVIDENCE_LEGACY_MAX_SEQ", "2")
    out = evidence.verify_chain(rows)
    assert out["ok"] and out["keyed_records"] == 2 and out["unkeyed_records"] == 2
    assert "warning" not in out
    # Rewriting a LEGACY record breaks the first keyed record, which committed to its hash.
    assert not evidence.verify_chain(_forge(rows, 0, edit_seq=1, relabel=False)[:2] + rows[2:])["ok"]


def test_an_unknown_algorithm_label_is_rejected_not_skipped():
    rows = _chain(["hmac-sha256"] * 2)
    rows[1]["alg"] = "none"
    assert not evidence.verify_chain(rows)["ok"]


# ------------------------------------------------------------------ DB -----
needs_db = pytest.mark.skipif("vyrex_ev_test" not in DSN,
                              reason="needs EV_TEST_DSN pointing at the throwaway vyrex_ev_test database")


@pytest.fixture()
def pg():
    import psycopg

    import db
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP TABLE IF EXISTS compliance_evidence, compliance_results CASCADE")
    conn = db.connect(DSN)
    db.ensure_schema(conn)
    yield conn
    conn.close()


def _result(rule="CIS-1", status="fail"):
    return {"rule_id": rule, "benchmark": "CIS", "title": "t", "severity": "medium",
            "status": status, "rationale": "r", "remediation": "m", "evidence": {"x": 1}}


@needs_db
def test_concurrent_runs_do_not_fork_the_chain(pg):
    import db
    barrier, errors = threading.Barrier(40), []

    def writer(i):
        conn = db.connect(DSN)
        try:
            barrier.wait()
            db.append_evidence(conn, "run", f"host-{i}", "CIS-1", {"i": i})
        except Exception as e:  # noqa: BLE001
            errors.append(repr(e))
        finally:
            conn.close()

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(40)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors
    rows = db.evidence_rows(pg)
    assert len(rows) == 40
    assert evidence.verify_chain(rows)["ok"]
    assert all(r["alg"] == "hmac-sha256" for r in rows)


@needs_db
@pytest.mark.parametrize("sql", [
    "UPDATE compliance_evidence SET record = record || '{\"status\":\"pass\"}'",
    "DELETE FROM compliance_evidence",
    "TRUNCATE compliance_evidence",
])
def test_the_database_refuses_to_rewrite_evidence(pg, sql):
    import psycopg

    import db
    db.append_evidence(pg, "run", "host-a", "CIS-1", {"status": "fail"})
    with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
        pg.execute(sql)
    assert len(db.evidence_rows(pg)) == 1


@needs_db
def test_a_second_child_of_the_same_parent_is_refused(pg):
    import psycopg

    import db
    h = db.append_evidence(pg, "run", "host-a", "CIS-1", {"n": 1})
    with pytest.raises(psycopg.errors.UniqueViolation):
        pg.execute("INSERT INTO compliance_evidence (record, prev_hash, hash, alg) "
                   "VALUES ('{}', %s, 'x', 'sha256')",
                   (db.evidence_rows(pg)[0]["prev_hash"],))
    assert db.evidence_rows(pg)[-1]["hash"] == h


@needs_db
def test_evidence_and_result_commit_together_or_not_at_all(pg, monkeypatch):
    import db
    db.upsert_asset(pg, "host-a", "host-a", None, None, None)
    db.record_compliance(pg, "run", "host-a", _result(), {"status": "fail"})
    stored = pg.execute("SELECT evidence_hash FROM compliance_results").fetchone()[0]
    assert stored == db.evidence_rows(pg)[-1]["hash"]

    def crash(*a, **k):
        raise RuntimeError("crash between evidence and result")
    monkeypatch.setattr(db, "upsert_compliance_result", crash)
    with pytest.raises(RuntimeError):
        db.record_compliance(pg, "run", "host-a", _result("CIS-2"), {"status": "fail"})
    assert len(db.evidence_rows(pg)) == 1, "evidence must roll back with its result"


@needs_db
def test_schema_still_installs_on_a_database_that_already_holds_a_fork(pg):
    import psycopg

    import db
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP TABLE compliance_evidence CASCADE")
        c.execute("CREATE TABLE compliance_evidence (seq bigserial PRIMARY KEY, run_id text, "
                  "asset_id text, rule_id text, record jsonb NOT NULL, prev_hash text NOT NULL, "
                  "hash text NOT NULL, created_at timestamptz DEFAULT now())")
        c.execute("INSERT INTO compliance_evidence (record, prev_hash, hash) VALUES "
                  "('{}', %s, 'a'), ('{}', %s, 'b')", (evidence.GENESIS, evidence.GENESIS))
    db.ensure_schema(pg)                       # must not raise
    out = evidence.verify_chain(db.evidence_rows(pg))
    assert not out["ok"], "the existing fork is reported, not hidden"
