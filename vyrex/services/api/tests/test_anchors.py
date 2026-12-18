"""FR-SEC-08: audit chains anchored outside the operators' control.

Fit criterion: (a) a checkpoint signed with a key outside the operators' accounts exists for
every day (reported as `stale` otherwise); (b) each checkpoint is on write-once media (the
anchors are FILES in a read-only folder, never database rows); (c) rebuilding a chain after
dropping the triggers as a database superuser, even with the key, fails verification against
the anchor. The rebuild is simulated on row copies (audit.verify_rows is pure), so no real
chain is ever corrupted.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app import anchors, audit
from app.config import settings

_TOOL = Path(__file__).resolve().parents[3] / "tools" / "audit-anchor" / "anchor.py"
spec = importlib.util.spec_from_file_location("auditor_anchor", _TOOL)
auditor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(auditor)


def _chain(n: int, tweak_seq: int | None = None) -> list:
    rows, prev = [], audit.GENESIS
    for seq in range(1, n + 1):
        rec = {"action_id": seq, "event": "approved", "actor": "bob",
               "detail": {"n": seq, "tweak": seq == tweak_seq}, "ts": f"2026-12-14T00:00:{seq:02d}+00:00"}
        h = audit._hash(prev, rec, "hmac-sha256")
        rows.append((seq, rec, prev, h, "hmac-sha256"))
        prev = h
    return rows


@pytest.fixture()
def auditor_key(tmp_path, monkeypatch):
    sk, pk = tmp_path / "auditor.secret.json", tmp_path / "auditor.pub"
    auditor.keygen(sk, pk)
    monkeypatch.setattr(settings, "audit_anchor_pubkey", pk.read_text())
    adir = tmp_path / "anchors"
    adir.mkdir()
    monkeypatch.setattr(settings, "audit_anchor_dir", str(adir))
    return sk, adir


def _anchor(adir: Path, sk: Path, rows: list, chain: str = "action_audit", when: datetime | None = None,
            sign: bool = True) -> Path:
    last = rows[-1]
    cp = anchors.checkpoint_from_heads({chain: {"seq": last[0], "head_hash": last[3], "length": len(rows)}})
    if when:
        cp["created_at"] = when.isoformat(timespec="seconds")
    f = adir / f"checkpoint-{cp['created_at'].replace(':', '')}.json"
    f.write_bytes(anchors.checkpoint_bytes(cp))
    if sign:
        auditor.sign(f, sk)
    return f


def _check(rows, chain="action_audit"):
    found, problems = anchors.load_anchors()
    return anchors.check(chain, rows, found, problems)


def test_a_chain_matching_its_anchor_verifies(auditor_key):
    sk, adir = auditor_key
    rows = _chain(6)
    _anchor(adir, sk, rows[:4])
    out = _check(rows)
    assert out["ok"] and out["anchors_checked"] == 1 and out["records_after_latest_anchor"] == 2
    assert out["stale"] is False


def test_a_chain_rebuilt_with_the_key_fails_against_the_anchor(auditor_key):
    """(c): the insider drops the triggers, edits record 2 and recomputes every hash with the
    real HMAC key. The chain verifies on its own; only the anchor catches it."""
    sk, adir = auditor_key
    _anchor(adir, sk, _chain(6)[:4])
    rebuilt = _chain(6, tweak_seq=2)
    assert audit.verify_rows(rebuilt, legacy_max_seq=0)["ok"] is True
    out = _check(rebuilt)
    assert out["ok"] is False and "rewritten after it was anchored" in out["reason"]


def test_a_truncated_chain_fails_against_the_anchor(auditor_key):
    sk, adir = auditor_key
    _anchor(adir, sk, _chain(6)[:5])
    out = _check(_chain(6)[:3])
    assert out["ok"] is False and "missing" in out["reason"]


def test_an_unsigned_or_forged_anchor_is_a_failure_not_ignored(auditor_key, tmp_path):
    sk, adir = auditor_key
    rows = _chain(4)
    _anchor(adir, sk, rows, sign=False)
    assert "not signed" in _check(rows)["reason"]
    for f in adir.iterdir():
        f.unlink()
    other_sk, other_pk = tmp_path / "op.secret.json", tmp_path / "op.pub"
    auditor.keygen(other_sk, other_pk)                        # an OPERATOR's key
    _anchor(adir, other_sk, rows)
    assert "not the pinned key" in _check(rows)["reason"]


def test_a_checkpoint_edited_after_signing_fails(auditor_key):
    sk, adir = auditor_key
    rows = _chain(4)
    f = _anchor(adir, sk, rows)
    cp = json.loads(f.read_text())
    cp["chains"]["action_audit"]["head_hash"] = _chain(4, tweak_seq=1)[-1][3]
    f.write_bytes(anchors.checkpoint_bytes(cp))
    out = _check(rows)
    assert out["ok"] is False and "does not verify" in out["reason"]


def test_an_old_latest_anchor_is_reported_stale(auditor_key):
    """(a): one signed checkpoint per day; a gap shows."""
    sk, adir = auditor_key
    rows = _chain(4)
    _anchor(adir, sk, rows, when=datetime.now(timezone.utc) - timedelta(hours=settings.audit_anchor_max_age_h + 4))
    out = _check(rows)
    assert out["ok"] is True and out["stale"] is True


def test_the_latest_of_several_anchors_is_reported_and_all_are_checked(auditor_key):
    sk, adir = auditor_key
    rows = _chain(8)
    _anchor(adir, sk, rows[:3], when=datetime.now(timezone.utc) - timedelta(hours=30))
    _anchor(adir, sk, rows[:7], when=datetime.now(timezone.utc) - timedelta(hours=2))
    out = _check(rows)
    assert out["anchors_checked"] == 2 and out["latest"]["seq"] == 7 and not out["stale"]
    tampered_early = _chain(8, tweak_seq=1)
    assert _check(tampered_early)["ok"] is False


def test_without_a_pinned_auditor_key_the_chain_is_reported_unanchored(monkeypatch):
    monkeypatch.setattr(settings, "audit_anchor_pubkey", "")
    out = anchors.check("action_audit", _chain(2), [], [])
    assert out["configured"] is False and out["ok"] is True


def test_the_auditor_tool_and_the_api_agree_on_the_format(auditor_key, tmp_path):
    sk, adir = auditor_key
    f = _anchor(adir, sk, _chain(2))
    auditor.verify(f, tmp_path / "auditor.pub")                # raises on failure


# ------------------------------------------------------------------ (a) staleness metric
def _scrape() -> str:
    from prometheus_client import CollectorRegistry, generate_latest

    from app import metrics
    reg = CollectorRegistry()
    reg.register(metrics.AnchorCollector(ttl=0))
    return generate_latest(reg).decode()


def test_freshness_reports_a_missed_day_per_chain(auditor_key):
    sk, adir = auditor_key
    _anchor(adir, sk, _chain(3), chain="action_audit",
            when=datetime.now(timezone.utc) - timedelta(hours=settings.audit_anchor_max_age_h + 4))
    _anchor(adir, sk, _chain(2), chain="compliance_evidence", when=datetime.now(timezone.utc) - timedelta(hours=1))
    found, problems = anchors.load_anchors()
    f = anchors.freshness(found, problems)
    assert f["configured"] is True and f["invalid_files"] == 0
    assert f["chains"]["action_audit"]["stale"] is True
    assert f["chains"]["compliance_evidence"]["stale"] is False
    assert 0.9 < f["chains"]["compliance_evidence"]["age_hours"] < 1.1


def test_a_chain_with_no_anchor_at_all_is_stale(auditor_key):
    f = anchors.freshness([], [])
    assert all(c == {"age_hours": None, "stale": True} for c in f["chains"].values())


def test_the_metrics_endpoint_exports_staleness_for_alerting(auditor_key):
    sk, adir = auditor_key
    _anchor(adir, sk, _chain(3), chain="action_audit",
            when=datetime.now(timezone.utc) - timedelta(hours=settings.audit_anchor_max_age_h + 4))
    (adir / "checkpoint-forged.json").write_text("{}")         # unsigned file on the media
    text = _scrape()
    assert "vyrex_audit_anchor_configured 1.0" in text
    assert "vyrex_audit_anchor_invalid_files 1.0" in text
    assert 'vyrex_audit_anchor_stale{chain="action_audit"} 1.0' in text
    assert 'vyrex_audit_anchor_stale{chain="compliance_evidence"} 1.0' in text
    assert 'vyrex_audit_anchor_age_hours{chain="action_audit"}' in text


def test_the_metric_says_unconfigured_without_an_auditor_key(monkeypatch):
    monkeypatch.setattr(settings, "audit_anchor_pubkey", "")
    text = _scrape()
    assert "vyrex_audit_anchor_configured 0.0" in text
    assert "vyrex_audit_anchor_invalid_files 0.0" in text
    assert 'vyrex_audit_anchor_stale{' not in text           # nothing can be anchored without the key


# ------------------------------------------------------------------ live endpoint
def _db_available() -> bool:
    import psycopg

    async def probe() -> bool:
        async with await psycopg.AsyncConnection.connect(f"{settings.postgres_dsn} connect_timeout=2") as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
        return True
    try:
        return asyncio.run(probe())
    except Exception:
        return False


@pytest.mark.skipif(not _db_available(), reason="no Postgres available")
def test_the_verify_endpoint_checks_the_real_chain_against_a_signed_checkpoint(auditor_key):
    from app import schema
    from app.routers import response as R
    schema.ensure_schema()
    audit.append(None, "anchor_test", "test", {"x": 1})
    sk, adir = auditor_key
    cp = anchors.checkpoint_from_heads(anchors.read_heads())
    f = adir / "checkpoint-test.json"
    f.write_bytes(anchors.checkpoint_bytes(cp))
    auditor.sign(f, sk)
    out = asyncio.run(R.verify_audit())
    assert out["ok"] is True and out["anchor"]["anchors_checked"] == 1 and out["anchor"]["stale"] is False
