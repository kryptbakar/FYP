"""Autonomous Defense must not claim what it did not do (review fix D1.7).

* The autonomy policy defaults to ADVISORY, and an existing install still on the
  untouched old default ('reversible', never chosen by a human) is moved to advisory —
  while a level a human deliberately chose is left alone.
* /defense/heal records a request; it must not report a remediation as completed,
  because no executor exists.
* /defense/emulate is a coverage lookup. Being OBSERVED in findings is not being
  blocked, and the logic-free placeholders /defense/harden creates must never count as
  coverage — previously harden made emulate report success, a closed loop.

DB-backed; skips without Postgres. Run against a throwaway database (see
test_response_two_person.py for why).
"""
from __future__ import annotations

import asyncio
import uuid

import psycopg
import pytest

from app import db, schema
from app.config import settings
from app.routers import defense as D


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


pytestmark = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


def _q(sql, p=None):
    return asyncio.run(db.fetch(sql, p or {}))


def _x(sql, p=None):
    return asyncio.run(db.execute(sql, p or {}))


@pytest.fixture(autouse=True)
def _schema():
    schema.ensure_schema()


# ------------------------------------------------------------------ policy ---
def test_untouched_old_default_is_migrated_to_advisory():
    _x("UPDATE defense_policy SET level='reversible', updated_by=NULL WHERE id=1")
    schema.ensure_schema()
    assert _q("SELECT level FROM defense_policy WHERE id=1")[0]["level"] == "advisory"


def test_a_level_a_human_chose_is_respected():
    _x("UPDATE defense_policy SET level='reversible', updated_by='alice' WHERE id=1")
    schema.ensure_schema()
    assert _q("SELECT level FROM defense_policy WHERE id=1")[0]["level"] == "reversible"
    _x("UPDATE defense_policy SET level='advisory', updated_by=NULL WHERE id=1")   # restore


def test_fresh_table_defaults_to_advisory():
    assert _q("SELECT column_default FROM information_schema.columns "
              "WHERE table_name='defense_policy' AND column_name='level'")[0]["column_default"] \
        .startswith("'advisory'")


# -------------------------------------------------------------------- heal ---
def test_heal_does_not_claim_a_remediation_it_did_not_perform():
    out = asyncio.run(D.heal(D.HealIn(target="/etc/passwd", asset_id="host-x")))
    assert out["executed"] is False
    assert out["status"] == "not_executed"
    row = _q("SELECT status, detail FROM remediations WHERE id=%(i)s", {"i": out["id"]})[0]
    assert row["status"] != "completed" and "NOT executed" in row["detail"]


# --------------------------------------------------------- emulate / harden ---
@pytest.fixture()
def clean_rules():
    """Isolate the coverage tests from whatever rules other tests or seeds left behind."""
    tag = uuid.uuid4().hex[:6]
    _x("CREATE TEMP TABLE IF NOT EXISTS _noop (x int)")      # ensure connection works
    saved = _q("SELECT id FROM detection_rules")
    _x("UPDATE detection_rules SET enabled=false")
    yield tag
    _x("DELETE FROM detection_rules WHERE name LIKE %(p)s", {"p": D.PLACEHOLDER_PREFIX + "%"})
    if saved:
        _x("UPDATE detection_rules SET enabled=true WHERE id = ANY(%(ids)s)",
           {"ids": [r["id"] for r in saved]})


def _coverage():
    return {r["technique"]: r["coverage"] for r in asyncio.run(D.emulate())["results"]}


def _ensure_observed(tech: str) -> None:
    """Make sure at least one finding carries `tech`, on a full findings table (copied from
    the demo DB), on the real schema with no rows (a fresh install), or with no table at all
    (bare CI database)."""
    _x("CREATE TABLE IF NOT EXISTS findings (id bigserial PRIMARY KEY, attack text)")
    if not _q("SELECT 1 FROM findings WHERE attack LIKE %(t)s LIMIT 1", {"t": tech + "%"}):
        if _q("SELECT 1 FROM findings LIMIT 1"):
            _x("UPDATE findings SET attack=%(t)s WHERE id=(SELECT min(id) FROM findings)", {"t": tech})
        else:
            # The real table requires these; the bare stand-in above has neither.
            cols = {r["column_name"] for r in _q(
                "SELECT column_name FROM information_schema.columns WHERE table_name='findings'")}
            extra = {c: "test" for c in ("domain", "title") if c in cols}
            names = ", ".join(["attack", *extra])
            vals = ", ".join(["%(t)s", *[f"%({c})s" for c in extra]])
            _x(f"INSERT INTO findings ({names}) VALUES ({vals})", {"t": tech, **extra})


def test_observed_is_not_blocked(clean_rules):
    _ensure_observed("T1190")
    cov = _coverage()
    assert cov["T1190"] == "observed"              # seen in a finding, but nothing blocks it
    out = asyncio.run(D.emulate())
    assert out["simulated"] is True and "no technique is actually executed" in out["method"]
    t1190 = next(r for r in out["results"] if r["technique"] == "T1190")
    assert t1190["result"] == "would_succeed"


def test_harden_placeholders_are_disabled_and_never_count_as_coverage(clean_rules):
    before = asyncio.run(D.emulate())["blocked"]
    out = asyncio.run(D.harden())
    assert out["hardened"] == 0 and out["placeholders_created"] > 0
    ph = _q("SELECT enabled FROM detection_rules WHERE name LIKE %(p)s",
            {"p": D.PLACEHOLDER_PREFIX + "%"})
    assert ph and not any(r["enabled"] for r in ph)
    # The closed loop: even if someone ENABLES a placeholder, it still is not coverage.
    _x("UPDATE detection_rules SET enabled=true WHERE name LIKE %(p)s", {"p": D.PLACEHOLDER_PREFIX + "%"})
    assert asyncio.run(D.emulate())["blocked"] == before


def test_a_real_enabled_rule_does_count_as_coverage(clean_rules):
    _x("""INSERT INTO detection_rules (name, source, technique, severity, enabled, logic)
          VALUES (%(n)s, 'sigma', 'T1003', 'high', true, 'selection: lsass access')""",
       {"n": f"test-real-rule-{clean_rules}"})
    try:
        assert _coverage()["T1003"] == "covered"
    finally:
        _x("DELETE FROM detection_rules WHERE name=%(n)s", {"n": f"test-real-rule-{clean_rules}"})
