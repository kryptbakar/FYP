"""The least-privilege orchestrator role is actually created, and its tables exist.

Found 2026-12-17: the role DDL granted on LangGraph's checkpoint tables before anything had
created them; the DO block's exception handler rolled back the whole block, CREATE ROLE
included, so `vyrex_orchestrator` never existed and the orchestrator could not log in. Runs
against the throwaway database with the live password (roles are cluster-wide, so using any
other password would change the live role's).
"""
from __future__ import annotations

import os

import psycopg
import pytest

from app import checkpoint_ddl, schema
from app.config import settings


def _db_available() -> bool:
    try:
        with psycopg.connect(f"{settings.postgres_dsn} connect_timeout=2") as c:
            c.execute("SELECT 1")
        return True
    except Exception:
        return False


# The runner blanks ORCH_DB_PASSWORD so the rest of the suite never touches the shared role;
# this test gets the LIVE value separately (same password, so the live role is unchanged).
LIVE_PW = os.environ.get("ORCH_ROLE_TEST_PASSWORD", "")
pytestmark = pytest.mark.skipif(not (_db_available() and LIVE_PW),
                                reason="needs Postgres and ORCH_ROLE_TEST_PASSWORD (scripts/test-live.sh)")


@pytest.fixture(autouse=True)
def _live_password(monkeypatch):
    monkeypatch.setattr(settings, "orch_db_password", LIVE_PW)


def _as_orchestrator() -> psycopg.Connection:
    dsn = psycopg.conninfo.conninfo_to_dict(settings.postgres_dsn)
    dsn.update(user="vyrex_orchestrator", password=LIVE_PW)
    return psycopg.connect(**dsn, autocommit=True)


def test_schema_setup_creates_the_checkpoint_tables_with_every_migration_recorded():
    schema.ensure_schema()
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        got = [r[0] for r in c.execute("SELECT v FROM checkpoint_migrations ORDER BY v")]
    assert got == list(range(len(checkpoint_ddl.MIGRATIONS)))


def test_the_orchestrator_can_log_in_and_use_its_tables_but_not_others():
    schema.ensure_schema()
    with _as_orchestrator() as c:
        assert c.execute("SELECT current_user").fetchone()[0] == "vyrex_orchestrator"
        c.execute("SELECT count(*) FROM checkpoints")
        c.execute("SELECT count(*) FROM investigations")
        c.execute("SELECT count(*) FROM findings")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("SELECT count(*) FROM users")          # never granted
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("CREATE TABLE orch_should_not_create (x int)")


def test_schema_setup_is_idempotent():
    schema.ensure_schema()
    schema.ensure_schema()
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        assert c.execute("SELECT count(*) FROM checkpoint_migrations").fetchone()[0] == len(checkpoint_ddl.MIGRATIONS)


