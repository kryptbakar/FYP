"""API replicas that start together on an empty database must not trip over each other.

Found 2026-12-20 by the three-node install test: both replicas ran the same CREATE statements
and one logged "checkpoint tables deferred: duplicate key". Separate processes, because that
is what replicas are; a database of its own, because the race only exists on an empty one.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import uuid

import psycopg
import pytest
from psycopg import sql

from app import checkpoint_ddl
from app.config import settings

API_DIR = str(pathlib.Path(__file__).resolve().parents[1])
START = ("import logging; logging.basicConfig(level=logging.INFO)\n"
         "from app import schema\n"
         "with schema.startup_lock():\n"
         "    schema.ensure_schema()\n")


def _db_available() -> bool:
    try:
        with psycopg.connect(f"{settings.postgres_dsn} connect_timeout=2") as c:
            c.execute("SELECT 1")
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _db_available(), reason="needs Postgres")


@pytest.fixture
def empty_db():
    name = f"startup_race_{uuid.uuid4().hex[:8]}"
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    yield name
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


def test_three_replicas_starting_together_on_an_empty_database(empty_db):
    # ORCH_DB_PASSWORD blank: roles are cluster-wide, and this test must not touch the live one.
    env = {**os.environ, "POSTGRES_DB": empty_db, "ORCH_DB_PASSWORD": "", "PYTHONPATH": API_DIR}
    procs = [subprocess.Popen([sys.executable, "-c", START], env=env, cwd=API_DIR, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for _ in range(3)]
    logs = [p.communicate(timeout=90)[0] for p in procs]
    assert [p.returncode for p in procs] == [0, 0, 0], logs
    for out in logs:
        assert "incident/response schema ready" in out, out
        assert "checkpoint tables ready" in out, out
        assert "start-up lock" not in out, out          # neither unavailable nor timed out
    dsn = psycopg.conninfo.conninfo_to_dict(settings.postgres_dsn)
    dsn["dbname"] = empty_db
    with psycopg.connect(**dsn) as c:
        got = [r[0] for r in c.execute("SELECT v FROM checkpoint_migrations ORDER BY v")]
    assert got == list(range(len(checkpoint_ddl.MIGRATIONS)))
