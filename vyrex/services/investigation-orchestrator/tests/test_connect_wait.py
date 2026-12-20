"""The orchestrator waits for its database login on a first install, but not for ever."""
import psycopg
import pytest

from orchestrator import repository as repo


def test_waits_until_the_login_exists(monkeypatch):
    calls = []

    def fake(dsn):
        calls.append(dsn)
        if len(calls) < 3:
            raise psycopg.OperationalError("password authentication failed")
        return "connection"

    monkeypatch.setattr(repo, "connect", fake)
    assert repo.connect_when_ready("dsn", timeout_s=5, every_s=0) == "connection"
    assert len(calls) == 3


def test_a_login_that_never_works_still_fails(monkeypatch):
    def fake(dsn):
        raise psycopg.OperationalError("password authentication failed")

    monkeypatch.setattr(repo, "connect", fake)
    with pytest.raises(psycopg.OperationalError):
        repo.connect_when_ready("dsn", timeout_s=0.05, every_s=0.01)
