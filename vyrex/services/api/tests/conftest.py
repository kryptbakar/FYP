"""Put services/api on sys.path so tests can `import app...` without installing."""
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    """Clear the investigation admission-control window between tests.

    The per-requester window is deliberately in-process (app/ratelimit.py explains why),
    which means it is module state shared by every test in the run. Without this, the
    eleventh test to create an investigation gets a 429 from the tenth test's allowance —
    which is exactly what happened to test_list_is_newest_first: it creates ONE
    investigation, and failed anyway because earlier tests had spent the budget.

    Autouse rather than opt-in, because the next person to add a creating test should not
    have to know this exists to have their test pass.
    """
    from app import ratelimit
    ratelimit.reset()
    yield
    ratelimit.reset()


TEST_AUDIT_KEY = "test-hmac-key-held-outside-the-db"


@pytest.fixture(autouse=True)
def _one_audit_key(monkeypatch):
    """Every test signs audit records with the SAME known key.

    The tests share one append-only chain (in the throwaway database). Tests that set a test
    key and tests that inherited the live API's key used to write into it side by side, so a
    whole-chain verify passed or failed depending on test order and on earlier runs: an
    order-dependent suite. A test that needs a different key (or none) still overrides this
    with its own monkeypatch.
    """
    from app.config import settings
    monkeypatch.setattr(settings, "audit_hmac_key", TEST_AUDIT_KEY)
    monkeypatch.setattr(settings, "audit_legacy_max_seq", None)
    monkeypatch.setattr(settings, "evidence_legacy_max_seq", None)
    # The runner copies the LIVE API's environment; the demo turns the fleet token off on the
    # agent channel. Tests must not depend on how the demo is configured: start from the
    # code default (development: allowed for unenrolled agents). Tests of the production
    # behaviour set it explicitly.
    monkeypatch.setattr(settings, "agent_shared_token_allowed", None)
    # The autonomous-defense loop starts with the app; tests that want the engine call it.
    monkeypatch.setattr(settings, "defense_interval_s", 0)
    monkeypatch.setattr(settings, "duty_interval_s", 0)          # the same for app/duty.py


# The people the containment tests use as approvers. Approving now needs the approver
# role, held for longer than the cooling-off period (FR-SEC-05), so they exist as such in
# the throwaway test database. NULL role_granted_at = held since before the control.
TEST_APPROVERS = ("bob", "carol", "dave", "mallory", "x", "erin", "frank")


@pytest.fixture(scope="session", autouse=True)
def _approver_users():
    import asyncio
    try:
        from app import db, schema
        schema.ensure_schema()
        for name in TEST_APPROVERS:
            asyncio.run(db.execute(
                "INSERT INTO users (username, password_hash, salt, role) VALUES (%(u)s, 'x', 'x', 'approver') "
                "ON CONFLICT (username) DO UPDATE SET role='approver', role_granted_at=NULL", {"u": name}))
    except Exception:  # noqa: BLE001  (no Postgres: the DB-backed tests skip themselves)
        pass
    yield
