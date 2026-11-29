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
