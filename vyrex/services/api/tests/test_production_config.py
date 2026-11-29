"""Production must not start on placeholder or weak secrets (review fix D1.5)."""
from __future__ import annotations

from app.config import Settings

STRONG = "x7Qe-Rk2_pLm9vTz4Wd8"


def _s(**kw) -> Settings:
    base = dict(postgres_password=STRONG, ingest_agent_token="", orch_db_password="",
                proxy_shared_secret="", audit_hmac_key=STRONG + "-audit")
    base.update(kw)
    return Settings(**base)


def test_strong_secrets_pass():
    assert _s(ingest_agent_token=STRONG + "a", orch_db_password=STRONG + "b").insecure_secrets() == []


def test_shipped_defaults_and_placeholders_are_flagged():
    assert _s(postgres_password="soc").insecure_secrets() == ["POSTGRES_PASSWORD"]          # old default
    assert _s(postgres_password="change_me_postgres").insecure_secrets() == ["POSTGRES_PASSWORD"]
    assert _s(ingest_agent_token="change_me_agent_token").insecure_secrets() == ["INGEST_AGENT_TOKEN"]
    assert _s(proxy_shared_secret="short").insecure_secrets() == ["PROXY_SHARED_SECRET"]


def test_unset_optional_secrets_are_not_flagged():
    """An empty agent token now CLOSES the agent channel (fail-closed), so it is safe."""
    assert _s().insecure_secrets() == []


def test_production_requires_an_audit_key():
    """Unkeyed, the audit chain can be rewritten by anyone with DB access (D1.6)."""
    assert _s(audit_hmac_key="").insecure_secrets() == ["AUDIT_HMAC_KEY"]


def test_legacy_audit_pins_default_to_every_record_keyed_in_production():
    """A blank pin (compose passes `${VAR:-}`) is 'unset', and unset means 0 in production:
    an unkeyed record there is a downgrade unless an operator explicitly pinned legacy rows."""
    s = _s(soc_env="production", audit_legacy_max_seq="", evidence_legacy_max_seq="")
    assert s.audit_legacy_max_seq is None and s.evidence_legacy_max_seq is None
    assert s.legacy_limit(None) == 0
    assert s.legacy_limit(9449) == 9449
    assert _s(soc_env="development").legacy_limit(None) is None
