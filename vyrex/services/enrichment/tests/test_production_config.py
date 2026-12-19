"""Production refuses development defaults (the chart once passed no TIMESCALE_PASSWORD)."""
import main


def _env(monkeypatch, **kw):
    for k in ("AUDIT_HMAC_KEY", "POSTGRES_PASSWORD", "TIMESCALE_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SOC_ENV", "production")
    for k, v in kw.items():
        monkeypatch.setenv(k, v)


GOOD = {"AUDIT_HMAC_KEY": "k" * 32, "POSTGRES_PASSWORD": "f3a9c1d27b5e4480", "TIMESCALE_PASSWORD": "f3a9c1d27b5e4480"}


def test_a_complete_production_configuration_is_accepted(monkeypatch):
    _env(monkeypatch, **GOOD)
    assert main.insecure_config() == []


def test_each_missing_secret_is_named(monkeypatch):
    for k in GOOD:
        _env(monkeypatch, **{**GOOD, k: ""})
        assert main.insecure_config() == [k]


def test_the_development_password_is_refused(monkeypatch):
    _env(monkeypatch, **{**GOOD, "TIMESCALE_PASSWORD": "soc"})
    assert main.insecure_config() == ["TIMESCALE_PASSWORD"]


def test_development_is_not_restricted(monkeypatch):
    _env(monkeypatch)
    monkeypatch.setenv("SOC_ENV", "development")
    assert main.insecure_config() == []
