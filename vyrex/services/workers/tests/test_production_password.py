"""The chart once passed no TIMESCALE_PASSWORD, and the worker fell back to soc/soc."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import worker  # noqa: E402


@pytest.mark.parametrize("soc_env,password,refused", [
    ("production", None, True), ("production", "", True), ("production", "soc", True),
    ("production", "f3a9c1d27b5e4480", False), ("development", None, False)])
def test_production_needs_a_real_telemetry_password(monkeypatch, soc_env, password, refused):
    monkeypatch.setenv("SOC_ENV", soc_env)
    monkeypatch.delenv("TIMESCALE_PASSWORD", raising=False)
    if password is not None:
        monkeypatch.setenv("TIMESCALE_PASSWORD", password)
    assert worker.insecure_db_password() is refused
