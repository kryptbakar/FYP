"""The analyst says whether it is up and whether its model can answer (orchestrator/beat.py)."""
import json

import httpx
import pytest

from orchestrator import beat
from orchestrator.config import Settings


def answer(body, status=200):
    return lambda url, timeout: httpx.Response(status, json=body, request=httpx.Request("GET", url))


def test_ready_means_the_model_is_there():
    s = Settings(ollama_model="llama3.2:3b", fake_llm=False)
    assert beat.model_ready(s, answer({"models": [{"name": "llama3.2:3b"}]})) == (True, None)
    ok, why = beat.model_ready(s, answer({"models": [{"name": "other:latest"}]}))
    assert not ok and "llama3.2:3b is not installed" in why
    assert beat.model_ready(Settings(ollama_model="m", fake_llm=False), answer({"models": [{"name": "m:latest"}]}))[0]


@pytest.mark.parametrize("get", [answer({}, 500), lambda url, timeout: (_ for _ in ()).throw(httpx.ConnectError("no"))])
def test_a_silent_model_server_is_not_ready(get):
    ok, why = beat.model_ready(Settings(fake_llm=False), get)
    assert not ok and "does not answer" in why


def test_the_beat_carries_what_it_works_on(monkeypatch):
    seen = []
    conn = type("C", (), {"execute": lambda self, q, a: seen.append((q, a))})()
    monkeypatch.setitem(beat.now, "investigation_id", "abc")
    beat.write(conn, Settings(fake_llm=True))
    d = json.loads(seen[0][1][0])
    assert "analyst_beat" in seen[0][0] and d["ready"] is True and d["investigation_id"] == "abc"


def test_a_model_that_keeps_failing_is_not_ready_and_gets_no_new_work(monkeypatch):
    from orchestrator.llm import LLMUnavailable, OllamaClient
    c = OllamaClient("http://127.0.0.1:9", "m", 1, breaker_threshold=2)
    for _ in range(2):
        assert not c.resting
        with pytest.raises(LLMUnavailable):
            c.complete("s", "u")
    assert c.resting
    monkeypatch.setattr(beat, "resting", lambda: c.resting)
    conn = type("C", (), {"execute": lambda self, q, a: None})()
    d = beat.write(conn, Settings(fake_llm=True))
    assert d["ready"] is False and "several times" in d["why_not"]
    c.breaker_cooldown_s = 0
    assert not c.resting
