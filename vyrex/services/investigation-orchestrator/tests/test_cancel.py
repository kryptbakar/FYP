"""Cancel means cancel, urgent work goes first, and a slow model that is still writing is not cut off.

Found 2026-12-27: the API set the label to "cancelled" and the analyst ran the case all the same.
"""
from __future__ import annotations

import http.server
import json
import threading
import time

import pytest

from orchestrator import main
from orchestrator import repository as repo
from orchestrator.llm import Cancelled, LLMUnavailable, OllamaClient, OpenAICompatClient


@pytest.fixture()
def server():
    """A model server that writes one piece at a time."""
    made = []

    def start(pieces, gap=0.0, openai=False):
        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                self.end_headers()
                try:
                    for p in pieces:
                        d = {"choices": [{"delta": {"content": p}}]} if openai else {"message": {"content": p}}
                        self.wfile.write((("data: " if openai else "") + json.dumps(d) + "\n").encode())
                        self.wfile.flush()
                        time.sleep(gap)
                    self.wfile.write(b"data: [DONE]\n" if openai else b'{"done": true}\n')
                except OSError:
                    s.gone = True
            def log_message(self, *a):  # noqa: E301
                pass
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        s.gone = False
        threading.Thread(target=s.serve_forever, daemon=True).start()
        made.append(s)
        return s, f"http://127.0.0.1:{s.server_address[1]}"
    yield start
    for s in made:
        s.shutdown()


@pytest.mark.parametrize("client,openai", [(OllamaClient, False), (OpenAICompatClient, True)])
def test_the_answer_is_put_together_from_its_pieces(server, client, openai):
    _, url = server(['{"a"', ": ", "1}"], openai=openai)
    assert client(url, "m", 5).complete("s", "u") == '{"a": 1}'


def test_a_model_that_keeps_writing_is_not_cut_off_and_a_silent_one_is(server):
    _, url = server(["x"] * 6, gap=0.4)
    assert OllamaClient(url, "m", 1).complete("s", "u") == "x" * 6, "2.4 s of writing with a limit of 1 s of silence"
    _, url = server(["x", "y"], gap=3)
    with pytest.raises(LLMUnavailable, match="Timeout"):
        OllamaClient(url, "m", 1).complete("s", "u")


def test_an_answer_that_never_ends_is_ended(server):
    _, url = server(["x"] * 200, gap=0.1)
    with pytest.raises(LLMUnavailable, match="no complete answer"):
        OllamaClient(url, "m", 1).complete("s", "u")


def test_cancel_stops_the_model_while_it_writes(server):
    s, url = server(["x"] * 200, gap=0.1)
    c = OllamaClient(url, "m", 60)
    c.stop = lambda: True
    t = time.monotonic()
    with pytest.raises(Cancelled):
        c.complete("s", "u")
    assert time.monotonic() - t < 4 and c._consecutive_failures == 0, "a cancel is not a fault of the model"
    time.sleep(0.5)
    assert s.gone, "the model server was told to stop"


class Rows:
    """A connection that answers with what it is given and remembers what was asked."""
    def __init__(self, count=1, row=None):
        self.rowcount, self.row, self.asked = count, row, []
    def cursor(self):  # noqa: E301
        return self
    def __enter__(self):  # noqa: E301
        return self
    def __exit__(self, *a):  # noqa: E301
        return False
    def execute(self, sql, params=None):  # noqa: E301
        self.asked.append(" ".join(sql.split()))
    def fetchone(self):  # noqa: E301
        return self.row


def test_a_cancelled_case_is_not_started_and_stays_cancelled(monkeypatch):
    pg = Rows(count=0)
    assert repo.start(pg, "i", graph_version="1", prompt_version="1", model_name="m", contract_version="1") is False
    repo.finish(pg, "i", "completed")
    assert all("status <> 'cancelled'" in q for q in pg.asked)
    monkeypatch.setattr(repo, "ensure_investigation", lambda *a: "i")
    graph = type("G", (), {"invoke": lambda *a, **k: pytest.fail("it ran")})()
    assert main.process_one(pg, graph, {"payload": {}, "event_key": "k", "subject_type": "finding", "subject_id": 1}) is False
    assert repo.cancelled(Rows(row={"yes": True}), "i") and not repo.cancelled(Rows(row=None), "i")


def test_a_case_cancelled_half_way_is_not_a_failure(monkeypatch):
    monkeypatch.setattr(repo, "ensure_investigation", lambda *a: "i")

    def stopped(*a, **k):
        raise Cancelled("x")
    done = []
    monkeypatch.setattr(repo, "finish", lambda *a, **k: done.append(a))
    assert main.process_one(Rows(), type("G", (), {"invoke": stopped})(), {"payload": {}, "event_key": "k", "subject_type": "finding", "subject_id": 1}) is False
    assert not done
