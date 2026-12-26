"""Says every few seconds that the analyst is up, which model it uses and what it is working on.

A thread with its own connection, because the worker itself is busy for minutes with one model
answer. The API starts investigations by itself only while this is fresh and the model answers
(services/api/app/analyst.py), so an installation without a model never collects a queue that
nobody works off, and the console can say "not running" instead of leaving a request waiting.
"""
from __future__ import annotations

import json
import logging
import threading

import httpx
import psycopg

log = logging.getLogger("orchestrator.beat")
EVERY_S = 15.0
now: dict = {"investigation_id": None}          # set by main.process_one
resting = lambda: False                         # noqa: E731 - set by main.run: the model failed several times in a row


def model_ready(settings, get=httpx.get) -> tuple[bool, str | None]:
    """(answers and has the model, why not)."""
    if settings.fake_llm:
        return True, None
    openai = settings.llm_provider == "openai"
    url = settings.ollama_url.rstrip("/") + ("/v1/models" if openai else "/api/tags")
    try:
        r = get(url, timeout=4)
        r.raise_for_status()
        if openai:
            return True, None
        names = [m.get("name", "") for m in r.json().get("models", [])]
    except Exception as e:  # noqa: BLE001 - any failure means "cannot be used now"
        return False, f"the model server does not answer ({type(e).__name__})"
    want = settings.ollama_model if ":" in settings.ollama_model else settings.ollama_model + ":latest"
    return (True, None) if want in names else (False, f"the model {settings.ollama_model} is not installed on the model server")


def write(conn, settings) -> dict:
    ready, why = model_ready(settings)
    if ready and resting():
        ready, why = False, "the model failed several times in a row; the next try is within two minutes"
    d = {"model": settings.ollama_model, "ready": ready, "why_not": why, **now}
    conn.execute("INSERT INTO analyst_beat (only_one, detail) VALUES (true, %s) "
                 "ON CONFLICT (only_one) DO UPDATE SET at = now(), detail = EXCLUDED.detail", (json.dumps(d),))
    return d


def _run(settings, stop: threading.Event, every: float) -> None:
    conn, quiet = None, False
    while not stop.is_set():
        try:
            if conn is None or conn.closed:
                conn = psycopg.connect(settings.postgres_dsn, autocommit=True)
            write(conn, settings)
            quiet = False
        except Exception as e:  # noqa: BLE001 - never a reason to stop investigating
            if not quiet:
                log.warning("cannot say that the analyst is up: %s", e)
            quiet = True
            if conn is not None:
                conn.close()
        stop.wait(every)


def start(settings, every: float = EVERY_S) -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=_run, args=(settings, stop, every), name="beat", daemon=True).start()
    return stop
