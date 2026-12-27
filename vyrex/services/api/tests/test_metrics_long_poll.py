"""A poll the server holds open on purpose must not look like a slow request (soc_http_request_duration_seconds)."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from app.metrics import metrics_middleware


def test_a_held_poll_is_counted_but_not_timed():
    app = FastAPI()
    app.middleware("http")(metrics_middleware)

    @app.get("/held/{x}")
    def held(x: str, wait: int = 0) -> dict:
        return {"x": x, "wait": wait}

    def seen() -> tuple[float, float]:
        labels = {"method": "GET", "path": "/held/{x}"}
        return (REGISTRY.get_sample_value("soc_http_requests_total", labels | {"status": "200"}) or 0,
                REGISTRY.get_sample_value("soc_http_request_duration_seconds_count", labels) or 0)

    client, before = TestClient(app), seen()
    client.get("/held/a?wait=10")
    assert seen() == (before[0] + 1, before[1])
    client.get("/held/a")
    assert seen() == (before[0] + 2, before[1] + 1)
