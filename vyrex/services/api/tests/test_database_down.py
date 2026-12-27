"""With the database gone, VYREX says so. It used to answer 500 to everything, the sign-in included."""
from __future__ import annotations

import psycopg
import pytest
from fastapi.testclient import TestClient

from app import db
from app.main import app


@pytest.mark.parametrize("path,method", [("/auth/login", "post"), ("/findings", "get"), ("/incidents", "get")])
def test_it_is_a_503_with_a_sentence(monkeypatch, path, method):
    def gone(*a, **k):
        raise psycopg.OperationalError("connection refused")
    monkeypatch.setattr(db, "_connection", gone)
    c = TestClient(app, raise_server_exceptions=False)          # no "with": the start-up jobs stay off
    r = c.request(method, path, json={"username": "x", "password": "y"} if method == "post" else None)
    assert r.status_code == 503 and r.json()["detail"] == "the database does not answer", r.text
