"""/metrics: the history of the site's own state, without names of machines."""
from __future__ import annotations

import asyncio
import uuid

import pytest

from app import db, metrics, selfcheck
from tests.test_investigations import _db_available


def scrape() -> str:
    return asyncio.run(metrics.metrics_endpoint()).body.decode()


@pytest.mark.skipif(not _db_available(), reason="no Postgres available")
def test_failed_checks_are_counted_by_kind_and_name_no_machine():
    tag = "zz" + uuid.uuid4().hex[:6]
    for q in selfcheck.DDL.split(";"):
        if q.strip():
            asyncio.run(db.execute(q))
    for i, ok in enumerate((False, False, True)):
        asyncio.run(db.execute("INSERT INTO self_checks (name, what, ok, severity, title, detail) VALUES (%(n)s, 'w', %(o)s, 'high', 't', 'd')", {"n": f"{tag}:secret-host-{i}", "o": ok}))
    try:
        text = scrape()
    finally:
        asyncio.run(db.execute("DELETE FROM self_checks WHERE name LIKE %(n)s", {"n": tag + ":%"}))
    assert f'vyrex_check_failing{{check="{tag}"}} 2.0' in text and "secret-host" not in text
    assert 'vyrex_open_findings{severity="critical"}' in text and "vyrex_open_incidents" in text


def test_a_database_that_is_down_does_not_fail_the_scrape(monkeypatch):
    async def down(*a, **k):
        raise OSError("down")
    monkeypatch.setattr(db, "fetch", down)
    text = scrape()
    assert "soc_http_requests_total" in text and "vyrex_check_failing{" not in text
