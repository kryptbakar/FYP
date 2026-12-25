"""What changed, one incident's timeline, and the signed incident report with its offline check."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import psycopg
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_receipts import _has_db, key, offline  # noqa: F401  (key is a fixture)

from app import receipts as R, schema, timeline as T
from app.config import settings
from app.routers import receipts as RR, timeline as TR

pytestmark = pytest.mark.skipif(not _has_db(), reason="no Postgres available")
HOST = "timeline-test-host"


@pytest.fixture
def site(key):  # noqa: F811
    schema.ensure_schema()
    app = FastAPI()
    app.include_router(TR.router)
    app.include_router(RR.router)
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        c.execute("INSERT INTO assets (host_id, hostname, first_seen, last_seen) VALUES (%s, %s, now() - interval '40 days', now() - interval '3 days')", (HOST, HOST))
        fid = c.execute("INSERT INTO findings (asset_id, domain, title, severity, fingerprint, first_seen) VALUES "
                        "(%s, 'system', '<script>alert(1)</script> --> x', 'high', 'tl-1', now() - interval '2 hours') RETURNING id", (HOST,)).fetchone()[0]
        c.execute("INSERT INTO findings (asset_id, domain, title, severity, fingerprint, first_seen) VALUES (%s, 'system', 'old', 'low', 'tl-2', now() - interval '30 days')", (HOST,))
        inc = c.execute("INSERT INTO incidents (title, created_by, created_at) VALUES ('case', 'ana', now() - interval '1 hour') RETURNING id").fetchone()[0]
        c.execute("INSERT INTO incident_findings (incident_id, finding_id) VALUES (%s, %s)", (inc, fid))
        try:
            with TestClient(app) as t:
                yield c, t, inc
        finally:
            c.execute("DELETE FROM incidents WHERE id = %s", (inc,))
            c.execute("DELETE FROM findings WHERE asset_id = %s", (HOST,))
            c.execute("DELETE FROM assets WHERE host_id = %s", (HOST,))


def test_changes_respect_the_window_and_put_a_silent_host_first(site):
    _, t, _ = site
    day = t.get("/changes?hours=24").json()
    texts = [e["text"] for e in day["events"] if e["host"] == HOST]
    assert any("alert(1)" in x for x in texts) and not any("old" in x or "Last heard" in x for x in texts)
    assert day["events"] == sorted(day["events"], key=lambda e: datetime.fromisoformat(e["at"]), reverse=True)
    month = t.get("/changes?hours=2000").json()
    silent = [e for e in month["events"] if e["kind"] == "host_silent" and e["host"] == HOST]
    assert silent and silent[0]["important"]
    since = (datetime.now(timezone.utc) - timedelta(minutes=90)).isoformat()
    assert not [e for e in t.get("/changes", params={"since": since}).json()["events"] if e["kind"] == "finding_new" and e["host"] == HOST]
    assert t.get("/changes?since=2027-01-01T00:00:00").status_code == 422


def test_every_source_runs_and_a_missing_table_is_named(site, monkeypatch):
    c, t, inc = site
    c.execute("CREATE TABLE IF NOT EXISTS feed_sync_log (feed text PRIMARY KEY, rows int, mode text, synced_at timestamptz)")
    have = {r[0] for r in c.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")}
    for s in T.SOURCES:                          # db.fetch hides a wrong column name, so run each one directly
        assert set(s.tables) <= have, s.kind
        for extra in [""] + ([f" AND {s.incident}"] if s.incident else []):
            c.execute(f"SELECT {s.at}, {s.text}, ARRAY[{s.ref}], {s.host}, {s.who}, {s.important} FROM {s.source}{extra}", {"inc": inc})
    monkeypatch.setattr(T, "SOURCES", [T.Source("gone", ("no_such_table",), "x", "x", "x", "no_such_table WHERE true")])
    assert t.get("/changes").json()["not_collected"] == ["gone"]


def test_an_incident_sees_only_its_own_events(site):
    _, t, inc = site
    got = t.get(f"/incidents/{inc}/timeline").json()
    assert {e["kind"] for e in got["events"]} == {"finding_new", "incident_opened"}
    assert t.get("/incidents/999999/timeline").status_code == 404 and t.get("/incidents/999999/report").status_code == 404


def test_the_signed_report_checks_offline_and_any_edit_is_found(site, tmp_path, capsys):
    _, t, inc = site
    r = t.get(f"/incidents/{inc}/report")
    page = r.content
    assert r.status_code == 200 and b"<script>" not in page and b"&lt;script&gt;" in page and page.count(T.MARK.encode()) == 1
    assert b"First evidence to incident opened: 1 h 0 min" in page and b"No AI investigation" in page
    V, keys, f = offline(), tmp_path / "keys.json", tmp_path / "r.html"
    keys.write_text(json.dumps(t.get("/receipts/keys").json()))

    def check(b):
        f.write_bytes(b)
        return V.main([str(f), "--keys", str(keys)])
    assert check(page) == 0 and f"incident {inc}" in capsys.readouterr().out
    assert check(page.replace(b"case", b"cast", 1)) == 1
    assert check(page + b"<p>added</p>") == 1
    assert check(page.split(T.MARK.encode())[0]) == 2
    assert check(b"<p>false first page</p>" + page) == 1


def test_without_a_key_there_is_no_report(site, monkeypatch):
    _, t, inc = site
    monkeypatch.setattr(R, "KEY_PATH", "/nonexistent")
    R._cache.clear()
    assert t.get(f"/incidents/{inc}/report").status_code == 503
