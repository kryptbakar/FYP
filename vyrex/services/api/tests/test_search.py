"""Search and event hunt: the numbers are the real ones, and "nothing" is told apart from "could not look"."""
from __future__ import annotations

import asyncio
import io
import json
import urllib.error
import uuid

import pytest
from fastapi import HTTPException

from app import db
from app.routers import insights, search
from tests.test_investigations import _db_available

db_only = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


def answer(total=0, hits=(), **aggs):
    return {"hits": {"total": {"value": total}, "hits": list(hits)}, "aggregations": aggs}


@db_only
def test_search_counts_everything_and_looks_everywhere(monkeypatch):
    tag = "zq" + uuid.uuid4().hex[:8]
    monkeypatch.setattr(insights, "_os_search", lambda *a, **k: answer(7))

    async def go():
        await db.execute("INSERT INTO assets (host_id, hostname, owner_team) VALUES (%(h)s, %(h)s, 'team-x')", {"h": tag})
        for i in range(20):
            await db.execute("INSERT INTO findings (asset_id, domain, title, severity, source_tool, attack, fingerprint) VALUES (%(h)s, 'system', 'hole %%', 'LOW', 'agent', 'T1068', %(f)s)",
                             {"h": tag, "f": f"{tag}-{i}"})
        c = await db.execute("INSERT INTO incidents (title, severity) VALUES ('odd mail', 'high') RETURNING id")
        await db.execute("INSERT INTO case_observables (incident_id, type, value) VALUES (%(i)s, 'domain', %(v)s)", {"i": c["id"], "v": f"{tag}.example"})
        await db.execute("INSERT INTO watchlist (value, type) VALUES (%(v)s, 'domain')", {"v": f"{tag}.example"})
        try:
            return await search.search(q=tag, limit=5), await search.search(q=f"#{c['id']}", limit=5), await search.search(q="100%_" + tag, limit=5)
        finally:
            for q in ("DELETE FROM findings WHERE asset_id = %(h)s", "DELETE FROM assets WHERE host_id = %(h)s", "DELETE FROM watchlist WHERE value = %(h)s || '.example'",
                      "DELETE FROM incidents WHERE id = %(i)s"):
                await db.execute(q, {"h": tag, "i": c["id"]})
    r, by_id, odd = asyncio.run(go())
    assert len(r["findings"]) == 5 and r["totals"]["findings"] == 20
    assert r["totals"]["assets"] == 1 and r["cases"][0]["title"] == "odd mail" and r["iocs"][0]["source"] == "watch list" and r["events"] == 7
    assert any(c["title"] == "odd mail" for c in by_id["cases"])
    assert odd["total"] == 0                                    # % and _ are characters, not wildcards


@db_only
def test_search_without_the_event_store_still_answers(monkeypatch):
    monkeypatch.setattr(insights, "_os_search", lambda *a, **k: (_ for _ in ()).throw(urllib.error.URLError("down")))
    r = asyncio.run(search.search(q="zz-nothing-here", limit=5))
    assert r["events"] is None and r["total"] == 0


def hunt(**k):
    return asyncio.run(insights.logs_search(**{"q": "", "kind": None, "minutes": 60, "size": 50, "host": None, "offset": 0, **k}))


def test_hunt_tells_a_bad_query_from_a_store_that_is_down(monkeypatch):
    def bad(*a, **k):
        raise urllib.error.HTTPError("u", 400, "x", {}, io.BytesIO(json.dumps({"error": {"root_cause": [{"reason": "Failed to parse query [a:(b]"}]}}).encode()))
    monkeypatch.setattr(insights, "_os_search", bad)
    with pytest.raises(HTTPException) as e:
        hunt(q="a:(b")
    assert e.value.status_code == 400 and "Failed to parse" in e.value.detail and "quotes" in e.value.detail
    monkeypatch.setattr(insights, "_os_search", lambda *a, **k: (_ for _ in ()).throw(urllib.error.HTTPError("u", 503, "x", {}, io.BytesIO(b""))))
    assert hunt()["available"] is False


def test_hunt_gives_the_true_total_and_how_the_matches_spread(monkeypatch):
    sent = {}

    class R(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def fake(req, **k):
        sent.update(json.loads(req.data))
        return R(json.dumps(answer(12345, [{"_id": "1", "_source": {"kind": "process_event", "host": {"host_id": "h1"}, "payload": {"cmdline": "x"}}}],
                                   kinds={"buckets": [{"key": "process_event", "doc_count": 5}]},
                                   chosen={"hosts": {"buckets": [{"key": "h1", "doc_count": 5}]}, "time": {"buckets": [{"key_as_string": "t", "doc_count": 5}]}})).encode())
    monkeypatch.setattr(insights.urllib.request, "urlopen", fake)
    r = hunt(q="x", kind="process_event", host="h1", offset=50)
    assert r["total"] == 12345 and r["kinds"] == [{"name": "process_event", "n": 5}] and r["hosts"][0]["name"] == "h1" and r["time"][0]["n"] == 5
    assert sent["track_total_hits"] is True and sent["from"] == 50 and sent["post_filter"] == {"term": {"kind": "process_event"}}
    assert "h1" in json.dumps(sent["query"]) and "process_event" not in json.dumps(sent["query"])
