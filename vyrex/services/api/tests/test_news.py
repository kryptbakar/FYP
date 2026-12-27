"""Threat news comes from the feeds, and says whether it concerns this site."""
from __future__ import annotations

import asyncio
import uuid

import pytest

from app import db
from app.routers import news
from tests.test_investigations import _db_available

pytestmark = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


def go(c):
    return asyncio.run(c)


TABLES = """CREATE TABLE IF NOT EXISTS epss (cve_id text PRIMARY KEY, epss numeric, percentile numeric, score_date date, epss_prev numeric, epss_prev90 numeric);
CREATE TABLE IF NOT EXISTS kev (cve_id text PRIMARY KEY, vendor text, product text, name text, date_added date, due_date date, known_ransomware text, notes text);
CREATE TABLE IF NOT EXISTS exploit_refs (cve_id text NOT NULL, source text NOT NULL, ref text NOT NULL, type text, title text, published date, msf boolean,
  verified boolean, remote boolean, PRIMARY KEY (cve_id, source, ref));
CREATE TABLE IF NOT EXISTS misp_indicators (value text PRIMARY KEY, type text NOT NULL, threat_level text, event_info text, tags jsonb NOT NULL DEFAULT '[]', seen_at timestamptz NOT NULL DEFAULT now())"""


@pytest.fixture(autouse=True)
def feed_tables():
    """feed-sync and the detector make these tables; without them the page is empty, not broken."""
    new = [t for t in ("epss", "kev", "exploit_refs", "misp_indicators") if not go(db.fetch_one("SELECT to_regclass(%s) AS t", ("public." + t,)))["t"]]
    assert set(go(news.news(limit=1))) == {"items", "here", "looked_at", "sample_only", "feeds"}
    for q in TABLES.split(";"):
        go(db.execute(q))
    yield
    for t in new:
        go(db.execute(f"DROP TABLE {t}"))


def test_news_is_what_the_feeds_say_and_names_our_machines():
    tag = uuid.uuid4().hex[:6]
    n = int(tag, 16) % 90000 + 10000
    ours, other, event = f"CVE-1998-{n}", f"CVE-1997-{n}", f"Campaign {tag}"

    async def seed():
        for cve, day in ((ours, "2026-12-01"), (other, "2026-12-20")):
            await db.execute("INSERT INTO kev (cve_id, vendor, product, name, date_added, due_date, known_ransomware) VALUES (%s, 'Acme', 'Door', 'Acme flaw', %s, %s, 'Known')", (cve, day, day))
        await db.execute("INSERT INTO epss (cve_id, epss, epss_prev, score_date) VALUES (%s, 0.7, 0.1, '2026-12-02')", (ours,))
        await db.execute("INSERT INTO exploit_refs (cve_id, source, ref, type, title) VALUES (%s, 'metasploit', 'exploit/x', 'metasploit', 'Acme RCE')", (ours,))
        await db.execute("INSERT INTO misp_indicators (value, type, threat_level, event_info) VALUES (%s, 'domain', 'high', %s)", (f"{tag}.example", event))
        await db.execute("INSERT INTO assets (host_id, hostname) VALUES (%s, %s)", (f"news-{tag}", f"news-{tag}"))
        await db.execute("INSERT INTO findings (dedup_key, domain, asset_id, title, severity, cve_id) VALUES (%s, 'system', %s, 't', 'high', %s)", (tag, f"news-{tag}", ours))
    go(seed())
    try:
        got = go(news.news(limit=200))
        mine = {(i["kind"], i["cve_id"] or i["title"]): i for i in got["items"] if tag in str(i) or str(n) in str(i)}
        assert mine[("kev", ours)]["hosts"] == 1 and mine[("kev", ours)]["names"] == [f"news-{tag}"] and mine[("kev", ours)]["severity"] == "critical"
        assert mine[("kev", other)]["hosts"] == 0 and mine[("kev", other)]["date"] == "2026-12-20" and "Ransomware" in mine[("kev", other)]["text"]
        assert "from 10% to 70%" in mine[("forecast", ours)]["text"] and "Metasploit" in mine[("exploit", ours)]["text"]
        assert mine[("shared", event)]["hosts"] == 0
        order = [i["hosts"] > 0 for i in got["items"]]
        assert order == sorted(order, reverse=True), "what concerns us comes first"
        assert "level" not in got
    finally:
        for sql, v in (("DELETE FROM kev WHERE cve_id = ANY(%s)", [ours, other]), ("DELETE FROM epss WHERE cve_id = ANY(%s)", [ours]), ("DELETE FROM exploit_refs WHERE cve_id = ANY(%s)", [ours]),
                       ("DELETE FROM misp_indicators WHERE event_info = ANY(%s)", [event]), ("DELETE FROM findings WHERE dedup_key = ANY(%s)", [tag]),
                       ("DELETE FROM assets WHERE host_id = ANY(%s)", [f"news-{tag}"])):
            go(db.execute(sql, (v,)))


def test_an_empty_site_gets_an_answer():
    got = go(news.news(limit=1))
    assert set(got) == {"items", "here", "looked_at", "sample_only", "feeds"} and len(got["items"]) <= 1
