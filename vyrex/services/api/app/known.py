"""What this site already knows about an address, a domain or a file hash.

Two questions: is it on a list (threat feed, watch list, an earlier case), and has a machine here
met it in the last 30 days? The second one answers "did anybody click?".
"""
from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request

from . import db
from .config import settings

DAYS = 30


def _parents(v: str) -> list[str]:
    """login.evil.example is also evil.example."""
    p = v.split(".")
    return [".".join(p[i:]) for i in range(len(p) - 1)] if any(c.isalpha() for c in v) and "." in v else [v]


def _met(values: list[dict], since: str | None = None) -> dict[str, dict]:
    def ask(i: dict) -> dict:
        v = i["value"]
        should = [{"multi_match": {"query": v, "type": "phrase", "fields": ["payload.*"], "lenient": True}}]
        if i["type"] == "domain":
            should += [{"wildcard": {f"payload.{f}": f"*.{v}"}} for f in ("query", "server_name", "host", "hostname")]
        return {"bool": {"should": should, "minimum_should_match": 1}}
    body = {"size": 0, "query": {"range": {"ingested_at": {"gte": since or f"now-{DAYS}d"}}},
            "aggs": {"v": {"filters": {"filters": {i["value"]: ask(i) for i in values}},
                           "aggs": {"hosts": {"terms": {"field": "host.host_id", "size": 20}}, "last": {"max": {"field": "ingested_at"}}}}}}
    req = urllib.request.Request(f"{settings.opensearch_url}/telemetry-v1/_search", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **settings.opensearch_headers()})
    ctx = settings.opensearch_ssl_context() if settings.opensearch_url.startswith("https") else None
    with urllib.request.urlopen(req, timeout=8, context=ctx) as r:  # noqa: S310 (internal address from the settings)
        got = json.loads(r.read())["aggregations"]["v"]["buckets"]
    return {v: {"events": b["doc_count"], "hosts": [h["key"] for h in b["hosts"]["buckets"]], "last": b["last"].get("value_as_string")}
            for v, b in got.items()}


async def about(iocs: list[dict], since: str | None = None) -> dict:
    """The same entries with `listed` and `met` (since then, or in the last 30 days); `searched` is false when the event store did not answer."""
    if not iocs:
        return {"iocs": [], "searched": True, "listed_total": await _lists()}
    names = {p: i["value"] for i in iocs for p in _parents(i["value"])}
    v = {"v": list(names)}         # three questions, because a table that is missing answers its whole question with nothing
    rows = await db.fetch("SELECT value, 'threat feed' AS by, threat_level AS level, event_info AS info FROM misp_indicators WHERE value = ANY(%(v)s)", v)
    rows += await db.fetch("""SELECT value, 'watch list' AS by, severity AS level, reason AS info FROM watchlist
        WHERE value = ANY(%(v)s) AND enabled AND (expires_at IS NULL OR expires_at > now())""", v)
    rows += await db.fetch("""SELECT DISTINCT o.value, 'case #' || i.id AS by, i.severity AS level, i.title AS info
        FROM case_observables o JOIN incidents i ON i.id = o.incident_id WHERE o.is_ioc AND o.value = ANY(%(v)s)""", v)
    listed: dict[str, list] = {}
    for r in rows:
        listed.setdefault(names[r["value"]], []).append(r)
    try:
        met = await asyncio.to_thread(_met, iocs, *([since] if since else []))
        searched = True
    except (urllib.error.URLError, OSError, ValueError, KeyError, TimeoutError):
        met, searched = {}, False
    return {"iocs": [{**i, "listed": listed.get(i["value"], []), "met": met.get(i["value"])} for i in iocs], "searched": searched, "listed_total": await _lists()}


async def _lists() -> int:
    """How many entries the lists hold: "on no list" means little when the lists are empty."""
    n = 0
    for q in ("SELECT count(*) AS n FROM misp_indicators", "SELECT count(*) AS n FROM watchlist WHERE enabled"):
        r = await db.fetch_one(q)
        n += int(r["n"]) if r else 0
    return n
