"""Surfaces backend intelligence the console previously could not reach.

These are read-only endpoints over data the platform already produces but did not
expose: a near-real-time detections feed, full-text log search over the OpenSearch
telemetry index, the human-readable response-action audit timeline (the hash-chained
lifecycle, not just a verify boolean), and the multi-tool fusion clusters.

Design rule (matches app/db.py): a query against a store/table that does not exist yet
returns empty rather than 500, so every view degrades gracefully on a cold stack.
"""
from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query

from .. import db
from ..config import settings

router = APIRouter(tags=["insights"])


# ----------------------------------------------------------- detections feed ---
@router.get("/detections/recent", summary="Most recent findings (near-real-time feed)")
async def recent_detections(limit: Annotated[int, Query(ge=1, le=200)] = 30) -> list[dict]:
    """Newest scored findings, most-recent first. Backs the live detections ticker;
    the console polls this on a short interval (the platform is batch-enriched, so this
    is near-real-time, not a websocket — labelled as such in the UI)."""
    return await db.fetch(
        """
        SELECT id, asset_id, domain, title, severity, cve_id, source_tool,
               risk_score, kev, attack, threat_intel, consensus,
               COALESCE(last_seen, first_seen) AS observed_at
        FROM findings
        WHERE risk_score IS NOT NULL
        ORDER BY COALESCE(last_seen, first_seen) DESC NULLS LAST, id DESC
        LIMIT %(limit)s
        """,
        {"limit": limit},
    )


# ----------------------------------------------------------------- log search ---
def _os_search(query: str, kind: str | None, minutes: int, size: int, *, host: str | None = None, offset: int = 0, facets: bool = False) -> dict:
    must: list[dict] = []
    if query:
        must.append({"query_string": {"query": query, "default_field": "*", "lenient": True}})
    only: dict = {"term": {"kind": kind}} if kind else {"match_all": {}}
    narrow = [only] if kind and not facets else []
    if host:
        narrow.append({"bool": {"should": [{"term": {"host.host_id": host}}, {"term": {"host.hostname": host}}]}})
    body: dict = {
        "size": size, "from": offset, "track_total_hits": True,        # without it OpenSearch stops counting at 10,000
        "sort": [{"ingested_at": {"order": "desc"}}],
        "query": {"bool": {
            "must": must or [{"match_all": {}}],
            "filter": [{"range": {"ingested_at": {"gte": f"now-{minutes}m"}}}, *narrow],
        }},
    }
    if facets:
        # The kinds are counted without the chosen kind, so that a person can go from one to the next.
        body["post_filter"] = only
        body["aggs"] = {"kinds": {"terms": {"field": "kind", "size": 40}},
                        "chosen": {"filter": only, "aggs": {"hosts": {"terms": {"field": "host.host_id", "size": 40}},
                                                            "time": {"auto_date_histogram": {"field": "ingested_at", "buckets": 48}}}}}
    url = f"{settings.opensearch_url}/telemetry-v1/_search"
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", **settings.opensearch_headers()},
    )
    ctx = settings.opensearch_ssl_context() if url.startswith("https") else None
    with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:  # noqa: S310 (internal, air-gapped)
        return json.loads(resp.read().decode())


def _why(e: urllib.error.HTTPError) -> str:
    try:
        cause = json.loads(e.read())["error"]["root_cause"][0]["reason"]
    except (ValueError, KeyError, IndexError, TypeError, OSError):
        cause = ""
    return "This search could not be read. Put words with special characters in quotes, and close every bracket." + (f" ({cause[:160]})" if cause else "")


@router.get("/logs/search", summary="Full-text search over raw telemetry (OpenSearch)")
async def logs_search(
    q: Annotated[str, Query(description="Lucene query string; blank = match all", max_length=2000)] = "",
    kind: Annotated[str | None, Query(description="telemetry kind, e.g. ids_alert")] = None,
    minutes: Annotated[int, Query(ge=1, le=43200)] = 1440,
    size: Annotated[int, Query(ge=1, le=200)] = 50,
    host: Annotated[str | None, Query(description="host id or host name", max_length=253)] = None,
    offset: Annotated[int, Query(ge=0, le=9800)] = 0,
) -> dict:
    """Search the unified telemetry index. Returns normalised hits (host, kind, time, payload), the true
    total, and how the matches spread over kinds, hosts and time. A store that does not answer is
    `available: false`; a query it cannot read is a 400 with the reason."""
    try:
        raw = await asyncio.to_thread(lambda: _os_search(q, kind, minutes, size, host=host, offset=offset, facets=True))
    except urllib.error.HTTPError as e:
        if e.code == 400:
            raise HTTPException(400, _why(e)) from e
        return {"total": 0, "hits": [], "available": e.code == 404}      # 404: no event has ever been stored
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return {"total": 0, "hits": [], "available": False}
    hits_raw = (raw.get("hits") or {}).get("hits") or []
    total = ((raw.get("hits") or {}).get("total") or {}).get("value", len(hits_raw))
    hits = []
    for h in hits_raw:
        src = h.get("_source") or {}
        host_ = src.get("host") or {}
        hits.append({
            "id": h.get("_id"),
            "kind": src.get("kind"),
            "agent_id": src.get("agent_id"),
            "hostname": host_.get("hostname") or host_.get("host_id"),
            "ingested_at": src.get("ingested_at"),
            "collected_at": src.get("collected_at"),
            "payload": src.get("payload") or {},
        })
    ag = raw.get("aggregations") or {}
    ag = {**ag, **(ag.get("chosen") or {})}
    count = lambda n: [{"name": b["key"], "n": b["doc_count"]} for b in (ag.get(n) or {}).get("buckets", [])]          # noqa: E731
    return {"total": total, "hits": hits, "available": True, "offset": offset, "kinds": count("kinds"), "hosts": count("hosts"),
            "time": [{"at": b.get("key_as_string"), "n": b["doc_count"]} for b in (ag.get("time") or {}).get("buckets", [])]}


@router.get("/response/actions/{action_id}/audit", summary="Hash-chained lifecycle for one action")
async def action_audit(action_id: int) -> list[dict]:
    """The full, human-readable signed lifecycle of a containment action
    (requested -> approved -> signed -> dispatched -> completed), straight from the
    tamper-evident chain."""
    return await db.fetch(
        "SELECT seq, action_id, event, actor, record, prev_hash, hash, created_at "
        "FROM action_audit WHERE action_id = %(id)s ORDER BY seq",
        {"id": action_id},
    )


@router.get("/response/audit/events", summary="Recent response-action audit events (all actions)")
async def audit_events(limit: Annotated[int, Query(ge=1, le=200)] = 40) -> list[dict]:
    """Tail of the global action-audit chain for the Trust Center timeline."""
    return await db.fetch(
        "SELECT seq, action_id, event, actor, record, hash, created_at "
        "FROM action_audit ORDER BY seq DESC LIMIT %(limit)s",
        {"limit": limit},
    )


# --------------------------------------------------------------- fusion clusters ---
@router.get("/fusion/clusters", summary="Multi-tool fusion clusters (>=2 corroborating tools)")
async def clusters(limit: Annotated[int, Query(ge=1, le=200)] = 50) -> list[dict]:
    """Findings that independent tools agreed on. This is the consensus signal made
    browsable: which issues multiple tools corroborate.

    Grouped by COALESCE(observable_key, dedup_key) — the same priority order as
    `ml.fusion.cluster_key`, and the two MUST stay in step. Grouping on `dedup_key`
    alone (as this did until 2026-08-29) keys on THE RULE THAT FIRED rather than THE
    THING OBSERVED, so a MISP IOC hit, a Sigma detection and an agent rule about one
    connection land in three separate groups and every one of them fails the
    `>= 2 tools` test. The endpoint returned [] on live data that contains a
    three-tool cluster — the project's headline capability reporting nothing.
    """
    return await db.fetch(
        """
        SELECT COALESCE(observable_key, dedup_key) AS dedup_key,
               count(DISTINCT source_tool) AS n_tools,
               array_agg(DISTINCT source_tool) AS tools,
               max(risk_score) AS top_risk_score,
               max(severity) AS severity,
               (array_agg(id ORDER BY risk_score DESC NULLS LAST))[1] AS primary_id,
               (array_agg(title ORDER BY risk_score DESC NULLS LAST))[1] AS title,
               (array_agg(asset_id ORDER BY risk_score DESC NULLS LAST))[1] AS asset_id
        FROM findings
        WHERE COALESCE(observable_key, dedup_key) IS NOT NULL AND risk_score IS NOT NULL
        GROUP BY COALESCE(observable_key, dedup_key)
        HAVING count(DISTINCT source_tool) >= 2
        ORDER BY top_risk_score DESC NULLS LAST
        LIMIT %(limit)s
        """,
        {"limit": limit},
    )


# ------------------------------------------------------------ feedback stats ---
@router.get("/analysts/feedback-stats", summary="Analyst feedback volume & label impact")
async def feedback_stats() -> dict:
    """Closes the loop visibly: how much feedback analysts have given, by action and by
    analyst, plus the model versions it has been folded into."""
    by_action = await db.fetch(
        "SELECT action, count(*) AS n FROM analyst_feedback GROUP BY action ORDER BY n DESC"
    )
    by_analyst = await db.fetch(
        "SELECT analyst, count(*) AS n FROM analyst_feedback GROUP BY analyst ORDER BY n DESC LIMIT 20"
    )
    total = await db.fetch_one("SELECT count(*) AS n FROM analyst_feedback")
    models = await db.fetch(
        "SELECT DISTINCT model_version FROM finding_explanations "
        "WHERE model_version IS NOT NULL ORDER BY model_version DESC LIMIT 5"
    )
    return {
        "total": (total or {}).get("n", 0),
        "by_action": by_action,
        "by_analyst": by_analyst,
        "incorporated_in_models": [m["model_version"] for m in models],
    }


# --------------------------------------------------------- detections catalog ---
@router.get("/detections", summary="Detection catalog — sources & rules with hit counts")
async def detections() -> list[dict]:
    """Read-only inventory of what is detecting: each source tool / rule and how many
    findings it has produced. The seed of a detections-as-content surface."""
    return await db.fetch(
        """
        SELECT COALESCE(source_tool, 'agent') AS source_tool,
               domain,
               count(*) AS hits,
               count(*) FILTER (WHERE kev) AS kev_hits,
               max(risk_score) AS top_risk_score
        FROM findings
        GROUP BY COALESCE(source_tool, 'agent'), domain
        ORDER BY hits DESC
        """
    )
