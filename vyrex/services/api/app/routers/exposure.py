"""Crown-jewel exposure paths (innovation A5): the database side of app/exposure.py.

Connections come from telemetry_raw (TimescaleDB, kind network_flow), findings and business
context from Postgres. Read-only: the fixes are suggestions, and running one still goes through
the two-person, signed approval path like every other action.
"""
from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from typing import Annotated, Literal

import psycopg
from fastapi import APIRouter, HTTPException, Query
from psycopg.rows import dict_row

from .. import db, exposure as X
from ..config import settings

router = APIRouter(tags=["exposure"])
log = logging.getLogger("api.exposure")

MAX_FLOWS, MAX_FINDINGS, MAX_ASSETS = 100_000, 100_000, 20_000

# A client's own port is random and means nothing, but it makes every connection its own row.
# A port is kept only when it could be a service: below the ephemeral range, or listened on
# somewhere in the fleet. The rest fold to NULL, so a week of flows groups to a few rows per
# pair of hosts.
_FLOWS = """
WITH f AS (
    SELECT host_id, payload->>'direction' AS direction, payload->>'local_ip' AS local_ip,
           (payload->>'local_port')::int AS lp, payload->>'remote_ip' AS remote_ip,
           (payload->>'remote_port')::int AS rp, payload->>'proto' AS proto, ingested_at
      FROM telemetry_raw
     WHERE kind = 'network_flow' AND ingested_at > now() - make_interval(days => %(days)s)
), svc AS (
    SELECT DISTINCT lp AS port FROM f WHERE direction = 'inbound' AND COALESCE(rp, 0) = 0 AND lp IS NOT NULL
    UNION SELECT unnest(%(ports)s::int[])
)
SELECT host_id, direction, local_ip, remote_ip, proto,
       CASE WHEN lp < %(eph)s OR lp IN (SELECT port FROM svc) THEN lp END AS local_port,
       CASE WHEN rp < %(eph)s OR rp IN (SELECT port FROM svc) THEN rp END AS remote_port,
       count(*) AS count, max(ingested_at) AS last_seen
  FROM f GROUP BY 1, 2, 3, 4, 5, 6, 7
 ORDER BY (direction = 'inbound' AND COALESCE(min(rp), 0) = 0) DESC, max(ingested_at) DESC
 LIMIT %(limit)s
"""

# Listening ports from the runtime collector: it also reads the IPv6 tables, where a
# dual-stack service (nginx on [::]:80) appears and the network collector does not look.
_RUNTIME_PORTS = """
SELECT DISTINCT host_id, p::int AS port
  FROM telemetry_raw, jsonb_array_elements_text(
       CASE WHEN jsonb_typeof(payload->'ports') = 'array' THEN payload->'ports' ELSE '[]'::jsonb END) AS p
 WHERE kind = 'runtime_package' AND ingested_at > now() - make_interval(days => %(days)s)
"""

# Same "open" rule as the fix-first plan (routers/decision.py), minus findings the distro has
# since called fixed or not affected. Highest forecast first, so a cap drops the least likely.
_FINDINGS = """
SELECT asset_id, cve_id, package_name, cvss_score, kev, exploit_pred_pct, exploit_pred_basis,
       runtime_tier, port,
       jsonb_build_object('distro', evidence->'distro', 'fixed_version', evidence->'fixed_version',
                          'runtime', evidence->'runtime') AS evidence
  FROM findings
 WHERE cve_id IS NOT NULL AND asset_id IS NOT NULL AND status = 'open'
   AND COALESCE(triage_status, 'open') NOT IN ('false_positive', 'risk_accepted', 'mitigated', 'resolved')
   AND COALESCE(evidence->>'superseded_by_distro', 'false') <> 'true'
 ORDER BY kev DESC NULLS LAST, exploit_pred_pct DESC NULLS LAST, id
 LIMIT %(limit)s
"""


def read_connections(days: int, dsn: str | None = None) -> tuple[list[dict], dict[str, set[int]], bool]:
    """(grouped flows, listening ports per host, truncated)."""
    with psycopg.connect(dsn or settings.timescale_dsn, connect_timeout=5, row_factory=dict_row,
                         options="-c statement_timeout=20000") as c:
        ports: dict[str, set[int]] = defaultdict(set)
        for r in c.execute(_RUNTIME_PORTS, {"days": days}).fetchall():
            ports[r["host_id"]].add(r["port"])
        flows = c.execute(_FLOWS, {"days": days, "eph": X.EPHEMERAL, "limit": MAX_FLOWS + 1,
                                   "ports": sorted({p for s in ports.values() for p in s})}).fetchall()
    return flows[:MAX_FLOWS], dict(ports), len(flows) > MAX_FLOWS


async def _answer(days: int, cfg: X.Settings, footholds: list[str], host: str | None = None) -> dict:
    assets = await db.fetch("SELECT host_id, hostname, ip, criticality, internet_exposed FROM assets "
                            "ORDER BY criticality DESC NULLS LAST, host_id LIMIT %(n)s", {"n": MAX_ASSETS + 1})
    known = {a["host_id"] for a in assets}
    for h in [*footholds, *([host] if host else [])]:
        if h not in known:
            raise HTTPException(404, f"no such asset: {h}")
    if not settings.timescale_dsn:
        return _unavailable("the telemetry store is not configured (TIMESCALE_DSN)")
    try:
        flows, ports, flows_cut = await asyncio.to_thread(read_connections, days)
    except psycopg.Error as e:
        log.warning("exposure: telemetry not readable: %s", type(e).__name__)
        return _unavailable(f"the telemetry store could not be read ({type(e).__name__})")
    findings = await db.fetch(_FINDINGS, {"limit": MAX_FINDINGS + 1})
    out = await asyncio.to_thread(X.analyse, assets[:MAX_ASSETS], flows, findings[:MAX_FINDINGS], cfg,
                                  set(footholds), ports, host)
    out["truncated"] |= {"connections": flows_cut, "findings": len(findings) > MAX_FINDINGS,
                         "assets": len(assets) > MAX_ASSETS}
    cut = out.get("minimum_cut")
    if cut and (flows_cut or len(findings) > MAX_FINDINGS or len(assets) > MAX_ASSETS):
        cut["minimal_for_this_graph"] = False      # the graph itself is incomplete
    return {"available": True, "window_days": days} | out


def _unavailable(reason: str) -> dict:
    return {"available": False, "status": "not_available", "missing": [reason], "nodes": [], "edges": [],
            "crown_jewels": [], "paths": [], "minimum_cut": None, "comparison": None, "limits": X.LIMITS}


Days = Annotated[int, Query(ge=1, le=30, description="how far back an observed connection counts")]
Rank = Annotated[float, Query(ge=0.0, le=1.0, description="forecast percentile a CVE needs to open a step (KEV always counts)")]
Tier = Annotated[Literal["listening", "loaded", "installed"],
                 Query(description="weakest runtime tier that opens a step")]
Unknown = Annotated[bool, Query(description="count CVEs on hosts with no runtime snapshot")]
Jewel = Annotated[float, Query(ge=0.0, le=1.0, description="asset criticality that makes a crown jewel")]
Foothold = Annotated[list[str], Query(max_length=50, description="host(s) assumed already breached, for networks with no internet entry")]
Limit = Annotated[int, Query(ge=1, le=25)]


@router.get("/exposure/paths", summary="A5: likely paths to crown jewels, and the fewest fixes that cut them all")
async def exposure_paths(days: Days = 7, min_rank: Rank = 0.90, min_tier: Tier = "listening",
                         include_unknown: Unknown = True, jewel_criticality: Jewel = 0.8,
                         foothold: Foothold = [], limit: Limit = 10) -> dict:  # noqa: B006 - FastAPI copies it
    return await _answer(days, X.Settings(min_rank=min_rank, min_tier=min_tier, include_unknown=include_unknown,
                                          jewel_criticality=jewel_criticality, top_paths=limit), foothold)


@router.get("/exposure/hosts/{host_id}/paths", summary="A5: the paths that run through one host")
async def exposure_host(host_id: str, days: Days = 7, min_rank: Rank = 0.90, min_tier: Tier = "listening",
                        include_unknown: Unknown = True, jewel_criticality: Jewel = 0.8,
                        foothold: Foothold = [], limit: Limit = 10) -> dict:  # noqa: B006
    return await _answer(days, X.Settings(min_rank=min_rank, min_tier=min_tier, include_unknown=include_unknown,
                                          jewel_criticality=jewel_criticality, top_paths=limit), foothold, host_id)
