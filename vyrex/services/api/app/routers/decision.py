"""FR-RSP-05 decision support (app/decision_support.py): the fix-first plan for a host, and
the blast-radius preview an approver sees before approving a containment action."""
from __future__ import annotations

import asyncio
from typing import Annotated

import psycopg
from fastapi import APIRouter, HTTPException, Query

from .. import db, decision_support as ds, exposure as X
from ..config import settings
from . import exposure as exposure_router

router = APIRouter(tags=["decision-support"])

_FINDINGS = """SELECT id, cve_id, package_name, package_version, kev, exploit_pred,
                      exploit_pred_basis, evidence
                 FROM findings
                WHERE asset_id=%(h)s AND cve_id IS NOT NULL
                  AND status='open' AND COALESCE(triage_status,'open') NOT IN
                      ('false_positive','risk_accepted','mitigated','resolved')"""


@router.get("/assets/{host_id}/fix-plan", summary="FR-RSP-05 (a): fewest upgrade commands removing the most predicted risk")
async def fix_plan(host_id: str) -> dict:
    rows = await db.fetch(_FINDINGS, {"h": host_id})
    return {"host_id": host_id, "open_cve_findings": len(rows)} | ds.fix_first_plan(rows)


async def _snapshot(host_id: str) -> dict | None:
    try:
        return await asyncio.to_thread(ds.latest_snapshot, host_id)
    except Exception as e:  # noqa: BLE001 - a preview that cannot be built must say so
        return {"error": f"{type(e).__name__}"}


def _preview(action_type: str, params: dict, snap: dict | None) -> dict:
    if snap and snap.get("error"):
        return {"snapshot": None, "complete": False,
                "note": f"The telemetry store could not be read ({snap['error']}): what the action "
                        "would interrupt is unknown."}
    return ds.blast_radius(action_type, params, snap)


@router.get("/actions/{action_id}/blast-radius", summary="FR-RSP-05 (b): what this action would interrupt")
async def action_blast_radius(action_id: int) -> dict:
    a = await db.fetch_one("SELECT id, agent_id, action_type, params FROM response_actions WHERE id=%s",
                           (action_id,))
    if not a:
        raise HTTPException(404, "no such action")
    host = (a["params"] or {}).get("host_id") or a["agent_id"]
    return {"action_id": action_id, "host_id": host, "action_type": a["action_type"]} | _preview(
        a["action_type"], a["params"] or {}, await _snapshot(host))


@router.get("/assets/{host_id}/blast-radius", summary="FR-RSP-05 (b): preview before requesting an action")
async def host_blast_radius(host_id: str, action_type: str = "network_isolate", pid: str | None = None,
                            name: str | None = None, user: str | None = None, path: str | None = None) -> dict:
    params = {k: v for k, v in {"pid": pid, "name": name, "user": user, "path": path}.items() if v}
    return {"host_id": host_id, "action_type": action_type} | _preview(action_type, params,
                                                                        await _snapshot(host_id))


@router.get("/fix-plan", summary="A3: the whole site as patch jobs, most predicted risk removed first")
async def site_fix_plan(limit: Annotated[int, Query(ge=1, le=200)] = 25) -> dict:
    rows = await db.fetch(_FINDINGS.replace("SELECT id,", "SELECT id, asset_id, cvss_score,").replace("asset_id=%(h)s AND ", ""))
    assets = {a["host_id"]: a for a in await db.fetch("SELECT host_id, criticality, internet_exposed FROM assets")}
    return {"open_cve_findings": len(rows)} | await asyncio.to_thread(ds.fleet_plan, rows, assets, limit)


@router.get("/assets/{host_id}/dependents", summary="D4: who used this host lately and would notice it missing")
async def host_dependents(host_id: str, days: Annotated[int, Query(ge=1, le=30)] = 7) -> dict:
    assets = await db.fetch("SELECT host_id, hostname, ip, criticality, business_service FROM assets")
    if host_id not in {a["host_id"] for a in assets}:
        raise HTTPException(404, f"no such asset: {host_id}")
    base = {"host_id": host_id, "window_days": days}
    if not settings.timescale_dsn:
        return base | {"available": False, "reason": "the telemetry store is not configured"}
    try:
        flows, ports, cut = await asyncio.to_thread(exposure_router.read_connections, days)
    except psycopg.Error as e:
        return base | {"available": False, "reason": f"the telemetry store could not be read ({type(e).__name__})"}
    obs = X.observe(flows, assets, ports)
    return base | {"available": True, "host_sends_connections": host_id in obs.hosts, "truncated": cut,
                   "limits": "Only connections the agents saw in this window. A monthly job, UDP, IPv6 or a client without an "
                             "agent can be missing, so an empty list does not prove nobody needs this host."} \
        | ds.dependents(host_id, obs.edges, {a["host_id"]: a for a in assets})
