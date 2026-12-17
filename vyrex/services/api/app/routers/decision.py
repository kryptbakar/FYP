"""FR-RSP-05 decision support (app/decision_support.py): the fix-first plan for a host, and
the blast-radius preview an approver sees before approving a containment action."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException

from .. import db, decision_support as ds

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
