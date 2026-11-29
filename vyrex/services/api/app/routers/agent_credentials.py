"""Admin endpoints for per-agent credentials (see app/agent_auth.py).

Admin-only, and only when authentication is enforced: with auth off (local demo) anyone
who can reach the API could otherwise mint or rotate an agent's credential. There, use
the CLI inside the API container instead: ``python -m app.agent_auth enroll <agent-id>``.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from .. import agent_auth
from ..auth_guard import current_actor
from ..config import settings

router = APIRouter(prefix="/agents", tags=["agents"])


def _require_enforced_auth() -> None:
    if not settings.auth_required:
        raise HTTPException(status_code=403, detail="credential management over HTTP needs "
                            "authentication enabled; use `python -m app.agent_auth` instead")


@router.post("/{agent_id}/credentials", summary="Issue or rotate an agent's credential (shown once)")
async def issue(agent_id: str, who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    _require_enforced_auth()
    try:
        token = await agent_auth.issue(agent_id, who)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    return {"agent_id": agent_id, "token": token,
            "note": "Configure the agent with AGENT_API_TOKEN=<token>. It is not stored and "
                    "cannot be shown again; any previous credential for this agent stops working."}


@router.delete("/{agent_id}/credentials", summary="Revoke an agent's credential")
async def revoke(agent_id: str) -> dict:
    _require_enforced_auth()
    if not await agent_auth.revoke(agent_id):
        raise HTTPException(status_code=404, detail="no active credential for that agent")
    return {"agent_id": agent_id, "revoked": True}


@router.get("/credentials", summary="Enrolled agents (no secrets)")
async def listing() -> list[dict]:
    _require_enforced_auth()
    return await agent_auth.listing()
