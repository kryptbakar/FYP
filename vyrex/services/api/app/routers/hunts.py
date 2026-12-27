"""Live hunting across the fleet (Velociraptor pattern).

An analyst defines a *read-only* artifact to collect (running processes, listening ports, a
file search, or an osquery query); agents poll for hunts addressed to them, collect rows, and
return them. This is collection-only — it never runs a destructive action — so unlike the
active-response channel it needs no two-person approval, but it is still agent-token
authenticated. Being "collection-only" is ENFORCED, not assumed (review fix D1.4): an osquery
hunt must pass app/osquery_policy.py (one SELECT over allow-listed read-only tables), here at
creation and again on the agent before it runs. The whole server side (define -> dispatch -> collect -> view) runs without any
endpoint; a real endpoint just fills in richer rows.
"""
from __future__ import annotations

import json
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from .. import agent_auth, clock, db, osquery_policy, reach
from ..auth_guard import current_actor

router = APIRouter(tags=["hunt"])

ARTIFACTS = {"processes", "listening_ports", "file_search", "osquery"}


class HuntIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    artifact: str
    query: str | None = None
    target: str = "all"


@router.post("/hunts", summary="Define & queue a live hunt across the fleet")
async def create_hunt(h: HuntIn, who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    if h.artifact not in ARTIFACTS:
        raise HTTPException(400, f"unknown artifact; allowed: {sorted(ARTIFACTS)}")
    if h.artifact == "osquery":
        try:
            osquery_policy.check(h.query or "")
        except osquery_policy.Refused as e:
            raise HTTPException(400, f"osquery hunt refused: {e}") from e
    if h.artifact == "file_search" and not (h.query or "").startswith("/"):
        raise HTTPException(400, "a file search needs a full path or pattern, for example /tmp/*")
    known = await reach.agents()
    if h.target != "all" and h.target not in known:
        raise HTTPException(404, reach.obstacle(h.target, known))
    row = await db.execute(
        "INSERT INTO hunts (name, artifact, query, target, created_by) "
        "VALUES (%(n)s,%(a)s,%(q)s,%(t)s,%(by)s) "
        "RETURNING id, name, artifact, query, target, status, created_at",
        {"n": h.name, "a": h.artifact, "q": h.query, "t": h.target, "by": who or "analyst"},
    ) or {}
    return {**row, "waiting_for": _waiting({**row, "answered": []}, known)}


def _waiting(h: dict, known: dict[str, dict]) -> list[dict]:
    """Who has not answered an open hunt, and why not where that is known. "queued" alone does not
    tell an analyst that nobody will ever answer."""
    if h["status"] not in ("queued", "collecting"):
        return []
    needs = "hunt_osquery" if h["artifact"] == "osquery" else "hunt"
    out = []
    for a in (known if h["target"] == "all" else [h["target"]]):
        if a in (h["answered"] or []) or (h["target"] == "all" and known[a]["revoked"]):
            continue
        out.append({"agent_id": a, "why_not": reach.obstacle(a, known, "hunt") or reach.obstacle(a, known, needs)})
    return out


@router.get("/hunts", summary="List hunts")
async def list_hunts() -> list[dict]:
    rows = await db.fetch(
        """SELECT h.id, h.name, h.artifact, h.query, h.target, h.status, h.closed_reason, h.created_by, h.created_at,
                  count(r.id) AS result_count, COALESCE(sum(r.row_count), 0) AS row_total, count(r.error) AS problems,
                  array_agg(r.agent_id) FILTER (WHERE r.id IS NOT NULL) AS answered
           FROM hunts h LEFT JOIN hunt_results r ON r.hunt_id = h.id GROUP BY h.id ORDER BY h.id DESC LIMIT 200"""
    )
    known = await reach.agents()
    return [{**h, "waiting_for": _waiting(h, known)} for h in rows]


@router.get("/hunts/{hunt_id}", summary="Hunt detail + collected results")
async def get_hunt(hunt_id: int) -> dict:
    hunt = await db.fetch_one("SELECT * FROM hunts WHERE id=%(id)s", {"id": hunt_id})
    if not hunt:
        raise HTTPException(404, "hunt not found")
    hunt["results"] = await db.fetch(
        "SELECT id, agent_id, asset_id, rows, row_count, error, collected_at FROM hunt_results "
        "WHERE hunt_id=%(id)s ORDER BY collected_at DESC",
        {"id": hunt_id},
    )
    hunt["waiting_for"] = _waiting({**hunt, "answered": [r["agent_id"] for r in hunt["results"]]}, await reach.agents())
    return hunt


# --------------------------------------------------------- agent hunt channel ---
@router.get("/v1/agents/{agent_id}/hunts", summary="Agent polls for queued hunts addressed to it")
async def poll_hunts(agent_id: str, authorization: Annotated[str | None, Header()] = None,
                     x_agent_time: Annotated[str | None, Header()] = None) -> list[dict]:
    await agent_auth.require_agent_as(authorization, agent_id)
    await clock.record(agent_id, x_agent_time)       # NFR-SEC-05
    # A fleet hunt stays open while agents check in (see submit_results), so an agent must
    # not be handed one it has already answered, or it would collect it on every poll.
    hunts = await db.fetch(
        "SELECT id, artifact, query, target FROM hunts h "
        "WHERE status IN ('queued','collecting') AND (target='all' OR target=%(a)s) "
        "AND NOT EXISTS (SELECT 1 FROM hunt_results r WHERE r.hunt_id = h.id AND r.agent_id = %(a)s) "
        "ORDER BY id",
        {"a": agent_id},
    )
    for h in hunts:
        await db.execute("UPDATE hunts SET status='collecting' WHERE id=%(id)s AND status='queued'",
                         {"id": h["id"]})
    return hunts


class ResultIn(BaseModel):
    asset_id: str | None = None
    rows: list[dict] | None = None      # an older agent sends null when it found nothing
    error: str | None = Field(None, max_length=500)   # why this host could not look


@router.post("/v1/hunts/{hunt_id}/results", summary="Agent submits collected hunt rows")
async def submit_results(hunt_id: int, r: ResultIn, agent_id: Annotated[str | None, Header()] = None,
                         authorization: Annotated[str | None, Header()] = None) -> dict:
    # Who submitted is the CREDENTIAL's agent; the agent-id header is only believed for the
    # legacy fleet token, and then only for an agent that was never enrolled. Before, any
    # holder of the fleet token could file rows under any agent and any asset.
    ident = await agent_auth.authenticate(authorization)
    if ident.source == agent_auth.CREDENTIAL:
        agent_id = ident.agent_id
    else:
        if not agent_id:
            raise HTTPException(status_code=400, detail="agent-id header required with the fleet token")
        await agent_auth.require_agent_as(authorization, agent_id)
    # The asset is the credential's bound host, not whatever the body claims (an enrolled
    # agent could otherwise file rows as another host's evidence). The fleet token cannot
    # tell agents apart, so legacy fleet-token callers keep the old, weaker behaviour.
    asset_id = (await agent_auth.bound_host(agent_id, r.asset_id) if ident.source == agent_auth.CREDENTIAL
                else (r.asset_id or agent_id))
    async with db.transaction() as conn:
        hunt = await db.tx_fetch(conn, "SELECT target, status FROM hunts WHERE id=%(id)s FOR UPDATE",
                                 {"id": hunt_id})
        hunt = hunt[0] if hunt else None
        if not hunt or hunt["status"] not in ("queued", "collecting") or hunt["target"] not in ("all", agent_id):
            raise HTTPException(status_code=409, detail="no open hunt with that id addressed to this agent")
        dup = await db.tx_fetch(conn, "SELECT 1 FROM hunt_results WHERE hunt_id=%(h)s AND agent_id=%(a)s",
                                {"h": hunt_id, "a": agent_id})
        if dup:
            raise HTTPException(status_code=409, detail="this agent already submitted results for that hunt")
        row = await db.tx_execute(
            conn,
            "INSERT INTO hunt_results (hunt_id, agent_id, asset_id, rows, row_count, error) "
            "VALUES (%(h)s,%(ag)s,%(as)s,%(rows)s,%(n)s,%(e)s) RETURNING id",
            {"h": hunt_id, "ag": agent_id, "as": asset_id, "rows": json.dumps(r.rows or []), "n": len(r.rows or []), "e": r.error or None},
        )
        # A hunt for ONE agent is done when that agent answers. A fleet hunt ('all') stays
        # open while agents check in: completing it on the first answer (as before) turned
        # every other agent's results away with 409.
        if hunt["target"] != "all":
            await db.tx_execute(conn, "UPDATE hunts SET status='completed' WHERE id=%(id)s", {"id": hunt_id})
        else:
            await db.tx_execute(conn, "UPDATE hunts SET status='collecting' WHERE id=%(id)s AND status='queued'",
                                {"id": hunt_id})
    return {"result_id": (row or {}).get("id"), "hunt_id": hunt_id, "rows": len(r.rows or []), "asset_id": asset_id}
