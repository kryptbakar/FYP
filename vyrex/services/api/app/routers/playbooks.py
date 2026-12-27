"""Playbooks: the list, switching one on or off, what starts it, and running one by hand.

The steps themselves are carried out in app/playbooks.py, for a person and for a trigger alike.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from .. import db, playbooks
from ..auth_guard import current_actor

router = APIRouter(tags=["soar"])


@router.get("/playbooks", summary="List playbooks")
async def list_playbooks() -> list[dict]:
    return await db.fetch("""SELECT p.id, p.name, p.description, p.trigger, p.actions, p.enabled, p.created_at,
            (SELECT count(*) FROM playbook_runs r WHERE r.playbook_id = p.id) AS runs,
            (SELECT max(created_at) FROM playbook_runs r WHERE r.playbook_id = p.id) AS last_run_at FROM playbooks p ORDER BY p.id""")


@router.get("/playbook-runs", summary="Recent playbook runs")
async def list_runs(limit: Annotated[int, Query(ge=1, le=500)] = 30) -> list[dict]:
    return await db.fetch(
        "SELECT id, playbook_id, trigger_ref, status, steps, run_by, created_at "
        "FROM playbook_runs ORDER BY id DESC LIMIT %(l)s",
        {"l": limit},
    )


class PlaybookPatch(BaseModel):
    enabled: bool | None = None
    trigger: str | None = None


@router.patch("/playbooks/{playbook_id}", summary="Switch a playbook on or off, or choose what starts it")
async def patch_playbook(playbook_id: str, p: PlaybookPatch) -> dict:
    if p.enabled is None and p.trigger is None:
        raise HTTPException(400, "nothing to change")
    if p.trigger is not None and p.trigger not in playbooks.TRIGGERS:
        raise HTTPException(400, f"unknown trigger; allowed: {', '.join(playbooks.TRIGGERS)}")
    row = await db.execute("""UPDATE playbooks SET enabled = COALESCE(%(e)s, enabled), trigger = COALESCE(%(t)s, trigger), since = now()
            WHERE id = %(id)s RETURNING id, name, trigger, enabled""", {"e": p.enabled, "t": p.trigger, "id": playbook_id})
    if not row:
        raise HTTPException(404, "playbook not found")
    return row


class RunIn(BaseModel):
    finding_id: int | None = None
    incident_id: int | None = None


@router.post("/playbooks/{playbook_id}/run", summary="Run a playbook (records the run)")
async def run_playbook(playbook_id: str, r: RunIn,
                       who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    pb = await db.fetch_one("SELECT * FROM playbooks WHERE id=%(id)s", {"id": playbook_id})
    if not pb:
        raise HTTPException(404, "playbook not found")
    if not pb["enabled"]:
        raise HTTPException(409, "this playbook is switched off")
    if r.finding_id and not await db.fetch_one("SELECT 1 AS x FROM findings WHERE id=%(i)s", {"i": r.finding_id}):
        raise HTTPException(404, "finding not found")
    return await playbooks.run(pb, finding_id=r.finding_id, incident_id=r.incident_id, actor=who or "analyst")
