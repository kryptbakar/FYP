"""Case work — tasks/checklists and observables on an incident (TheHive pattern).

A real investigation isn't just a status: it's a checklist of tasks an analyst works
through, and a set of observables (IOCs/entities) gathered while doing so. Observables can
be auto-seeded from the incident's linked findings (CVE, host, live IOC) so the analyst
starts with context instead of a blank page.
"""
from __future__ import annotations

import re

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .. import cases, db
from .intel import FILES, _kind

router = APIRouter(tags=["casework"])

TASK_STATES = {"todo", "in_progress", "done"}


# ------------------------------------------------------------------- tasks ----
class TaskIn(BaseModel):
    title: str = Field(min_length=1, max_length=300, pattern=r"\S")
    assignee: str | None = None


class TaskPatch(BaseModel):
    status: str | None = None
    assignee: str | None = None


@router.get("/incidents/{incident_id}/tasks", summary="List case tasks")
async def list_tasks(incident_id: int) -> list[dict]:
    return await db.fetch(
        "SELECT id, title, status, assignee, created_at, completed_at FROM case_tasks "
        "WHERE incident_id=%(i)s ORDER BY (status='done'), created_at",
        {"i": incident_id},
    )


@router.post("/incidents/{incident_id}/tasks", summary="Add a case task")
async def add_task(incident_id: int, t: TaskIn) -> dict:
    row = await db.execute(
        "INSERT INTO case_tasks (incident_id, title, assignee) SELECT id, %(t)s, %(a)s FROM incidents WHERE id = %(i)s "
        "RETURNING id, title, status, assignee, created_at",
        {"i": incident_id, "t": t.title.strip(), "a": t.assignee},
    )
    if not row:
        raise HTTPException(404, "case not found")
    return row


@router.patch("/tasks/{task_id}", summary="Update a case task (status/assignee)")
async def patch_task(task_id: int, p: TaskPatch) -> dict:
    if p.status and p.status not in TASK_STATES:
        raise HTTPException(400, f"invalid status; allowed: {sorted(TASK_STATES)}")
    done = "" if not p.status else ", completed_at = " + ("now()" if p.status == "done" else "NULL")
    sets, params = [], {"id": task_id}
    if p.status:
        sets.append("status=%(s)s"); params["s"] = p.status
    if p.assignee is not None:
        sets.append("assignee=%(a)s"); params["a"] = p.assignee
    if not sets:
        raise HTTPException(400, "nothing to update")
    row = await db.execute(
        f"UPDATE case_tasks SET {', '.join(sets)}{done} WHERE id=%(id)s "
        "RETURNING id, title, status, assignee, completed_at",
        params,
    )
    if not row:
        raise HTTPException(404, "task not found")
    return row


# -------------------------------------------------------------- observables ----
class ObservableIn(BaseModel):
    """`type` only helps for a value VYREX does not recognise by itself, such as a person's name."""
    type: str | None = Field(None, max_length=40)
    value: str = Field(min_length=1, max_length=2000, pattern=r"\S")
    is_ioc: bool = False
    tlp: str = "amber"
    note: str | None = Field(None, max_length=300)


WATCHED = ("ip", "domain", "hash")      # what the detector compares with everything the machines report


async def what_is(value: str, hint: str | None, ioc: bool) -> tuple[str, str]:
    """(type, spelling telemetry uses). People paste `evil[.]example` and `hxxp://`; kept like that, it would never match."""
    v = value.strip()
    if ioc:
        try:
            return _kind(v)
        except HTTPException as e:
            raise HTTPException(400, f"VYREX can only watch for an address, a domain or a SHA-256 hash: {e.detail}") from None
    if hint in ("user", "file", "process", "other"):
        return hint, v
    if re.fullmatch(r"cve-\d{4}-\d{4,}", v, re.I):
        return "cve", v.upper()
    plain = re.sub(r"^hxxp", "http", v.replace("[.]", ".").replace("[:]", ":"), flags=re.I)
    if re.match(r"https?://[^/]+/.", plain, re.I):
        return "url", plain
    if host := await db.fetch_one("SELECT host_id FROM assets WHERE lower(host_id) = lower(%(v)s) OR lower(hostname) = lower(%(v)s) LIMIT 1", {"v": v}):
        return "host", host["host_id"]
    if re.fullmatch(r"[^/\s]+", v) and v.rsplit(".", 1)[-1].lower() in FILES:
        return "file", v
    try:
        return _kind(v)
    except HTTPException:
        return (hint if hint and hint not in (*WATCHED, "cve", "url", "host") else "other"), v


@router.get("/incidents/{incident_id}/observables", summary="List case observables")
async def list_observables(incident_id: int) -> list[dict]:
    return await db.fetch(
        "SELECT id, type, value, is_ioc, tlp, note, added_at FROM case_observables "
        "WHERE incident_id=%(i)s ORDER BY is_ioc DESC, added_at",
        {"i": incident_id},
    )


@router.post("/incidents/{incident_id}/observables", summary="Add a case observable; with is_ioc the detector watches for it on every machine")
async def add_observable(incident_id: int, o: ObservableIn) -> dict:
    if o.tlp not in ("clear", "green", "amber", "amber+strict", "red"):
        raise HTTPException(400, "tlp is clear, green, amber, amber+strict or red")
    kind, value = await what_is(o.value, o.type, o.is_ioc)
    row = await db.execute(
        """INSERT INTO case_observables (incident_id, type, value, is_ioc, tlp, note)
           SELECT id, %(t)s, %(v)s, %(ioc)s, %(tlp)s, %(n)s FROM incidents WHERE id = %(i)s
           ON CONFLICT (incident_id, type, value) DO UPDATE SET is_ioc = EXCLUDED.is_ioc, tlp = EXCLUDED.tlp, note = COALESCE(EXCLUDED.note, case_observables.note)
           RETURNING id, type, value, is_ioc, tlp, note""",
        {"i": incident_id, "t": kind, "v": value, "ioc": o.is_ioc, "tlp": o.tlp, "n": o.note},
    )
    if not row:
        raise HTTPException(404, "case not found")
    return row


@router.delete("/incidents/{incident_id}/observables/{observable_id}", summary="Take an observable off the case (what was found stays)")
async def remove_observable(incident_id: int, observable_id: int) -> dict:
    row = await db.execute("DELETE FROM case_observables WHERE id = %(o)s AND incident_id = %(i)s RETURNING id, type, value",
                           {"o": observable_id, "i": incident_id})
    if not row:
        raise HTTPException(404, "not on this case")
    return {**row, "removed": True}


@router.post("/incidents/{incident_id}/observables/auto", summary="Auto-seed observables from linked findings")
async def auto_observables(incident_id: int) -> dict:
    """What the case's findings name: hosts, CVEs, accounts, addresses and threat-feed indicators."""
    if not await db.fetch_one("SELECT 1 AS x FROM incidents WHERE id = %(i)s", {"i": incident_id}):
        raise HTTPException(404, "case not found")
    count = "SELECT count(*) AS n FROM case_observables WHERE incident_id = %(i)s"
    before = (await db.fetch_one(count, {"i": incident_id}))["n"]
    ids = await db.fetch("SELECT finding_id FROM incident_findings WHERE incident_id = %(i)s", {"i": incident_id})
    await db.execute(cases.OBSERVE, {"i": incident_id, "f": [r["finding_id"] for r in ids]})
    return {"seeded": (await db.fetch_one(count, {"i": incident_id}))["n"] - before}
