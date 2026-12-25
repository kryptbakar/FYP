"""Provenance receipts (innovation D5): the HTTP side of app/receipts.py.

Issuing and verifying only read. `POST /receipts/verify` is a POST because a receipt is too
large for a query string, not because it changes anything.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .. import db, receipts as R
from ..auth_guard import current_role
from ..config import settings

router = APIRouter(tags=["receipts"])


async def is_admin(role: Annotated[str | None, Depends(current_role)]) -> bool:
    """Admin-only numbers follow the same rule as the pages that show them. With authentication
    off (local demo) there are no roles to tell apart."""
    return role == "admin" or not settings.auth_required


Admin = Annotated[bool, Depends(is_admin)]


async def _issue(wanted: list[tuple[str, dict]], admin: bool) -> dict:
    try:
        return await R.issue(wanted, admin)
    except R.UnknownMetric as e:
        raise HTTPException(404, f"no such metric: {e.args[0]}") from None
    except R.BadParams as e:
        raise HTTPException(422, str(e)) from None
    except R.KeyUnavailable as e:
        raise HTTPException(503, str(e)) from None


@router.get("/receipts/metrics", summary="D5: the numbers that can carry a receipt")
async def metrics() -> dict:
    return {"metrics": [{"metric": k, "label": m.label, "unit": m.unit, "admin_only": m.admin,
                         "params": sorted(R.DATASETS[m.dataset].params), "rows_from": R.DATASETS[m.dataset].sql,
                         "definition": R.definition(k)} for k, m in R.METRICS.items()],
            "sets": R.SETS}


@router.get("/receipts/keys", summary="D5: public keys, the trust file for the offline verifier")
async def keys() -> dict:
    try:
        return {"keys": R.public_keys()}
    except R.KeyUnavailable as e:
        raise HTTPException(503, str(e)) from None


@router.get("/receipts/sets/{name}", summary="D5: every number of a page, from one instant, with receipts")
async def issue_set(name: str, admin: Admin) -> dict:
    if name not in R.SETS:
        raise HTTPException(404, f"no such set: {name}")
    return await _issue([(m, {}) for m in R.SETS[name]], admin)


@router.get("/receipts/metrics/{metric}", summary="D5: one number with its receipt")
async def issue_one(metric: str, request: Request, admin: Admin) -> dict:
    out = await _issue([(metric, dict(request.query_params))], admin)
    return {"issued_at": out["issued_at"], **out["items"][0]}


class VerifyIn(BaseModel):
    receipt: dict
    shown: object = Field(default=None, description="the number as displayed, if it should be compared")
    compare_shown: bool = False


@router.post("/receipts/verify", summary="D5: same, data changed since, or tampered")
async def verify(body: list[VerifyIn], admin: Admin) -> dict:
    if len(body) > R.MAX_BATCH:
        raise HTTPException(422, f"at most {R.MAX_BATCH} receipts per call")
    try:
        return {"results": await R.verify([(b.receipt, b.shown if b.compare_shown else R._UNSET) for b in body], admin)}
    except R.KeyUnavailable as e:
        raise HTTPException(503, str(e)) from None


@router.get("/reports/{report_id}/verify", summary="D5: is a stored report as issued, and still true today?")
async def verify_report(report_id: int, admin: Admin) -> dict:
    row = await db.fetch_one("SELECT content FROM reports WHERE id = %(id)s", {"id": report_id})
    if row is None:
        raise HTTPException(404, "report not found")
    try:
        return await R.verify_report(row["content"], admin)
    except R.KeyUnavailable as e:
        raise HTTPException(503, str(e)) from None
