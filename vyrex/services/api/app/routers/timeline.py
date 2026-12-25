"""What changed on the site, one incident's timeline, and its signed report (app/timeline.py)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response

from .. import db, receipts, timeline as T
from ..auth_guard import current_actor

router = APIRouter(tags=["timeline"])


@router.get("/changes", summary="Everything that changed on the site since a moment, newest first")
async def changes(hours: Annotated[int, Query(ge=1, le=24 * 90)] = 24, since: datetime | None = None) -> dict:
    if since is not None and since.tzinfo is None:
        raise HTTPException(422, "since needs a time zone")
    oldest = datetime.now(timezone.utc) - timedelta(days=90)
    return await T.events(max(since, oldest) if since else datetime.now(timezone.utc) - timedelta(hours=hours))


async def _exists(incident_id: int) -> None:
    if not await db.fetch_one("SELECT 1 AS ok FROM incidents WHERE id = %(id)s", {"id": incident_id}):
        raise HTTPException(404, "no such incident")


@router.get("/incidents/{incident_id}/timeline", summary="One incident's events, newest first")
async def incident_timeline(incident_id: int) -> dict:
    await _exists(incident_id)
    return await T.events(incident_id=incident_id)


@router.get("/incidents/{incident_id}/report", summary="One incident as a signed, self-contained HTML file")
async def report(incident_id: int, who: Annotated[str, Depends(current_actor)] = "anonymous") -> Response:
    try:
        page = await T.incident_report(incident_id, who)
    except receipts.KeyUnavailable as e:
        raise HTTPException(503, f"the report cannot be signed: {e}") from None
    if page is None:
        raise HTTPException(404, "no such incident")
    return Response(page, media_type="text/html; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="vyrex-incident-{incident_id}.html"',
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})
