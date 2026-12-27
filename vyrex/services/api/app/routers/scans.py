"""Scanner reports: hand in what Trivy or Nuclei found and VYREX treats it like its own findings.

The scanners run where they can reach the target (scripts/scan.sh, or a laptop in the lab).
Their report comes in here as a file; the enrichment service reads it within seconds, looks
every CVE up in the local mirror, scores it and joins it with what the agent found on the
same machine. A later scan that no longer names a hole closes it.
"""
from __future__ import annotations

import json
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from .. import db
from ..auth_guard import current_actor

router = APIRouter(tags=["findings"])
MAX_CHARS = 48_000_000
MAX_WAITING = 20


class ScanIn(BaseModel):
    report: str = Field(min_length=2, max_length=MAX_CHARS, description="the file the scanner wrote, as it is")
    asset_id: str | None = Field(default=None, max_length=128, description="the machine that was scanned")
    complete: bool | None = Field(default=None, description="true: holes this scan no longer names are gone")


def read_report(text: str) -> tuple[str, list | dict]:
    """(tool, report). ValueError says what is wrong with the file, in words for the person who chose it."""
    text = text.lstrip("\ufeff").strip()
    try:
        whole = json.loads(text)
    except ValueError:
        whole = None
    if isinstance(whole, dict) and ("Results" in whole or "SchemaVersion" in whole):
        if not isinstance(whole.get("Results") or [], list):
            raise ValueError("this Trivy report has no list of results")
        return "trivy", whole
    if isinstance(whole, dict) and whole.get("template-id"):
        return "nuclei", [whole]
    if isinstance(whole, list):
        rows = whole
    elif whole is None:
        rows = []
        for n, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except ValueError:
                raise ValueError(f"line {n} is not JSON. Trivy: --format json. Nuclei: -jsonl") from None
    else:
        rows = None
    if rows is None or not all(isinstance(r, dict) and r.get("template-id") for r in rows):
        raise ValueError("this is neither a Trivy report (--format json) nor Nuclei results (-jsonl)")
    return "nuclei", rows


@router.post("/scans", summary="Hand in a Trivy or Nuclei report", status_code=202)
async def add_scan(b: ScanIn, who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    try:
        tool, report = read_report(b.report)
    except ValueError as e:
        raise HTTPException(422, str(e)) from None
    asset = (b.asset_id or "").strip()
    if not asset and tool == "trivy":
        raise HTTPException(422, "say which machine this Trivy report is about")
    if tool == "nuclei" and not report and not asset:
        raise HTTPException(422, "an empty Nuclei file says nothing without the machine it is about")
    waiting = await db.fetch_one("SELECT count(*) AS n FROM scan_imports WHERE status = 'waiting'", {})
    if waiting and waiting["n"] >= MAX_WAITING:
        raise HTTPException(429, f"{waiting['n']} reports are still waiting to be read")
    # A NUL character is legal JSON and refused by the database.
    clean = json.loads(json.dumps(report).replace("\\u0000", ""))
    row = await db.fetch_one(
        """INSERT INTO scan_imports (tool, asset_id, report, complete, uploaded_by)
           VALUES (%(t)s, %(a)s, %(r)s, %(c)s, %(w)s) RETURNING id, tool, asset_id, status""",
        {"t": tool, "a": asset or "unknown", "r": Jsonb(clean),
         "c": b.complete if b.complete is not None else tool == "trivy", "w": who})
    return row


@router.get("/scans", summary="Reports handed in, newest first")
async def list_scans() -> list[dict]:
    return await db.fetch(
        """SELECT id, tool, asset_id, complete, status, found, closed, hosts, note, uploaded_by, uploaded_at, done_at
           FROM scan_imports ORDER BY id DESC LIMIT 50""", {})
