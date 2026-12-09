"""D2: verified, compiler-generated Suricata rules, offered for two-person deployment.

tools/nuclei2suricata compiles Nuclei templates into rules and its harness keeps only rules that
alert on the template's own traffic and stay silent on benign captures. Those are imported
here as OFFERED. A rule is deployed only after two distinct analysts approve it (the importer
cannot be one of them); `make deploy-generated-rules` then writes the approved set
(`/detections/generated.rules`) into the folder Suricata loads, where the D3 deployed-rule
scan picks them up.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse

from .. import db
from ..auth_guard import current_actor, current_actor_source
from ..config import settings
from .response import _decider

router = APIRouter(tags=["detections"])


@router.get("/detections/generated", summary="D2: compiler-generated rules (offered / approved / rejected)")
async def list_generated(status: str | None = None) -> list[dict]:
    where, params = ("WHERE status = %(s)s", {"s": status}) if status else ("", {})
    return await db.fetch(
        f"SELECT sid, cve_id, template, rule, verification, status, offered_by, approvals, created_at, decided_at "
        f"FROM generated_rules {where} ORDER BY status, cve_id, sid", params)


@router.post("/detections/generated/{sid}/approve", summary="D2: approve deployment (two-person rule)")
async def approve_generated(sid: int, who: Annotated[str, Depends(current_actor)] = "anonymous",
                            src: Annotated[str, Depends(current_actor_source)] = "none") -> dict:
    approver, how = _decider(who, src, None)
    need = max(2, settings.two_person_min)
    row = await db.fetch_one(
        """UPDATE generated_rules
              SET approvals = approvals || jsonb_build_array(jsonb_build_object(
                                'approver', %(ap)s::text, 'source', %(src)s::text, 'at', now())),
                  status = CASE WHEN jsonb_array_length(approvals) + 1 >= %(need)s THEN 'approved' ELSE status END,
                  decided_at = CASE WHEN jsonb_array_length(approvals) + 1 >= %(need)s THEN now() ELSE decided_at END
            WHERE sid = %(sid)s AND status = 'offered'
              AND COALESCE(offered_by, '') <> %(ap)s::text
              AND NOT approvals @> jsonb_build_array(jsonb_build_object('approver', %(ap)s::text))
        RETURNING sid, status, approvals""", {"ap": approver, "src": how, "sid": sid, "need": need})
    if row is None:
        cur = await db.fetch_one("SELECT status, offered_by, approvals FROM generated_rules WHERE sid=%(s)s", {"s": sid})
        if not cur:
            raise HTTPException(404, "unknown rule")
        if cur["status"] != "offered":
            raise HTTPException(409, f"rule is already {cur['status']}")
        if cur["offered_by"] == approver:
            raise HTTPException(403, "the analyst who imported a rule cannot approve it")
        raise HTTPException(409, "you have already approved this rule")
    return row


@router.post("/detections/generated/{sid}/reject", summary="D2: reject a generated rule")
async def reject_generated(sid: int, who: Annotated[str, Depends(current_actor)] = "anonymous",
                           src: Annotated[str, Depends(current_actor_source)] = "none") -> dict:
    approver, how = _decider(who, src, None)
    row = await db.fetch_one(
        """UPDATE generated_rules SET status = 'rejected', decided_at = now(),
                  approvals = approvals || jsonb_build_array(jsonb_build_object(
                                'rejected_by', %(ap)s::text, 'source', %(src)s::text, 'at', now()))
            WHERE sid = %(sid)s AND status = 'offered' RETURNING sid, status""",
        {"ap": approver, "src": how, "sid": sid})
    if row is None:
        raise HTTPException(409, "only an offered rule can be rejected")
    return row


@router.get("/detections/generated.rules", response_class=PlainTextResponse,
            summary="D2: the APPROVED generated rules, as a Suricata rules file")
async def approved_rules() -> str:
    rows = await db.fetch("SELECT sid, cve_id, rule, approvals FROM generated_rules WHERE status = 'approved' ORDER BY sid")
    head = ["# VYREX generated rules (D2): verified by the nuclei2suricata harness, approved by two analysts.",
            "# Written by `make deploy-generated-rules`; do not edit by hand."]
    body = []
    for r in rows:
        names = ", ".join(a.get("approver", "?") for a in r["approvals"] or [] if "approver" in a)
        body += [f"# {r['cve_id']} approved by {names}", r["rule"]]
    return "\n".join(head + body) + "\n"
