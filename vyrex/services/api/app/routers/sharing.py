"""Sneakernet threat sharing (innovation C4): "also seen at another organisation".

The exchange itself runs on a workstation (tools/psi, docs/SNEAKERNET-SHARING.md). The API does
the two ends of it: it lists the indicators this site has actually observed (the input), and it
imports the signed exchange records (the output), keeps them as evidence and shows them on the
matching indicators and findings. Every import is written to the hash-chained audit log.

Nothing here changes a risk score, closes a finding or starts an action.
"""
from __future__ import annotations

import hashlib
import json
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .. import audit, db, sharing
from ..auth_guard import current_actor, current_role

router = APIRouter(tags=["sharing"])

# Observed here, not merely listed in a feed: two sites that load the same public feed would
# otherwise "share" the whole feed. False positives are left out for the same reason.
OBSERVED_SQL = """
    SELECT threat_intel->>'indicator' AS value, max(last_seen) AS at FROM findings
     WHERE threat_intel->>'indicator' IS NOT NULL
       AND COALESCE(triage_status, 'open') <> 'false_positive' GROUP BY 1
    UNION ALL
    SELECT indicator, max(seen_at) FROM ioc_sightings GROUP BY 1
    UNION ALL
    SELECT value, max(added_at) FROM case_observables
     WHERE is_ioc AND type IN ('ip', 'domain', 'hash') AND COALESCE(tlp, 'amber') <> 'red' GROUP BY 1
"""


class RecordIn(BaseModel):
    # The exact text that was signed, not re-parsed JSON: re-encoding would break the signature.
    record: str = Field(max_length=100_000_000)
    signature: str = Field(max_length=2_000)


async def _exchange_count() -> int:
    row = await db.fetch_one("SELECT count(DISTINCT exchange_id) AS n FROM sharing_records "
                             "WHERE event = ANY(%(e)s)", {"e": list(sharing.MATCH_EVENTS)})
    return row["n"] if row else 0


@router.get("/sharing/indicators", summary="C4: indicators observed at this site, canonical, ready for tools/psi")
async def observed_indicators(
    days: Annotated[int, Query(ge=1, le=3650, description="only indicators seen in the last N days")] = 180,
    role: Annotated[str | None, Depends(current_role)] = None,
) -> dict:
    # The full list of what we have seen is exactly what the protocol keeps from the partner.
    if role == "viewer":
        raise HTTPException(403, "analyst role required to export the indicator list")
    rows = await db.fetch(f"SELECT DISTINCT value FROM ({OBSERVED_SQL}) o "
                          "WHERE at >= now() - make_interval(days => %(d)s)", {"d": days})
    items, left_out = sharing.canonical_set(r["value"] for r in rows)
    return {"kind": "vyrex-observed-indicators", "days": days, "count": len(items),
            "indicators": [{"type": t, "value": v} for t, v in items], "left_out": left_out}


@router.post("/sharing/records", summary="C4: import a signed exchange record from tools/psi")
async def import_record(body: RecordIn, who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    pubkey = sharing.site_pubkey()
    if not pubkey:
        raise HTTPException(503, "SHARING_SITE_PUBKEY is not configured: exchange records cannot be verified")
    try:
        rec = sharing.verify_record(body.record, body.signature, pubkey)
    except sharing.BadRecord as e:
        raise HTTPException(422, f"record refused: {e}") from e
    digest = hashlib.sha256(body.record.encode()).hexdigest()
    matches = rec.get("matches")
    key = {"x": rec["exchange"], "e": rec["event"]}
    async with db.transaction() as conn:
        row = await db.tx_execute(conn, """
            INSERT INTO sharing_records (exchange_id, event, partner_key, partner_label, created_at,
                   own_count, sent_items, received_items, matched, record_sha256, imported_by)
            VALUES (%(x)s, %(e)s, %(pk)s, %(pl)s, %(at)s, %(own)s, %(sent)s, %(recv)s, %(m)s, %(sha)s, %(who)s)
            ON CONFLICT DO NOTHING RETURNING exchange_id""",
            {**key, "pk": rec["partner_key"], "pl": rec["partner_label"], "at": rec["created_at"],
             "own": rec["own_count"], "sent": rec["sent_items"], "recv": rec["received_items"],
             "m": None if matches is None else len(matches), "sha": digest, "who": who})
        if row is None:
            old = (await db.tx_fetch(conn, "SELECT record_sha256 FROM sharing_records "
                                           "WHERE exchange_id = %(x)s AND event = %(e)s", key))[0]
            if old["record_sha256"] != digest:
                raise HTTPException(409, "a different record for this exchange step was already imported")
            return {"exchange": rec["exchange"], "event": rec["event"], "imported": False,
                    "reason": "already imported"}
        if matches:
            await db.tx_execute(conn, """
                INSERT INTO sharing_matches (exchange_id, event, type, indicator)
                SELECT %(x)s, %(e)s, m->>'type', m->>'value' FROM jsonb_array_elements(%(m)s::jsonb) m""",
                {**key, "m": json.dumps(matches)})
        # Counts only: the audit log is read more widely than the indicators.
        await audit.append_tx(conn, None, f"sharing_{rec['event']}", who, {
            "exchange": rec["exchange"], "partner": rec["partner_label"], "partner_key": rec["partner_key"],
            "sent_items": rec["sent_items"], "received_items": rec["received_items"],
            "matched": None if matches is None else len(matches), "record_sha256": digest})
    return {"exchange": rec["exchange"], "event": rec["event"], "imported": True,
            "matched": None if matches is None else len(matches)}


@router.get("/sharing/exchanges", summary="C4: every imported exchange step (sizes and counts, no indicators)")
async def exchanges(limit: Annotated[int, Query(ge=1, le=500)] = 100) -> dict:
    rows = await db.fetch("SELECT * FROM sharing_records ORDER BY created_at DESC LIMIT %(l)s", {"l": limit})
    return {"configured": bool(sharing.site_pubkey()), "records": rows}


@router.get("/sharing/matches", summary="C4: indicators also seen at another organisation, with our findings")
async def shared_indicators(limit: Annotated[int, Query(ge=1, le=1000)] = 200) -> dict:
    if not await _exchange_count():
        return {"available": False, "reason": sharing.NO_EXCHANGE, "total": None, "indicators": []}
    rows = await db.fetch("""
        SELECT m.type, m.indicator, count(DISTINCT r.partner_key) AS organisations,
               array_agg(DISTINCT r.partner_label) AS partners, max(r.created_at) AS last_exchange_at
          FROM sharing_matches m JOIN sharing_records r USING (exchange_id, event)
         GROUP BY 1, 2 ORDER BY organisations DESC, last_exchange_at DESC, m.indicator""")
    # Findings store the indicator as the feed wrote it, so the comparison is on canonical forms.
    ours: dict[tuple[str, str], list[int]] = {}
    for f in await db.fetch("SELECT id, threat_intel->>'indicator' AS value FROM findings "
                            "WHERE threat_intel->>'indicator' IS NOT NULL ORDER BY id"):
        try:
            ours.setdefault(sharing.canonical(f["value"]), []).append(f["id"])
        except sharing.Rejected:
            continue
    return {"available": True, "total": len(rows), "limit": sharing.LIMIT,
            "indicators": [{**r, "finding_ids": ours.get((r["type"], r["indicator"]), [])[:50],
                            "findings": len(ours.get((r["type"], r["indicator"]), []))} for r in rows[:limit]]}


@router.get("/findings/{finding_id}/also-seen", summary="C4: was this finding's indicator seen at another organisation?")
async def also_seen(finding_id: int) -> dict:
    f = await db.fetch_one("SELECT threat_intel->>'indicator' AS value FROM findings WHERE id = %(i)s", {"i": finding_id})
    if f is None:
        raise HTTPException(404, "unknown finding")
    try:
        ind = sharing.canonical(f["value"]) if f["value"] else None
    except sharing.Rejected:
        ind = None
    rows = [] if ind is None else await db.fetch("""
        SELECT r.exchange_id, r.event, r.partner_key, r.partner_label, r.created_at
          FROM sharing_matches m JOIN sharing_records r USING (exchange_id, event)
         WHERE m.type = %(t)s AND m.indicator = %(v)s""", {"t": ind[0], "v": ind[1]})
    return {"finding_id": finding_id, **sharing.evidence(ind, rows, await _exchange_count())}
