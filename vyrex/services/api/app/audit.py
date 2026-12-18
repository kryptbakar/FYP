"""Hash-chained, append-only audit of active-response actions (same construction
as the compliance evidence log, D-021): each record commits to the previous hash,
so any tampering with the action history is detectable. This is what makes
destructive-action accountability defensible.

Hardening (review fix D1.6) — each item was reproduced first:

* **No forks.** Appends read the head and insert in two steps; 40 concurrent writers
  produced 9 records sharing a parent and `verify()` failed. Every append now takes a
  transaction-scoped advisory lock, so appends are serialised across processes and
  replicas, and the lock is released by the commit that makes the record visible.
* **Atomic with the state change.** `append_tx()` writes inside the CALLER'S transaction,
  so an action's state change and its audit record commit together or not at all —
  previously a crash between the two left an approved/dispatched action with no record.
* **Keyed.** With `AUDIT_HMAC_KEY` set, records are HMAC-SHA256 over the previous hash;
  someone with database write access but not the key can no longer edit a record and
  recompute the chain. Older records keep `alg='sha256'` and still verify, and because the
  first keyed record commits to the last legacy hash, it protects everything before it.
* **No algorithm downgrade.** Found later, while hardening the compliance chain: verify
  accepted 'sha256' rows anywhere, so a forger without the key relabelled every record
  'sha256' and recomputed plain hashes, and verify said ok. Now, with a key configured, an
  unkeyed record must come before every keyed one AND at or below a pinned legacy boundary
  (AUDIT_LEGACY_MAX_SEQ, outside the database; 0 in production by default).
* **Append-only in the database.** A trigger (schema.py) rejects UPDATE, DELETE and
  TRUNCATE on `action_audit`; previously editing a past record simply worked.
* **Head published outside the database.** Each append logs the new head (seq + hash), so
  the log pipeline holds an independent copy to compare against. Rewriting the table
  then also requires rewriting already-shipped logs.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone

import psycopg
from psycopg.types.json import Jsonb

from . import audit_keys
from .config import settings

log = logging.getLogger("api.audit")

GENESIS = "0" * 64
# One fixed advisory-lock id for the action-audit chain ("VXAU").
AUDIT_LOCK_ID = 0x56584155


def _canonical(record: dict) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)


def _hash(prev_hash: str, record: dict, alg: str = "sha256", key: str | None = None) -> str:
    """alg 'sha256', or 'hmac-sha256[:<kid>]' with the named key (FR-SEC-07, audit_keys)."""
    msg = (prev_hash + _canonical(record)).encode("utf-8")
    kid = audit_keys.kid_of(alg)
    if kid is not None:
        key = key or audit_keys.key_by_kid(kid)
        if not key:
            raise RuntimeError(f"keyed audit record (key {kid}) but that key is not configured")
        return hmac.new(key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    if alg != "sha256":
        raise ValueError(f"unknown hash algorithm {alg!r}")
    return hashlib.sha256(msg).hexdigest()


def _current_alg() -> str:
    return audit_keys.current_alg()


def _record(action_id: int, event: str, actor: str | None, detail: dict | None) -> dict:
    return {"action_id": action_id, "event": event, "actor": actor,
            "detail": detail or {}, "ts": datetime.now(timezone.utc).isoformat()}


_HEAD_SQL = "SELECT hash FROM action_audit ORDER BY seq DESC LIMIT 1"
_INSERT_SQL = ("INSERT INTO action_audit (action_id, event, actor, record, prev_hash, hash, alg) "
               "VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING seq")


def append(action_id: int, event: str, actor: str | None, detail: dict | None = None) -> str:
    """Append one record in its own transaction (for callers that have none); returns its hash."""
    record, alg = _record(action_id, event, actor, detail), _current_alg()
    with psycopg.connect(settings.postgres_dsn) as conn:
        with conn.transaction(), conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK_ID,))
            row = cur.execute(_HEAD_SQL).fetchone()
            prev = row[0] if row else GENESIS
            h = _hash(prev, record, alg)
            seq = cur.execute(_INSERT_SQL, (action_id, event, actor, Jsonb(record), prev, h, alg)).fetchone()[0]
    log.info("audit head seq=%s hash=%s", seq, h)
    return h


async def append_tx(conn: psycopg.AsyncConnection, action_id: int, event: str,
                    actor: str | None, detail: dict | None = None) -> str:
    """Append inside the caller's open transaction: commits (or rolls back) with it.

    The advisory lock is transaction-scoped, so it is held until the caller commits —
    which is exactly what stops a second writer reading the same head in the meantime.
    """
    record, alg = _record(action_id, event, actor, detail), _current_alg()
    async with conn.cursor() as cur:
        await cur.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK_ID,))
        await cur.execute(_HEAD_SQL)
        row = await cur.fetchone()
        prev = (row["hash"] if isinstance(row, dict) else row[0]) if row else GENESIS
        h = _hash(prev, record, alg)
        await cur.execute(_INSERT_SQL, (action_id, event, actor, Jsonb(record), prev, h, alg))
        got = await cur.fetchone()
    log.info("audit head seq=%s hash=%s", got["seq"] if isinstance(got, dict) else got[0], h)
    return h


def read_rows() -> list:
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT seq, record, prev_hash, hash, COALESCE(alg, 'sha256') "
                        "FROM action_audit ORDER BY seq")
            return cur.fetchall()


def verify() -> dict:
    return verify_rows(read_rows())


_UNSET = object()


def verify_rows(rows: list, legacy_max_seq=_UNSET, chain: str = "audit") -> dict:
    """Pure chain check over (seq, record, prev_hash, hash, alg) rows, oldest first.

    Separate from the DB read so tampering can be tested on copies, without ever
    corrupting a real chain.

    Downgrade defence: with a key configured, an unkeyed record is accepted only (a) before
    the first keyed record and (b) at or below the pinned legacy boundary. Without (b), a
    forger relabels every record 'sha256' and recomputes from genesis; without (a), they
    relabel just the tail.

    Key rotation (FR-SEC-07): each keyed record names its key; a retired key is accepted only
    at or below its pinned boundary for this ``chain`` ('audit' or 'evidence'), and never
    after a newer key's record (audit_keys.KeyCheck).
    """
    if legacy_max_seq is _UNSET:
        legacy_max_seq = settings.legacy_limit(settings.audit_legacy_max_seq)
    key = settings.audit_hmac_key
    keys = audit_keys.KeyCheck(chain)
    expected_prev = GENESIS
    keyed = unkeyed = 0

    def bad(seq, reason):
        return {"ok": False, "length": len(rows), "broken_at": seq, "reason": reason}

    for seq, record, prev_hash, h, alg in rows:
        if prev_hash != expected_prev:
            return bad(seq, "prev_hash mismatch")
        rec_key = None
        kid = audit_keys.kid_of(alg)
        if kid is not None:
            keyed += 1
            rec_key, why = keys.resolve(kid, seq)
            if why:
                return bad(seq, why)
        elif alg == "sha256":
            unkeyed += 1
            if key and keyed:
                return bad(seq, "unkeyed record after keyed records (algorithm downgrade)")
            if key and legacy_max_seq is not None and seq > legacy_max_seq:
                return bad(seq, f"unkeyed record beyond the pinned legacy boundary (seq {legacy_max_seq})")
        else:
            return bad(seq, f"unknown hash algorithm {alg!r}")
        if not hmac.compare_digest(_hash(expected_prev, record, alg, rec_key), h):
            return bad(seq, "record tampered")
        expected_prev = h
    out = {"ok": True, "length": len(rows), "head_hash": expected_prev,
           "keyed_records": keyed, "unkeyed_records": unkeyed}
    if keys.retired or keys.cur_kid != audit_keys.LEGACY_KID:   # only once rotation is in use
        out["records_by_key"] = dict(keys.used)
    if key and unkeyed and legacy_max_seq is None:
        out["warning"] = ("unkeyed legacy records are not pinned: set the legacy boundary, or a "
                          "forger with database access can relabel and rewrite them")
    return out
