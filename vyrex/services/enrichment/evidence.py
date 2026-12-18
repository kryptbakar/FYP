"""Hash-chained, append-only evidence log — tamper-evident audit trail.

Each compliance evaluation appends one immutable evidence record. Record N stores
the hash of record N-1, and its own hash = H(prev_hash + canonical(record)).
Altering any past record breaks every hash after it, so the chain is verifiable
(like a lightweight blockchain / Merkle list). This gives the audit traceability
the brief requires for compliance evidence (D-021).

Hardening (review fix, same construction as the action-audit chain D1.6). Each item was
reproduced against the previous code first, on a throwaway database:

* **Keyed.** With an unkeyed SHA-256 chain, anyone with database write access could flip
  a record from "fail" to "pass", recompute every later hash, and ``verify_chain`` still
  said ok. With ``AUDIT_HMAC_KEY`` set, records are HMAC-SHA256, so rewriting the chain
  needs the key, which lives outside the database. Older records keep ``alg='sha256'``
  and still verify, and the first keyed record commits to the last legacy hash.
* **No forks** and **append-only in the database**: see ``db.append_evidence`` and the
  DDL in db.py.

* **Rotatable key** (FR-SEC-07): each keyed record names its key in ``alg``
  (``hmac-sha256`` = the original key k0, ``hmac-sha256:<kid>`` otherwise). Retired keys verify
  only records at or below their pinned ``evidence_max_seq``. Same rules and settings as the
  API's app/audit_keys.py, which verifies this chain too.

Pure functions here; the DB append/read lives in db.py.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from typing import Any

GENESIS = "0" * 64
SHA256 = "sha256"
HMAC_SHA256 = "hmac-sha256"


LEGACY_KID = "k0"
_KID = re.compile(r"^[a-z0-9][a-z0-9-]{0,15}$")


def hmac_key() -> str:
    """The chain key, shared with the API (which verifies). Read at call time, not import."""
    return os.environ.get("AUDIT_HMAC_KEY", "")


def key_id() -> str:
    kid = os.environ.get("AUDIT_HMAC_KEY_ID", "").strip() or LEGACY_KID
    if not _KID.match(kid):
        raise ValueError(f"AUDIT_HMAC_KEY_ID {kid!r}: use 1-16 of a-z, 0-9, '-'")
    return kid


def retired_keys() -> dict[str, tuple[str, int | None]]:
    """{kid: (key, evidence_max_seq)} from AUDIT_HMAC_RETIRED_KEYS (JSON, see app/audit_keys.py)."""
    raw = os.environ.get("AUDIT_HMAC_RETIRED_KEYS", "").strip()
    if not raw:
        return {}
    out = {}
    for it in json.loads(raw):
        kid, key, b = str(it.get("kid", "")), it.get("key"), it.get("evidence_max_seq")
        if not _KID.match(kid) or not isinstance(key, str) or len(key) < 12 or kid in out:
            raise ValueError(f"AUDIT_HMAC_RETIRED_KEYS: bad entry for key {kid!r}")
        if b is not None and (not isinstance(b, int) or isinstance(b, bool) or b < 0):
            raise ValueError(f"AUDIT_HMAC_RETIRED_KEYS: key {kid}: evidence_max_seq must be >= 0")
        out[kid] = (key, b)
    return out


def alg_for(kid: str) -> str:
    return HMAC_SHA256 if kid == LEGACY_KID else f"{HMAC_SHA256}:{kid}"


def kid_of(alg: str) -> str | None:
    if alg == HMAC_SHA256:
        return LEGACY_KID
    if alg.startswith(HMAC_SHA256 + ":"):
        return alg[len(HMAC_SHA256) + 1:]
    return None


def legacy_limit() -> int | None:
    """Highest seq that may still be an unkeyed legacy record (EVIDENCE_LEGACY_MAX_SEQ).

    Unset: no limit in development, 0 in production (every record must be keyed)."""
    raw = os.environ.get("EVIDENCE_LEGACY_MAX_SEQ", "").strip()
    if raw:
        return int(raw)
    return 0 if os.environ.get("SOC_ENV", "development").lower() == "production" else None


_UNSET = object()


def current_alg(key: str | None = None) -> str:
    return alg_for(key_id()) if (hmac_key() if key is None else key) else SHA256


def canonical(record: dict[str, Any]) -> str:
    """Deterministic serialization so the same record always hashes the same,
    regardless of key order or whitespace (survives a jsonb round-trip)."""
    return json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)


def record_hash(prev_hash: str, record: dict[str, Any], alg: str = SHA256,
                key: str | None = None) -> str:
    msg = (prev_hash + canonical(record)).encode("utf-8")
    kid = kid_of(alg)
    if kid is not None:
        if key is not None:
            k = key
        elif kid == key_id():
            k = hmac_key()
        else:
            k = retired_keys().get(kid, ("", None))[0]
        if not k:
            raise RuntimeError(f"keyed evidence record (key {kid}) but that key is not configured")
        return hmac.new(k.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    if alg != SHA256:
        raise ValueError(f"unknown evidence hash algorithm {alg!r}")
    return hashlib.sha256(msg).hexdigest()


def verify_chain(rows: list[dict], key: str | None = None, legacy_max_seq=_UNSET) -> dict:
    """rows: ordered by seq, each {seq, record, prev_hash, hash[, alg]}.
    Returns {ok, length, head_hash?, keyed_records?, unkeyed_records?, broken_at?, reason?}.

    Downgrade defence: with a key configured, an unkeyed record is accepted only before the
    first keyed record AND at or below the pinned legacy boundary. Otherwise a forger with
    database access relabels records 'sha256' and recomputes them, and the key protects
    nothing (reproduced before this check existed).
    """
    k = hmac_key() if key is None else key
    if legacy_max_seq is _UNSET:
        legacy_max_seq = legacy_limit()
    cur_kid, retired = key_id(), retired_keys()
    floor = -1                     # newest key seen so far: keys never go backwards
    expected_prev = GENESIS
    keyed = unkeyed = 0
    for r in rows:
        alg = r.get("alg") or SHA256
        rec_key = None

        def bad(reason, r=r):
            return {"ok": False, "length": len(rows), "broken_at": r["seq"], "reason": reason}
        if r["prev_hash"] != expected_prev:
            return bad("prev_hash does not match preceding record's hash")
        kid = kid_of(alg)
        if kid is not None:
            keyed += 1
            if kid == cur_kid:
                if not k:
                    return bad("keyed records present but AUDIT_HMAC_KEY is not configured")
                rec_key, rank = k, 1 << 62
            elif kid in retired:
                rec_key, rank = retired[kid]
                if rank is None:
                    return bad(f"retired key {kid} has no pinned boundary for this chain")
                if r["seq"] > rank:
                    return bad(f"record under retired key {kid} beyond its pinned boundary (seq {rank})")
            else:
                if kid == LEGACY_KID and not k and not retired:
                    return bad("keyed records present but AUDIT_HMAC_KEY is not configured")
                return bad(f"record names unknown key {kid!r}")
            if rank < floor:
                return bad(f"record under older key {kid} after a newer key's record (downgrade)")
            floor = max(floor, rank)
        elif alg == SHA256:
            unkeyed += 1
            if k and keyed:
                return {"ok": False, "length": len(rows), "broken_at": r["seq"],
                        "reason": "unkeyed record after keyed records (algorithm downgrade)"}
            if k and legacy_max_seq is not None and r["seq"] > legacy_max_seq:
                return {"ok": False, "length": len(rows), "broken_at": r["seq"],
                        "reason": f"unkeyed record beyond the pinned legacy boundary (seq {legacy_max_seq})"}
        try:
            recomputed = record_hash(expected_prev, r["record"], alg, rec_key)
        except ValueError as e:
            return {"ok": False, "length": len(rows), "broken_at": r["seq"], "reason": str(e)}
        if not hmac.compare_digest(recomputed, r["hash"]):
            return {"ok": False, "length": len(rows), "broken_at": r["seq"],
                    "reason": "record content does not match stored hash (tampered)"}
        expected_prev = r["hash"]
    out = {"ok": True, "length": len(rows), "head_hash": expected_prev,
           "keyed_records": keyed, "unkeyed_records": unkeyed}
    if k and unkeyed and legacy_max_seq is None:
        out["warning"] = ("unkeyed legacy records are not pinned: set EVIDENCE_LEGACY_MAX_SEQ, or a "
                          "forger with database access can relabel and rewrite them")
    return out
