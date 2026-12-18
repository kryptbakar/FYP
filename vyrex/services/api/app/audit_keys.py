"""FR-SEC-07: the audit chains' HMAC key can be rotated, and a leaked key retired.

Before this there was ONE unnamed key (``AUDIT_HMAC_KEY``) and no record said which key made
it. Changing the key therefore failed every earlier keyed record ("record tampered"), so the
key could never be rotated, and after a compromise it could not be replaced.

Now every keyed record names its key in its ``alg`` column:

* ``hmac-sha256``          made with key ``k0``: the original, unnamed key;
* ``hmac-sha256:<kid>``    made with key ``<kid>``.

The CURRENT key is ``AUDIT_HMAC_KEY``, named by ``AUDIT_HMAC_KEY_ID`` (blank = ``k0``).
RETIRED keys are kept only to verify old records, each pinned to the last seq it may have
signed, per chain, in ``AUDIT_HMAC_RETIRED_KEYS`` (JSON, outside the database like the key):

    [{"kid": "k0", "key": "...", "audit_max_seq": 812, "evidence_max_seq": 40211}]

Why the boundary matters: after a compromise the attacker HOLDS the retired key. Without a
pinned boundary they could append (or rewrite a tail of) records signed with it, and verify
would accept them. With it, a retired-key record beyond its boundary is refused, and a
retired-key record after a newer key's record is a downgrade. Records at or below the
boundary can still be rewritten by whoever holds the old key, but the first record under the
new key commits to the boundary record's hash, so the rewrite breaks the chain there; the
auditor-signed anchors (app/anchors.py) catch it independently.

Rotation (writers stopped, so no record lands under the old key after the boundary is read):

    python -m app.audit_keys status
    python -m app.audit_keys rotate --kid k1 --out /secure/rotation.env

``rotate`` refuses when either chain does not verify (re-keying cannot repair a tampered
history; it would only hide when it happened), reads both chains' heads, generates the new
key, and writes the three settings to a 0600 file. Nothing secret is printed.
docs/runbooks/KEY-COMPROMISE.md is the full procedure.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
from dataclasses import dataclass

from .config import settings

PREFIX = "hmac-sha256"
LEGACY_KID = "k0"
CHAINS = {"audit": "action_audit", "evidence": "compliance_evidence"}
_KID = re.compile(r"^[a-z0-9][a-z0-9-]{0,15}$")


@dataclass(frozen=True)
class Retired:
    kid: str
    key: str
    audit_max_seq: int | None
    evidence_max_seq: int | None

    def boundary(self, chain: str) -> int | None:
        return self.audit_max_seq if chain == "audit" else self.evidence_max_seq


def current_kid() -> str:
    kid = (settings.audit_hmac_key_id or "").strip() or LEGACY_KID
    if not _KID.match(kid):
        raise ValueError(f"AUDIT_HMAC_KEY_ID {kid!r}: use 1-16 of a-z, 0-9, '-'")
    return kid


def alg_for(kid: str) -> str:
    return PREFIX if kid == LEGACY_KID else f"{PREFIX}:{kid}"


def kid_of(alg: str) -> str | None:
    """The key a record names, or None if the record is not keyed."""
    if alg == PREFIX:
        return LEGACY_KID
    if alg.startswith(PREFIX + ":"):
        return alg[len(PREFIX) + 1:]
    return None


def parse_retired(raw: str) -> dict[str, Retired]:
    raw = (raw or "").strip()
    if not raw:
        return {}
    try:
        items = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ValueError(f"AUDIT_HMAC_RETIRED_KEYS is not JSON: {e.msg}") from None
    if not isinstance(items, list):
        raise ValueError("AUDIT_HMAC_RETIRED_KEYS must be a JSON list")
    out: dict[str, Retired] = {}
    for it in items:
        if not isinstance(it, dict) or not _KID.match(str(it.get("kid", ""))):
            raise ValueError("each retired key needs a kid of 1-16 of a-z, 0-9, '-'")
        key = it.get("key")
        if not isinstance(key, str) or len(key) < 12:
            raise ValueError(f"retired key {it['kid']}: key missing or too short")
        seqs = {}
        for f in ("audit_max_seq", "evidence_max_seq"):
            v = it.get(f)
            if v is not None and (not isinstance(v, int) or isinstance(v, bool) or v < 0):
                raise ValueError(f"retired key {it['kid']}: {f} must be a non-negative integer")
            seqs[f] = v
        if it["kid"] in out:
            raise ValueError(f"retired key {it['kid']} listed twice")
        out[it["kid"]] = Retired(it["kid"], key, **seqs)
    return out


def retired() -> dict[str, Retired]:
    return parse_retired(settings.audit_hmac_retired_keys)


def current_alg() -> str:
    return alg_for(current_kid()) if settings.audit_hmac_key else "sha256"


def key_by_kid(kid: str) -> str | None:
    """The secret for a key id (current or retired), with no boundary check: for writing."""
    if kid == current_kid():
        return settings.audit_hmac_key or None
    r = retired().get(kid)
    return r.key if r else None


class KeyCheck:
    """Per-record key resolution for one verification pass over one chain.

    Enforces, for each keyed record: the key is known; a retired key only signs records at or
    below its pinned boundary for this chain; and keys never go backwards (a record under an
    older key after one under a newer key is a downgrade, whatever the seq).
    """

    def __init__(self, chain: str):
        self.chain = chain
        self.cur_kid = current_kid()
        self.cur_key = settings.audit_hmac_key
        self.retired = retired()
        self.floor = -1           # rank of the newest key seen so far
        self.used: dict[str, int] = {}

    def _rank(self, kid: str) -> int:
        if kid == self.cur_kid:
            return 1 << 62
        b = self.retired[kid].boundary(self.chain)
        return -1 if b is None else b

    def resolve(self, kid: str, seq: int) -> tuple[str | None, str | None]:
        """(key, None) when the record may be checked with this key, else (None, reason)."""
        if kid == self.cur_kid:
            if not self.cur_key:
                return None, "keyed records present but AUDIT_HMAC_KEY is not configured"
            key = self.cur_key
        elif kid in self.retired:
            b = self.retired[kid].boundary(self.chain)
            if b is None:
                return None, f"retired key {kid} has no pinned boundary for this chain"
            if seq > b:
                return None, f"record under retired key {kid} beyond its pinned boundary (seq {b})"
            key = self.retired[kid].key
        else:
            if kid == LEGACY_KID and not self.cur_key and not self.retired:
                return None, "keyed records present but AUDIT_HMAC_KEY is not configured"
            return None, f"record names unknown key {kid!r}"
        rank = self._rank(kid)
        if rank < self.floor:
            return None, f"record under older key {kid} after a newer key's record (downgrade)"
        self.floor = max(self.floor, rank)
        self.used[kid] = self.used.get(kid, 0) + 1
        return key, None


# ------------------------------------------------------------------------------------ CLI --
def _heads(conn) -> dict[str, int]:
    out = {}
    for chain, table in CHAINS.items():
        try:
            row = conn.execute(f"SELECT COALESCE(max(seq), 0) FROM {table}").fetchone()  # noqa: S608 (fixed names)
            out[chain] = int(row[0])
        except Exception:  # noqa: BLE001 - the evidence table exists only once enrichment ran
            conn.rollback()
            out[chain] = 0
    return out


def _verify_all() -> dict[str, dict]:
    from . import audit
    import psycopg
    res = {"audit": audit.verify()}
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as conn:
        try:
            rows = conn.execute("SELECT seq, record, prev_hash, hash, COALESCE(alg, 'sha256') "
                                "FROM compliance_evidence ORDER BY seq").fetchall()
        except psycopg.errors.UndefinedTable:
            rows = []
    res["evidence"] = audit.verify_rows(rows, legacy_max_seq=settings.legacy_limit(
        settings.evidence_legacy_max_seq), chain="evidence")
    return res


def cmd_status(_a) -> int:
    import psycopg
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as conn:
        heads = _heads(conn)
    ver = _verify_all()
    out = {"current_kid": current_kid() if settings.audit_hmac_key else None,
           "retired": {k: {"audit_max_seq": r.audit_max_seq, "evidence_max_seq": r.evidence_max_seq}
                       for k, r in retired().items()},
           "heads": heads,
           "chains": {c: {k: v for k, v in r.items() if k != "head_hash"} for c, r in ver.items()}}
    print(json.dumps(out, indent=2))
    return 0 if all(r["ok"] for r in ver.values()) else 1


def cmd_rotate(a) -> int:
    import psycopg
    new_kid = a.kid
    if not _KID.match(new_kid):
        print(f"!! kid {new_kid!r}: use 1-16 of a-z, 0-9, '-'", file=sys.stderr)
        return 2
    if not settings.audit_hmac_key:
        print("!! no current AUDIT_HMAC_KEY: set a key first (nothing to rotate from)", file=sys.stderr)
        return 2
    old_kid, old = current_kid(), retired()
    if new_kid == old_kid or new_kid in old:
        print(f"!! kid {new_kid} was already used: a key id is never reused", file=sys.stderr)
        return 2
    ver = _verify_all()
    broken = {c: r for c, r in ver.items() if not r["ok"]}
    if broken and not a.force:
        for c, r in broken.items():
            print(f"!! {c} chain does not verify at seq {r.get('broken_at')}: {r.get('reason')}",
                  file=sys.stderr)
        print("!! refusing to rotate: re-keying cannot repair a tampered history. Investigate "
              "first (docs/runbooks/KEY-COMPROMISE.md); --force records the boundary anyway.",
              file=sys.stderr)
        return 1
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as conn:
        heads = _heads(conn)
    entries = [{"kid": r.kid, "key": r.key, "audit_max_seq": r.audit_max_seq,
                "evidence_max_seq": r.evidence_max_seq} for r in old.values()]
    entries.append({"kid": old_kid, "key": settings.audit_hmac_key,
                    "audit_max_seq": heads["audit"], "evidence_max_seq": heads["evidence"]})
    new_key = secrets.token_urlsafe(48)
    body = (f"# Audit-chain key rotation {old_kid} -> {new_kid}. Secrets: store in Vault "
            f"(soc/audit) or .env, then delete this file.\n"
            f"AUDIT_HMAC_KEY={new_key}\n"
            f"AUDIT_HMAC_KEY_ID={new_kid}\n"
            f"AUDIT_HMAC_RETIRED_KEYS={json.dumps(entries, separators=(',', ':'))}\n")
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(body)
    print(json.dumps({"rotated": f"{old_kid} -> {new_kid}", "boundaries": heads,
                      "retired": [e["kid"] for e in entries], "written": a.out,
                      "next": "restart every chain writer (api, enrichment) with these settings, "
                              "then `status` and a new auditor checkpoint (make audit-checkpoint)"},
                     indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.audit_keys")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="current and retired key ids, chain heads, both chains verified")
    r = sub.add_parser("rotate", help="retire the current key at today's heads; new key to a 0600 file")
    r.add_argument("--kid", required=True, help="id for the NEW key, e.g. k1 (never reused)")
    r.add_argument("--out", required=True, help="new file (0600) for the three settings")
    r.add_argument("--force", action="store_true", help="rotate even if a chain does not verify")
    a = p.parse_args(argv)
    return {"status": cmd_status, "rotate": cmd_rotate}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
