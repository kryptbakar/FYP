"""Externally anchored audit chains (FR-SEC-08).

Both chains (``action_audit`` and ``compliance_evidence``) are keyed and append-only in the
database, but the people who run the database can still defeat that: a superuser can drop
the triggers, and anyone holding ``AUDIT_HMAC_KEY`` can then rebuild a chain that verifies
perfectly from genesis. The defence has to live outside their reach:

1. **Checkpoint.** At least daily, ``python -m app.anchors checkpoint`` (or
   ``GET /audit/checkpoint``) writes each chain's head (sequence number, hash, length) and
   the time to ``checkpoint-<UTC time>.json``.
2. **Signed by the auditor.** The auditor signs that exact file with THEIR key on their own
   machine: ``minisign -Sm checkpoint-….json`` (or tools/audit-anchor/anchor.py). Operators
   never hold this key; VYREX holds only the public key, ``AUDIT_ANCHOR_PUBKEY``.
3. **Write-once.** The signed pair goes to write-once media (or is published through the
   staging host) and is mounted READ-ONLY into the API at ``AUDIT_ANCHOR_DIR``. Anchors are
   files, not rows, so database access cannot touch them.
4. **Verified.** The chain verifiers check, besides the chain itself, that the record at
   every anchored sequence number still has the anchored hash. A rebuilt chain, even one
   rebuilt with the key, differs at the anchor; a truncated one lacks the record.

Anchors also show their age: with none in the last ``AUDIT_ANCHOR_MAX_AGE_H`` hours the
result says ``stale`` (fit criterion (a): one for every day). The same age is exported at
``/metrics`` (app/metrics.py: ``vyrex_audit_anchor_stale``, ``vyrex_audit_anchor_age_hours``,
``vyrex_audit_anchor_configured``, ``vyrex_audit_anchor_invalid_files``) so Prometheus can
alert on a missed day. In K3s the daily unsigned checkpoint is written by the chart's
``auditAnchor.checkpoint`` CronJob into a staging volume for the auditor to collect and sign;
the API never holds the auditor's key.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import psycopg

from . import minisign
from .config import settings

CHAINS = ("action_audit", "compliance_evidence")


# ---------------------------------------------------------------------- checkpoint ---
def checkpoint_from_heads(heads: dict[str, dict]) -> dict:
    return {"version": 1, "kind": "vyrex-audit-checkpoint", "site": settings.site_name,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "chains": heads}


def read_heads() -> dict[str, dict]:
    heads = {}
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as conn:
        for chain in CHAINS:
            if conn.execute("SELECT to_regclass(%s)", (chain,)).fetchone()[0] is None:
                continue
            row = conn.execute(f"SELECT seq, hash FROM {chain} ORDER BY seq DESC LIMIT 1").fetchone()  # noqa: S608
            n = conn.execute(f"SELECT count(*) FROM {chain}").fetchone()[0]  # noqa: S608
            if row:
                heads[chain] = {"seq": row[0], "head_hash": row[1], "length": n}
    return heads


def checkpoint_bytes(cp: dict) -> bytes:
    return (json.dumps(cp, indent=1, sort_keys=True) + "\n").encode()


# ------------------------------------------------------------------------- anchors ---
def load_anchors(anchor_dir: str | Path | None = None, pubkey: str | None = None) -> tuple[list[dict], list[str]]:
    """Every signed checkpoint in the anchor folder: (valid anchors, problems).

    A checkpoint without a valid signature by the pinned key is a PROBLEM, not ignored:
    something put an unsigned or forged anchor on the media.
    """
    d = Path(anchor_dir or settings.audit_anchor_dir)
    key = settings.audit_anchor_pubkey if pubkey is None else pubkey
    anchors, problems = [], []
    if not d.is_dir():
        return anchors, problems
    for f in sorted(d.glob("checkpoint-*.json")):
        sig = f.with_name(f.name + ".minisig")
        if not sig.is_file():
            problems.append(f"{f.name}: not signed by the auditor (no .minisig)")
            continue
        msg = f.read_bytes()
        try:
            minisign.verify(msg, sig.read_text(), key)
            cp = json.loads(msg)
        except (minisign.BadSignature, ValueError) as e:
            problems.append(f"{f.name}: {e}")
            continue
        cp["_file"] = f.name
        anchors.append(cp)
    anchors.sort(key=lambda c: c.get("created_at", ""))
    return anchors, problems


def check(chain: str, rows: list, anchors: list[dict], problems: list[str] | None = None,
          now: datetime | None = None) -> dict:
    """Does the chain (rows of (seq, record, prev_hash, hash, alg)) agree with every anchor?"""
    if not settings.audit_anchor_pubkey:
        return {"configured": False, "ok": True,
                "note": "no auditor key pinned (AUDIT_ANCHOR_PUBKEY): the chain is not externally anchored"}
    by_seq = {r[0]: r[3] for r in rows}
    mine = [a for a in anchors if chain in (a.get("chains") or {})]
    out = {"configured": True, "anchors_checked": len(mine), "ok": True}
    if problems:
        out.update(ok=False, reason="invalid anchor file(s): " + "; ".join(problems[:3]))
        return out
    for a in mine:
        c = a["chains"][chain]
        have = by_seq.get(c["seq"])
        if have is None:
            out.update(ok=False, reason=f"record seq {c['seq']} anchored by the auditor on {a['created_at']} "
                                        "is missing: the chain was truncated or rebuilt")
            return out
        if have != c["head_hash"]:
            out.update(ok=False, reason=f"the chain differs from the auditor's checkpoint of {a['created_at']} "
                                        f"at seq {c['seq']}: it was rewritten after it was anchored")
            return out
    if mine:
        latest = mine[-1]
        created = datetime.fromisoformat(latest["created_at"].replace("Z", "+00:00"))
        age_h = ((now or datetime.now(timezone.utc)) - created).total_seconds() / 3600
        out["latest"] = {"created_at": latest["created_at"], "seq": latest["chains"][chain]["seq"],
                         "file": latest["_file"], "age_hours": round(age_h, 1)}
        out["stale"] = age_h > settings.audit_anchor_max_age_h
        out["records_after_latest_anchor"] = sum(1 for r in rows if r[0] > latest["chains"][chain]["seq"])
    else:
        out["stale"] = True
        out["note"] = "no signed checkpoint covers this chain yet"
    return out


# ----------------------------------------------------------------------- freshness ---
def freshness(anchors: list[dict], problems: list[str] | None = None, now: datetime | None = None) -> dict:
    """Age of the latest valid anchor per chain, for monitoring (no database needed).

    ``{"configured": bool, "invalid_files": n, "chains": {chain: {"age_hours": h | None,
    "stale": bool}}}``. A chain with no anchor at all has age None and is stale. Same
    threshold as ``check`` (``AUDIT_ANCHOR_MAX_AGE_H``), so the metric and the verify
    endpoints agree.
    """
    now = now or datetime.now(timezone.utc)
    configured = bool(settings.audit_anchor_pubkey)
    # Without a pinned key every file "fails" verification; that is `configured: false`, not forgery.
    out = {"configured": configured, "invalid_files": len(problems or []) if configured else 0, "chains": {}}
    for chain in CHAINS:
        mine = [a for a in anchors if chain in (a.get("chains") or {})]
        if not mine:
            out["chains"][chain] = {"age_hours": None, "stale": True}
            continue
        created = datetime.fromisoformat(mine[-1]["created_at"].replace("Z", "+00:00"))
        age_h = (now - created).total_seconds() / 3600
        out["chains"][chain] = {"age_hours": age_h, "stale": age_h > settings.audit_anchor_max_age_h}
    return out


def _cli(argv: list[str]) -> int:
    if argv[:1] == ["checkpoint"]:
        out_dir = Path(argv[1]) if len(argv) > 1 else Path(".")
        cp = checkpoint_from_heads(read_heads())
        name = "checkpoint-" + cp["created_at"].replace(":", "").replace("+0000", "Z") + ".json"
        (out_dir / name).write_bytes(checkpoint_bytes(cp))
        print(out_dir / name)
        print("next: the AUDITOR signs it on their own machine (minisign -Sm <file>), then the pair goes "
              "to write-once media mounted at AUDIT_ANCHOR_DIR", file=sys.stderr)
        return 0
    print("usage: python -m app.anchors checkpoint [out_dir]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
