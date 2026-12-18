"""Steps of the FR-SEC-07 (c) compromise drill (key-compromise-drill.sh). Runs in the API image
with the repo mounted, so it exercises the CURRENT code of both chain writers (the API's audit
log, enrichment's evidence log) against the drill's throwaway Postgres. Settings come from the
environment, exactly as in the services.

    python key_drill.py setup
    python key_drill.py write N            # N action-audit + N evidence records, current key
    python key_drill.py verify             # both chains + anchors -> JSON; exit 1 if either fails
    python key_drill.py forge KEY          # attacker: append an audit record signed with KEY
    python key_drill.py issue AGENT        # new (or rotated) agent credential -> stdout
    python key_drill.py auth AGENT TOKEN   # 0 if the API would accept TOKEN for AGENT
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import sys

sys.path[:0] = ["/repo/services/api", "/repo/services/enrichment"]

import psycopg  # noqa: E402
from psycopg.types.json import Jsonb  # noqa: E402

from app import agent_auth, anchors, audit, schema  # noqa: E402
from app.config import settings  # noqa: E402
import db as evdb  # noqa: E402  (enrichment)


def setup() -> int:
    schema.ensure_schema()
    with evdb.connect(settings.postgres_dsn) as pg:
        evdb.ensure_schema(pg)
    return 0


def write(n: int) -> int:
    with evdb.connect(settings.postgres_dsn) as pg:
        for i in range(n):
            audit.append(1000 + i, "approved", "drill-operator", {"i": i})
            evdb.append_evidence(pg, f"drill-run-{os.getpid()}", "host-drill-01", f"rule-{i}",
                                 {"status": "pass", "i": i})
    return 0


def _chain(table: str, chain: str) -> dict:
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        rows = c.execute(f"SELECT seq, record, prev_hash, hash, COALESCE(alg,'sha256') FROM {table} "  # noqa: S608
                         "ORDER BY seq").fetchall()
    legacy = settings.legacy_limit(settings.audit_legacy_max_seq if chain == "audit"
                                   else settings.evidence_legacy_max_seq)
    out = audit.verify_rows(rows, legacy_max_seq=legacy, chain=chain)
    found, problems = anchors.load_anchors()
    out["anchor"] = anchors.check(table, rows, found, problems)
    if not out["anchor"]["ok"]:
        out["ok"] = False
        out.setdefault("reason", out["anchor"]["reason"])
    out.pop("head_hash", None)
    return out


def verify() -> int:
    res = {"action_audit": _chain("action_audit", "audit"),
           "compliance_evidence": _chain("compliance_evidence", "evidence")}
    print(json.dumps(res, default=str))
    return 0 if all(r["ok"] for r in res.values()) else 1


def forge(key: str) -> int:
    """What a holder of the stolen key can do with database write access: append a record
    that is correctly signed with that key (the legacy label, as the key signed before)."""
    with psycopg.connect(settings.postgres_dsn) as c, c.transaction():
        prev = c.execute("SELECT hash FROM action_audit ORDER BY seq DESC LIMIT 1").fetchone()[0]
        rec = {"action_id": 666, "event": "approved", "actor": "mallory", "detail": {}, "ts": "forged"}
        msg = (prev + audit._canonical(rec)).encode()
        h = hmac.new(key.encode(), msg, hashlib.sha256).hexdigest()
        c.execute("INSERT INTO action_audit (action_id, event, actor, record, prev_hash, hash, alg) "
                  "VALUES (666, 'approved', 'mallory', %s, %s, %s, 'hmac-sha256')", (Jsonb(rec), prev, h))
    return 0


def issue(agent: str) -> int:
    print(asyncio.run(agent_auth.issue(agent, "drill-admin")))
    return 0


def auth(agent: str, token: str) -> int:
    try:
        asyncio.run(agent_auth.require_agent_as(f"Bearer {token}", agent))
        return 0
    except Exception as e:  # noqa: BLE001 - HTTPException(401/403): refused
        print(getattr(e, "detail", e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    fn = {"setup": setup, "write": lambda: write(int(args[0])), "verify": verify,
          "forge": lambda: forge(args[0]), "issue": lambda: issue(args[0]),
          "auth": lambda: auth(args[0], args[1])}[cmd]
    sys.exit(fn())
