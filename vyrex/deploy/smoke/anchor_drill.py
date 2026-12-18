"""Steps of the FR-SEC-08 (c) anchor drill (anchor-rewrite-drill.sh). Runs in the API image with
the repo mounted, against the drill's THROWAWAY Postgres, so both chain writers (the API's
action_audit, enrichment's compliance_evidence) and the verifier are the current code.

The insider has what the fit criterion gives them: a database superuser AND the audit HMAC
key. Everything else (the anchors, the auditor's key) is out of their reach.

    python anchor_drill.py setup | write N
    python anchor_drill.py verify                  # JSON: chain-only and anchored result per chain
    python anchor_drill.py plain-update TABLE      # 0 only if the append-only trigger refused it
    python anchor_drill.py rewrite TABLE SEQ       # drop triggers, edit SEQ, rehash with the key, restore
    python anchor_drill.py truncate TABLE N        # drop triggers, delete the last N, restore
    python anchor_drill.py triggers                # JSON: the guard triggers present now
"""
from __future__ import annotations

import json
import os
import sys

sys.path[:0] = ["/repo/services/api", "/repo/services/enrichment"]

import psycopg  # noqa: E402
from psycopg.types.json import Jsonb  # noqa: E402

from app import anchors, audit, schema  # noqa: E402
from app.config import settings  # noqa: E402
import db as evdb  # noqa: E402  (enrichment)
import evidence  # noqa: E402  (enrichment)

CHAINS = {"action_audit": "audit", "compliance_evidence": "evidence"}
GUARDS = {"action_audit": ("action_audit_append_only", "action_audit_no_truncate"),
          "compliance_evidence": ("compliance_evidence_append_only", "compliance_evidence_no_truncate")}


def _rehash(table: str, prev: str, record: dict, alg: str) -> str:
    """The real writer's hash for this record (each chain has its own writer)."""
    if table == "action_audit":
        return audit._hash(prev, record, alg)  # noqa: SLF001 - the insider runs the same code
    return evidence.record_hash(prev, record, alg)


def _restore_guards() -> None:
    """Put the triggers back the way the services create them, so nothing looks touched."""
    schema.ensure_schema()
    with evdb.connect(settings.postgres_dsn) as pg:
        evdb.ensure_schema(pg)


def setup() -> int:
    _restore_guards()
    return 0


def write(n: int) -> int:
    with evdb.connect(settings.postgres_dsn) as pg:
        for i in range(n):
            audit.append(2000 + i, "approved", "drill-approver", {"i": i, "host": f"host-{i:02d}"})
            evdb.append_evidence(pg, f"drill-run-{os.getpid()}", f"host-{i:02d}", f"rule-{i}",
                                 {"status": "fail", "i": i})
    return 0


def _rows(c, table: str) -> list:
    return c.execute(f"SELECT seq, record, prev_hash, hash, COALESCE(alg,'sha256') FROM {table} "  # noqa: S608
                     "ORDER BY seq").fetchall()


def verify() -> int:
    found, problems = anchors.load_anchors()
    res = {}
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        for table, chain in CHAINS.items():
            rows = _rows(c, table)
            legacy = settings.legacy_limit(settings.audit_legacy_max_seq if chain == "audit"
                                           else settings.evidence_legacy_max_seq)
            alone = audit.verify_rows(rows, legacy_max_seq=legacy, chain=chain)
            anc = anchors.check(table, rows, found, problems)
            res[table] = {"length": len(rows), "chain_ok": alone["ok"], "chain_reason": alone.get("reason"),
                          "anchor_ok": anc["ok"], "anchor_reason": anc.get("reason"),
                          "anchors_checked": anc.get("anchors_checked"),
                          "records_after_latest_anchor": anc.get("records_after_latest_anchor"),
                          "ok": alone["ok"] and anc["ok"]}
    print(json.dumps(res, default=str))
    return 0 if all(r["ok"] for r in res.values()) else 1


def plain_update(table: str) -> int:
    """The insider's first try, with the triggers in place."""
    try:
        with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
            c.execute(f"UPDATE {table} SET record = record WHERE seq = (SELECT min(seq) FROM {table})")  # noqa: S608
    except psycopg.Error as e:
        first = str(e).splitlines()[0]
        print(first, file=sys.stderr)
        # only the guard trigger's own refusal counts; a connection error is not a refusal
        return 0 if f"{table} is append-only" in first else 2
    return 1


def _drop_guards(c, table: str) -> None:
    for t in GUARDS[table]:
        c.execute(f"DROP TRIGGER IF EXISTS {t} ON {table}")  # noqa: S608


def rewrite(table: str, seq: int) -> int:
    """Superuser + key: drop the guards, change record SEQ, recompute SEQ..head so the chain
    verifies on its own, restore the guards. Prints what changed."""
    with psycopg.connect(settings.postgres_dsn) as c, c.transaction():
        if not c.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0]:
            raise SystemExit("the drill's insider must be a database superuser")
        _drop_guards(c, table)
        rows = _rows(c, table)
        prev = next((r[2] for r in rows if r[0] == seq), None)
        if prev is None:
            raise SystemExit(f"no record {seq} in {table}")
        n = 0
        for s, record, _old_prev, _old_hash, alg in (r for r in rows if r[0] >= seq):
            if s == seq:   # the edit: hide who approved, or turn a failed check into a pass
                record = dict(record)
                if table == "action_audit":
                    record["actor"] = "someone-else"
                else:
                    record["status"] = "pass"
            h = _rehash(table, prev, record, alg)
            c.execute(f"UPDATE {table} SET record = %s, prev_hash = %s, hash = %s WHERE seq = %s",  # noqa: S608
                      (Jsonb(record), prev, h, s))
            prev, n = h, n + 1
    _restore_guards()
    print(json.dumps({"table": table, "edited_seq": seq, "records_rehashed": n}))
    return 0


def truncate(table: str, n: int) -> int:
    with psycopg.connect(settings.postgres_dsn) as c, c.transaction():
        _drop_guards(c, table)
        c.execute(f"DELETE FROM {table} WHERE seq IN (SELECT seq FROM {table} ORDER BY seq DESC LIMIT %s)",  # noqa: S608
                  (n,))
    _restore_guards()
    return 0


def triggers() -> int:
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        names = [r[0] for r in c.execute(
            "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal AND tgrelid IN "
            "('action_audit'::regclass, 'compliance_evidence'::regclass) ORDER BY 1").fetchall()]
    print(json.dumps(names))
    return 0


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    fn = {"setup": setup, "write": lambda: write(int(args[0])), "verify": verify,
          "plain-update": lambda: plain_update(args[0]),
          "rewrite": lambda: rewrite(args[0], int(args[1])),
          "truncate": lambda: truncate(args[0], int(args[1])), "triggers": triggers}[cmd]
    sys.exit(fn())
