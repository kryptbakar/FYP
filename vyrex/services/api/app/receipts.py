"""Provenance receipts (innovation D5): a number you can check later.

A figure on a dashboard, or in a report printed last month, normally cannot be checked: nobody
knows which query made it, over which rows, or whether it was edited afterwards. Here a number
can carry a signed receipt that says exactly that: the metric and its parameters, the value, a
hash of the rows it was computed from, how many rows, the version of the metric's definition,
of the schema and of the code, and the time.

How a value is made:

* ``METRICS`` is a closed registry. Each metric is an aggregate over one ``Dataset``: a named,
  parameterised, read-only SELECT. Callers pick a metric by id; they never send SQL.
* A batch runs in ONE read-only, repeatable-read transaction, so every number on a page
  describes the same instant, and Postgres itself refuses a write.
* The rows hash is SHA-256 over the sorted SHA-256 digests of the rows (each row as Postgres's
  canonical ``jsonb`` text, session time zone UTC). Sorting makes it independent of the order
  the rows came back in; hashing the digests means no row has to leave the database.
* The receipt is signed with its OWN Ed25519 key, never the command-signing key: a key that
  signs hundreds of numbers a minute must not also be able to isolate a host. We ship the exact
  signed bytes (``payload``), as signing.py does, so no verifier has to re-create them.

Verifying gives one of (``judge``):

* ``same``              signature good, same rows, same value;
* ``data_changed``      signature good, but the rows are not the ones the receipt describes;
* ``tampered``          the receipt was altered, or the number shown is not the number signed;
* ``unknown_key``       signed by a key this platform does not list, so nothing can be said;
* ``not_recomputable``  signature good, but the metric or the schema is not the one it used.

A receipt proves what the platform computed, from which rows, and when. It does not prove the
rows were true, and ``data_changed`` cannot tell a normal update from an improper edit.
docs/PROVENANCE-RECEIPTS.md has the full account; tools/receipts/ is the offline verifier.
"""
from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import json
import logging
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import db, signing
from .attention import ATTACK_SQL
from .config import settings
from .routers.investigations import REVIEW

log = logging.getLogger("api.receipts")

KEY_PATH = os.getenv("RECEIPT_SIGNING_KEY", "/keys/receipt_signing.key")
# Public halves of replaced keys, so old receipts still verify. JSON list, not secret:
#   [{"pubkey": "<base64, 32 bytes>", "retired_at": "2027-02-01T09:00:00Z"}]
RETIRED_RAW = os.getenv("RECEIPT_RETIRED_PUBKEYS", "")

VERSION = 1
# Domain separation: a signature over a receipt can never be replayed as one over a report
# manifest, or as any other message a future feature might sign.
RECEIPT_PREFIX = b"vyrex-receipt-v1\n"
MANIFEST_PREFIX = b"vyrex-report-manifest-v1\n"
MAX_BATCH = 200


# ------------------------------------------------------------------------------ registry --
@dataclass(frozen=True)
class Param:
    kind: type                      # int | str
    maximum: int = 2**62            # largest int, or longest string
    minimum: int = 0
    default: object = None          # None: the caller must give it


@dataclass(frozen=True)
class Dataset:
    sql: str                        # the rows a metric reads; every column is part of the hash
    reads: dict[str, tuple[str, ...]]
    params: dict[str, Param] = field(default_factory=dict)
    # The value depends on the clock: "now" is stamped into the receipt as `as_of`, so a
    # recompute asks the same question instead of a later one.
    as_of: bool = False


@dataclass(frozen=True)
class Metric:
    dataset: str
    expr: str                       # one aggregate expression over the dataset's rows, `r`
    label: str
    unit: str = "count"
    admin: bool = False             # the source endpoint is admin-only, so the receipt is too


_CLOSED = "('false_positive','risk_accepted','mitigated','resolved')"      # as in routers/risk.py
_CONS = ("CASE WHEN consensus->>'{0}' ~ '^[0-9]{{1,6}}$' THEN (consensus->>'{0}')::int END")

DATASETS: dict[str, Dataset] = {
    "findings.scored": Dataset(
        "SELECT id, risk_score FROM findings WHERE risk_score IS NOT NULL",
        {"findings": ("id", "risk_score")}),
    "findings.open": Dataset(
        "SELECT id, risk_score, COALESCE(kev, false) AS kev, COALESCE(source_tool, 'agent') AS tool, "
        "COALESCE(exploit_available, false) AS exploit, "
        f"COALESCE({_CONS.format('n_sources')}, {_CONS.format('n_tools')}, 1) AS sources "
        f"FROM findings WHERE risk_score IS NOT NULL AND COALESCE(triage_status, 'open') NOT IN {_CLOSED}",
        {"findings": ("id", "risk_score", "kev", "source_tool", "exploit_available", "consensus", "triage_status")}),
    "findings.open_top": Dataset(
        "SELECT id, risk_rank, title, asset_id, cve_id, severity, risk_score, kev FROM findings "
        f"WHERE risk_score IS NOT NULL AND COALESCE(triage_status, 'open') NOT IN {_CLOSED} ORDER BY risk_score DESC, id LIMIT %(limit)s",
        {"findings": ("id", "risk_rank", "title", "asset_id", "cve_id", "severity", "risk_score", "kev", "triage_status")},
        {"limit": Param(int, 50, 1, default=15)}),
    "findings.kev": Dataset(
        "SELECT id FROM findings WHERE kev", {"findings": ("id", "kev")}),
    "findings.exploitable": Dataset(
        "SELECT id FROM findings WHERE COALESCE(exploit_available, false)",
        {"findings": ("id", "exploit_available")}),
    "findings.tools": Dataset(
        "SELECT id, COALESCE(source_tool, 'agent') AS tool FROM findings",
        {"findings": ("id", "source_tool")}),
    "findings.ml": Dataset(
        "SELECT id FROM findings WHERE ml_risk_score IS NOT NULL", {"findings": ("id", "ml_risk_score")}),
    "findings.attack": Dataset(
        # What a detector saw. A package with a hole is not an observed technique (app/attack.py).
        f"SELECT id, attack FROM findings f WHERE attack IS NOT NULL AND {ATTACK_SQL}", {"findings": ("id", "attack", "source_tool", "rule_id")}),
    "findings.clusters": Dataset(         # same grouping as /fusion/clusters
        "SELECT id, COALESCE(observable_key, dedup_key) AS cluster, source_tool AS tool FROM findings "
        "WHERE COALESCE(observable_key, dedup_key) IS NOT NULL AND risk_score IS NOT NULL",
        {"findings": ("id", "observable_key", "dedup_key", "source_tool", "risk_score")}),
    "findings.top": Dataset(
        "SELECT id, risk_rank, title, asset_id, cve_id, severity, risk_score, kev FROM findings "
        "WHERE risk_score IS NOT NULL ORDER BY risk_score DESC, id LIMIT %(limit)s",
        {"findings": ("id", "risk_rank", "title", "asset_id", "cve_id", "severity", "risk_score", "kev")},
        {"limit": Param(int, 50, 1, default=15)}),
    "finding": Dataset(
        "SELECT id, risk_score, ml_risk_score FROM findings WHERE id = %(finding_id)s",
        {"findings": ("id", "risk_score", "ml_risk_score")}, {"finding_id": Param(int)}),
    "assets": Dataset("SELECT host_id FROM assets", {"assets": ("host_id",)}),
    "assets.exposed": Dataset(
        "SELECT host_id FROM assets WHERE internet_exposed", {"assets": ("host_id", "internet_exposed")}),
    "compliance": Dataset(
        "SELECT id, status FROM compliance_results", {"compliance_results": ("id", "status")}),
    "compliance.asset": Dataset(
        "SELECT id, status FROM compliance_results WHERE asset_id = %(asset_id)s",
        {"compliance_results": ("id", "status", "asset_id")}, {"asset_id": Param(str, 200)}),
    "evidence.chain": Dataset(
        "SELECT seq, hash FROM compliance_evidence", {"compliance_evidence": ("seq", "hash")}),
    "audit.chain": Dataset("SELECT seq, hash FROM action_audit", {"action_audit": ("seq", "hash")}),
    "incidents.open": Dataset(
        "SELECT id, sla_due FROM incidents WHERE COALESCE(status, '') NOT IN ('resolved', 'closed')",
        {"incidents": ("id", "status", "sla_due")}, as_of=True),
    "investigations": Dataset(
        "SELECT id, status FROM investigations", {"investigations": ("id", "status")}),
    "investigations.review": Dataset(     # same condition as /investigations/review-counts
        f"SELECT r.investigation_id FROM triage_reports r WHERE {REVIEW['any']} AND r.analyst_action IS NULL",
        {"triage_reports": ("investigation_id", "rubric_check", "analyst_action")}),
    "actions": Dataset("SELECT id, status FROM response_actions", {"response_actions": ("id", "status")}),
    "feedback": Dataset("SELECT id FROM analyst_feedback", {"analyst_feedback": ("id",)}),
    "defense.decisions": Dataset(
        # Real events only: no fire drills, and nothing from before a decision recorded its event.
        "SELECT id, executed AND mode IN ('autonomous', 'reflex') AS alone, latency_ms FROM defense_decisions "
        "WHERE event_at IS NOT NULL AND trigger IS DISTINCT FROM 'drill'",
        {"defense_decisions": ("id", "executed", "latency_ms", "mode", "event_at", "trigger")}),
    "defense.decoys": Dataset("SELECT id, state FROM honeytokens", {"honeytokens": ("id", "state")}),
}

_N = "count(*)"
_BAND = {"critical": "risk_score >= 80", "high": "risk_score >= 60 AND risk_score < 80",
         "medium": "risk_score >= 40 AND risk_score < 60", "low": "risk_score >= 20 AND risk_score < 40",
         "info": "risk_score < 20"}
_BANDS = "jsonb_build_object(" + ", ".join(
    f"'{b}', count(*) FILTER (WHERE {c})" for b, c in _BAND.items()) + ")"
_PASS_RATE = ("round(100.0 * count(*) FILTER (WHERE status = 'pass') "
              "/ NULLIF(count(*) FILTER (WHERE status IN ('pass', 'fail', 'partial')), 0), 1)")


def _by(col: str, name: str) -> str:
    """[{name, n}], largest first: the shape the reports already store."""
    return (f"(SELECT COALESCE(jsonb_agg(jsonb_build_object('{name}', k, 'n', n) ORDER BY n DESC, k COLLATE \"C\"), "
            f"'[]') FROM (SELECT {col} AS k, count(*) AS n FROM r GROUP BY {col}) g)")


_TOP = ("COALESCE(jsonb_agg(jsonb_build_object('risk_rank', risk_rank, 'title', title, 'asset_id', asset_id, 'cve_id', cve_id, "
        "'severity', severity, 'risk', round(risk_score, 1), 'kev', kev) ORDER BY risk_score DESC, id), '[]')")

METRICS: dict[str, Metric] = {
    # every scored finding, closed or not
    "findings.scored": Metric("findings.scored", _N, "Findings with a risk score"),
    "findings.avg_risk": Metric("findings.scored", "round(avg(risk_score), 1)", "Average composite risk", "score"),
    "findings.bands": Metric("findings.scored", _BANDS, "Scored findings per risk band"),
    **{f"findings.{b}": Metric("findings.scored", f"count(*) FILTER (WHERE {c})", f"Scored findings, {b} band")
       for b, c in _BAND.items()},
    "posture.score": Metric(
        # Open findings only. A hole that is being exploited in the wild weighs like a critical one,
        # whatever its score: a site with twelve of them open once read 100 out of 100.
        "findings.open", f"GREATEST(0, 100 - 8 * count(*) FILTER (WHERE kev OR {_BAND['critical']}) "
        f"- 2 * count(*) FILTER (WHERE NOT kev AND {_BAND['high']}))", "Posture score", "score"),
    "findings.kev": Metric("findings.kev", _N, "Findings on the CISA KEV list"),
    "findings.exploit_available": Metric("findings.exploitable", _N, "Findings with a known exploit"),
    "findings.by_tool": Metric("findings.tools", _by("tool", "tool"), "Findings per tool"),
    "findings.total": Metric("findings.tools", _N, "All findings"),
    "findings.ml_scored": Metric("findings.ml", _N, "Findings scored by the ML re-ranker"),
    "findings.top": Metric(
        "findings.top", _TOP, "Highest-risk findings, closed ones included", "list"),
    # still in the analyst's queue (triaged-away findings excluded): what the console ranks
    "queue.findings": Metric("findings.open", _N, "Open findings in the ranked queue"),
    "queue.kev": Metric("findings.open", "count(*) FILTER (WHERE kev)", "Open findings on the KEV list"),
    "queue.bands": Metric("findings.open", _BANDS, "Open findings per risk band"),
    **{f"queue.{b}": Metric("findings.open", f"count(*) FILTER (WHERE {_BAND[b]})", f"Open findings, {b} band") for b in ("critical", "high")},
    "queue.avg_risk": Metric("findings.open", "round(avg(risk_score), 1)", "Average risk of the open findings", "score"),
    "queue.exploit_available": Metric("findings.open", "count(*) FILTER (WHERE exploit)", "Open findings with a known exploit"),
    "queue.by_tool": Metric("findings.open", _by("tool", "tool"), "Open findings per tool"),
    "queue.top": Metric("findings.open_top", _TOP, "Highest-risk open findings", "list"),
    "queue.tools": Metric("findings.open", "count(DISTINCT tool)", "Tools with an open finding"),
    "queue.corroborated": Metric("findings.open", "count(*) FILTER (WHERE sources > 1)",
                                 "Open findings seen by more than one independent source"),
    "fusion.clusters": Metric(
        "findings.clusters", "(SELECT count(*) FROM (SELECT 1 FROM r GROUP BY cluster "
        "HAVING count(DISTINCT tool) >= 2) g)", "Clusters corroborated by two or more tools"),
    "attack.techniques": Metric("findings.attack", "count(DISTINCT attack)", "ATT&CK techniques seen by a detector"),
    "finding.risk_score": Metric("finding", "max(risk_score)", "Composite risk of one finding", "score"),
    "finding.ml_risk_score": Metric("finding", "max(ml_risk_score)", "ML re-ranker score of one finding", "score"),
    "assets.total": Metric("assets", _N, "Assets monitored"),
    "assets.internet_exposed": Metric("assets.exposed", _N, "Assets known to be internet-facing"),
    **{f"compliance.{s}": Metric("compliance", f"count(*) FILTER (WHERE status = '{s}')", f"Compliance checks: {s}")
       for s in ("pass", "fail", "partial", "not_applicable")},
    "compliance.score_pct": Metric("compliance", _PASS_RATE, "Compliance pass rate", "percent"),
    "asset.compliance_pct": Metric("compliance.asset", _PASS_RATE, "Compliance pass rate of one asset", "percent"),
    "evidence.records": Metric("evidence.chain", _N, "Records in the compliance evidence chain"),
    "audit.records": Metric("audit.chain", _N, "Records in the action-audit chain"),
    "incidents.open": Metric("incidents.open", _N, "Open incidents"),
    "incidents.sla_breaches": Metric(
        "incidents.open", "count(*) FILTER (WHERE sla_due < %(as_of)s::timestamptz)", "Open incidents past their SLA"),
    "investigations.total": Metric("investigations", _N, "Investigations"),
    "investigations.in_flight": Metric(
        "investigations", "count(*) FILTER (WHERE status IN ('queued', 'running'))", "Investigations in flight"),
    "investigations.need_review": Metric("investigations.review", _N, "Investigations awaiting an analyst"),
    "actions.total": Metric("actions", _N, "Response actions"),
    "actions.by_status": Metric("actions", _by("status", "status"), "Response actions per status"),
    "feedback.total": Metric("feedback", _N, "Analyst feedback entries"),
    "defense.decisions": Metric("defense.decisions", _N, "Autonomous-defense decisions", admin=True),
    "defense.auto_executed": Metric(
        "defense.decisions", "count(*) FILTER (WHERE alone)", "Actions taken alone and confirmed by the agent", admin=True),
    "defense.median_ms": Metric(
        "defense.decisions", "round((percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE alone))::numeric)",
        "Median time from event to confirmed action", "ms", admin=True),
    "defense.decoys": Metric("defense.decoys", _N, "Decoys planted", admin=True),
    "defense.decoys_tripped": Metric(
        "defense.decoys", "count(*) FILTER (WHERE state = 'tripped')", "Decoys tripped", admin=True),
}

# Where each number of a stored report lives, and the metric that makes it. `attach` fills the
# report from this table, so a report number without a receipt cannot be written by accident.
_KPIS = [("kpis.assets", "assets.total", {}), ("kpis.open_findings", "queue.findings", {}),
         ("kpis.kev", "queue.kev", {}), ("kpis.exploit_available", "queue.exploit_available", {}),
         ("kpis.critical", "queue.critical", {}), ("kpis.high", "queue.high", {}),
         ("kpis.avg_risk", "queue.avg_risk", {})]
REPORTS: dict[str, list[tuple[str, str, dict]]] = {
    "posture": _KPIS + [("risk_bands", "queue.bands", {}), ("top_risks", "queue.top", {"limit": 15}),
                        ("by_tool", "queue.by_tool", {})],
    "compliance": [(f"summary.{s}", f"compliance.{s}", {}) for s in ("pass", "fail", "partial", "not_applicable")]
    + [("summary.score_pct", "compliance.score_pct", {}), ("evidence_chain.length", "audit.records", {})],
    "executive": _KPIS + [("posture_score", "posture.score", {}), ("open_incidents", "incidents.open", {}),
                          ("sla_breaches", "incidents.sla_breaches", {}), ("top_risks", "queue.top", {"limit": 5}),
                          ("compliance_score", "compliance.score_pct", {})],
}

# Named batches, so a page asks for one thing and the list lives here, next to the registry.
SETS: dict[str, list[str]] = {
    "dashboard": [
        "queue.findings", "queue.kev", "queue.bands", "queue.tools", "queue.corroborated", "fusion.clusters",
        "attack.techniques", "assets.total", "assets.internet_exposed", "incidents.open", "incidents.sla_breaches",
        "investigations.total", "investigations.in_flight", "investigations.need_review", "compliance.pass",
        "compliance.fail", "compliance.partial", "compliance.not_applicable", "compliance.score_pct",
        "evidence.records", "actions.total", "actions.by_status", "feedback.total", "findings.ml_scored",
        "defense.decisions", "defense.auto_executed", "defense.median_ms", "defense.decoys", "defense.decoys_tripped"],
    **{t: list(dict.fromkeys(m for _, m, _ in rows)) for t, rows in REPORTS.items()},
}


class UnknownMetric(KeyError):
    """No such metric. Nothing outside the registry can be asked for."""


class BadParams(ValueError):
    """The metric's parameters are missing, unknown or of the wrong type."""


class KeyUnavailable(RuntimeError):
    """The receipt key cannot be used. No receipt is issued; no other key is tried."""


# --------------------------------------------------------------------------- canonical form --
def normal(v):
    """One spelling per number: 55, 55.0 and Decimal('55.0') are the same value. A report goes
    through jsonb and may be re-exported by a browser, and both change how a number is written."""
    if isinstance(v, bool) or v is None or isinstance(v, (int, str)):
        return v
    if isinstance(v, (Decimal, float)):
        return int(v) if v == int(v) else float(v)
    if isinstance(v, dict):
        return {str(k): normal(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [normal(x) for x in v]
    if isinstance(v, (date, datetime)):
        return v.isoformat()
    return str(v)


def canonical(o) -> str:
    return json.dumps(normal(o), sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256(b: bytes | str) -> str:
    return hashlib.sha256(b.encode() if isinstance(b, str) else b).hexdigest()


def fold_rows(row_texts: list[str]) -> str:
    """The rows hash, in Python: what `_statement` computes inside Postgres. Kept as the
    specification (and tested against the SQL) for anyone recomputing from a database dump."""
    return sha256(b"".join(sorted(hashlib.sha256(t.encode()).digest() for t in row_texts)))


def definition(metric_id: str) -> str:
    m = METRICS[metric_id]
    return sha256(canonical({"rows": DATASETS[m.dataset].sql, "value": m.expr}))[:16]


@functools.lru_cache(maxsize=1)
def code_version() -> str:
    """Version plus a digest of the running source, so "which code made this number" does not
    rest on someone remembering to bump a version. `python -m app.receipts code-version` in a
    checkout prints the same string."""
    root, d = Path(__file__).resolve().parent, hashlib.sha256()
    for p in sorted(root.rglob("*.py"), key=lambda p: p.relative_to(root).as_posix()):
        d.update(f"{p.relative_to(root).as_posix()}\0{sha256(p.read_bytes())}\n".encode())
    return f"{settings.soc_version}+src.{d.hexdigest()[:12]}"


def _utc(ts: str) -> datetime:
    t = datetime.fromisoformat(ts)
    if t.tzinfo is None:
        raise ValueError("timestamp has no time zone")
    return t


# ------------------------------------------------------------------------------------ keys --
_cache: dict = {}


def _raw(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(pub_raw: bytes) -> str:
    """Derived from the key, not chosen: two keys cannot share an id, and an id cannot be reused."""
    return sha256(pub_raw)[:16]


def _private_key() -> Ed25519PrivateKey:
    """Re-read when the file changes, like signing.py. A bad replacement stops receipts; it
    never falls back to the key the operator replaced."""
    try:
        st = os.stat(KEY_PATH)
        stamp = (KEY_PATH, st.st_mtime_ns, st.st_size, st.st_ino)
        if _cache.get("stamp") == stamp:
            return _cache["key"]
        with open(KEY_PATH, "rb") as f:
            key = serialization.load_pem_private_key(f.read(), password=None)
    except FileNotFoundError:
        raise KeyUnavailable(f"receipt signing key not found at {KEY_PATH}. Create one with "
                             "`python -m app.receipts keygen --out <file>` and set RECEIPT_SIGNING_KEY") from None
    except (OSError, ValueError, TypeError) as e:
        raise KeyUnavailable(f"receipt signing key at {KEY_PATH} cannot be read: {type(e).__name__}") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise KeyUnavailable(f"receipt signing key at {KEY_PATH} is not an Ed25519 key")
    try:
        command_pub = signing.public_key_b64()
    except Exception:  # noqa: BLE001 - no command key here, so nothing to be confused with
        command_pub = None
    if command_pub == base64.b64encode(_raw(key.public_key())).decode():
        raise KeyUnavailable("RECEIPT_SIGNING_KEY is the command-signing key. Receipts need a key of their own")
    _cache.update(stamp=stamp, key=key, kid=key_id(_raw(key.public_key())))
    return key


def current_kid() -> str:
    _private_key()
    return _cache["kid"]


@dataclass(frozen=True)
class Trusted:
    pub: Ed25519PublicKey
    retired_at: datetime | None = None


def parse_retired(raw: str) -> dict[str, Trusted]:
    if not (raw or "").strip():
        return {}
    try:
        out = {}
        for it in json.loads(raw):
            pub = base64.b64decode(it["pubkey"], validate=True)
            out[key_id(pub)] = Trusted(Ed25519PublicKey.from_public_bytes(pub), _utc(it["retired_at"]))
        return out
    except (ValueError, KeyError, TypeError) as e:
        raise KeyUnavailable("RECEIPT_RETIRED_PUBKEYS must be a JSON list of "
                             f'{{"pubkey", "retired_at"}} (time with zone): {type(e).__name__}') from None


def trusted_keys() -> dict[str, Trusted]:
    """kid -> public key, current and retired. Without the current key old receipts can still
    be checked, so verifying does not depend on being able to sign."""
    out = parse_retired(RETIRED_RAW)
    try:
        key = _private_key()
        out[_cache["kid"]] = Trusted(key.public_key())
    except KeyUnavailable as e:
        log.warning("verifying with retired keys only: %s", e)
    return out


def public_keys() -> list[dict]:
    """The trust file an auditor needs for the offline verifier. Public material only."""
    return [{"kid": k, "pubkey": base64.b64encode(_raw(t.pub)).decode(),
             "retired_at": t.retired_at.isoformat() if t.retired_at else None}
            for k, t in trusted_keys().items()]


# -------------------------------------------------------------------------- sign and verify --
def _sign(prefix: bytes, body: dict) -> dict:
    key = _private_key()
    payload = canonical({**body, "v": VERSION, "kid": _cache["kid"]})
    return {"payload": payload, "sig": base64.b64encode(key.sign(prefix + payload.encode())).decode()}


def sign_file(prefix: bytes, body: bytes, facts: dict) -> dict:
    """Sign a whole file by its hash. `facts` must carry issued_at, as every receipt does."""
    return _sign(prefix, {**facts, "file_sha256": sha256(body), "code": code_version()})


def open_signed(prefix: bytes, signed, keys: dict[str, Trusted]) -> tuple[dict | None, str, str]:
    """(payload, "", "") when the signature is good, else (None, verdict, reason)."""
    try:
        payload = json.loads(signed["payload"])
        kid, issued = payload["kid"], _utc(payload["issued_at"])
        sig = base64.b64decode(signed["sig"], validate=True)
    except (KeyError, TypeError, ValueError, AttributeError):
        return None, "tampered", "not a readable receipt"
    key = keys.get(kid) if isinstance(kid, str) else None
    if key is None:
        return None, "unknown_key", "signed by a key this platform does not list, so it cannot be checked"
    try:
        key.pub.verify(sig, prefix + signed["payload"].encode())
    except InvalidSignature:
        return None, "tampered", "the signature does not match: the receipt was changed after it was signed"
    if key.retired_at and issued > key.retired_at:
        return None, "tampered", f"dated after its key was retired ({key.retired_at.isoformat()})"
    return payload, "", ""


# ---------------------------------------------------------------------------------- compute --
@dataclass(frozen=True)
class Computed:
    metric: str
    params: dict
    value: object = None
    rows: int = 0
    rows_sha256: str = ""
    schema: str = ""
    unavailable: str = ""           # why there is no number; never replaced by a made-up one


def clean_params(metric_id: str, given: dict, as_of: str | None = None) -> dict:
    """Typed parameters for one metric, with the clock stamped in where the value needs it."""
    if metric_id not in METRICS:
        raise UnknownMetric(metric_id)
    ds, out = DATASETS[METRICS[metric_id].dataset], {}
    extra = set(given) - set(ds.params)
    if extra:
        raise BadParams(f"{metric_id}: unknown parameter {sorted(extra)[0]!r}")
    for name, p in ds.params.items():
        v = given.get(name, p.default)
        if v is None:
            raise BadParams(f"{metric_id}: parameter {name!r} is required")
        if p.kind is int:
            if isinstance(v, str) and re.fullmatch(r"[0-9]{1,19}", v):
                v = int(v)
            if not isinstance(v, int) or isinstance(v, bool) or not p.minimum <= v <= p.maximum:
                raise BadParams(f"{metric_id}: {name!r} must be a whole number from {p.minimum} to {p.maximum}")
        elif not isinstance(v, str) or not 0 < len(v) <= p.maximum or "\0" in v:
            raise BadParams(f"{metric_id}: {name!r} must be text of 1 to {p.maximum} characters")
        out[name] = v
    if ds.as_of:
        out["as_of"] = as_of
    return out


_COLUMNS = """
SELECT c.relname AS t, a.attname AS c, format_type(a.atttypid, a.atttypmod) AS type
FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
WHERE c.relname = ANY(%(tables)s) AND pg_table_is_visible(c.oid) AND a.attnum > 0 AND NOT a.attisdropped
"""


def _statement(dataset: str, exprs: list[str]) -> str:
    """One scan: the row count, the rows hash and every value asked of these rows. Only registry
    text is formatted in; values are always bound."""
    cols = "".join(f", {e} AS m{i}" for i, e in enumerate(exprs))
    return (f"WITH r AS MATERIALIZED ({DATASETS[dataset].sql}), "
            "d AS (SELECT sha256(convert_to(to_jsonb(r)::text, 'UTF8')) AS h FROM r) "
            "SELECT count(*) AS n, (SELECT encode(sha256(COALESCE(string_agg(h, ''::bytea ORDER BY h), ''::bytea)), "
            f"'hex') FROM d) AS rows_sha256{cols} FROM r")


async def compute(wanted: list[tuple[str, dict]]) -> list[Computed]:
    """Compute (metric, clean params) pairs from one snapshot, in the order asked."""
    groups: dict[tuple[str, str], list[int]] = {}
    for i, (mid, params) in enumerate(wanted):
        groups.setdefault((METRICS[mid].dataset, canonical(params)), []).append(i)
    out: list[Computed | None] = [None] * len(wanted)
    if not wanted:
        return []
    tables = sorted({t for ds, _ in groups for t in DATASETS[ds].reads})
    async with db.transaction() as conn:
        # Fixed time zone: a timestamp's text is part of the hash. JIT costs more than it saves.
        await conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY; "
                           "SET LOCAL TIME ZONE 'UTC'; SET LOCAL jit = off; SET LOCAL statement_timeout = '15s'")
        types = {(r["t"], r["c"]): r["type"] for r in await db.tx_fetch(conn, _COLUMNS, {"tables": tables})}
        for (ds, _), idx in groups.items():
            reads = [(t, c) for t, cols in DATASETS[ds].reads.items() for c in cols]
            missing = [f"{t}.{c}" for t, c in reads if (t, c) not in types]
            if missing:
                why = f"not collected yet: {missing[0]} does not exist in this database"
                for i in idx:
                    out[i] = Computed(*wanted[i], unavailable=why)
                continue
            schema = sha256(canonical([[t, c, types[t, c]] for t, c in sorted(reads)]))[:16]
            row = (await db.tx_fetch(conn, _statement(ds, [METRICS[wanted[i][0]].expr for i in idx]),
                                     wanted[idx[0]][1]))[0]
            for k, i in enumerate(idx):
                out[i] = Computed(*wanted[i], value=normal(row[f"m{k}"]), rows=row["n"],
                                  rows_sha256=row["rows_sha256"], schema=schema)
    return out


# ------------------------------------------------------------------------------------ issue --
def make_receipt(c: Computed, issued_at: str) -> dict:
    return _sign(RECEIPT_PREFIX, {
        "metric": c.metric, "params": c.params, "value": c.value, "unit": METRICS[c.metric].unit,
        "rows": {"count": c.rows, "sha256": c.rows_sha256}, "definition": definition(c.metric),
        "schema": c.schema, "code": code_version(), "issued_at": issued_at})


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


async def issue(wanted: list[tuple[str, dict]], is_admin: bool = True) -> dict:
    """Values with their receipts. A number that cannot be computed comes back as null with the
    reason, never as a stand-in."""
    if len(wanted) > MAX_BATCH:
        raise BadParams(f"at most {MAX_BATCH} metrics per batch")
    issued_at = now()
    cleaned = [(m, clean_params(m, p, issued_at)) for m, p in wanted]
    kid = current_kid()                       # fail before touching the database
    allowed = [i for i, (m, _) in enumerate(cleaned) if is_admin or not METRICS[m].admin]
    done = dict(zip(allowed, await compute([cleaned[i] for i in allowed])))
    items = []
    for i, (m, params) in enumerate(cleaned):
        c = done.get(i) or Computed(m, params, unavailable="admin role required")
        item = {"metric": m, "params": params, "label": METRICS[m].label, "unit": METRICS[m].unit}
        items.append({**item, "available": False, "value": None, "reason": c.unavailable, "receipt": None}
                     if c.unavailable else
                     {**item, "available": c.value is not None, "value": c.value, "rows": c.rows,
                      **({} if c.value is not None else {"reason": "no rows to compute it from"}),
                      "receipt": make_receipt(c, issued_at)})
    return {"issued_at": issued_at, "kid": kid, "items": items}


# ----------------------------------------------------------------------------------- verify --
def judge(p: dict, c: Computed | None, why_not: str = "") -> dict:
    """Compare a receipt whose signature is good with the same metric computed now."""
    if c is None or c.unavailable:
        return {"verdict": "not_recomputable", "reason": why_not or c.unavailable}
    out = {"value_now": c.value, "rows_now": c.rows}
    if p["definition"] != definition(p["metric"]):
        return {**out, "verdict": "not_recomputable", "reason": "the metric's definition changed since"}
    if p["schema"] != c.schema:
        return {**out, "verdict": "not_recomputable", "reason": "the database columns it reads changed since"}
    if p["rows"] != {"count": c.rows, "sha256": c.rows_sha256}:
        same = "the value is still the same" if c.value == p["value"] else "the value is different now"
        return {**out, "verdict": "data_changed", "reason": f"the rows behind this number changed since; {same}"}
    if c.value != p["value"]:
        # Only someone holding the key, or running altered code, can produce this.
        return {**out, "verdict": "tampered", "reason": "the signed value does not follow from the rows it names"}
    return {**out, "verdict": "same", "reason": "same rows, same value"}


_UNSET = object()


async def verify(items: list[tuple[dict, object]], is_admin: bool = True) -> list[dict]:
    """Check (receipt, shown value) pairs; pass `_UNSET` when there is no shown value."""
    keys = trusted_keys()
    out: list[dict] = [{} for _ in items]
    redo: list[tuple[int, dict]] = []
    for i, (receipt, shown) in enumerate(items):
        p, verdict, reason = open_signed(RECEIPT_PREFIX, receipt, keys)
        if p is None:
            out[i] = {"signature_ok": False, "verdict": verdict, "reason": reason}
            continue
        out[i] = {"signature_ok": True, **{k: p[k] for k in ("metric", "params", "issued_at", "code", "kid")},
                  "signed_value": p["value"], "rows_then": p["rows"]["count"]}
        m = METRICS.get(p["metric"])
        if shown is not _UNSET and normal(shown) != p["value"]:
            out[i] |= {"verdict": "tampered", "reason": "the number shown is not the number that was signed"}
        elif m is None:
            out[i] |= judge(p, None, "this version no longer has the metric")
        elif m.admin and not is_admin:
            out[i] |= judge(p, None, "signature good; recomputing it needs the admin role")
        elif set(p["params"]) != set(DATASETS[m.dataset].params) | ({"as_of"} if DATASETS[m.dataset].as_of else set()):
            out[i] |= judge(p, None, "the metric takes different parameters now")
        else:
            redo.append((i, p))
    for (i, p), c in zip(redo, await compute([(p["metric"], p["params"]) for _, p in redo])):
        out[i] |= judge(p, c)
    return out


# ---------------------------------------------------------------------------------- reports --
def _at(content, path: str, default=None):
    for k in path.split("."):
        if not isinstance(content, dict) or k not in content:
            return default
        content = content[k]
    return content


def content_sha256(content: dict) -> str:
    return sha256(canonical({k: v for k, v in content.items() if k != "provenance"}))


async def attach(content: dict, report_type: str) -> dict:
    """The report with every number taken from a receipt, plus a signed manifest.

    The manifest matters as much as the receipts: without it a genuine receipt for one number
    could be moved under another heading. It signs which receipt belongs at which place, and
    the hash of everything else in the report (titles, lists), so any edit shows."""
    content = normal({k: v for k, v in content.items() if k != "provenance"})
    spec = REPORTS[report_type]
    res = await issue([(m, p) for _, m, p in spec])
    entries, missing = [], []
    for (path, metric, _), item in zip(spec, res["items"]):
        *parents, leaf = path.split(".")
        node = content
        for k in parents:
            node = node.setdefault(k, {})
        node[leaf] = item["value"]
        if item["receipt"]:
            entries.append({"path": path, "metric": metric, "label": item["label"], "receipt": item["receipt"]})
        else:
            missing.append({"path": path, "metric": metric, "reason": item["reason"]})
    manifest = _sign(MANIFEST_PREFIX, {
        "type": report_type, "issued_at": res["issued_at"], "content_sha256": content_sha256(content),
        "entries": [[e["path"], sha256(canonical(e["receipt"]))] for e in entries],
        "not_available": [m["path"] for m in missing]})
    return {**content, "provenance": {"manifest": manifest, "entries": entries, "not_available": missing}}


async def verify_report(content: dict, is_admin: bool = True) -> dict:
    """Is this report as issued, and does each number still follow from today's data?"""
    prov = content.get("provenance")
    if not isinstance(prov, dict):
        return {"intact": None, "reason": "this report was issued without receipts", "numbers": []}
    m, verdict, reason = open_signed(MANIFEST_PREFIX, prov.get("manifest"), trusted_keys())
    if m is None:
        return {"intact": None if verdict == "unknown_key" else False, "reason": reason, "numbers": []}
    entries = prov.get("entries") or []
    try:
        listed = [[e["path"], sha256(canonical(e["receipt"]))] for e in entries]
    except (KeyError, TypeError, ValueError):
        listed = None
    if m["entries"] != listed:
        return {"intact": False, "reason": "receipts were added, removed or moved", "numbers": []}
    results = await verify([(e["receipt"], _at(content, e["path"])) for e in entries], is_admin)
    intact = m["content_sha256"] == content_sha256(content) and all(r["verdict"] != "tampered" for r in results)
    return {"intact": intact, "issued_at": m["issued_at"], "type": m["type"],
            "reason": "as issued" if intact else "the report was changed after it was issued",
            "numbers": [{"path": e["path"], **r} for e, r in zip(entries, results)]}


# ------------------------------------------------------------------------------------- CLI --
def _new_key(path: str) -> str:
    key = Ed25519PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return base64.b64encode(_raw(key.public_key())).decode()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.receipts")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen", help="make the first receipt key").add_argument("--out", required=True)
    sub.add_parser("rotate", help="make the next key and print the retired-key setting").add_argument(
        "--out", required=True, help="a new file; the current key's file is not touched")
    sub.add_parser("pubkeys", help="print the trust file for the offline verifier")
    sub.add_parser("code-version", help="print this source tree's code version")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "code-version":
            print(code_version())
        elif a.cmd == "pubkeys":
            print(json.dumps({"keys": public_keys()}, indent=2))
        elif a.cmd == "keygen":
            pub = _new_key(a.out)
            print(json.dumps({"written": a.out, "kid": key_id(base64.b64decode(pub)), "pubkey": pub}, indent=2))
        else:
            current_kid()
            retired_at = now()
            retired = [{"pubkey": k["pubkey"], "retired_at": k["retired_at"] or retired_at} for k in public_keys()]
            pub = _new_key(a.out)
            print(json.dumps({"written": a.out, "kid": key_id(base64.b64decode(pub)), "pubkey": pub,
                              "RECEIPT_RETIRED_PUBKEYS": json.dumps(retired, separators=(",", ":")),
                              "next": "set RECEIPT_RETIRED_PUBKEYS, put the new file in place of the old key and "
                                      "restart the API. Receipts issued between now and then will not verify."},
                             indent=2))
    except (KeyUnavailable, FileExistsError) as e:
        print(f"!! {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
