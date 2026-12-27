"""Detection rules: the ones that ship with VYREX and the ones this site writes.

Every rule listed here is a rule the detection worker (services/intel-enricher) really runs, or it
says why it does not. Hits are counted from the findings a rule made.

* A shipped rule can be switched off or given another level for this site. The rule files do not
  change; the change is a row in `rule_overrides`.
* A rule written here is either a full Sigma rule or one line such as
  `CommandLine contains "/dev/tcp/" and not User is backup`. The worker picks it up at its next
  look, compiles it, and answers "running" or "cannot run" with the reason.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .. import db, ruletext
from ..auth_guard import current_actor

router = APIRouter(tags=["detections"])

LEVELS = ("low", "medium", "high", "critical")
ELSEWHERE = {
    "suricata": "Suricata runs its own rule files: put the rule in the sensor's local.rules, or approve a generated one under Detections",
    "yara": "YARA patterns run on the hosts: add the pattern to the agent's yara-rules.json",
    "domain": "write it as a Sigma rule",
}


class RuleIn(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    source: str = "sigma"
    technique: str | None = Field(None, max_length=20)
    severity: str = "medium"
    logic: str | None = Field(None, max_length=20000)


class RulePatch(BaseModel):
    enabled: bool | None = None
    severity: str | None = None
    logic: str | None = Field(None, max_length=20000)


class ShippedPatch(BaseModel):
    file: str
    enabled: bool = True
    severity: str | None = None
    reason: str | None = Field(None, max_length=300)


def _level(value: str) -> str:
    s = value.strip().lower()
    if s not in LEVELS:
        raise HTTPException(400, f"unknown severity; allowed: {', '.join(LEVELS)}")
    return s


def _text(name: str, technique: str | None, severity: str, logic: str | None) -> str:
    try:
        return ruletext.to_sigma(name, technique, severity, logic or "")
    except ruletext.Bad as e:
        raise HTTPException(400, f"this rule cannot run: {e}") from e


async def _worker() -> dict:
    row = await db.fetch_one("SELECT at, extract(epoch FROM now() - at) AS age, detail FROM heartbeats WHERE name = 'detection'")
    every = ((row or {}).get("detail") or {}).get("every_s") or 0
    alive = bool(row) and every > 0 and float(row["age"]) < max(120, every * 5)
    return {"alive": alive, "at": (row or {}).get("at"),
            "why_not": None if alive else "the detector has stopped" if row else "the detector was never started"}


async def _hits() -> dict[str, dict]:
    rows = await db.fetch("""SELECT evidence->>'rule_file' AS file, count(*) AS hits, count(DISTINCT asset_id) AS hosts, max(last_seen) AS last
            FROM findings WHERE source_tool = 'sigma' AND evidence ? 'rule_file' GROUP BY 1""")
    return {r["file"]: r for r in rows}


@router.get("/detection-rules", summary="Every detection rule, whether it runs, and what it has found")
async def list_rules() -> list[dict]:
    hits = await _hits()
    own = await db.fetch("SELECT id, name, source, technique, severity, logic, enabled, state, state_why, checked_at, created_by, created_at "
                         "FROM detection_rules ORDER BY id DESC")
    shipped = await db.fetch("""SELECT COALESCE(s.file, o.file) AS file, s.running, s.title, s.technique, s.level, o.enabled, o.level AS new_level, o.reason, o.changed_by, o.changed_at
            FROM sensor_rules s FULL JOIN rule_overrides o ON o.file = s.file ORDER BY 1""")
    out = []
    for r in own:
        h = hits.get(f"site/{r['id']}") or {}
        out.append({**r, "file": f"site/{r['id']}", "origin": "this site", "hits": h.get("hits", 0), "hosts": h.get("hosts", 0), "last_hit": h.get("last"),
                    "state": r["state"] if r["enabled"] else "off"})
    for r in shipped:
        if (r["file"] or "").startswith("site/"):
            continue
        h, on = hits.get(r["file"]) or {}, r["enabled"] is not False
        out.append({"id": None, "file": r["file"], "name": r["title"] or r["file"], "source": "sigma", "technique": r["technique"],
                    "severity": (r["new_level"] or r["level"] or "medium").lower(), "logic": None, "enabled": on, "origin": (r["file"] or "").split("/", 1)[0],
                    "state": "off" if not on else "running" if r["running"] else "waiting", "state_why": r["reason"], "checked_at": None, "created_by": r["changed_by"],
                    "created_at": r["changed_at"], "hits": h.get("hits", 0), "hosts": h.get("hosts", 0), "last_hit": h.get("last")})
    return out


@router.get("/detection-rules/stats", summary="Detection rule rollup")
async def rule_stats() -> dict:
    rules = await list_rules()
    by: dict[str, int] = {}
    for r in rules:
        by[r["origin"]] = by.get(r["origin"], 0) + 1
    worker = await _worker()
    return {"n": len(rules), "enabled": sum(r["enabled"] for r in rules), "loaded": sum(r["state"] == "running" for r in rules),
            "running": sum(r["state"] == "running" for r in rules) if worker["alive"] else 0,
            "cannot_run": sum(r["state"] == "cannot run" for r in rules), "hits": sum(r["hits"] for r in rules),
            "by_source": [{"source": k, "n": n} for k, n in sorted(by.items(), key=lambda x: -x[1])], "worker": worker}


class TryIn(BaseModel):
    name: str = "Try"
    technique: str | None = None
    severity: str = "medium"
    logic: str = Field(max_length=20000)


@router.post("/detection-rules/check", summary="Read a rule without saving it: the full Sigma rule it stands for, or what is wrong")
async def check_rule(t: TryIn) -> dict:
    return {"sigma": _text(t.name, t.technique, _level(t.severity), t.logic)}


@router.post("/detection-rules", summary="Write a detection rule for this site")
async def create_rule(r: RuleIn, who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    if r.source != "sigma":
        raise HTTPException(400, f"rules of type '{r.source}' are not run from here. " + ELSEWHERE.get(r.source, "allowed: sigma"))
    level = _level(r.severity)
    sigma = _text(r.name, r.technique, level, r.logic)
    row = await db.execute(
        "INSERT INTO detection_rules (name, source, technique, severity, logic, sigma, created_by) "
        "VALUES (%(n)s,'sigma',%(t)s,%(sev)s,%(l)s,%(y)s,%(by)s) "
        "ON CONFLICT (name) DO NOTHING RETURNING id, name, source, technique, severity, enabled, state",
        {"n": r.name.strip(), "t": ruletext.technique(sigma) or r.technique, "sev": level, "l": r.logic, "y": sigma, "by": who or "analyst"})
    if not row:
        raise HTTPException(409, "a rule with that name already exists")
    return {**row, "sigma": sigma, "worker": await _worker()}


@router.patch("/detection-rules/shipped", summary="Switch a shipped rule off (or on), or give it another level, on this site")
async def patch_shipped(p: ShippedPatch, who: Annotated[str, Depends(current_actor)] = "anonymous") -> dict:
    if not await db.fetch_one("SELECT 1 AS x FROM sensor_rules WHERE file = %(f)s UNION SELECT 1 FROM rule_overrides WHERE file = %(f)s", {"f": p.file}):
        raise HTTPException(404, "no shipped rule with that name")
    if p.file.endswith(": password guessing"):
        raise HTTPException(400, "password guessing is counted by a program, not by a rule file: it cannot be switched off here")
    level = _level(p.severity) if p.severity else None
    if not p.enabled and not (p.reason or "").strip():
        raise HTTPException(400, "say why this rule is switched off: the next person has to know")
    if p.enabled and level is None:
        await db.execute("DELETE FROM rule_overrides WHERE file = %(f)s RETURNING file", {"f": p.file})
        return {"file": p.file, "enabled": True, "level": None}
    return await db.execute("""INSERT INTO rule_overrides (file, enabled, level, reason, changed_by) VALUES (%(f)s, %(e)s, %(l)s, %(r)s, %(w)s)
            ON CONFLICT (file) DO UPDATE SET enabled = EXCLUDED.enabled, level = EXCLUDED.level, reason = EXCLUDED.reason,
                                             changed_by = EXCLUDED.changed_by, changed_at = now()
            RETURNING file, enabled, level, reason""", {"f": p.file, "e": p.enabled, "l": level, "r": p.reason, "w": who or "analyst"}) or {}


@router.patch("/detection-rules/{rule_id}", summary="Switch a site rule on or off, or change it")
async def patch_rule(rule_id: int, p: RulePatch) -> dict:
    old = await db.fetch_one("SELECT * FROM detection_rules WHERE id=%(id)s", {"id": rule_id})
    if not old:
        raise HTTPException(404, "rule not found")
    if p.enabled is None and p.severity is None and p.logic is None:
        raise HTTPException(400, "nothing to update")
    level = _level(p.severity) if p.severity is not None else old["severity"]
    logic = p.logic if p.logic is not None else old["logic"]
    sigma = _text(old["name"], old["technique"], level, logic) if p.logic is not None or p.severity is not None or not old["sigma"] else old["sigma"]
    return await db.execute("""UPDATE detection_rules SET enabled = COALESCE(%(e)s, enabled), severity = %(s)s, logic = %(l)s, sigma = %(y)s,
            state = 'waiting', state_why = NULL, updated_at = now() WHERE id = %(id)s RETURNING id, name, enabled, severity, state""",
        {"e": p.enabled, "s": level, "l": logic, "y": sigma, "id": rule_id}) or {}


@router.delete("/detection-rules/{rule_id}", summary="Remove a rule this site wrote (what it found stays)")
async def delete_rule(rule_id: int) -> dict:
    row = await db.execute("DELETE FROM detection_rules WHERE id=%(id)s RETURNING id, name", {"id": rule_id})
    if not row:
        raise HTTPException(404, "rule not found")
    return {**row, "removed": True}
