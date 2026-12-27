"""Rules this site wrote in the console, and shipped rules it switched off or gave another level.

The console keeps both in PostgreSQL (`detection_rules`, `rule_overrides`). They are read at every
look, so a new rule runs within seconds, and the worker writes back whether it can run each one.
Before this, the console's rule page was a list nobody read: a rule written there did nothing.
"""
from __future__ import annotations

import logging
import re
import uuid
from pathlib import Path

import yaml

log = logging.getLogger("intel.site-rules")
_SPACE = uuid.UUID("5d1c6a5e-3c43-4a55-9f07-2f0a4f5f8f11")
_cache: dict = {"key": None, "rules": (), "base": None, "off": frozenset()}


def _rows(pg) -> tuple[list[dict], list[dict]] | None:
    with pg.cursor() as cur:
        cur.execute("SELECT to_regclass('detection_rules') AS a, to_regclass('rule_overrides') AS b")
        have = cur.fetchone()
        if not have["a"] or not have["b"]:
            return None                          # the API has not made its tables yet
        cur.execute("SELECT id, name, severity, technique, sigma FROM detection_rules WHERE enabled AND sigma IS NOT NULL ORDER BY id")
        own = cur.fetchall()
        cur.execute("SELECT file, enabled, level FROM rule_overrides ORDER BY file")
        return own, cur.fetchall()


def compile_site(row: dict) -> tuple[dict | None, str]:
    """(the rule as the matcher runs it, "ok" or why it cannot run)."""
    import sigma_eval
    import sigma_pipeline as sp
    try:
        meta = yaml.safe_load(row["sigma"])
    except yaml.YAMLError as e:
        return None, f"it is not valid YAML: {str(e).splitlines()[0]}"
    if not isinstance(meta, dict) or not isinstance(meta.get("detection"), dict):
        return None, "it has no detection section"
    # The name and level shown in the console are the ones used. The id is ours, so a copied rule
    # cannot merge its findings with the rule it was copied from.
    meta.update(title=row["name"], level=(row["severity"] or "medium").lower(), id=str(uuid.uuid5(_SPACE, str(row["id"]))))
    if row.get("technique") and not any(str(t).lower().startswith("attack.t") for t in meta.get("tags") or []):
        meta["tags"] = [*(meta.get("tags") or []), f"attack.{row['technique'].lower()}"]
    test, kinds, why = sigma_eval.compile_rule(yaml.safe_dump(meta, sort_keys=False))
    if test is None:
        return None, why.removeprefix("unsupported: ")
    domain, subject = sp.domain_and_subject(meta)
    return {"file": f"site/{row['id']}", "rid": f"site.{row['id']}", "test": test, "kinds": kinds, "meta": meta, "domain": domain,
            "subject": subject, "source": "site"}, "ok"


def _relevel(rule: dict, level: str, root: Path) -> dict:
    """A shipped rule at another level. Compiled again: low rules skip routine system work, others do not."""
    import sigma_eval
    text = re.sub(r"(?m)^level:.*$", f"level: {level}", (root / rule["file"]).read_text())
    test, kinds, why = sigma_eval.compile_rule(text)
    return rule if test is None else {**rule, "test": test, "kinds": kinds, "meta": {**rule["meta"], "level": level}}


def effective(pg, base: tuple[dict, ...], root: Path) -> tuple[dict, ...]:
    """The rules to run now: the shipped ones as this site wants them, then the site's own. The same
    tuple comes back until something changes, so the matcher keeps its memory."""
    rows = _rows(pg)
    if rows is None:
        return base
    own, over = rows
    key = (tuple((r["id"], r["name"], r["severity"], r["technique"], r["sigma"]) for r in own),
           tuple((o["file"], o["enabled"], o["level"]) for o in over))
    if key == _cache["key"] and _cache["base"] is base:
        _mark(pg, _cache["states"])              # a rule switched off and on again waits for its answer
        return _cache["rules"]
    off = frozenset(o["file"] for o in over if not o["enabled"])
    levels = {o["file"]: o["level"] for o in over if o["enabled"] and o["level"]}
    rules = [_relevel(r, levels[r["file"]], root) if r["file"] in levels else r for r in base if r["file"] not in off]
    states = []
    for r in own:
        rule, why = compile_site(r)
        states.append((r["id"], "running" if rule else "cannot run", None if rule else why[:400]))
        if rule:
            rules.append(rule)
        else:
            log.warning("site rule %d (%s) cannot run: %s", r["id"], r["name"], why)
    _mark(pg, states, always=True)
    log.info("site rules: %d run, %d cannot; %d shipped rules switched off here, %d with another level",
             sum(s[1] == "running" for s in states), sum(s[1] != "running" for s in states), len(off), len(levels))
    _cache.update(key=key, base=base, rules=tuple(rules), off=off, states=states)
    return _cache["rules"]


def _mark(pg, states: list[tuple], always: bool = False) -> None:
    with pg.cursor() as cur:
        for rid, state, why in states:
            cur.execute("UPDATE detection_rules SET state = %s, state_why = %s, checked_at = now() WHERE id = %s"
                        + ("" if always else " AND state = 'waiting'"), (state, why, rid))


def switched_off() -> frozenset[str]:
    return _cache["off"]
