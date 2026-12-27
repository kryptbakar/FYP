"""Sigma detection: every telemetry event is read once from TimescaleDB, matched against every
rule in this process (matcher.py), and the matches become findings (source_tool=sigma).

Rules load recursively from `rules/` (SIGMA_RULES_DIR):
- `rules/sigmahq/`: unmodified SigmaHQ Linux rules from a pinned commit (DRL 1.1, see its
  README);
- `rules/vyrex/`: VYREX's own rules.
pySigma parses each rule and sigma_pipeline.py maps the Sigma Linux taxonomy onto agent
telemetry. A rule that cannot be compiled is listed as unsupported, with the reason.

One finding is kept per host, rule and subject. The subject is the matched command line, file
path or network peer, so two different commands caught by one rule stay two findings. Every
finding keeps the first and last matching event times as evidence, so time to detect can be
measured (NFR-VAL-02, `make attack-sim`).
"""
from __future__ import annotations

import json
import logging
import os
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

import yaml

import correlate
import db
import matcher
import sigma_auditd
import sigma_pipeline as sp
import site_rules

log = logging.getLogger("intel.sigma")
RULES_DIR = Path(os.getenv("SIGMA_RULES_DIR") or Path(__file__).parent / "rules")
_LEVELS = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
_SUBJECTS_PER_HOST = 20   # more different subjects than this share one finding
_OTHER = "(further matches)"
TRACE = os.getenv("SIGMA_TRACE") or ""
_SAME_CHANGE = timedelta(minutes=10)
_KEEP = timedelta(hours=1)  # how long a quiet group or signal stays in memory

# Work the system does on its own: login banners and cron's run-parts, package installation.
# Discovery rules of low severity (uname, ps, chmod...) would otherwise fire at every login and
# upgrade. Only low, informational and correlation rules skip it; a rule that matters fires in any context.
ROUTINE = ("run-parts", "dpkg", "unattended-upgrade", "apt.systemd.daily", "apt-listchanges", "apt-get", "apt-key", "mandb")
# Services that read account, PAM and system files for every login or job.
ROUTINE_PROGRAMS = ("/sshd", "/sshd-session", "/login", "/cron", "/crond", "/systemd", "/systemd-logind", "/systemd-executor")


def compile_rule(text: str) -> tuple[matcher.Test | None, set[str] | None, str]:
    """(test over one event, event kinds it can match or None for any, "ok" or the reason why not)."""
    from sigma.collection import SigmaCollection
    meta = yaml.safe_load(text) or {}
    try:
        if sigma_auditd.is_auditd(meta):
            text = yaml.safe_dump(sigma_auditd.translate(meta), sort_keys=False)
        tests, kinds = [], set()
        for rule in SigmaCollection.from_yaml(text).rules:
            sp.pipeline().apply(rule)
            for cond in rule.detection.parsed_condition:
                tree = cond.parsed
                tests.append(matcher.build(tree))
                k = matcher.kinds(tree)
                kinds = None if k is None or kinds is None else kinds | k
    except Exception as e:  # noqa: BLE001 - one rule must not stop the rest
        missing = sp.unsupported_fields(meta)
        return None, None, "unsupported: " + (f"needs {', '.join(missing)}" if missing
                                              else f"{type(e).__name__}: {e}".splitlines()[0][:200])
    quiet = str(meta.get("level") or "").lower() in ("low", "informational") or "x_correlation" in meta

    def test(e: matcher.View) -> bool:
        if not any(t(e) for t in tests):
            return False
        return not (quiet and (any(n in e.raw.get("payload.lineage", "") for n in ROUTINE)
                               or e.raw.get("payload.exe", "").endswith(ROUTINE_PROGRAMS)))
    return test, kinds, "ok"


def _technique(tags: list[str]) -> str | None:
    for t in tags or []:
        t = str(t).lower()
        if t.startswith("attack.t") and t[8:9].isdigit():
            return t.split(".", 1)[1].upper()
    return None


def tuning(root: str) -> dict[str, str]:
    """rules/tuning.txt: rule file -> "off" or the level it has on this site. The rule files of
    other authors stay as published; every change to them is one line there, with its reason."""
    f = Path(root) / "tuning.txt"
    if not f.exists():
        return {}
    rows = [ln.split("#", 1)[0].split() for ln in f.read_text().splitlines()]
    return {r[0]: r[1] for r in rows if len(r) == 2}


@lru_cache(maxsize=4)
def _load(root: str, stamp: float) -> tuple[tuple[dict, ...], dict]:
    rules, stats, tuned = [], {"ok": 0, "unsupported": 0, "disabled": 0}, tuning(root)
    for rf in sorted(Path(root).rglob("*.yml")):
        text, rel = rf.read_text(), rf.relative_to(root).as_posix()
        if tuned.get(rel) == "off":
            stats["disabled"] += 1
            continue
        if rel in tuned:
            text = re.sub(r"(?m)^level:.*$", f"level: {tuned[rel]}", text)
        test, kinds, why = compile_rule(text)
        stats[why.split(":")[0]] += 1
        if test is None:
            log.info("sigma: %s not run (%s)", rel, why)
            continue
        meta = yaml.safe_load(text) or {}
        domain, subject = sp.domain_and_subject(meta)
        rules.append({"file": rel, "test": test, "kinds": kinds, "meta": meta, "domain": domain,
                      "subject": subject, "source": rel.split("/", 1)[0]})
    # A finding names its rule by the first eight characters of the rule's id. Some published
    # rules share those, so they get the whole id: their findings must not merge.
    short = Counter(_id(r["meta"], r["file"])[:8] for r in rules)
    for r in rules:
        full = _id(r["meta"], r["file"])
        r["rid"] = "sigma." + (full[:8] if short[full[:8]] == 1 else full)
    return tuple(rules), stats


def _id(meta: dict, file: str) -> str:
    return str(meta.get("id") or file)


def load_rules(root: Path = RULES_DIR) -> tuple[tuple[dict, ...], dict]:
    """Compiled rules and counts; recompiled only when a rule file changes."""
    files = list(Path(root).rglob("*.yml"))
    files += [f for f in (Path(root) / "tuning.txt",) if f.exists()]
    stamp = max((f.stat().st_mtime for f in files), default=0.0) + len(files)
    return _load(str(root), stamp)


# Who and what the latest matching event names. Containment needs exactly this, and nothing guessed:
# which agent saw it, which login session, from which address, which process or file.
_ACTOR = ("pid", "exe", "user", "login_user", "session", "login_ip", "path", "sha256", "change")


def actor(payload: dict) -> dict:
    return {k: payload[k] for k in _ACTOR if payload.get(k) not in (None, "")}


def finding(rule: dict, host: str, subj: str, port: int | None, g: dict) -> dict:
    """The finding for one group of matches: {"n", "first", "last", "ingested", "event_id"}."""
    meta = rule["meta"]
    level = str(meta.get("level") or "medium").upper()
    sev = level if level in _LEVELS else "MEDIUM"
    sev = "INFO" if sev == "INFORMATIONAL" else sev
    rid = rule["rid"]
    network = rule["subject"] == "payload.remote_ip"
    short = subj if len(subj) <= 80 else subj[:77] + "..."
    ev = {"rule_file": rule["file"], "rule_source": rule["source"], "matches": g["n"], "level": level,
          "subject": subj[:2000], "first_event_at": g["first"].isoformat(),
          "last_event_at": g["last"].isoformat(), "first_ingested_at": g["ingested"].isoformat(),
          "event_id": g["event_id"]}
    if g.get("agent"):
        ev.update(agent_id=g["agent"], actor=g.get("actor") or {})
    if network:
        ev.update(remote_ip=subj, remote_port=port)
    return {
        "asset_id": host, "domain": rule["domain"], "rule_id": rid,
        "title": f"Sigma: {meta.get('title')}" + (f" ({subj}:{port})" if network else f" [{short}]"),
        "description": meta.get("description"), "severity": sev,
        "source_tool": "sigma", "raw_ref": str(meta.get("id")),
        "dedup_key": db.fp(host, "sigma", rid),
        "observable_key": db.observable_key(host, subj, port) if network and subj != _OTHER else None,
        "port": port,
        # Subject in the fingerprint: two peers / command lines stay two rows. Network rules
        # keep the pre-item-49 fingerprint, so existing findings are updated.
        "fingerprint": (db.fp("sigma", host, "network", rid, subj, port) if network
                        else db.fp("sigma", host, rule["domain"], rid, subj)),
        "attack": _technique(meta.get("tags", [])), "threat_intel": None, "evidence": ev,
    }


WEAK = {"file": "vyrex/weak-signals", "rid": "sigma.c0de5e55", "domain": "endpoint", "source": "vyrex",
        "meta": {"title": "Several Weak Signals in One Session", "id": "c0de5e55-0d73-4a11-9d0b-7a5c1f0e7301",
                 "level": "medium", "tags": ["attack.execution"],
                 "description": "One login session matched at least three different low-severity rules, with at least "
                                "three different programs, within five minutes. Each is ordinary alone; together they look like someone working through a host."}}


def correlation_finding(rule: dict, c: dict) -> dict:
    """One finding per host, rule, session and day (session numbers restart at boot)."""
    meta, first = rule["meta"], datetime.fromtimestamp(c["times"][0], timezone.utc)
    last = datetime.fromtimestamp(c["times"][-1], timezone.utc)
    rid, subj = rule["rid"], f"session {c['session']} from {first:%Y-%m-%d}"
    return {"asset_id": c["host"], "domain": rule["domain"], "rule_id": rid,
            "title": f"Sigma: {meta['title']} [{subj}]", "description": meta.get("description"),
            "severity": str(meta.get("level")).upper(), "source_tool": "sigma", "raw_ref": str(meta["id"]),
            "dedup_key": db.fp(c["host"], "sigma", rid), "observable_key": None, "port": None,
            "fingerprint": db.fp("sigma", c["host"], rule["domain"], rid, subj),
            "attack": _technique(meta.get("tags", [])), "threat_intel": None,
            "evidence": {"rule_file": rule["file"], "rule_source": rule["source"],
                         "matches": len(c["times"]), "level": str(meta.get("level")).upper(), "subject": subj,
                         "session": c["session"], "signals": c["values"][:20], "commands": [x[:300] for x in c["labels"]],
                         "first_event_at": first.isoformat(), "last_event_at": last.isoformat()}}


class Detector:
    """Matches events once and keeps the groups they fall in, so a pass costs only what is new."""

    def __init__(self, rules: tuple[dict, ...]):
        self.rules = rules
        self.by_kind: dict[str, list[dict]] = {}
        self.groups: dict[tuple, dict] = {}                # (rule file, host, subject, port) -> group
        self.subjects: dict[tuple, set] = {}               # (rule file, host) -> subjects seen
        self.signals: dict[str, list[tuple]] = {}          # correlation rule file -> rows
        self.changed: set[tuple] = set()
        self.matches: list[tuple] = []                     # (group key, event time) since the last drain
        self.audited: dict[tuple, datetime] = {}           # (host, path) -> last file audit_event
        self.newest = datetime.min.replace(tzinfo=timezone.utc)
        self._by_file = {r["file"]: r for r in rules}

    def _rules_for(self, kind: str) -> list[dict]:
        if kind not in self.by_kind:
            self.by_kind[kind] = [r for r in self.rules if r["kinds"] is None or kind in r["kinds"]]
        return self.by_kind[kind]

    def feed(self, event_id: str, kind: str, host: str, collected: datetime, ingested: datetime, payload: dict,
             agent: str | None = None) -> list[dict]:
        """Match one event; returns the rules that fired."""
        path = payload.get("path")
        if kind == "audit_event" and "change" in payload:
            self.audited[(host, path)] = collected
        elif kind == "fim_event" and (str(path).endswith((".dpkg-new", ".dpkg-tmp"))
                                      or collected - self.audited.get((host, path), datetime.min.replace(tzinfo=timezone.utc)) < _SAME_CHANGE):
            return []  # the kernel already reported this change, with the program that made it
        view = matcher.View(kind, host, payload)
        fired = [r for r in self._rules_for(kind) if r["test"](view)]
        self.newest = max(self.newest, collected)
        for r in fired:
            self._signal(r, host, collected, view)
            if "x_correlation" in r["meta"]:
                continue  # its events are ordinary; only a cluster of them is a finding
            network = r["subject"] == "payload.remote_ip"
            subj = view.raw.get(r["subject"]) or view.raw.get("payload.path") or "(none)"
            port = payload.get("remote_port") if network else None
            seen = self.subjects.setdefault((r["file"], host), set())
            if (subj, port) not in seen and len(seen) >= _SUBJECTS_PER_HOST:
                subj, port = _OTHER, None
            else:
                seen.add((subj, port))
            key = (r["file"], host, subj, port)
            g = self.groups.setdefault(key, {"n": 0, "first": collected, "last": collected,
                                             "ingested": ingested, "event_id": str(event_id)})
            g["n"] += 1
            if collected < g["first"]:
                g.update(first=collected, event_id=str(event_id))
            if collected >= g["last"]:
                g["actor"], g["agent"] = actor(payload), agent
            g["last"], g["ingested"] = max(g["last"], collected), min(g["ingested"], ingested)
            self.changed.add(key)
            if TRACE:
                self.matches.append((key, collected))
        return fired

    def _signal(self, rule: dict, host: str, when: datetime, view: matcher.View) -> None:
        x, session = rule["meta"].get("x_correlation"), view.raw.get("payload.session")
        low = str(rule["meta"].get("level")).lower() == "low"
        if session is None or not (x or low):
            return
        label = view.raw.get("payload.cmdline") or view.raw.get("payload.path") or ""
        if low and correlate.program(label) in correlate.HEALTH_CHECKS:
            return
        value = view.raw.get(x["field"]) if x else rule["file"]
        self.signals.setdefault(rule["file"] if x else WEAK["file"], []).append(
            (when.timestamp(), host, session, value, label))

    def correlations(self) -> list[tuple[dict, dict]]:
        """(rule, cluster) for every x_correlation rule, then for weak signals (correlate.py)."""
        out = []
        for name, rows in self.signals.items():
            rule = self._by_file.get(name, WEAK)
            x = rule["meta"].get("x_correlation") or {"timespan_s": correlate.WEAK_WINDOW_S,
                                                      "distinct": correlate.WEAK_MIN_RULES}
            out += [(rule, c) for c in correlate.clusters(rows, x["timespan_s"], x["distinct"],
                                                       programs=1 if name in self._by_file else correlate.WEAK_MIN_PROGRAMS)]
        return out

    def drain(self) -> list[dict]:
        """Findings that are new or changed since the last call."""
        out = [finding(self._by_file[k[0]], *k[1:], self.groups[k]) for k in sorted(self.changed, key=str)]
        self.changed.clear()
        return out + [correlation_finding(r, c) for r, c in self.correlations()]

    def prune(self) -> None:
        """Forget what has been quiet for _KEEP: findings stay in the database."""
        if self.newest.year < 2:
            return
        old = self.newest - _KEEP
        for k in [k for k, g in self.groups.items() if g["last"] < old]:
            del self.groups[k]
            self.subjects.get(k[:2], set()).discard(k[2:])
        self.subjects = {k: v for k, v in self.subjects.items() if v}
        self.audited = {k: t for k, t in self.audited.items() if t >= old}
        self.signals = {n: kept for n, rows in self.signals.items()
                        if (kept := [r for r in rows if r[0] >= old.timestamp()])}


_state: dict = {"detector": None, "rules": None, "seen": {}, "clusters": set()}


def _trace(det: Detector, found: list[dict]) -> None:
    """Detection measurements only (SIGMA_TRACE=file): one line per matched event, written after
    its finding is stored, so a scorer can tell which events a finding stands for and when."""
    now = datetime.now(timezone.utc).isoformat()
    by_print = {f["fingerprint"]: f for f in found}
    rows = []
    for key, at in det.matches:
        f = finding(det._by_file[key[0]], *key[1:], det.groups[key])
        if f["fingerprint"] in by_print:
            rows.append((f, at.isoformat()))
    for f in found:
        ev = f["evidence"]
        if "session" in ev and (f["fingerprint"], ev["last_event_at"]) not in _state["clusters"]:
            _state["clusters"].add((f["fingerprint"], ev["last_event_at"]))
            rows.append((f, ev["last_event_at"]))
    det.matches.clear()
    with open(TRACE, "a", encoding="utf-8") as out:
        for f, at in rows:
            out.write(json.dumps({"stored_at": now, "event_at": at, "host": f["asset_id"], "fingerprint": f["fingerprint"],
                                  "severity": f["severity"], "rule": f["evidence"]["rule_file"]}) + "\n")


def run(pg, ts, lookback: str | None = None) -> int:
    """One pass over telemetry not matched yet. lookback bounds how far back it looks ("15m"):
    an event that reaches the store late, within that time, is still matched."""
    base, stats = load_rules()
    rules = site_rules.effective(pg, base, RULES_DIR)
    st = _state
    if st["rules"] is not rules or not lookback:   # changed rules, or a one-off pass: start afresh
        st.update(detector=Detector(rules), rules=rules, seen={})
        log.info("sigma: %d rules run (%d shipped, %d unsupported, %d disabled)", len(rules), stats["ok"], stats["unsupported"], stats["disabled"])
    det, seen, n = st["detector"], st["seen"], 0
    try:
        for row in db.new_events(ts, lookback, seen):
            det.feed(row["event_id"], row["kind"], row["host_id"], row["collected_at"], row["ingested_at"], row["payload"],
                     row.get("agent_id"))
            n += 1
        found = det.drain()
        for host in {f["asset_id"] for f in found}:
            db.ensure_asset(pg, host)
        for f in found:
            db.upsert_finding(pg, f)
        if TRACE:
            _trace(det, found)
        if lookback:
            det.prune()
    except Exception:
        st["rules"] = None   # some matches may not be stored: the next pass reads the window again
        raise
    log.info("sigma: %d new event(s), %d finding(s) written", n, len(found))
    return len(found)
