"""What this installation is made of, as it is now: the stages an event passes, the tools that feed
it, how it is cut off from the internet, and how long it keeps what.

The console showed all of this as fixed text until 2026-12-27: "workers active" with the workers
switched off, "SEALED" on a server that had a route to the internet, "backups daily" where no backup
was ever made. Everything here is looked up, and what cannot be known from here says so.
"""
from __future__ import annotations

import asyncio
import os
import socket
import time

from fastapi import APIRouter

from .. import db, selfcheck
from ..config import settings
from . import freshness

router = APIRouter(tags=["system"])
VERIFIED_DAYS = 8            # an older `make airgap-verify` says nothing about today
SEALED_BY_DESIGN = ("feed-sync", "mirror-sync")      # the two that may reach the internet

# key, name, what it is, the kind of event only it sends, how it is connected
TOOLS = (
    ("agent", "Endpoint agent", "processes, files, connections, packages", None, "make agent-run"),
    ("suricata", "Suricata", "network attack signatures", "ids_alert", "sensor-bridge"),
    ("zeek", "Zeek", "what the network talks about", "traffic_metadata", "sensor-bridge"),
    ("falco", "Falco", "system calls in containers", "runtime_alert", "sensor-bridge"),
    ("wazuh", "Wazuh", "file changes and CIS checks of a Wazuh manager", "scan_finding", "wazuh-bridge"),
    ("trivy", "Trivy", "known holes in packages and images", None, "make scan"),
    ("nuclei", "Nuclei", "holes that answer over the network", None, "make scan"),
    ("misp", "MISP", "addresses, domains and files known to be bad", None, "MISP_URL"),
    ("sigma", "Sigma rules", "attack patterns in the events", None, "always on"),
    ("attack", "ATT&CK mapping", "names the technique of a finding", None, "built in"),
)


def _events() -> dict[str, dict]:
    """Per tool: seconds since its last event, how many today (counted to 10 000), and what the
    sensor bridge last said about the tool's own log. One index look-up each, whatever is stored."""
    import psycopg
    out: dict[str, dict] = {}
    with psycopg.connect(settings.timescale_dsn, connect_timeout=3, options="-c statement_timeout=8000") as c:
        for key, _, _, kind, _ in TOOLS:
            if not kind:
                continue
            own = "AND payload->>'log' IS DISTINCT FROM 'sensor_feed'" if key == "zeek" else ""
            last = c.execute(f"SELECT extract(epoch FROM now() - ingested_at)::float FROM telemetry_raw WHERE kind = %s {own} ORDER BY ingested_at DESC LIMIT 1", (kind,)).fetchone()
            day = c.execute(f"SELECT count(*) FROM (SELECT 1 FROM telemetry_raw WHERE kind = %s {own} AND ingested_at > now() - interval '24 hours' LIMIT 10001) x", (kind,)).fetchone()
            out[key] = {"s": last[0] if last else None, "day": day[0]}
        feed = c.execute("SELECT payload->'quiet_s', extract(epoch FROM now() - ingested_at)::float FROM telemetry_raw WHERE kind = 'traffic_metadata' "
                         "AND payload->>'log' = 'sensor_feed' AND ingested_at > now() - interval '7 days' ORDER BY ingested_at DESC LIMIT 1").fetchone()
        for key, quiet in ((feed[0] or {}) if feed else {}).items():
            out.setdefault(key, {"s": None, "day": 0}).update(log=quiet, told=feed[1])
    return out


def sensor_state(key: str, e: dict) -> tuple[str, str]:
    """Is this sensor alive? Its own log says it; an alert that has not come says nothing."""
    ago, seen = selfcheck._ago, ""
    if e.get("s") is not None:
        seen = f"last {'record' if key == 'zeek' else 'alert' if key != 'wazuh' else 'message'} {ago(e['s'])} ago" + (f", {'more than 10000' if e['day'] > 10000 else e['day']} today" if e["day"] else "")
    if "told" in e:
        if e["told"] > 600:
            return "off", f"nothing from the sensor bridge for {ago(e['told'])}"
        limit = selfcheck.SENSOR_QUIET_S.get(key)
        if limit and e["log"] > limit:
            return "off", f"it has written nothing for {ago(e['log'])}"
        return "on", (f"writing its log{', ' + seen if seen else ', no alert yet'}" if limit else seen or "connected, no alert yet")
    if key == "wazuh" and seen:
        return ("on" if e["s"] < 3 * 3600 else "off"), seen
    return ("unknown", seen + "; its sensor bridge is not running") if seen else ("none", "")


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def way_out(table: str) -> bool:
    """Is there a default route in this /proc/net/route? Without one no packet can leave the network."""
    for line in table.splitlines()[1:]:
        f = line.split()
        if len(f) > 7 and f[1] == "00000000" and f[7] == "00000000" and int(f[3], 16) & 2:
            return True
    return False


async def air_gap() -> dict:
    """Passive: nothing is sent out to find out whether something could be."""
    route = None
    try:
        with open("/proc/net/route") as f:
            route = way_out(f.read())
    except (OSError, ValueError):
        pass
    k8s = bool(os.environ.get("KUBERNETES_SERVICE_HOST"))
    row = await db.fetch_one("SELECT at, detail, extract(epoch FROM now() - at)::float AS s FROM heartbeats WHERE name = 'airgap'")
    told = (row or {}).get("detail") or {}
    fresh = bool(row) and row["s"] < VERIFIED_DAYS * 86400
    if route and not k8s:
        state, why = "open", ("This server has a route to the outside: it runs on an ordinary Docker network. VYREX does not use it, but nothing prevents it. "
                              "Start it with docker-compose.airgap.yml to cut the route.")
    elif fresh and told.get("ok") is False:
        state, why = "open", "The last check found programs that can reach the outside: " + ", ".join(x["service"] for x in told.get("open") or []) + "."
    elif fresh:
        state, why = "sealed", f"Checked {selfcheck._ago(row['s'])} ago: a test connection from inside failed, and all {len(told.get('sealed') or [])} running programs were on the closed network."
    elif k8s:
        state, why = "unknown", "Kubernetes decides this with its network policy, which cannot be seen from here. Check it with deploy/smoke/k3d-full-install.sh or your cluster's tools."
    elif route is False:
        state, why = "sealed", "This server has no route to the outside. The other programs were not checked" + (" in the last week" if row else "") + ": run make airgap-verify."
    else:
        state, why = "unknown", "Not checked yet: run make airgap-verify."
    chosen = "slackgate" in (told.get("by_choice") or []) or bool(settings.slack_proxy) and slack.ready()
    if chosen and state == "sealed":
        why += " One way out is open because somebody set it up: alerts go to Slack, through a gate that refuses every other address."
    return {"state": state, "why": why, "way_to_slack": chosen, "route_out": route, "checked_at": (row or {}).get("at"), "sealed": told.get("sealed") or [],
            "open": told.get("open") or [], "allowed": list(SEALED_BY_DESIGN)}


async def tools() -> list[dict]:
    try:
        events = await asyncio.to_thread(_events) if settings.timescale_dsn else {}
        store = True
    except Exception:  # noqa: BLE001 - the store has its own line; no store is not a silent sensor
        events, store = {}, False
    found = {r["source_tool"]: r for r in await db.fetch(
        "SELECT source_tool, count(*) AS n, extract(epoch FROM now() - max(last_seen))::float AS s FROM findings GROUP BY 1")}
    scans = {r["tool"]: r for r in await db.fetch(
        "SELECT tool, count(*) AS n, extract(epoch FROM now() - max(uploaded_at))::float AS s FROM scan_imports GROUP BY 1")}
    agents = await db.fetch_one("""SELECT count(*) AS n, count(*) FILTER (WHERE c.seen_at > now() - interval '5 minutes') AS up, extract(epoch FROM now() - max(c.seen_at))::float AS s
                                     FROM agent_clock c LEFT JOIN agent_credentials k USING (agent_id) WHERE k.revoked_at IS NULL""") or {}
    misp = await db.fetch_one("SELECT count(*) AS n, extract(epoch FROM now() - max(seen_at))::float AS s, "
                              "count(*) FILTER (WHERE event_info ILIKE '%%lab fixture%%') AS fixture FROM misp_indicators") or {}
    rules = await db.fetch_one("SELECT count(*) FILTER (WHERE running) AS n FROM sensor_rules") or {}
    detector = await db.fetch_one("SELECT extract(epoch FROM now() - at)::float AS s FROM heartbeats WHERE name = 'detection'")
    ago = selfcheck._ago
    out = []
    for key, name, role, kind, how in TOOLS:
        n = (found.get(key) or {}).get("n", 0)
        state, now = "none", f"not connected here ({how})"
        if key == "agent":
            up, all_ = agents.get("up") or 0, agents.get("n") or 0
            if all_:
                state, now = ("on" if up == all_ else "part" if up else "off"), f"{up} of {all_} answering" + ("" if up else f", last {ago(agents['s'])} ago")
        elif kind:
            state, said = sensor_state(key, events.get(key) or {}) if store else ("unknown", "the event store does not answer")
            now = said or now
        elif key in ("trivy", "nuclei"):
            s = scans.get(key) or found.get(key)
            if s and s["s"] is not None:
                state, now = ("on" if s["s"] < 31 * 86400 else "off"), ("last report " if key in scans else "last seen ") + ago(s["s"]) + " ago"
        elif key == "misp":
            if misp.get("n"):
                sample = misp.get("fixture") or 0
                state, now = "on", f"{misp['n']} indicators" + (f", {sample} of them samples" if sample else "") + f", newest {ago(misp['s'])} old"
        elif key == "sigma":
            alive = bool(detector) and detector["s"] < 120
            if rules.get("n"):
                state, now = ("on", f"{rules['n']} rules running") if alive else ("off", f"{rules['n']} rules loaded, the detector has stopped")
        else:
            state, now = "on", "a table that ships with VYREX; no OpenCTI server is asked"
        out.append({"key": key, "name": name, "role": role, "state": state, "now": now, "findings": n})
    return out


async def stages() -> list[dict]:
    """The way of an event. The answers of the self-check are used, so two pages never disagree."""
    known = {r["name"]: r for r in (await selfcheck.status())["checks"]}

    def say(name: str) -> tuple[str, str]:
        r = known.get(name)
        return ("unknown", "not looked at yet") if r is None else ("unknown" if r["ok"] is None else "on" if r["ok"] else "off", r["detail"])
    door = next((w.strip() for w in settings.cert_watch.split(",") if w.strip()), "")
    host, _, port = door.rpartition(":")
    up = await asyncio.to_thread(_port_open, host, int(port)) if host and port.isdigit() else None
    fresh = await freshness.freshness()
    lag = fresh["forecast_lag_days"]
    scored = await db.fetch_one("SELECT count(*) AS n, count(*) FILTER (WHERE risk_score IS NOT NULL) AS scored, "
                                "count(*) FILTER (WHERE (consensus->>'n_tools')::int > 1) AS agreed FROM findings") or {}
    n, done = scored.get("n") or 0, scored.get("scored") or 0
    rows = [("feeds", "Vulnerability data", *(("off", "never imported") if lag is None else ("part", "samples only: make feeds-sync FULL=1") if fresh["sample"]
                                                 else ("part", f"only {fresh['cves']:,} CVEs: make feeds-sync FULL=1") if fresh["partial"]
                                                 else (say("feeds")[0] if "feeds" in known else "on", f"{lag:.0f} days old")), "KEV, EPSS, NVD and exploit lists"),
            ("door", "Agents' door", "unknown" if up is None else "on" if up else "off", "answers" if up else "not watched" if up is None else "does not answer", "certificates on both sides"),
            ("queue", "Message queue", *say("nats"), "keeps events for 7 days if the rest is down"),
            ("store", "Event store", *say("events" if "events" in known else "timescale"), "writes every event, once"),
            ("detector", "Detector", *say("detection"), "rules, indicators, decoys"),
            ("scoring", "Scoring", say("scoring")[0], f"{done} of {n} findings scored", "ten factors, 0 to 100"),
            ("fusion", "Fusion", "on" if n else "unknown", f"{scored.get('agreed') or 0} seen by two tools or more", "the same hole found twice is one line")]
    return [{"key": k, "name": a, "state": s, "now": d, "role": r} for k, a, s, d, r in rows]


async def keeping() -> list[dict]:
    """How long what is kept, from the settings that decide it."""
    b = await db.fetch_one("SELECT detail, extract(epoch FROM now() - at)::float AS s FROM heartbeats WHERE name = 'backup'")
    days = settings.telemetry_retention_days
    return [{"what": "Raw events", "how": f"{days} days, then deleted" if settings.telemetry_purge else f"never deleted (TELEMETRY_PURGE=true deletes them after {days} days)"},
            {"what": "Events waiting in the queue", "how": "7 days"},
            {"what": "Findings, cases, decisions, both logs", "how": "kept"},
            {"what": "Last backup", "how": f"{selfcheck._ago(b['s'])} ago" if b else "none was ever made (make backup)"}]


_kept: dict = {"at": 0.0, "answer": None}


@router.get("/platform", summary="The stages, tools, air gap and retention of this installation, looked up now")
async def platform() -> dict:
    """At most one real look every 10 seconds: several open consoles must not multiply it."""
    if _kept["answer"] is None or time.monotonic() - _kept["at"] > 10:
        a, b, c, d = await asyncio.gather(stages(), tools(), air_gap(), keeping())
        _kept.update(at=time.monotonic(), answer={"stages": a, "tools": b, "air_gap": c, "keeping": d})
    return _kept["answer"]
