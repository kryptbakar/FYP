"""Is VYREX itself all right? Asked every minute by the duty loop, told to people when the answer is no.

An intruder's first move is often to stop the thing that watches them. Until 2026-12-27 nothing in
VYREX said anything when an agent went silent, when the detector stopped, or when a store was down:
it was only visible to somebody who happened to open the right page.

Each check has a state that is kept. People are told once when it turns bad (after `hold` seconds,
so a restart is not an alarm) and once when it is good again.
"""
from __future__ import annotations

import asyncio
import shutil
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import NamedTuple

from . import analyst, audit, db, mailbox
from .attention import ATTACK_SQL, OPEN_SQL, RANK_SQL, WHEN_SQL, plain
from .config import settings

DDL = """
CREATE TABLE IF NOT EXISTS self_checks (
    name text PRIMARY KEY, what text NOT NULL, ok boolean NOT NULL, severity text NOT NULL, title text NOT NULL, detail text NOT NULL,
    since timestamptz NOT NULL DEFAULT now(), checked_at timestamptz NOT NULL DEFAULT now(), told_key text);
"""
STARTED = time.monotonic()
# Suricata writes statistics every few seconds, Zeek every connection. Falco only writes alerts: its silence says nothing.
SENSOR_QUIET_S = {"suricata": 900, "zeek": 3600}


class Check(NamedTuple):
    name: str               # "agent:vyrex-agent-01"
    what: str               # what is looked at, in words
    ok: bool | None         # None: cannot be judged now, the last answer stays
    detail: str
    title: str = ""         # the alert's title when it is bad
    severity: str = "high"
    hold: int = 0           # seconds it must stay bad before anybody is told


def _ago(s: float) -> str:
    return f"{s:.0f} seconds" if s < 120 else f"{s / 60:.0f} minutes" if s < 7200 else f"{s / 3600:.0f} hours" if s < 172800 else f"{s / 86400:.0f} days"


def _telemetry(dsn: str) -> list[tuple]:
    """(host, seconds since its last event) of every machine that reported regularly in the last day."""
    import psycopg
    with psycopg.connect(dsn, connect_timeout=3, options="-c statement_timeout=8000") as c:
        return c.execute("""SELECT host_id, extract(epoch FROM now() - max(ingested_at))::float FROM telemetry_raw
                             WHERE ingested_at > now() - interval '24 hours'
                             GROUP BY host_id HAVING count(DISTINCT date_trunc('minute', ingested_at)) >= 5""").fetchall()


async def machines() -> list[Check]:
    """Every agent that reported in the last day. Silent on both of its channels: it is off, cut off
    or stopped. Alive but sending no events: it can be ordered about and sees nothing."""
    limit = settings.agent_silent_min * 60
    if time.monotonic() - STARTED < limit:            # after a restart the agents get time to come back
        return []
    try:
        events = {h: s for h, s in await asyncio.to_thread(_telemetry, settings.timescale_dsn)} if settings.timescale_dsn else {}
        told = True
    except Exception:  # noqa: BLE001 - the store has its own check; no store is not a silent agent
        events, told = {}, False
    asks = await db.fetch("""
        SELECT COALESCE(k.host_id, c.agent_id) AS host, extract(epoch FROM now() - c.seen_at)::float AS s FROM agent_clock c
          LEFT JOIN agent_credentials k USING (agent_id) WHERE k.revoked_at IS NULL AND c.seen_at > now() - interval '24 hours'""")
    asked = {r["host"]: r["s"] for r in asks}
    hosts = sorted(asked.keys() | events.keys())
    stopped = [h for h in events if events[h] > limit]
    out = []
    if events and len(stopped) == len(events) and any(s < limit for s in asked.values()):
        out.append(Check("events", "New events are being stored", False, f"No event of any machine was stored for {_ago(min(events.values()))}, and agents are up.",
                         "No events are being stored: detection is blind", "critical"))
        stopped = []
    elif events and len(stopped) < len(events):       # all of them silent, and their agents too: said per machine
        out.append(Check("events", "New events are being stored", True, f"the newest is {_ago(min(events.values()))} old"))
    for h in hosts:
        quiet = min(x for x in (asked.get(h), events.get(h)) if x is not None)
        what = f"The agent of {h} reports"
        if quiet > limit and (told or h in asked):
            hot = await db.fetch_one(f"""SELECT f.title FROM findings f WHERE f.asset_id = %(h)s AND {OPEN_SQL} AND {ATTACK_SQL} AND {RANK_SQL} >= 4
                                           AND {WHEN_SQL} > now() - interval '3 hours' ORDER BY {WHEN_SQL} DESC LIMIT 1""", {"h": h})
            out.append(Check(f"agent:{h}", what, False,
                f"Nothing for {_ago(quiet)}. If nobody switched this machine off, treat it as an attack: stopping the agent is what an intruder does first."
                + (f" Shortly before: {plain(hot['title'])}." if hot else ""), f"{h} has gone silent", "critical" if hot else "high"))
        elif h in stopped:
            out.append(Check(f"agent:{h}", what, False, f"The agent answers but has sent no event for {_ago(events[h])}: attacks on it would not be seen.",
                             f"{h} answers but reports nothing"))
        else:
            out.append(Check(f"agent:{h}", what, True, f"last heard {_ago(quiet)} ago"))
    return out


async def parts() -> list[Check]:
    """The programs that find, score and answer. Each writes a heartbeat."""
    seen = {r["name"]: r for r in await db.fetch("SELECT name, detail, extract(epoch FROM now() - at)::float AS s FROM heartbeats")}
    out = []
    for name, what, limit, sev, title in (
            ("detection", "The detector looks for attacks", 120, "critical", "The detector has stopped: attacks are not being found"),
            ("engine", "The defense engine is running", 120, "critical", "The defense engine has stopped: nothing is answered automatically"),
            ("scoring", "New findings are given a score", 1800, "high", "Scoring has stopped: new findings have no rank")):
        b = seen.get(name)
        out.append(Check(name, what, bool(b) and b["s"] < limit, "it has never reported" if not b else f"last sign {_ago(b['s'])} ago", title, sev, 120))
    if mailbox.ready():
        b = await db.fetch_one("SELECT detail->>'error' AS e, extract(epoch FROM now() - at)::float AS s, extract(epoch FROM now() - (detail->>'ok_at')::timestamptz)::float AS ok FROM heartbeats WHERE name = 'mailbox'") or {}
        fine = not b.get("e") and b.get("s") is not None and b["s"] < 600
        out.append(Check("mailbox", "The mailbox for reported e-mails is read", fine, b.get("e") or (f"read {_ago(b['ok'])} ago" if fine else "nobody reads it: restart the api container"),
                         "Reported e-mails are not being read", "high", 300))
    if await db.fetch_one("SELECT 1 AS x FROM analyst_beat"):       # optional: only where it was ever installed
        s = await analyst.state()
        out.append(Check("analyst", "The AI analyst can work", s["ready"], s["why_not"] or f"model {s['model']}", "The AI analyst cannot work", "medium", 900))
    return out


def _ask_timescale() -> None:
    import psycopg
    with psycopg.connect(settings.timescale_dsn, connect_timeout=3) as c:
        c.execute("SELECT 1")


async def stores() -> list[Check]:
    from .routers import health

    async def timescale() -> tuple[bool, str]:
        try:
            await asyncio.to_thread(_ask_timescale)
            return True, "reachable"
        except Exception as e:  # noqa: BLE001 - any failure is the answer
            return False, (str(e).splitlines() or ["unreachable"])[0][:200]
    want = [("opensearch", "The search store (OpenSearch)", health._check_opensearch, "high", "search and hunting do not work"),
            ("nats", "The message queue (NATS)", health._check_nats, "critical", "no event gets through")]
    if settings.timescale_dsn:
        want.append(("timescale", "The event store (TimescaleDB)", timescale, "critical", "detection is blind"))
    got = await asyncio.gather(*(probe() for _, _, probe, _, _ in want))
    return [Check(name, f"{label} answers", ok, detail, f"{label} is down: {so}", sev, 120)
            for (name, label, _, sev, so), (ok, detail) in zip(want, got)]


QUEUE_LATE = 5000            # events: more than a busy minute of a small site


def judge_queue(streams: dict[str, dict], now: datetime) -> list[Check]:
    """From the broker's own figures: is every store being filled, and was any event given up?"""
    out = []
    readers = {c["name"]: c for c in (streams.get("TELEMETRY") or {}).get("consumer_detail") or []}
    for name, label, so in (("telemetry-workers", "event store", "detection sees old events"), ("telemetry-workers-search", "search store", "hunting and search miss the newest events")):
        c = readers.get(name)
        if c is None and not readers:
            continue                                    # another set-up (a lab stream with its own names)
        n = (c or {}).get("num_pending", 0) + (c or {}).get("num_ack_pending", 0)
        out.append(Check(f"queue:{name}", f"The {label} keeps up with the events", c is not None and n < QUEUE_LATE,
                         "nobody fills it: restart the nats and workers containers" if c is None else f"{n} waiting" if n else "nothing waits",
                         f"The {label} is behind: {so}", "high", 120))
    lost = (streams.get("TELEMETRY_DLQ") or {}).get("state") or {}
    if lost:
        n, last = lost.get("messages", 0), str(lost.get("last_ts") or "")[:19]
        age = (now - datetime.fromisoformat(last).replace(tzinfo=timezone.utc)).total_seconds() if n and last else None
        fresh = age is not None and age < 86400
        out.append(Check("queue:refused", "No event was refused today", not fresh, f"the newest {_ago(age)} ago, {n} in the last 30 days. The reasons are in the log of the workers container (dead-lettered)." if fresh
                         else f"none today, {n} in the last 30 days" if n else "none", "Events were refused and not stored", "medium"))
    return out


async def queue() -> list[Check]:
    """2 727 of 4 457 events had been given up on one machine before anybody could see it (2026-12-27)."""
    import httpx
    try:
        async with httpx.AsyncClient(timeout=4) as c:
            r = await c.get(f"http://{settings.nats_host}:{settings.nats_monitor_port}/jsz?streams=true&consumers=true")
            r.raise_for_status()
    except httpx.HTTPError:
        return []             # the broker has its own line; without its figures nothing is claimed
    return judge_queue({s["name"]: s for a in r.json().get("account_details") or [] for s in a.get("stream_detail") or []}, datetime.now(timezone.utc))


def _feeds(dsn: str) -> list[tuple]:
    import psycopg
    with psycopg.connect(dsn, connect_timeout=3, options="-c statement_timeout=8000") as c:
        return c.execute("""SELECT DISTINCT ON (host_id) host_id, payload->'quiet_s', extract(epoch FROM now() - ingested_at)::float FROM telemetry_raw
                             WHERE kind = 'traffic_metadata' AND payload->>'log' = 'sensor_feed' AND ingested_at > now() - interval '15 minutes'
                             ORDER BY host_id, ingested_at DESC""").fetchall()


async def sensors() -> list[Check]:
    """A network sensor that died looks exactly like a quiet network, unless its own log is watched.
    When the bridge itself is silent, `machines` says so about its host."""
    if not settings.timescale_dsn:
        return []
    out = []
    for host, quiet, _ in await asyncio.to_thread(_feeds, settings.timescale_dsn):
        for tool, limit in SENSOR_QUIET_S.items():
            if tool in (quiet or {}):
                s, name = float(quiet[tool]), tool.capitalize()
                out.append(Check(f"sensor:{tool}@{host}", f"{name} on {host} is watching the network", s <= limit,
                                 f"it wrote {_ago(s)} ago" if s <= limit else f"It has written nothing for {_ago(s)}. Attacks that only the network shows are not seen.",
                                 f"{name} has stopped: the network is not watched", "high", 120))
    return out


async def disk() -> list[Check]:
    d = await asyncio.to_thread(shutil.disk_usage, "/")
    free, share = d.free / 1e9, d.free / d.total
    return [Check("disk", "The disk has room", free > 5 and share > 0.05, f"{free:.0f} GB free ({share:.0%})",
                  "The disk is nearly full: VYREX will stop storing", "critical" if free < 2 else "high")]


async def chains() -> list[Check]:
    from .routers import compliance
    out = []
    for name, label, r in (("chain:actions", "action log", await asyncio.to_thread(audit.verify)),
                           ("chain:evidence", "evidence log", await compliance.verify())):
        ok = bool(r.get("ok"))
        out.append(Check(name, f"The {label} is unchanged", ok, f"{r.get('length', 0)} records verified" if ok else str(r.get("reason") or "it does not verify")[:300],
                         f"The {label} was changed or cut: treat it as tampering", "critical"))
    return out


def certificate_end(host: str, port: int) -> datetime:
    from cryptography import x509
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE        # read its date, trust nothing
    with socket.create_connection((host, port), timeout=4) as s, c.wrap_socket(s, server_hostname=host) as t:
        cert = x509.load_der_x509_certificate(t.getpeercert(binary_form=True))
    end = getattr(cert, "not_valid_after_utc", None)
    return end or cert.not_valid_after.replace(tzinfo=timezone.utc)


async def certificates() -> list[Check]:
    """The day they end every agent is refused at once, so it is said three weeks before."""
    out, now = [], datetime.now(timezone.utc)

    def judge(name: str, whose: str, end: datetime) -> Check:
        days = (end - now).total_seconds() / 86400
        return Check(name, f"The certificate of {whose} is valid", days > 21, f"until {end:%d %B %Y} ({days:.0f} days)",
                     f"The certificate of {whose} {'ends in ' + format(max(days, 0), '.0f') + ' days' if days > 0 else 'has ended'}",
                     "critical" if days < 3 else "high" if days < 10 else "medium")
    for where in (x.strip() for x in settings.cert_watch.split(",") if x.strip()):
        host, _, port = where.rpartition(":")
        try:
            out.append(judge(f"cert:{host}", host, await asyncio.to_thread(certificate_end, host, int(port))))
        except (OSError, ValueError):
            continue                         # not reachable: that is not a statement about its date
    for r in await db.fetch("SELECT agent_id, cert_ends FROM agent_clock WHERE cert_ends IS NOT NULL AND seen_at > now() - interval '1 day'"):
        out.append(judge(f"cert:agent:{r['agent_id']}", f"agent {r['agent_id']}", r["cert_ends"]))
    return out


async def knowledge() -> list[Check]:
    from .routers import freshness
    f = await freshness.freshness()
    lag = f["forecast_lag_days"]
    out = [] if lag is None else [Check("feeds", "The vulnerability data is real, complete and recent", not f["sample"] and not f["partial"] and lag <= settings.feeds_old_days,
        "Only the sample rows that ship with VYREX are loaded: most weaknesses on your machines are not found. Load the real lists with make feeds-sync FULL=1 (a sealed site: docs/AIRGAP.md, section 3)." if f["sample"]
        else f"Only {f['cves']:,} CVEs are loaded, the ones that changed lately: older weaknesses have no severity here. Load them all once with make feeds-sync FULL=1." if f["partial"]
        else f"the oldest feed ({f['oldest_forecast_feed']}) is {lag:.0f} days old",
        "The vulnerability data is only a sample" if f["sample"] else "Most known CVEs are not loaded" if f["partial"] else f"The vulnerability data is {lag:.0f} days old: import a new update", "medium")]
    b = await db.fetch_one("SELECT extract(epoch FROM now() - at)::float AS s FROM heartbeats WHERE name = 'backup'")
    first = await db.fetch_one("SELECT extract(epoch FROM now() - min(first_seen))::float AS s FROM assets")
    if b or (first and (first["s"] or 0) > 7 * 86400):
        ok = bool(b) and b["s"] < 8 * 86400
        out.append(Check("backup", "A backup was made this week", ok, f"the last one is {_ago(b['s'])} old" if b else "none was ever made",
                         "There is no backup from the last week" if b else "No backup was ever made", "medium"))
    return out


# what, seconds between looks
WHAT = ((machines, 60), (parts, 60), (stores, 60), (queue, 60), (sensors, 60), (disk, 600), (chains, 3600), (certificates, 3600), (knowledge, 3600))
_last: dict[str, float] = {}


async def keep(c: Check) -> int:
    """Store one answer and tell people when it changed. Returns how many messages that made."""
    from .duty import _note
    old = await db.fetch_one("SELECT ok, since, told_key, extract(epoch FROM now() - since)::float AS s FROM self_checks WHERE name = %(n)s", {"n": c.name})
    if c.ok is None:
        return 0
    changed = old is None or old["ok"] != c.ok
    await db.execute("""INSERT INTO self_checks (name, what, ok, severity, title, detail) VALUES (%(n)s, %(w)s, %(ok)s, %(s)s, %(t)s, %(d)s)
        ON CONFLICT (name) DO UPDATE SET what = EXCLUDED.what, ok = EXCLUDED.ok, severity = EXCLUDED.severity, title = EXCLUDED.title, detail = EXCLUDED.detail,
               checked_at = now(), since = CASE WHEN self_checks.ok = EXCLUDED.ok THEN self_checks.since ELSE now() END""",
        {"n": c.name, "w": c.what, "ok": c.ok, "s": c.severity, "t": c.title, "d": c.detail})
    told = (old or {}).get("told_key")
    if c.ok:
        if not told:
            return 0
        await db.execute("UPDATE notifications SET acknowledged = true WHERE dedup_key = %(k)s", {"k": told})
        await db.execute("UPDATE self_checks SET told_key = NULL WHERE name = %(n)s", {"n": c.name})
        return await _note(told + ":ok", "self_check", "low", f"All right again: {c.what}", c.detail, "self_check", c.name)
    if told or (0 if changed else old["s"]) < c.hold:
        return 0
    key = f"self:{c.name}:{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%S}"
    made = await _note(key, "self_check", c.severity, c.title, c.detail, "self_check", c.name)
    await db.execute("UPDATE self_checks SET told_key = %(k)s WHERE name = %(n)s", {"n": c.name, "k": key})
    return made


async def run() -> int:
    clock, told, broken = time.monotonic(), 0, []
    for job, every in WHAT:
        if clock - _last.get(job.__name__, -1e9) < every:
            continue
        _last[job.__name__] = clock
        try:
            found = await job()
            for c in found:
                told += bool(await keep(c))
        except Exception as e:  # noqa: BLE001 - one check that breaks must not switch off the others
            broken.append(f"{job.__name__}: {type(e).__name__}: {e}")
            continue
        if job is machines and found:         # an agent that was taken away is no longer watched
            await db.execute("DELETE FROM self_checks WHERE (name LIKE 'agent:%%' OR name LIKE 'cert:agent:%%') AND checked_at < now() - interval '2 days'", {})
    if broken:
        raise RuntimeError("; ".join(broken))        # the duty loop shows it
    return told


def _too_old(name: str, seconds: float) -> bool:
    """Was it due again long ago? The looks that take a minute, against those that take an hour."""
    slow = name.startswith(("chain:", "cert:")) or name in ("feeds", "backup")
    return seconds > (3 * 3600 if slow else 1800 if name == "disk" else 600)


async def status() -> dict:
    rows = await db.fetch("SELECT name, what, ok, severity, title, detail, since, checked_at, extract(epoch FROM now() - checked_at)::float AS age "
                          "FROM self_checks ORDER BY ok, name")
    for r in rows:
        age = r.pop("age")
        if r["ok"] and _too_old(r["name"], age):
            # "New events are being stored" stayed green for hours after every agent had gone silent,
            # because then nobody could say. An old yes is shown as what it is: not known.
            r["ok"], r["detail"] = None, f"cannot be told now; {_ago(age)} ago: {r['detail']}"
        if r["ok"] is not False:
            r["title"] = r["severity"] = ""       # they describe the fault, and there is none
    rows.sort(key=lambda r: (r["ok"] is not False, r["ok"] is not None))
    bad = [r for r in rows if r["ok"] is False]
    return {"ok": not bad, "looked_at": len(rows), "problems": bad, "checks": rows}
