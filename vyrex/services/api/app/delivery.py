"""Getting an alert out of VYREX: to a mail server, a chat webhook or any program's webhook.

Every (notification, channel) pair is one row in alert_deliveries. It is sent once, tried again
with growing pauses when it fails, and given up on after MAX_TRIES. Before this, e-mail and chat
alerts were only ever marked "queued", and each dispatch sent the same open alerts again.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import smtplib
import socket
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from urllib.parse import urlsplit

import httpx

from . import db, slack
from .config import settings

log = logging.getLogger("api.delivery")

CHANNEL_TYPES = ("webhook", "email", "slack")
MAX_TRIES = 6
WAIT_MIN = (1, 5, 15, 60, 240)       # minutes before the 2nd, 3rd ... try
DIGEST_OVER = 5                      # more than this for one mailbox or chat at once becomes one message
N8N_CHANNEL = "http://n8n:5678/webhook/vyrex-alert"     # seeded by schema.py
_LOCK = 0x56595245_4D41494C
_SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


# ------------------------------------------------------------------ where may an alert go? ---
def _local(host: str) -> str | None:
    """None if every address of `host` is on this site, else why not. An alert names hosts, holes and
    attacks, so it must not leave an air-gapped site because someone pasted a cloud webhook."""
    try:
        found = {ipaddress.ip_address(i[4][0].split("%")[0]) for i in socket.getaddrinfo(host, None)}
    except (OSError, ValueError):
        return f"the name '{host}' cannot be found from the server"
    for ip in found:
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return f"'{host}' is {ip}, which is not an address of a server"
        if not (ip.is_private or ip.is_loopback):
            return f"'{host}' is {ip}, outside this site; alerts stay inside (ALERT_ALLOW_PUBLIC=true changes that)"
    return None


def target_problem(kind: str, target: str) -> str | None:
    """What is wrong with this address for this kind of channel, or None."""
    t = (target or "").strip()
    if kind == "email":
        names = [x.strip() for x in t.split(",") if x.strip()]
        if not names or any(x.count("@") != 1 or x.startswith("@") or x.endswith("@") or any(c.isspace() or c in "<>\"" for c in x) for x in names):
            return "an e-mail channel needs one or more addresses, for example soc@site.local"
        return None
    u = urlsplit(t)
    if u.scheme not in ("http", "https") or not u.hostname:
        return f"a {kind} channel needs an http:// or https:// address"
    return None


# ------------------------------------------------------------------------------- the three ways ---
def _mail(to: str, subject: str, body: str, sender: str | None = None, headers: dict | None = None) -> str:
    if not settings.smtp_host:
        raise RuntimeError("no mail server is set for this site (SMTP_HOST)")
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender or settings.smtp_from, to, " ".join(subject.split())[:200]
    m["Date"], m["Message-ID"] = formatdate(localtime=False), make_msgid(domain="vyrex.local")
    for k, v in (headers or {}).items():
        m[k] = v
    m.set_content(body)
    ctx = ssl.create_default_context(cafile=settings.smtp_ca or None)
    cls = smtplib.SMTP_SSL if settings.smtp_tls == "tls" else smtplib.SMTP
    with cls(settings.smtp_host, settings.smtp_port, timeout=10, **({"context": ctx} if settings.smtp_tls == "tls" else {})) as s:
        if settings.smtp_tls == "starttls":
            s.starttls(context=ctx)
        if settings.smtp_user:
            s.login(settings.smtp_user, settings.smtp_password)
        refused = s.send_message(m)
    if refused:
        raise RuntimeError(f"the mail server refused {', '.join(refused)}")
    return f"accepted by the mail server {settings.smtp_host}"


async def _post(url: str, body: dict) -> str:
    if not settings.alert_allow_public and (why := await asyncio.to_thread(_local, urlsplit(url).hostname or "")):
        raise RuntimeError(why)
    # No redirects: the address was checked, the place it points to was not.
    async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
        r = await client.post(url, json=body)
    if r.status_code >= 300:
        raise RuntimeError(f"HTTP {r.status_code} from {urlsplit(url).netloc}")
    return f"HTTP {r.status_code}"


def _text(items: list[dict]) -> str:
    return "\n\n".join(f"[{(i['severity'] or 'info').upper()}] {i['title']}\n{i['body'] or ''}".rstrip()
                       + (f"\n{i['at']:%Y-%m-%d %H:%M} UTC" if i.get("at") else "") for i in items)


async def send(channel: dict, subject: str, items: list[dict]) -> tuple[bool, str]:
    """(did it get there, what happened). Never raises."""
    try:
        if channel["type"] == slack.TYPE:
            return True, await slack.deliver(items)
        if channel["type"] == "email":
            return True, await asyncio.to_thread(_mail, channel["target"], f"[VYREX] {subject}", _text(items) + "\n\nSent by VYREX.")
        if channel["type"] == "slack":
            return True, await _post(channel["target"], {"text": f"*{subject}*\n{_text(items)}"})
        i = items[0]
        return True, await _post(channel["target"], {"subject": subject, "severity": i["severity"], "body": i["body"],
                                                     **{k: i[k] for k in ("id", "kind", "ref_type", "ref_id") if i.get(k) is not None}})
    except httpx.ReadTimeout as e:
        # n8n answers a webhook only when the run starts, and runs wait for their turn. It has the alert:
        # sending it again opened the same case twice (seen 2026-12-27).
        if channel.get("target") == N8N_CHANNEL:
            return True, "handed over; n8n is busy and starts it when it is its turn"
        return False, type(e).__name__
    except Exception as e:  # noqa: BLE001 - an unreachable channel is a result, not a crash
        return False, (str(e) or type(e).__name__)[:300]


# --------------------------------------------------------------------------- the delivery queue ---
def wanted(rule: dict, note: dict) -> bool:
    return (_SEV.get((note["severity"] or "").lower(), 0) >= _SEV.get((rule["min_severity"] or "high").lower(), 3)
            and (not rule["kind"] or rule["kind"] in ("any", note["kind"])))


_absent: dict = {"at": -1e9, "ids": frozenset()}


async def absent(every: float = 30.0) -> frozenset:
    """The n8n channel ships with every installation, also with those that run no n8n. There its name
    does not exist and nothing was ever delivered: nothing is sent and nothing is counted as failed.
    The day n8n is installed the name exists and the alerts of the last hour go to it."""
    now = asyncio.get_running_loop().time()
    if 0 <= now - _absent["at"] < every:
        return _absent["ids"]
    rows = await db.fetch("""SELECT id FROM alert_channels c WHERE target = %(t)s AND NOT EXISTS
            (SELECT 1 FROM alert_deliveries d WHERE d.channel_id = c.id AND d.status = 'delivered')""", {"t": N8N_CHANNEL})
    # Slack was set up once and its token is gone: it is off, not broken.
    gone = [] if slack.ready() else await db.fetch("SELECT id FROM alert_channels WHERE type = %(t)s", {"t": slack.TYPE})
    if rows:
        try:
            await asyncio.to_thread(socket.getaddrinfo, urlsplit(N8N_CHANNEL).hostname, None)
            rows = []
        except OSError:
            pass
    _absent.update(at=now, ids=frozenset(r["id"] for r in [*rows, *gone]))
    return _absent["ids"]


async def _queue(conn, skip: frozenset = frozenset()) -> int:
    """One row per new alert and channel. Only what is recent and came after the channel was made: a new
    mailbox must not receive last month's alerts."""
    rules = await db.tx_fetch(conn, """SELECT r.min_severity, r.kind, c.id AS channel_id, c.name, c.created_at, c.target,
                   now() - interval '1 hour' AS an_hour_ago
            FROM alert_rules r JOIN alert_channels c ON c.id = r.channel_id WHERE r.enabled AND c.enabled""")
    if not rules:
        return 0
    notes = await db.tx_fetch(conn, """SELECT id, kind, severity, title, ref_type, ref_id, created_at, kind = 'agent' AND (
                   SELECT requested_by FROM investigations i WHERE i.subject_type = ref_type AND i.subject_id::text = ref_id
                    ORDER BY i.id DESC LIMIT 1) = 'n8n' AS by_n8n FROM notifications
            WHERE NOT acknowledged AND created_at > now() - interval '24 hours' ORDER BY id""")
    n = 0
    for note in notes:
        for r in rules:
            if r["channel_id"] in skip:
                continue
            if note["created_at"] < r["created_at"] or not wanted(r, note) or note["kind"] == "channel_down":
                continue
            # n8n starts work for an alert. Its own messages, and the verdicts of the investigations it
            # asked for itself, would start more of it in a circle, and a
            # whole day at once kept the model busy for an hour (seen 2026-12-27): the patrol takes the rest.
            if r["target"] == N8N_CHANNEL and (note["kind"] == "automation" or note["by_n8n"] or note["created_at"] < r["an_hour_ago"]):
                continue
            # One finding raises several alerts (seen, urgent, late, "escalate"). People get each of them,
            # n8n one a day: it opens a case, and a second one while the first still runs helps nobody.
            if r["target"] == N8N_CHANNEL and note["ref_id"] and await db.tx_fetch(conn, """SELECT 1 AS x FROM alert_deliveries d
                    JOIN notifications m ON m.id = d.notification_id WHERE d.channel_id = %(c)s AND m.id <> %(i)s
                     AND m.ref_type = %(t)s AND m.ref_id = %(r)s AND d.created_at > now() - interval '24 hours' LIMIT 1""",
                    {"c": r["channel_id"], "i": note["id"], "t": note["ref_type"], "r": note["ref_id"]}):
                continue
            n += await db.tx_execute(conn, """INSERT INTO alert_deliveries (channel_id, channel_name, subject, status, detail, notification_id, next_try_at)
                    VALUES (%(c)s, %(n)s, %(s)s, 'queued', 'waiting to be sent', %(i)s, now())
                    ON CONFLICT (notification_id, channel_id) WHERE notification_id IS NOT NULL DO NOTHING RETURNING id""",
                    {"c": r["channel_id"], "n": r["name"], "s": note["title"], "i": note["id"]}) is not None
    return n


async def _record(rows: list[dict], ok: bool, what: str) -> None:
    for d in rows:
        tries = (d["attempts"] or 0) + 1
        over = not ok and tries >= MAX_TRIES
        wait = None if ok or over else WAIT_MIN[min(tries, len(WAIT_MIN)) - 1]
        await db.execute("""UPDATE alert_deliveries SET status = %(s)s, detail = %(d)s, attempts = %(n)s,
                delivered_at = CASE WHEN %(ok)s THEN now() END,
                next_try_at = CASE WHEN %(w)s::int IS NOT NULL THEN now() + make_interval(mins => %(w)s::int) END WHERE id = %(i)s""",
            {"s": "delivered" if ok else "gave up" if over else "failed", "n": tries, "ok": ok, "w": wait, "i": d["id"],
             "d": what if ok or over else f"{what}; next try in {wait} min"})


async def run() -> dict:
    """Queue what is new, then send what is due. Safe to call from anywhere, at any time."""
    async with db.transaction() as conn:
        got = await db.tx_execute(conn, "SELECT pg_try_advisory_xact_lock(%(k)s) AS ok", {"k": _LOCK})
        if not (got and got["ok"]):
            return {"notifications": 0, "deliveries": 0, "delivered": 0, "failed": 0, "busy": True, "results": []}
        # The lock is held to the end, and the queue is written in its own transaction, so another
        # replica cannot send the same row.
        async with db.transaction() as q:
            queued = await _queue(q, skip := await absent())
        due = await db.fetch("""SELECT d.id, d.channel_id, d.attempts, d.subject, c.name, c.type, c.target,
                   n.id AS nid, n.kind, n.severity, n.title, n.body, n.ref_type, n.ref_id, n.created_at AS at
              FROM alert_deliveries d JOIN alert_channels c ON c.id = d.channel_id JOIN notifications n ON n.id = d.notification_id
             WHERE d.status IN ('queued', 'failed') AND d.next_try_at <= now() AND c.enabled AND NOT c.id = ANY(%(no)s) ORDER BY d.channel_id, d.id LIMIT 200""", {"no": list(skip)})
        by_channel: dict[int, list[dict]] = {}
        for d in due:
            by_channel.setdefault(d["channel_id"], []).append(d)
        results = [r for rs in await asyncio.gather(*(_send_channel(ds) for ds in by_channel.values())) for r in rs]
    for ds in by_channel.values():
        await _channel_health(ds[0])
    good = sum(r["status"] == "delivered" for r in results)
    return {"notifications": queued, "deliveries": len(results), "delivered": good, "failed": len(results) - good, "results": results[:20]}


async def _send_channel(due: list[dict]) -> list[dict]:
    out, ch = [], due[0]
    batches = [due] if ch["type"] == slack.TYPE or ch["type"] != "webhook" and len(due) > DIGEST_OVER else [[d] for d in due]
    for k, batch in enumerate(batches):
        items = [{**d, "id": d["nid"]} for d in batch]
        worst = max(items, key=lambda i: _SEV.get((i["severity"] or "").lower(), 0))
        subject = items[0]["title"] if len(items) == 1 else f"{len(items)} alerts, the most serious: {worst['title']}"
        ok, what = await send(ch, subject, items)
        await _record(batch, ok, what)
        out += [{"channel": ch["name"], "status": "delivered" if ok else "failed", "detail": what, "subject": d["subject"]} for d in batch]
        if not ok:           # the others would fail the same way: leave them for their next try
            rest = [d for b in batches[k + 1:] for d in b]
            if rest:
                await _record(rest, False, what)
                out += [{"channel": ch["name"], "status": "failed", "detail": what, "subject": d["subject"]} for d in rest]
            break
    return out


async def _channel_health(ch: dict) -> None:
    """Say it in the console when a channel has stopped working: silence looks like safety."""
    row = await db.fetch_one("""SELECT count(*) FILTER (WHERE status <> 'delivered') AS bad, count(*) AS n, max(detail) AS why FROM (
            SELECT status, detail FROM alert_deliveries WHERE channel_id = %(c)s AND attempts > 0 ORDER BY id DESC LIMIT 3) x""", {"c": ch["channel_id"]})
    if row and row["n"] == 3 and row["bad"] == 3:
        await db.execute("""INSERT INTO notifications (dedup_key, kind, severity, title, body, ref_type, ref_id)
                VALUES ('channel:' || %(c)s || ':' || current_date, 'channel_down', 'high', %(t)s, %(b)s, 'channel', %(c)s::text)
                ON CONFLICT (dedup_key) DO NOTHING""",
            {"c": ch["channel_id"], "t": f"Alerts are not getting through on '{ch['name']}'"[:200],
             "b": f"The last three alerts could not be delivered: {row['why']}"[:1000]})


async def test(channel: dict) -> dict:
    if channel["type"] == slack.TYPE:
        try:
            ok, what = True, await slack.test()
        except RuntimeError as e:
            ok, what = False, str(e)
    else:
        ok, what = await send(channel, "VYREX test alert", [{"severity": "info", "title": "Test alert",
                                                             "body": "This is a test. If you can read it, this channel works."}])
    status = "delivered" if ok else "failed"
    await db.execute("""INSERT INTO alert_deliveries (channel_id, channel_name, subject, status, detail, attempts, delivered_at)
            VALUES (%(c)s, %(n)s, 'VYREX test alert', %(s)s, %(d)s, 1, CASE WHEN %(ok)s THEN now() END)""",
        {"c": channel["id"], "n": channel["name"], "s": status, "d": what, "ok": ok})
    return {"channel": channel["name"], "status": status, "detail": what}


def describe() -> dict:
    """For the console: is mail set up here?"""
    return {"email": {"ready": bool(settings.smtp_host), "server": settings.smtp_host or None, "from": settings.smtp_from,
                      "why_not": None if settings.smtp_host else "no mail server is set for this site (SMTP_HOST)"},
            "public_allowed": settings.alert_allow_public}


