"""VYREX as one more member of the SOC's Slack channel.

It talks: critical and high alerts at once, medium ones collected once an hour, low ones as a number
in the morning message (attention.LEVELS). One case is ONE message with a thread: more signs, the
analyst's verdict, what was asked for and what was done go below it, and the message itself always
shows how things stand.

It listens, when the app token is set: "I'm on it" gives the case to the person who pressed it, and
"@VYREX what is open?" is answered by Ask VYREX from the database. Listening works through a
connection that VYREX opens itself (Slack's Socket Mode), so nothing on the internet can call in.

It never approves anything. Containment needs two people who are signed in to VYREX with their own
accounts; a click in Slack is not that. A Slack member counts as a VYREX user only after linking the
two accounts with a code that VYREX showed to the signed-in user.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import secrets
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import httpx

from . import db, timed
from . import slackmsg as M
from .attention import LEVEL_SQL, OPEN_SQL, WHEN_SQL
from .config import settings

log = logging.getLogger("api.slack")
TYPE = "slack_app"
_LOCK = 0x56595245_534C4143
AT_ONCE = 5                                   # more new cases than this at the same time become one list
REMIND_MIN = (15, 60)                         # a critical case that nobody has taken
DIGEST_EVERY = timedelta(hours=1)
CODE_MIN = 10

DDL = """
CREATE TABLE IF NOT EXISTS slack_posts (
    id bigserial PRIMARY KEY, kind text NOT NULL, ref text NOT NULL,          -- case | alert | digest | morning
    channel text NOT NULL, ts text NOT NULL, told jsonb NOT NULL DEFAULT '{}', looks text,
    reminded int NOT NULL DEFAULT 0, taken_by text, done boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS slack_posts_ref ON slack_posts (kind, ref);
CREATE TABLE IF NOT EXISTS slack_people (
    member text PRIMARY KEY, username text NOT NULL REFERENCES users(username) ON DELETE CASCADE, linked_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS slack_codes (code_hash text PRIMARY KEY, username text NOT NULL, ends_at timestamptz NOT NULL);
"""

# What the last call and the connection said, for the console.
state: dict = {"ok": None, "error": None, "at": None, "listening": False, "bot": None, "team": None, "bot_id": None}
_quiet_until = 0.0

WHY = {"not_in_channel": "VYREX is not in the channel yet. Write /invite @VYREX there.", "channel_not_found": "Slack does not know this channel, or it is private and VYREX is not in it. Write /invite @VYREX there and check SLACK_CHANNEL.",
       "invalid_auth": "Slack does not accept the bot token (SLACK_BOT_TOKEN).", "not_authed": "Slack does not accept the bot token (SLACK_BOT_TOKEN).", "token_revoked": "The bot token was withdrawn. Install the app again.",
       "account_inactive": "The app was removed from the workspace. Install it again.", "missing_scope": "The app lacks a permission. Paste the app manifest from the page VYREX in Slack once more and install the app again.",
       "is_archived": "The channel is archived.", "restricted_action": "The workspace does not let VYREX write there."}


class SlackError(RuntimeError):
    def __init__(self, code: str, text: str = ""):
        super().__init__(text or WHY.get(code, f"Slack says: {code}"))
        self.code = code


def ready() -> bool:
    return bool(settings.slack_bot_token and settings.slack_channel)


def two_way() -> bool:
    return ready() and bool(settings.slack_app_token)


def names() -> bool:
    return settings.slack_details.lower() != "short"


def mention() -> str:
    m = settings.slack_mention.strip()
    return "" if m.lower() in ("", "none") else f"<!subteam^{m}>" if re.fullmatch(r"S[A-Z0-9]{5,}", m) else "<!here>" if m.lower() == "here" else "<!channel>"


def page(ref: str) -> str | None:
    """A link into the console; none when nobody has said where the console is."""
    base = settings.console_url.strip().rstrip("/")
    return f"{base}/#{ref}" if base else None


# ------------------------------------------------------------------------------------ talking ---
async def call(method: str, body: dict | None = None, token: str | None = None) -> dict:
    """One call of Slack's Web API. Raises SlackError with a reason a person can act on."""
    global _quiet_until
    now = asyncio.get_running_loop().time()
    if now < _quiet_until:
        raise SlackError("ratelimited", f"Slack asked VYREX to wait {round(_quiet_until - now)} more seconds")
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False, proxy=settings.slack_proxy or None) as client:
            r = await client.post(f"{settings.slack_api.rstrip('/')}/{method}", json=body or {}, headers={"Authorization": f"Bearer {token or settings.slack_bot_token}"})
        if r.status_code == 429:
            wait = min(300, max(1, int(r.headers.get("retry-after") or 5)))
            _quiet_until = now + wait
            raise SlackError("ratelimited", f"Slack takes no more messages for {wait} seconds")
        d = r.json() if r.status_code == 200 else {"ok": False, "error": f"HTTP {r.status_code}"}
    except (httpx.HTTPError, ValueError) as e:
        state.update(ok=False, error=f"{urlsplit(settings.slack_api).hostname} does not answer ({type(e).__name__}). A sealed site has no way there; see docs/SLACK.md.", at=_now())
        raise RuntimeError(state["error"]) from e
    except SlackError as e:
        state.update(ok=False, error=str(e), at=_now())
        raise
    if not d.get("ok"):
        e = SlackError(str(d.get("error") or "no reason given")[:80])
        if method not in ("chat.update", "chat.postEphemeral"):
            state.update(ok=False, error=str(e), at=_now())
        raise e
    state.update(ok=True, error=None, at=_now())
    return d


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


async def say(msg: dict, thread: str | None = None, aloud: bool = False, channel: str | None = None) -> tuple[str, str]:
    d = await call("chat.postMessage", {**msg, "channel": channel or settings.slack_channel, **({"thread_ts": thread, "reply_broadcast": aloud} if thread else {})})
    return d["channel"], d["ts"]


# ------------------------------------------------------------------------------ what there is to say ---
async def facts(incident_id: int) -> dict | None:
    """Everything the message of a case shows."""
    c = await db.fetch_one("""SELECT i.id, i.title, lower(i.severity) AS severity, i.status, i.assignee, i.sla_due, i.created_at, i.resolved_at, i.host, i.correlation_uid AS uid, a.owner_team AS owner
            FROM incidents i LEFT JOIN assets a ON a.host_id = i.host WHERE i.id = %(i)s""", {"i": incident_id})
    if not c:
        return None
    c["signs"] = await db.fetch(f"""SELECT f.id, f.title, lower(f.severity) AS severity, {WHEN_SQL} AS at FROM incident_findings l JOIN findings f ON f.id = l.finding_id
            WHERE l.incident_id = %(i)s ORDER BY f.id""", {"i": incident_id})
    c["first_at"] = min((s["at"] for s in c["signs"] if s["at"]), default=None)
    c["actions"] = [{**a, "target": timed.target_of(a["action_type"], a["params"] or {})} for a in await db.fetch("""SELECT a.id, a.agent_id, k.host_id AS host, a.action_type, a.params, a.status, a.approvals, a.rejected_by, a.origin, a.ends_at, a.ended_at
            FROM response_actions a LEFT JOIN agent_credentials k ON k.agent_id = a.agent_id WHERE a.incident_id = %(i)s ORDER BY a.id""", {"i": incident_id})]
    v = await db.fetch_one("""SELECT r.id, COALESCE(r.analyst_disposition, r.recommended_disposition) AS disposition, COALESCE(NULLIF(r.brief->>'in_one_line', ''), r.summary) AS line, r.brief->'next_steps'->>0 AS next
              FROM triage_reports r JOIN investigations i USING (investigation_id)
             WHERE COALESCE(r.analyst_action, '') <> 'reject' AND ((i.subject_type = 'incident' AND i.subject_id = %(i)s)
                OR (i.subject_type = 'finding' AND i.subject_id IN (SELECT finding_id FROM incident_findings WHERE incident_id = %(i)s)))
             ORDER BY (COALESCE(r.analyst_disposition, r.recommended_disposition) = 'ESCALATE') DESC, r.id DESC LIMIT 1""", {"i": incident_id})
    c["verdict"] = v
    t = await db.fetch_one("SELECT title FROM case_tasks WHERE incident_id = %(i)s AND status <> 'done' ORDER BY id LIMIT 1", {"i": incident_id})
    c["first_step"] = (v or {}).get("next") or (t or {}).get("title")
    return c


async def _case_of(n: dict) -> int | None:
    """The open case an alert belongs to, or None. When its case is closed, an alert stands alone."""
    if not str(n["ref_id"] or "").isdigit():
        return None
    if n["ref_type"] == "incident":
        r = await db.fetch_one("SELECT id FROM incidents WHERE id = %(i)s AND status NOT IN ('resolved', 'closed')", {"i": int(n["ref_id"])})
    elif n["ref_type"] == "finding":
        r = await db.fetch_one("""SELECT i.id FROM incident_findings l JOIN incidents i ON i.id = l.incident_id WHERE l.finding_id = %(i)s
                 AND i.status NOT IN ('resolved', 'closed') ORDER BY i.id DESC LIMIT 1""", {"i": int(n["ref_id"])})
    elif n["ref_type"] == "defense":            # an action: the case it was done for
        r = await db.fetch_one("SELECT i.id FROM response_actions a JOIN incidents i ON i.id = a.incident_id WHERE a.id = %(i)s AND i.status NOT IN ('resolved', 'closed')", {"i": int(n["ref_id"])})
    else:
        return None
    return r["id"] if r else None


def _case_message(c: dict, first: bool = False) -> dict:
    loud = mention() if first and c["severity"] == "critical" and not c.get("assignee") else ""
    return M.case(c, datetime.now(timezone.utc), page(f"case/{c['id']}"), two_way(), names(), loud)


def _looks(msg: dict) -> str:
    return hashlib.sha256(json.dumps(msg, sort_keys=True, default=str).encode()).hexdigest()


async def _keep(kind: str, ref, where: tuple[str, str], told: dict | None = None, looks: str | None = None, done: bool = False) -> None:
    """Remember a message, so that it can be written again and never sent twice."""
    await db.execute("""INSERT INTO slack_posts (kind, ref, channel, ts, told, looks, done) VALUES (%(k)s, %(r)s, %(c)s, %(t)s, %(o)s::jsonb, %(l)s, %(d)s)
            ON CONFLICT (kind, ref) DO UPDATE SET channel = EXCLUDED.channel, ts = EXCLUDED.ts, told = EXCLUDED.told, looks = EXCLUDED.looks, done = EXCLUDED.done, created_at = now()""",
        {"k": kind, "r": str(ref), "c": where[0], "t": where[1], "o": json.dumps(told or {}), "l": looks, "d": done})


async def _post(kind: str, ref) -> dict | None:
    return await db.fetch_one("SELECT * FROM slack_posts WHERE kind = %(k)s AND ref = %(r)s", {"k": kind, "r": str(ref)})


async def deliver(batch: list[dict]) -> str:
    """The critical and high alerts that delivery.py has for this channel. Raises when Slack did not take them."""
    said, heads, rest = [], {}, []
    for n in batch:
        if n["ref_type"] == "defense" and n["title"].startswith("Two people needed") and str(n["ref_id"]).isdigit() and not await db.fetch_one(
                "SELECT 1 AS x FROM response_actions WHERE id = %(i)s AND status = 'pending_approval'", {"i": int(n["ref_id"])}):
            continue                             # decided before this message could go out: nobody is needed any more
        case = await _case_of(n)
        if case is None:
            if not await _post("alert", n["id"]):
                rest.append(n)
            continue
        if not await _post("case", case):
            heads.setdefault(case, n)
        elif n["kind"] == "sla_breach":
            p, loud = await _post("case", case), mention() if (await facts(case))["severity"] == "critical" else ""
            await say({"text": f":alarm_clock: This case is past its time to resolve. {loud}".rstrip()}, p["ts"], True, p["channel"])
        said.append(f"#{case}")
    cards = [(c, None) for i in heads if (c := await facts(i))] + [(None, n) for n in rest]
    cards.sort(key=lambda x: -M.rank((x[0] or x[1])["severity"]))
    for c, n in cards[:AT_ONCE]:
        if c:
            await _keep("case", c["id"], await say(_case_message(c, True)), M.facts_told(c), _looks(_case_message(c)))
        else:
            loud = mention() if n["severity"] == "critical" else ""
            await _keep("alert", n["id"], await say(M.single(n, page("overview"), two_way(), names(), loud)), {"kind": n["kind"]})
        await asyncio.sleep(1.05 if len(cards) > 1 else 0)          # Slack takes about one message a second in a channel
    if more := cards[AT_ONCE:]:
        where = await say(M.list_of([((c or n)["severity"], (c or n)["title"], page(f"case/{c['id']}" if c else "overview")) for c, n in more], names()))
        for c, n in more:
            await _keep("case" if c else "alert", (c or n)["id"], where, M.facts_told(c) if c else {"kind": n["kind"]}, "list")
    return "in Slack" + (f", with case {', '.join(sorted(set(said)))}" if said else "")


# ------------------------------------------------------------------------- keeping it up to date ---
_one = asyncio.Lock()


async def refresh(post_id: int) -> int:
    """One case or alert: say in the thread what is new and write the message again if it changed.
    One at a time: a press on "I'm on it" and the duty loop would otherwise both say so."""
    async with _one:
        p = await db.fetch_one("SELECT * FROM slack_posts WHERE id = %(i)s AND NOT done", {"i": post_id})
        return await _refresh(p) if p else 0


async def _refresh(p: dict) -> int:
    n = 0
    if p["kind"] == "alert":
        a = await db.fetch_one("SELECT id, kind, severity, title, body, dedup_key, acknowledged, created_at AS at FROM notifications WHERE id = %(i)s", {"i": int(p["ref"])})
        if not a:
            return 0
        over = a["kind"] == "self_check" and bool(await db.fetch_one("SELECT 1 AS x FROM notifications WHERE dedup_key = %(k)s", {"k": a["dedup_key"] + ":ok"}))
        msg = M.single(a, page("overview"), two_way(), names(), "", p["taken_by"], over)
        if p["looks"] != "list" and (over or p["taken_by"]) and _looks(msg) != p["looks"]:
            await call("chat.update", {**msg, "channel": p["channel"], "ts": p["ts"]})
            n = 1
        await db.execute("UPDATE slack_posts SET looks = CASE WHEN looks = 'list' THEN looks ELSE %(l)s END, done = %(d)s WHERE id = %(i)s", {"l": _looks(msg), "d": over or a["acknowledged"], "i": p["id"]})
        return n
    c = await facts(int(p["ref"]))
    if not c:
        await db.execute("UPDATE slack_posts SET done = true WHERE id = %(i)s", {"i": p["id"]})
        return 0
    now = datetime.now(timezone.utc)
    for text, aloud in M.news(p["told"], c, now, names(), mention()):
        await say({"text": (f"Case #{c['id']}: " if p["looks"] == "list" else "") + text, "unfurl_links": False}, p["ts"], aloud, p["channel"])
        n += 1
    # What was said is written down at once: a message that fails below must not repeat it.
    await db.execute("UPDATE slack_posts SET told = %(t)s::jsonb WHERE id = %(i)s", {"t": json.dumps(M.facts_told(c)), "i": p["id"]})
    msg = _case_message(c)
    if p["looks"] not in ("list", _looks(msg)):
        try:
            await call("chat.update", {**msg, "channel": p["channel"], "ts": p["ts"]})
        except SlackError as e:
            if e.code not in ("message_not_found", "cant_update_message", "edit_window_closed"):
                raise                           # somebody deleted it: the thread goes on without it
        await db.execute("UPDATE slack_posts SET looks = %(l)s WHERE id = %(i)s", {"l": _looks(msg), "i": p["id"]})
        n += 1
    left = c["severity"] == "critical" and not c.get("assignee") and c["status"] == "open" and p["reminded"] < len(REMIND_MIN)
    if left and now - p["created_at"] >= timedelta(minutes=REMIND_MIN[p["reminded"]]):
        await say({"text": f":wave: Nobody has taken this in {M.ago(p['created_at'], now)}. {mention()}".rstrip()}, p["ts"], True, p["channel"])
        await db.execute("UPDATE slack_posts SET reminded = reminded + 1 WHERE id = %(i)s", {"i": p["id"]})
        n += 1
    if c["status"] in M.CLOSED and now - (c["resolved_at"] or now) > timedelta(days=1):
        await db.execute("UPDATE slack_posts SET done = true WHERE id = %(i)s", {"i": p["id"]})
    return n


async def _channel_row() -> dict | None:
    """The row in alert_channels that stands for this. Made once, with a rule for high and critical."""
    row = await db.fetch_one("SELECT id, enabled, created_at FROM alert_channels WHERE type = %(t)s ORDER BY id LIMIT 1", {"t": TYPE})
    if row:
        await db.execute("UPDATE alert_channels SET target = %(c)s WHERE id = %(i)s AND target <> %(c)s", {"c": settings.slack_channel, "i": row["id"]})
        return row
    row = await db.execute("INSERT INTO alert_channels (name, type, target) VALUES ('Slack', %(t)s, %(c)s) RETURNING id, enabled, created_at", {"t": TYPE, "c": settings.slack_channel})
    await db.execute("INSERT INTO alert_rules (name, min_severity, channel_id) VALUES ('high and above to Slack at once', 'high', %(c)s)", {"c": row["id"]})
    return row


async def hourly(since: datetime, now: datetime) -> int:
    """The medium ones that belong to no case VYREX already talks about."""
    # Up to five minutes ago: a weakness gets its risk score a little after it is found.
    last, now = await _post("digest", "last"), now - timedelta(minutes=5)
    start = max(since, datetime.fromisoformat(last["told"]["until"])) if last else since
    if now - start < DIGEST_EVERY:
        return 0
    items = await db.fetch(f"""SELECT * FROM (SELECT f.title, f.asset_id AS host, {LEVEL_SQL} AS level, f.first_seen AS at FROM findings f
             WHERE {OPEN_SQL} AND f.first_seen > %(s)s AND f.first_seen <= %(n)s AND f.rule_id IS DISTINCT FROM 'vyrex.drill'
               AND NOT EXISTS (SELECT 1 FROM incident_findings l JOIN slack_posts p ON p.kind = 'case' AND p.ref = l.incident_id::text WHERE l.finding_id = f.id)) x WHERE level IN ('medium', 'high')
        UNION ALL SELECT title, NULL, 'medium', created_at FROM notifications WHERE lower(severity) = 'medium' AND NOT acknowledged AND created_at > %(s)s AND created_at <= %(n)s
        ORDER BY 4 LIMIT 500""", {"s": start, "n": now})
    msg = M.digest(items, (now - start).total_seconds() / 3600, page("triage"), names())
    where = await say(msg) if msg else (last["channel"], last["ts"]) if last else ("-", "-")
    await _keep("digest", "last", where, {"until": now.isoformat()}, done=True)
    return int(bool(msg))


async def day() -> dict:
    """What the morning message is made of."""
    lv = {r["level"]: r["n"] for r in await db.fetch(f"SELECT {LEVEL_SQL} AS level, count(*) AS n FROM findings f WHERE f.first_seen > now() - interval '24 hours' AND f.rule_id IS DISTINCT FROM 'vyrex.drill' GROUP BY 1")}
    low = await db.fetch(f"SELECT asset_id AS host, count(*) AS n FROM findings f WHERE f.first_seen > now() - interval '24 hours' AND {LEVEL_SQL} = 'low' GROUP BY 1 ORDER BY 2 DESC, 1")
    cases = await db.fetch("SELECT id, title, lower(severity) AS severity, assignee, sla_due FROM incidents WHERE status NOT IN ('resolved', 'closed') ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low'], lower(severity)), sla_due")
    ag = await db.fetch("""SELECT c.agent_id, c.seen_at < now() - make_interval(mins => %(m)s) AS silent FROM agent_clock c LEFT JOIN agent_credentials k ON k.agent_id = c.agent_id
            WHERE k.revoked_at IS NULL AND c.seen_at > now() - interval '30 days' ORDER BY 1""", {"m": settings.agent_silent_min})
    w = await db.fetch_one("SELECT count(*) AS n FROM response_actions WHERE status = 'pending_approval'")
    return {"counts": lv, "low_on": [(r["host"] or "no machine", r["n"]) for r in low], "open": [{**c, "url": page(f"case/{c['id']}")} for c in cases], "open_total": len(cases),
            "waiting": int((w or {}).get("n") or 0), "agents": len(ag), "silent": [a["agent_id"] for a in ag if a["silent"]]}


def _zone():
    try:
        return ZoneInfo(settings.site_timezone)
    except Exception:  # noqa: BLE001 - a wrong name must not stop the messages
        return timezone.utc


async def daily(since: datetime, now: datetime) -> int:
    m = re.fullmatch(r"\s*(\d{1,2}):(\d{2})\s*", settings.slack_daily_at)
    if not m or int(m[1]) > 23 or int(m[2]) > 59:
        return 0
    here = now.astimezone(_zone())
    at = here.replace(hour=int(m[1]), minute=int(m[2]), second=0, microsecond=0)
    # Not when it was connected later that day, nor hours late after a night without power.
    if here < at or here - at > timedelta(hours=3) or since > at or await _post("morning", f"{here:%Y-%m-%d}"):
        return 0
    await _keep("morning", f"{here:%Y-%m-%d}", await say(M.morning(await day(), now, page("overview"), names())), done=True)
    return 1


async def keep_up() -> int:
    """The duty loop's part (app/duty.py): threads, messages that changed, reminders, digest, morning."""
    if not ready():
        return 0
    async with db.transaction() as conn:
        got = await db.tx_execute(conn, "SELECT pg_try_advisory_xact_lock(%(k)s) AS ok", {"k": _LOCK})
        if not (got and got["ok"]):
            return 0
        row = await _channel_row()
        if not row["enabled"]:
            return 0
        n, now, bad = 0, datetime.now(timezone.utc), None
        for p in await db.fetch("""SELECT id FROM slack_posts WHERE NOT done AND kind IN ('case', 'alert') AND created_at > now() - interval '14 days' ORDER BY id DESC LIMIT 100"""):
            try:
                n += await refresh(p["id"])
            except RuntimeError as e:
                bad = e                          # one message that fails must not silence the others
                if getattr(e, "code", "ratelimited") == "ratelimited":
                    break                        # Slack does not answer, or wants quiet
        n += await hourly(row["created_at"], now) + await daily(row["created_at"], now)
        if bad and not n:
            raise bad
        return n


# --------------------------------------------------------------------------------- listening ---
async def person(member: str) -> dict | None:
    return await db.fetch_one("SELECT u.username, u.role FROM slack_people p JOIN users u ON u.username = p.username WHERE p.member = %(m)s AND u.disabled_at IS NULL", {"m": member})


async def new_code(username: str) -> dict:
    """A code the signed-in user sends to VYREX in Slack. It works once, for ten minutes."""
    code = f"{secrets.randbelow(10**8):08d}"
    await db.execute("DELETE FROM slack_codes WHERE username = %(u)s OR ends_at < now()", {"u": username})
    await db.execute("INSERT INTO slack_codes (code_hash, username, ends_at) VALUES (%(h)s, %(u)s, now() + make_interval(mins => %(m)s))",
                     {"h": hashlib.sha256(code.encode()).hexdigest(), "u": username, "m": CODE_MIN})
    return {"code": code, "minutes": CODE_MIN}


_tries: dict[str, list[float]] = {}


async def _link(member: str, code: str) -> str:
    now = asyncio.get_running_loop().time()
    _tries[member] = [t for t in _tries.get(member, []) if now - t < 600] + [now]
    if len(_tries[member]) > 5:
        return "Too many wrong codes. Wait ten minutes and get a new one in VYREX."
    row = await db.execute("DELETE FROM slack_codes WHERE code_hash = %(h)s AND ends_at > now() RETURNING username", {"h": hashlib.sha256(code.encode()).hexdigest()})
    if not row:
        return "That code is not right or too old. Get a new one in VYREX, on the page VYREX in Slack."
    await db.execute("INSERT INTO slack_people (member, username) VALUES (%(m)s, %(u)s) ON CONFLICT (member) DO UPDATE SET username = EXCLUDED.username, linked_at = now()", {"m": member, "u": row["username"]})
    _tries.pop(member, None)
    await _seen(row["username"], "linked their Slack account", 200)
    return f"Done. In VYREX you are *{M.esc(row['username'])}*. When you press \"I'm on it\", the case is yours."


async def _seen(who: str, what: str, status: int, role: str | None = None) -> None:
    """Whatever is done from Slack is in the access log like everything else."""
    await db.execute("INSERT INTO access_audit (actor, role, tenant, method, path, status) VALUES (%(a)s, %(r)s, 'default', 'SLACK', %(p)s, %(s)s)", {"a": who, "r": role, "p": what[:300], "s": status})


HELP = ("I am VYREX. I write here when something happens, and I answer questions from the data I hold.\n"
        "•  `@VYREX what is open right now?`  or any other question\n•  `@VYREX case 12`  how case 12 stands\n"
        "•  `link 12345678`  as a direct message: connects your Slack account with your VYREX account (the code is in VYREX, on the page VYREX in Slack)\n"
        "I never contain a machine because of a message in Slack. That takes two people who are signed in to VYREX.")


async def take(member: str, value: str) -> tuple[str, bool]:
    """"I'm on it". Returns (what to tell the person, did something change)."""
    from .auth_guard import Principal, authorize
    who = await person(member)
    if not who:
        return ("I do not know yet who you are in VYREX, so I cannot give this to you. Open VYREX, go to *VYREX in Slack*, press *Connect my Slack account* and send me the code.", False)
    kind, _, ref = value.partition(":")
    if kind not in ("case", "alert") or not ref.isdigit():
        return "I do not know this button.", False
    ok, _, _ = authorize(Principal(who["username"], who["role"], "slack"), "PATCH", f"/incidents/{ref}")
    await _seen(who["username"], f"took {kind} {ref}", 200 if ok else 403, who["role"])
    if not ok:
        return "Your role in VYREX may only look, so I cannot give this to you.", False
    if kind == "case":
        # Two people press at the same moment: the first one has it.
        row = await db.execute("""UPDATE incidents SET assignee = %(u)s, status = CASE status WHEN 'open' THEN 'in_progress' ELSE status END, updated_at = now()
                WHERE id = %(i)s AND COALESCE(assignee, '') = '' AND status NOT IN ('resolved', 'closed') RETURNING id""", {"u": who["username"], "i": int(ref)})
        if not row:
            c = await db.fetch_one("SELECT assignee, status FROM incidents WHERE id = %(i)s", {"i": int(ref)})
            return (f"Case #{ref} is already with {M.esc(c['assignee'])}." if c and c["assignee"] else f"Case #{ref} is {c['status']}." if c else f"There is no case #{ref}."), False
        await db.execute("""UPDATE notifications SET acknowledged = true WHERE NOT acknowledged AND ((ref_type = 'incident' AND ref_id = %(s)s)
                OR (ref_type = 'finding' AND ref_id IN (SELECT finding_id::text FROM incident_findings WHERE incident_id = %(i)s)))""", {"s": ref, "i": int(ref)})
    else:
        row = await db.execute("UPDATE slack_posts SET taken_by = %(u)s WHERE kind = 'alert' AND ref = %(r)s AND taken_by IS NULL RETURNING id", {"u": who["username"], "r": ref})
        if not row:
            p = await _post("alert", ref)
            return f"This is already with {M.esc((p or {}).get('taken_by') or 'somebody')}.", False
        await db.execute("UPDATE notifications SET acknowledged = true WHERE id = %(i)s", {"i": int(ref)})
    if p := await _post(kind, ref):
        with suppress(RuntimeError):            # the duty loop does it again if Slack is slow now
            await refresh(p["id"])
    return "", True


async def reply(member: str, text: str, direct: bool) -> dict:
    """What VYREX answers to a message that is for it."""
    from .ask import service
    from .auth_guard import Principal
    t = re.sub(r"<@[A-Z0-9]+>", " ", text or "")
    t = " ".join(re.sub(r"<[^>|]*\|?([^>]*)>", r"\1", t).replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").split())
    if m := re.fullmatch(r"(?i)link\s+(\d{8})", t):
        if not direct:
            return {"text": "Send that to me as a direct message, not here. Take a new code: this one was read by everybody."}
        return {"text": await _link(member, m[1])}
    if not t or re.fullmatch(r"(?i)(help|hi|hello|hey|salam|assalam ?o ?alaikum|\?)[ !.?]*", t):
        return {"text": HELP}
    who = await person(member)
    if settings.auth_required and not who:
        return {"text": "I only answer people I know. Open VYREX, go to *VYREX in Slack*, press *Connect my Slack account* and send me the code."}
    if not names():
        return {"text": "This site keeps details out of Slack (SLACK_DETAILS=short). Ask me in VYREX."}
    if m := re.fullmatch(r"(?i)(?:case|incident)?\s*#?\s*(\d{1,9})", t):
        c = await facts(int(m[1]))
        return M.case(c, datetime.now(timezone.utc), page(f"case/{c['id']}"), False) if c else {"text": f"There is no case #{m[1]}."}
    return M.answer(await service.ask(t, Principal(who["username"], who["role"], "slack") if who else None))


_done: dict[str, None] = {}


async def handle(kind: str, payload: dict) -> None:
    """One thing that happened in Slack. Slack sends it again when it is not sure, so each counts once."""
    try:
        if kind == "interactive" and payload.get("type") == "block_actions":
            for a in payload.get("actions") or []:
                if a.get("action_id") != "take":
                    continue
                member, box = payload["user"]["id"], payload.get("container") or {}
                text, _ = await take(member, str(a.get("value") or ""))
                if text:
                    ch = box.get("channel_id") or (payload.get("channel") or {}).get("id")
                    await call("chat.postEphemeral", {"channel": ch, "user": member, "text": text})
        elif kind == "events_api":
            e, eid = payload.get("event") or {}, payload.get("event_id")
            if eid in _done or e.get("bot_id") or e.get("subtype") or not e.get("user") or e["user"] == state["bot_id"]:
                return
            _done[eid] = None
            while len(_done) > 500:
                _done.pop(next(iter(_done)))
            direct = e.get("channel_type") == "im"
            if e.get("type") == "app_mention" or (e.get("type") == "message" and direct):
                msg = await reply(e["user"], e.get("text") or "", direct)
                await say({"unfurl_links": False, "unfurl_media": False, **msg}, None if direct else e.get("thread_ts") or e["ts"], False, e["channel"])
    except Exception:  # noqa: BLE001 - one message must not end the connection
        log.exception("slack: a message could not be answered")


async def listen() -> None:
    """Keep one connection to Slack open. Slack closes it every few hours and expects a new one."""
    from websockets.asyncio.client import connect
    wait, jobs = 1.0, set()
    while True:
        try:
            if not state["bot_id"]:
                me = await call("auth.test")
                state.update(bot=me.get("user"), team=me.get("team"), bot_id=me.get("user_id"))
            url = (await call("apps.connections.open", token=settings.slack_app_token))["url"]
            async with connect(url, open_timeout=15, ping_interval=20, ping_timeout=30, max_size=2**20, proxy=settings.slack_proxy or None) as ws:
                async for raw in ws:
                    m = json.loads(raw)
                    if m.get("type") == "hello":
                        state["listening"], state["error"], wait = True, None, 1.0
                        log.info("slack: listening as %s in %s", state["bot"], state["team"])
                    elif m.get("type") == "disconnect":
                        break
                    if m.get("envelope_id"):
                        await ws.send(json.dumps({"envelope_id": m["envelope_id"]}))       # within three seconds, or Slack sends it again
                        job = asyncio.create_task(handle(m.get("type"), m.get("payload") or {}))
                        jobs.add(job)
                        job.add_done_callback(jobs.discard)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - whatever it was: say it once, wait longer each time, try again
            if state["listening"] or wait == 1.0:
                log.warning("slack: not listening (%s); trying again", str(e)[:200] or type(e).__name__)
            state["error"] = state["error"] or f"not listening: {str(e)[:200] or type(e).__name__}"
            wait = min(wait * 2, 120)
        state["listening"] = False
        await asyncio.sleep(wait)


def start() -> asyncio.Task | None:
    return asyncio.create_task(listen()) if two_way() else None


async def stop(task: asyncio.Task | None) -> None:
    if task:
        task.cancel()
        with suppress(asyncio.CancelledError, Exception):
            await task


async def test() -> str:
    """A message that says it is a test."""
    await say(M.message(":wave: *This is a test.* VYREX is in this channel.", [M.section("Alerts will look like the coloured messages described in VYREX on the page *VYREX in Slack*."),
              M.small("I also listen: write `@VYREX help`." if two_way() else "I only write here; I do not listen (no SLACK_APP_TOKEN).")], "done"))
    return "accepted by Slack"


async def _try() -> int:
    """`python -m app.slack`: is the token right, does VYREX reach the channel, can it listen?"""
    if not ready():
        print("Slack is not set up: SLACK_BOT_TOKEN and SLACK_CHANNEL are empty.")
        return 1
    try:
        me = await call("auth.test")
        print(f"Slack knows VYREX as '{me.get('user')}' in '{me.get('team')}'.")
        await test()
        print("A test message is in the channel.")
        if not settings.slack_app_token:
            print("VYREX does not listen (no SLACK_APP_TOKEN): no buttons, no questions.")
            return 0
        await call("apps.connections.open", token=settings.slack_app_token)
        print("VYREX can listen. Everybody who wants to press \"I'm on it\" links their account on the page VYREX in Slack.")
    except RuntimeError as e:
        print(f"It does not work yet: {e}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_try()))
