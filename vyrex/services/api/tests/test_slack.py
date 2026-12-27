"""VYREX in Slack, against a pretend Slack that refuses what the real one refuses."""
from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import psycopg
import pytest
import uvicorn

from app import db, delivery, schema, slack
from app import slackmsg as M
from app.config import settings
from app.routers import slack as page
from tests import pretend_slack
from tests.test_investigations import _db_available

NOW = datetime(2027, 1, 4, 3, 0, tzinfo=timezone.utc)


# ------------------------------------------------------------------------------ the words (no database) ---
def test_every_example_is_a_message_slack_takes():
    for e in page.examples(NOW):
        for a in e["message"]["attachments"]:
            assert pretend_slack.wrong(a["blocks"]) is None, e["level"]
        assert e["message"]["text"].strip() and "None" not in json.dumps(e["message"]).replace("*None*", "")
    crit, high, medium, low = (json.dumps(e["message"]) for e in page.examples(NOW))
    assert "<!channel>" in crit and not any("<!channel>" in x for x in (high, medium, low))      # only the critical one wakes everybody
    assert "3 medium alerts" in medium and "10 low alerts" in low


def test_what_an_attacker_wrote_is_shown_and_does_nothing():
    bad = "x <!channel> <https://evil.example|click> *bold* `code`\n\nhttp://evil.example/a & \u202e\x07"
    t = M.esc(bad)
    assert "<" not in t and ">" not in t and "\n" not in t and "http:" not in t and "\x07" not in t and "\u202e" not in t
    assert "&lt;!channel&gt;" in t and "hxxp://evil.example/a &amp;" in t
    c = {"id": 1, "title": bad, "severity": "high", "status": "open", "sla_due": None, "created_at": NOW, "host": bad, "owner": bad, "signs": [{"id": 1, "title": bad, "severity": "high", "at": NOW}], "actions": [], "first_step": bad}
    said = json.dumps(M.case(c, NOW))
    assert "<!channel>" not in said and "<http" not in said and "https://evil" not in said


def test_the_short_way_names_nothing():
    for e in page.examples(NOW):
        assert "lab-pc-2" in json.dumps(e) or e["level"] != "critical"
    c = {"id": 7, "title": "Suspected attack on lab-pc-2: Reverse Shell", "uid": "attack:1", "severity": "critical", "status": "open", "assignee": "ayesha", "sla_due": NOW, "created_at": NOW, "host": "lab-pc-2", "owner": "Computer lab",
         "signs": [{"id": 1, "title": "Reverse Shell to 203.0.113.9", "severity": "critical", "at": NOW}], "verdict": {"id": 1, "disposition": "ESCALATE", "line": "lab-pc-2 talks to 203.0.113.9", "next": "isolate lab-pc-2"},
         "actions": [{"id": 1, "agent_id": "lab-pc-2", "action_type": "network_isolate", "status": "rejected", "rejected_by": "ayesha"}], "first_step": "look at lab-pc-2"}
    n = {"id": 1, "kind": "x", "severity": "high", "title": "lab-pc-2", "body": "lab-pc-2", "at": NOW}
    d = {"counts": {"low": 2}, "low_on": [("lab-pc-2", 2)], "open": [{**c}], "open_total": 1, "waiting": 0, "agents": 1, "silent": ["lab-pc-2"]}
    said = json.dumps([M.case(c, NOW, names=False), M.case({**c, "status": "closed", "resolved_at": NOW}, NOW, names=False), M.news({}, c, NOW, False), M.single(n, names=False, taken="ayesha"), M.morning(d, NOW, names=False),
                       M.digest([{"title": "lab-pc-2", "host": "lab-pc-2", "level": "medium", "at": NOW}], 1, names=False), M.list_of([("high", "lab-pc-2", None)], names=False)])
    assert not [w for w in ("lab-pc-2", "ayesha", "203.0.113.9", "Computer lab", "Reverse") if w in said]


def test_it_never_says_that_something_happened_when_it_did_not():
    a = {"id": 1, "agent_id": "h", "action_type": "network_isolate", "approvals": [], "origin": "person"}
    say = lambda st, **k: M.action_line({**a, "status": st, **k})  # noqa: E731
    assert "Nothing has happened to the machine yet" in say("pending_approval") and "one more is needed" in say("pending_approval", approvals=[{"approver": "x"}])
    assert "Waiting for the machine" in say("approved") and "Done" not in say("dispatched")
    assert "Nothing was done" in say("rejected") and "Nothing was done" in say("expired") and "Did not work" in say("verify_failed")
    assert "Done: cut h off" in say("completed")


def test_counting_the_same_thing_once():
    items = [{"title": "Old library [a]", "host": "h1", "level": "medium", "at": NOW}] * 30 + [{"title": f"T{i}", "host": "h2", "level": "high", "at": NOW} for i in range(20)]
    d = M.digest(items, 3, None)
    body = d["attachments"][0]["blocks"][0]["text"]["text"]
    assert d["text"].startswith(":large_yellow_circle: *20 high and 30 medium alerts* in the last 3 hours") and body.count("\n") == 8 and "and 13 more" in body
    assert M.digest([], 1) is None


# --------------------------------------------------------------------------------- with a pretend Slack ---
@pytest.fixture(scope="module")
def base():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(pretend_slack.make(), host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.02)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True


needs_db = pytest.mark.skipif(not _db_available(), reason="no Postgres available")


def x(sql, *a):
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        cur = c.execute(sql, a)
        return cur.fetchall() if cur.description else []


@pytest.fixture
def world(base, monkeypatch):
    schema.ensure_schema()
    for k, v in {"slack_bot_token": pretend_slack.BOT, "slack_app_token": pretend_slack.APP, "slack_channel": pretend_slack.CHANNEL, "slack_api": base + "/api", "slack_daily_at": "", "console_url": "http://vyrex.site.local:3001",
                 "slack_details": "full", "slack_mention": "channel"}.items():
        monkeypatch.setattr(settings, k, v)
    monkeypatch.setattr(slack, "_quiet_until", 0.0)
    slack.state.update(ok=None, error=None, listening=False, bot_id=None)
    httpx.post(base + "/_fault", json={"error": None, "member": True})
    # Alerts and rules of other tests in this database would be sent too: they are put aside, not deleted.
    x("UPDATE notifications SET acknowledged = true WHERE NOT acknowledged")
    off = [r[0] for r in x("UPDATE alert_rules SET enabled = false WHERE enabled RETURNING id")]
    x("DELETE FROM alert_channels WHERE type = 'slack_app'")
    x("DELETE FROM slack_posts")
    tag, host = uuid.uuid4().hex[:8], f"slk-{uuid.uuid4().hex[:8]}"
    x("INSERT INTO assets (host_id, hostname, owner_team) VALUES (%s, %s, 'Computer lab')", host, host)
    x("INSERT INTO users (username, password_hash, salt, role) VALUES (%s, 'x', 'x', 'analyst'), (%s, 'x', 'x', 'viewer')", f"ayesha-{tag}", f"viewer-{tag}")
    yield {"base": base, "host": host, "tag": tag}
    x("DELETE FROM incidents WHERE host = %s", host)
    x("DELETE FROM findings WHERE asset_id = %s", host)
    x("DELETE FROM assets WHERE host_id = %s", host)
    x("DELETE FROM notifications WHERE title LIKE %s OR dedup_key LIKE %s", f"%{host}%", f"%{host}%")
    x("DELETE FROM users WHERE username LIKE %s", f"%-{tag}")
    x("DELETE FROM alert_channels WHERE type = 'slack_app'")
    x("DELETE FROM slack_posts")
    x("UPDATE alert_rules SET enabled = true WHERE id = ANY(%s)", off)


def sign(host, title, severity="CRITICAL", rule="r1", minutes=0):
    return x("""INSERT INTO findings (dedup_key, domain, source_tool, rule_id, asset_id, title, severity, first_seen, last_seen)
        VALUES (%s, 'detection', 'sigma', %s, %s, %s, %s, now() - make_interval(mins => %s), now() - make_interval(mins => %s)) RETURNING id""", f"slk:{uuid.uuid4()}", rule, host, title, severity, minutes, minutes)[0][0]


def case(host, *findings, severity="critical"):
    i = x("INSERT INTO incidents (title, severity, status, created_by, host, correlation_uid, sla_due) VALUES (%s, %s, 'open', 'soc-auto', %s, %s, now() + interval '4 hours') RETURNING id",
          f"Suspected attack on {host}: Reverse Shell", severity, host, f"attack:{host}:{uuid.uuid4().hex[:6]}")[0][0]
    for f in findings:
        x("INSERT INTO incident_findings VALUES (%s, %s)", i, f)
    x("INSERT INTO case_tasks (incident_id, title) VALUES (%s, 'Decide whether this was a real attack')", i)
    return i


def alert(host, severity, ref_type="finding", ref_id="", kind="attack_seen", title=None):
    return x("INSERT INTO notifications (dedup_key, kind, severity, title, body, ref_type, ref_id) VALUES (%s, %s, %s, %s, 'body', %s, %s) RETURNING id", f"t:{host}:{uuid.uuid4()}", kind, severity, title or f"Attack sign on {host}", ref_type, str(ref_id))[0][0]


async def round_():
    """What the duty loop does: send, then keep up."""
    await slack._channel_row()
    return (await delivery.run())["results"], await slack.keep_up()


def said(w, since=0):
    return httpx.get(w["base"] + "/_all").json()["messages"][since:]


@needs_db
def test_one_attack_is_one_message_with_a_thread(world):
    h, before = world["host"], len(said(world))
    f1 = sign(h, "Reverse Shell Started")
    i = case(h, f1)
    asyncio.run(slack._channel_row())
    alert(h, "critical", ref_id=f1)
    out, _ = asyncio.run(round_())
    assert [r["status"] for r in out] == ["delivered"], out
    m = said(world, before)
    head = m[0]
    assert len(m) == 1 and "<!channel>" in head["text"] and "CRITICAL" in head["text"] and h in head["text"]
    body = json.dumps(head["attachments"])
    assert "Computer lab" in body and "Reverse Shell Started" in body and "Decide whether this was a real attack" in body and f"/#case/{i}" in body and f"case:{i}" in body and "Nobody has taken this yet" in body

    # Nothing happened: nothing is said.
    asyncio.run(round_())
    assert len(said(world, before)) == 1 and "edited" not in said(world, before)[0]

    # Two more signs and their alert: in the thread, and the message itself counts them.
    f2 = sign(h, "New Cron File Created [/etc/cron.d/x]", "HIGH", "r2")
    x("INSERT INTO incident_findings VALUES (%s, %s)", i, f2)
    alert(h, "high", ref_id=f2)
    asyncio.run(round_())
    m = said(world, before)
    assert len(m) == 2 and m[1]["thread_ts"] == head["ts"] and not m[1]["reply_broadcast"] and "1 more sign" in m[1]["text"] and "New Cron File Created" in json.dumps(m[0]["attachments"])

    # Somebody asks to isolate it, one person says yes, the machine answers: each is said once, as it is.
    a = x("INSERT INTO response_actions (incident_id, agent_id, action_type, requested_by) VALUES (%s, %s, 'network_isolate', 'u') RETURNING id", i, h)[0][0]
    asyncio.run(round_())
    assert "Two people have to say yes" in said(world, before)[2]["text"] and said(world, before)[2]["reply_broadcast"]
    x("UPDATE response_actions SET approvals = '[{\"approver\": \"p1\"}]' WHERE id = %s", a)
    asyncio.run(round_())
    x("UPDATE response_actions SET status = 'approved' WHERE id = %s", a)
    asyncio.run(round_())
    x("UPDATE response_actions SET status = 'dispatched' WHERE id = %s", a)
    asyncio.run(round_())
    x("UPDATE response_actions SET status = 'completed' WHERE id = %s", a)
    asyncio.run(round_())
    t = [q["text"] for q in said(world, before)[3:]]
    assert len(t) == 3 and "one more is needed" in t[0] and "Waiting for the machine" in t[1] and "Done: cut" in t[2]

    x("UPDATE incidents SET status = 'resolved', resolved_at = now(), assignee = 'bilal' WHERE id = %s", i)
    asyncio.run(round_())
    m = said(world, before)
    assert "*Closed*" in m[0]["text"] and "<!channel>" not in m[0]["text"] and "Resolved" in m[-1]["text"]
    asyncio.run(round_())
    assert len(said(world, before)) == len(m)


@needs_db
def test_what_the_engine_asks_for_belongs_to_the_case_and_a_decided_question_is_not_asked(world):
    from app import cases
    h, before = world["host"], len(said(world))
    x("INSERT INTO agent_credentials (agent_id, token_sha256, host_id, created_by) VALUES (%s, %s, %s, 't')", "a-" + h, uuid.uuid4().hex * 2, h)
    f = sign(h, "Reverse Shell Started", "HIGH")
    ask = lambda st: x("INSERT INTO response_actions (agent_id, action_type, params, requested_by, origin, status) VALUES (%s, 'ip_block', '{\"address\": \"203.0.113.9\"}', 'vyrex', 'asked', %s) RETURNING id", "a-" + h, st)[0][0]  # noqa: E731
    a, gone = ask("pending_approval"), ask("rejected")
    asyncio.run(slack._channel_row())
    try:
        asyncio.run(cases.build())
        assert x("SELECT i.host FROM response_actions a JOIN incidents i ON i.id = a.incident_id WHERE a.id = %s", a) == [(h,)]
        x("UPDATE response_actions SET incident_id = NULL WHERE id = %s", gone)
        alert(h, "high", "defense", gone, "system", f"Two people needed to block x on {h}")
        alert(h, "high", ref_id=f)
        alert(h, "high", "defense", a, "system", f"Two people needed to block 203.0.113.9 on {h}")
        asyncio.run(round_())
        m = said(world, before)
        assert len(m) == 1 and f"block 203.0.113.9 on {h}" in json.dumps(m[0]), [q["text"] for q in m]
    finally:
        x("DELETE FROM response_actions WHERE agent_id = %s", "a-" + h)
        x("DELETE FROM agent_credentials WHERE agent_id = %s", "a-" + h)


@needs_db
def test_many_at_once_become_a_list_and_nobody_is_told_twice(world, monkeypatch):
    real = asyncio.sleep
    monkeypatch.setattr(slack.asyncio, "sleep", lambda s: real(0))
    before = len(said(world))
    asyncio.run(slack._channel_row())
    for n in range(12):
        f = sign(world["host"], f"Sign {n}", rule=f"r{n}")
        alert(world["host"], "critical", ref_id=f, title=f"{world['host']} alert {n}")
    asyncio.run(round_())
    m = said(world, before)
    assert len(m) == slack.AT_ONCE + 1 and "7 more alerts at the same time" in m[-1]["text"]
    asyncio.run(round_())
    assert len(said(world, before)) == len(m)


@needs_db
def test_slack_is_away_and_the_alert_arrives_later(world):
    h, before = world["host"], len(said(world))
    asyncio.run(slack._channel_row())
    alert(h, "critical")
    httpx.post(world["base"] + "/_fault", json={"error": None, "member": False})
    out, _ = asyncio.run(round_())
    assert out[0]["status"] == "failed" and "/invite @VYREX" in out[0]["detail"]
    httpx.post(world["base"] + "/_fault", json={"error": None, "member": True})
    x("UPDATE alert_deliveries SET next_try_at = now() WHERE status = 'failed' AND next_try_at IS NOT NULL")
    asyncio.run(round_())
    assert len(said(world, before)) == 1
    # Too fast: Slack says how long to wait, and until then it is not asked again.
    httpx.post(world["base"] + "/_fault", json={"error": "slow"})

    async def twice():
        for _ in range(2):
            with pytest.raises(slack.SlackError) as e:
                await slack.say({"text": "x"})
        return e.value
    calls = httpx.get(world["base"] + "/_all").json()["calls"]
    assert asyncio.run(twice()).code == "ratelimited" and httpx.get(world["base"] + "/_all").json()["calls"] == calls + 1


@needs_db
def test_a_critical_case_nobody_takes_is_asked_for_twice_and_not_more(world):
    h, before = world["host"], len(said(world))
    f = sign(h, "Reverse Shell Started")
    i = case(h, f)
    asyncio.run(slack._channel_row())
    alert(h, "critical", ref_id=f)
    asyncio.run(round_())
    for minutes, n in ((14, 1), (16, 2), (59, 2), (61, 3), (600, 3)):
        x("UPDATE slack_posts SET created_at = now() - make_interval(mins => %s) WHERE ref = %s", minutes, str(i))
        asyncio.run(round_())
        assert len(said(world, before)) == n, minutes
    assert "Nobody has taken this in 16 min. <!channel>" in said(world, before)[1]["text"] and said(world, before)[1]["reply_broadcast"]


@needs_db
def test_medium_ones_come_together_and_low_ones_as_a_number(world, monkeypatch):
    h, before = world["host"], len(said(world))
    asyncio.run(slack._channel_row())
    x("UPDATE alert_channels SET created_at = now() - interval '2 hours' WHERE type = 'slack_app'")
    for n in range(3):
        sign(h, f"Someone Looked Around {n}", "MEDIUM", f"m{n}", 30)
    for n in range(10):
        sign(h, f"Faint {n}", "LOW", f"l{n}", 30)
    known = sign(h, "Belongs To A Case", "MEDIUM", "mc", 30)
    i = case(h, known)
    x("INSERT INTO slack_posts (kind, ref, channel, ts, told) VALUES ('case', %s, 'C', '1.1', %s::jsonb)", str(i), json.dumps(M.facts_told(asyncio.run(slack.facts(i)))))
    monkeypatch.setattr(slack, "refresh", lambda _: asyncio.sleep(0, 0))
    asyncio.run(round_())
    m = said(world, before)
    text = json.dumps(m)
    assert len(m) == 1 and h in text and "Someone Looked Around 1" in text and "Belongs To A Case" not in text and "Faint" not in text
    asyncio.run(round_())
    assert len(said(world, before)) == 1                    # one an hour, not one a round
    d = asyncio.run(slack.day())
    assert (h, 10) in d["low_on"] and d["counts"]["low"] >= 10


@needs_db
def test_the_morning_message_comes_once_and_not_in_the_evening(world, monkeypatch):
    before = len(said(world))
    monkeypatch.setattr(settings, "slack_daily_at", "08:00")
    monkeypatch.setattr(settings, "site_timezone", "Asia/Karachi")
    long_ago = NOW - timedelta(days=9)

    async def at(h, m=0):
        return await slack.daily(long_ago, datetime(2027, 1, 4, h, m, tzinfo=timezone.utc))
    assert [asyncio.run(at(2, 59)), asyncio.run(at(3, 1)), asyncio.run(at(3, 2)), asyncio.run(at(9))] == [0, 1, 0, 0]
    assert "Good morning" in said(world, before)[0]["text"]
    monkeypatch.setattr(settings, "slack_daily_at", "never")
    assert asyncio.run(at(3, 1)) == 0


@needs_db
def test_people_press_and_ask_and_only_linked_ones_get_the_case(world):
    h, tag, before = world["host"], world["tag"], len(said(world))
    ayesha, viewer = f"ayesha-{tag}", f"viewer-{tag}"
    me, other, guest = f"UAYESHA{tag.upper()}", f"UOTHER{tag.upper()}", f"UVIEW{tag.upper()}"
    f = sign(h, "Reverse Shell Started")
    i = case(h, f)
    base = world["base"]

    async def go():
        await slack._channel_row()
        alert(h, "critical", ref_id=f)
        await round_()
        ears = slack.start()
        async with httpx.AsyncClient(timeout=20) as c:
            async def do(what, **k):
                r = (await c.post(f"{base}/_{what}", json=k)).json()
                await asyncio.sleep(0.4)
                return r

            async def everything():
                return (await c.get(base + "/_all")).json()
            for _ in range(100):
                if slack.state["listening"]:
                    break
                await asyncio.sleep(0.05)
            assert (await do("press", user=other, value=f"case:{i}"))["heard"]
            whisper = (await everything())["whispers"][-1]
            assert whisper["user"] == other and "do not know yet who you are" in whisper["text"] and not x("SELECT assignee FROM incidents WHERE id = %s", i)[0][0]

            code = (await slack.new_code(ayesha))["code"]
            await do("write", user=me, text=f"<@U0VYREX> link {code}")                      # in the open channel: refused
            assert "direct message" in (await everything())["messages"][-1]["text"] and not x("SELECT 1 FROM slack_people WHERE member = %s", me)
            await do("write", user=me, text="link 00000000", direct=True)
            assert "not right" in (await everything())["messages"][-1]["text"]
            await do("write", user=me, text=f"link {code}", direct=True)
            assert x("SELECT username FROM slack_people WHERE member = %s", me) == [(ayesha,)]
            await do("write", user=other, text=f"link {code}", direct=True)                  # a code works once
            assert not x("SELECT 1 FROM slack_people WHERE member = %s", other)

            await do("write", user=guest, text=f"link {(await slack.new_code(viewer))['code']}", direct=True)
            await do("press", user=guest, value=f"case:{i}")
            assert "may only look" in (await everything())["whispers"][-1]["text"] and not x("SELECT assignee FROM incidents WHERE id = %s", i)[0][0]

            await do("press", user=me, value=f"case:{i}")
            assert x("SELECT assignee, status FROM incidents WHERE id = %s", i) == [(ayesha, "in_progress")]
            assert x("SELECT acknowledged FROM notifications WHERE ref_id = %s AND ref_type = 'finding'", str(f)) == [(True,)]
            await do("press", user=me, value=f"case:{i}")                                      # again: nothing changes
            assert "already with" in (await everything())["whispers"][-1]["text"]
            await slack.keep_up()
            m = (await everything())["messages"][before:]
            assert sum(f"{ayesha} is on it" in q["text"] for q in m) == 1 and '"take"' not in json.dumps(m[0])      # said once, the button is gone

            n = len((await everything())["messages"])
            await do("write", user=me, text=f"<@U0VYREX> case {i}", twice=True)                # Slack may send it twice
            m = (await everything())["messages"][n:]
            assert len(m) == 2 and m[1]["thread_ts"] == m[0]["ts"] and h in json.dumps(m[1])
            await do("write", user=me, text="<@U0VYREX> which cases are open?")
            assert "the data VYREX holds" in json.dumps((await everything())["messages"][-1])
            await do("write", user=me, text="<@U0VYREX> isolate lab-pc-2 now")
            assert "Ask VYREX only reads" in json.dumps((await everything())["messages"][-1])

            await do("fault", error=None, hang_up=True)                                        # Slack ends the connection every few hours
            for _ in range(100):
                await asyncio.sleep(0.05)
                if slack.state["listening"] and (await everything())["listening"] == 1:
                    break
            await asyncio.sleep(1.2)
            assert slack.state["listening"]
        await slack.stop(ears)
    asyncio.run(go())
    seen = [r[0] for r in x("SELECT path FROM access_audit WHERE actor IN (%s, %s) AND method = 'SLACK' ORDER BY seq", ayesha, viewer)]
    assert seen.count(f"took case {i}") == 3 and "linked their Slack account" in seen


@needs_db
def test_without_a_token_nothing_is_sent_and_nothing_counts_as_failed(world, monkeypatch):
    asyncio.run(slack._channel_row())
    before = len(said(world))
    monkeypatch.setattr(settings, "slack_bot_token", "")
    monkeypatch.setitem(delivery._absent, "at", -1e9)
    alert(world["host"], "critical")
    out, kept = asyncio.run(delivery.run()), asyncio.run(slack.keep_up())
    assert out["deliveries"] == 0 and kept == 0 and len(said(world)) == before and slack.start() is None
    monkeypatch.setitem(delivery._absent, "at", -1e9)
