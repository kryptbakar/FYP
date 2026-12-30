"""E-mails people report: read, judged, grouped, answered, decided. With a mailbox that refuses to be changed."""
from __future__ import annotations

import asyncio
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime

import psycopg
import pytest

from app import delivery, known, mailbox, schema, selfcheck
from app.config import settings
from app.routers import mail_reports as page
from tests import pretend_imap
from tests.test_investigations import _db_available

needs_db = pytest.mark.skipif(not _db_available(), reason="no Postgres available")
SITE = "site.example"


# ------------------------------------------------------------------------------------- messages ---
def phish(host="paypa1-login.top", subject="Your account is limited", mid=None, auth=None, sender="PayPal <service@paypa1-login.top>", text=None) -> EmailMessage:
    m = EmailMessage()
    if auth:
        m["Authentication-Results"] = auth
    m["From"], m["To"], m["Subject"], m["Message-ID"] = sender, f"ali@{SITE}", subject, mid or f"<{uuid.uuid4()}@x>"
    m.set_content(text or f"Verify your account within 24 hours: http://{host}/verify")
    m.add_alternative(f'<p>Verify your account within 24 hours</p><a href="http://{host}/verify?u={uuid.uuid4().hex}">https://www.paypal.com/login</a>', subtype="html")
    return m


def clean(subject="Lab timetable", link="http://timetable.partner.example/week3") -> EmailMessage:
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Message-ID"] = "Sana <sana@partner.example>", f"ali@{SITE}", subject, f"<{uuid.uuid4()}@y>"
    m.set_content(f"The timetable of next week: {link}")
    return m


def attached(original: EmailMessage, who=f"ali@{SITE}", **head) -> bytes:
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Message-ID"] = who, pretend_imap.USER, "FW: is this real?", f"<{uuid.uuid4()}@{SITE}>"
    for k, v in head.items():
        m[k.replace("_", "-")] = v
    m.set_content("Is this real?")
    m.add_attachment(original)
    return m.as_bytes()


GMAIL = """Is this ok? My site: http://my-own-page.example/me

---------- Forwarded message ---------
From: PayPal <service@paypa1-login.top>
Date: Mon, 4 Jan 2027 at 09:12
Subject: Your account is limited
To: <ali@site.example>


Verify your account within 24 hours: http://paypa1-login.top/verify
"""
OUTLOOK = """Please check.

Ali Khan
________________________________
From: PayPal <service@paypa1-login.top>
Sent: Monday, January 4, 2027 9:12 AM
To: Ali Khan <ali@site.example>
Subject: Your account is limited

Verify your account within 24 hours: http://paypa1-login.top/verify
"""
APPLE = """
> Begin forwarded message:
> 
> From: "PayPal" <service@paypa1-login.top>
> Subject: Your account is limited
> Date: 4 January 2027 at 09:12:00 PKT
> To: ali@site.example
> 
> Verify your account within 24 hours: http://paypa1-login.top/verify
"""
OLD_OUTLOOK = """-----Original Message-----
From: PayPal [mailto:service@paypa1-login.top] 
Sent: Monday, January 4, 2027 9:12 AM
To: Ali Khan
Subject: Your account is limited

Verify your account within 24 hours: http://paypa1-login.top/verify
"""


def forwarded(text: str, html: str | None = None, who=f"ali@{SITE}") -> bytes:
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Message-ID"] = f"Ali <{who}>", pretend_imap.USER, "Fwd: Your account is limited", f"<{uuid.uuid4()}@{SITE}>"
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    return m.as_bytes()


def judged(raw: bytes, monkeypatch=None) -> list[dict]:
    msg = mailbox.email.message_from_bytes(raw, policy=mailbox.policy.compat32)
    return [mailbox.judge(b, w, mailbox._server(msg)) for b, w in mailbox.originals(msg)]


@pytest.fixture(autouse=True)
def site(monkeypatch):
    for k, v in {"own_domains_raw": SITE, "mail_auth_server": "", "report_imap_user": pretend_imap.USER, "report_address": "", "report_contact": "call 1234", "smtp_from": f"vyrex@{SITE}"}.items():
        monkeypatch.setattr(settings, k, v)


# ------------------------------------------------------------------------- unpacking, no database ---
@pytest.mark.parametrize("text", [GMAIL, OUTLOOK, APPLE, OLD_OUTLOOK])
def test_the_usual_ways_to_forward(text):
    r, = judged(forwarded(text))
    assert (r["address"], r["subject"], r["whole"]) == ("service@paypa1-login.top", "Your account is limited", False)
    assert r["verdict"] == "phishing" and [i["value"] for i in r["iocs"]] == ["paypa1-login.top"]        # not the link the reporter wrote above it
    assert "ali@" not in r["from"] and [i["where"] for i in r["iocs"]] == ["link"]        # also the sender's domain, but a link is what people open


def test_html_only_and_what_a_link_hides():
    html = ('<div>look at <a href="http://my-own-page.example">this</a></div><div class="gmail_quote"><div>---------- Forwarded message ---------<br>From: <strong>Bank</strong> &lt;a@bank-x.top&gt;<br>'
            'Date: Mon<br>Subject: Hello there<br>To: ali@site.example<br></div><a href="http://evil-place.top/a">https://www.meezanbank.com/login</a></div>')
    m = EmailMessage()
    m["From"], m["Subject"] = f"ali@{SITE}", "Fwd"
    m.set_content(html, subtype="html")
    r, = judged(m.as_bytes())
    assert r["subject"] == "Hello there" and any(s["title"] == "A link shows one address and opens another" for s in r["signs"])
    assert not any("my-own-page" in i["value"] for i in r["iocs"])


def test_an_attached_message_comes_whole_also_in_base64_and_as_eml():
    o = phish()
    r, = judged(attached(o))
    assert r["whole"] and r["message_id"] == str(o["Message-ID"]) and r["verdict"] == "phishing"
    import base64
    raw = (f"From: ali@{SITE}\nSubject: x\nContent-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n"
           + base64.encodebytes(o.as_bytes()).decode() + "\n--b--\n").encode()
    assert judged(raw)[0]["message_id"] == str(o["Message-ID"])
    e = EmailMessage()
    e["From"], e["Subject"] = f"ali@{SITE}", "x"
    e.set_content("see")
    e.add_attachment(o.as_bytes(), maintype="application", subtype="octet-stream", filename="Your account.eml")
    assert judged(e.as_bytes())[0]["message_id"] == str(o["Message-ID"])
    assert mailbox.originals(mailbox.email.message_from_string(f"From: ali@{SITE}\n\nHello, how are you?")) == []


def test_a_sender_cannot_vouch_for_itself(monkeypatch):
    """Whoever writes the message can write "dmarc=pass" too. It counts only from the server that also received the report."""
    lie = "mx.site.example; dmarc=pass; spf=pass; dkim=pass"
    o = phish(auth=lie, sender="Boss <boss@site.example>")
    assert judged(attached(o))[0]["checked"] is False
    assert not any(s["weight"] == "good" for s in judged(attached(o))[0]["signs"])
    assert judged(attached(o, Authentication_Results="mx.other.example; spf=pass"))[0]["checked"] is False
    assert judged(attached(o, Authentication_Results="mx.site.example; spf=pass"))[0]["checked"] is True
    monkeypatch.setattr(settings, "mail_auth_server", "mx.site.example")
    assert judged(attached(o))[0]["checked"] is True


def test_a_sender_cannot_make_its_imitation_ours():
    m = phish()
    del m["To"]
    m["To"] = "someone@paypa1-login.top"
    assert any("imitates" in s["title"] for s in judged(attached(m))[0]["signs"])


@pytest.mark.parametrize("who, head, why", [
    (f"ali@{SITE}", {}, None), (f"sara@students.{SITE}", {}, None),
    ("x@gmail.com", {}, "stranger"), (f"x@not{SITE}", {}, "stranger"), (f"x@{SITE}.evil.top", {}, "stranger"),
    (f"ali@{SITE}", {"Authentication-Results": "mx; dmarc=fail"}, "forged"), (f"ali@{SITE}", {"Authentication-Results": "mx; spf=softfail"}, "forged"),
    (f"ali@{SITE}", {"Authentication-Results": "mx; spf=softfail; dkim=pass"}, None),
    (f"ali@{SITE}", {"Auto-Submitted": "auto-replied"}, "automatic"), (f"MAILER-DAEMON@{SITE}", {}, "automatic"), (f"vyrex@{SITE}", {}, "automatic"), (pretend_imap.USER, {}, "automatic")])
def test_who_is_answered(who, head, why):
    m = mailbox.email.message_from_string("".join(f"{k}: {v}\n" for k, v in head.items()) + f"From: {who}\n\nx")
    assert mailbox.problem_of(m, who.lower()) == why


def test_the_answers_are_plain_and_carry_nothing_dangerous():
    m = {"subject": "Win http://evil.top/x now\r\nBcc: all@site.example", "sender": "PayPal <a@paypa1-login.top>", "complete": False,
         "signs": [{"weight": "strong", "title": "Known as bad: evil.top", "proof": "http://evil.top"}]}
    for kind in ("dangerous", "unsure", "nothing", "harmless"):
        subject, text = mailbox.answer(kind, m, 2)
        assert "http://" not in text and "evil.top" not in text and "paypa1-login.top" not in text and "Bcc: all@site.example\n" not in text and "call 1234" in text
        assert "\n" not in subject and ("safe" not in text or "does not prove that it is safe" in text)
    assert "as an attachment" in mailbox.answer("nothing", m)[1] and "as an attachment" not in mailbox.answer("nothing", {**m, "complete": True})[1]
    assert all(mailbox.answer(k, None)[1] for k in ("empty", "too_big", "unreadable", "too_many"))


# ------------------------------------------------------------------------- the whole way round ---
def x(sql, *a):
    with psycopg.connect(settings.postgres_dsn, autocommit=True) as c:
        cur = c.execute(sql, a)
        return cur.fetchall() if cur.description else []


@pytest.fixture
def world(monkeypatch):
    schema.ensure_schema()
    server = pretend_imap.Server()
    for k, v in {"report_imap_host": "127.0.0.1", "report_imap_port": server.server_address[1], "report_imap_tls": "none", "report_imap_password": pretend_imap.PASSWORD, "report_imap_folder": "INBOX", "smtp_host": "mail"}.items():
        monkeypatch.setattr(settings, k, v)
    sent, met, asked = [], {}, []
    monkeypatch.setattr(delivery, "_mail", lambda to, subject, body, sender=None, headers=None: sent.append({"to": to, "subject": subject, "body": body, "headers": headers}))
    monkeypatch.setattr(known, "_met", lambda values, since=None: (asked.append(since), {i["value"]: met.get(i["value"], {"events": 0, "hosts": [], "last": None}) for i in values})[1])

    def wipe():
        x("DELETE FROM incidents WHERE correlation_uid LIKE 'mail:%%'")
        x("DELETE FROM notifications WHERE kind = 'reported_mail'")
        x("DELETE FROM mail_reports")
        x("DELETE FROM reported_mails")
        x("DELETE FROM heartbeats WHERE name = 'mailbox'")
        x("DELETE FROM self_checks WHERE name = 'mailbox'")
    wipe()
    yield type("World", (), {"box": server.box, "sent": sent, "met": met, "asked": asked})
    server.shutdown()
    server.server_close()
    wipe()


def go():
    r = asyncio.run(mailbox.run_round())
    return r


@needs_db
def test_five_people_one_case(world):
    for n in range(5):
        world.box.add(attached(phish(subject="Your account is limited"), who=f"p{n}@{SITE}"))
    assert go() == {"read": 5, "answered": 5, "opened": 0, "error": None}
    (mid, case, found), = x("SELECT id, incident_id, found FROM reported_mails")
    assert found == "dangerous" and x("SELECT count(*) FROM incidents WHERE correlation_uid LIKE 'mail:%%'") == [(1,)]
    title, severity = x("SELECT title, severity FROM incidents WHERE id = %s", case)[0]
    assert title == "Phishing e-mail reported by 5 people: Your account is limited" and severity == "high"
    assert {s["to"] for s in world.sent} == {f"p{n}@{SITE}" for n in range(5)} and all(s["subject"].startswith("Dangerous") for s in world.sent)
    assert all(s["headers"]["Auto-Submitted"] == "auto-replied" and s["headers"]["In-Reply-To"] for s in world.sent)
    assert x("SELECT severity, ref_type, ref_id FROM notifications WHERE kind = 'reported_mail'") == [("high", "incident", str(case))]
    # A program's judgement watches nothing.
    assert x("SELECT value, is_ioc FROM case_observables WHERE incident_id = %s", case) == [("paypa1-login.top", False)]
    # Nothing new: nothing is said again, and the mailbox was only read.
    assert go() == {"read": 0, "answered": 0, "opened": 0, "error": None}
    assert not [c for c in world.box.commands if c.split()[0] not in ("CAPABILITY", "LOGIN", "EXAMINE", "UID", "LOGOUT") or "STORE" in c or ("BODY[" in c)]
    l = asyncio.run(page.reported(100))
    assert l["waiting"] == 1 and l["mails"][0]["people"] == 5 and l["last_30_days"]["reports"] == 5 and l["address"] == pretend_imap.USER


@needs_db
def test_a_mail_read_by_a_colleague_is_not_lost_and_old_mail_is_left_alone(world):
    world.box.add(attached(phish()), seen=True)                     # was there before VYREX, and read
    assert go()["read"] == 0
    world.box.add(attached(phish()), seen=True)                     # came later, a colleague opened it first
    assert go()["read"] == 1
    world.box.valid, world.box.mails = 8, [{**m, "seen": False} for m in world.box.mails]           # the server numbers anew: what was handled stays handled
    assert go()["read"] <= 2 and x("SELECT count(*) FROM mail_reports") == [(2,)] and len(world.sent) == 2


@needs_db
def test_not_sure_then_a_person_decides_and_everybody_hears(world):
    odd = clean("Invoice 5521", "http://bit.ly/abc")
    odd.set_content("Dear Sir, will be suspended within 24 hours: http://pay-office.top/i and http://bit.ly/abc")
    world.box.add(attached(odd, who=f"a@{SITE}"))
    world.box.add(attached(odd, who=f"b@{SITE}"))
    go()
    (mid, case, found), = x("SELECT id, incident_id, found FROM reported_mails")
    assert found == "unsure" and x("SELECT severity FROM incidents WHERE id = %s", case) == [("medium",)] and [s["subject"][:8] for s in world.sent] == ["Not sure"] * 2
    r = asyncio.run(page.decide(mid, page.Decision(decision="phishing"), "ayesha"))
    assert r["watching"] == ["pay-office.top"] and r["incident_id"] == case
    assert x("SELECT severity, status FROM incidents WHERE id = %s", case) == [("high", "open")]
    go()
    assert [s["subject"][:9] for s in world.sent[2:]] == ["Dangerous"] * 2 and "second answer" in world.sent[2]["body"]
    # The next mail with that address is known as bad, whatever else it looks like.
    world.box.add(attached(clean("Party", "http://pay-office.top/party"), who=f"c@{SITE}"))
    go()
    assert world.sent[-1]["subject"].startswith("Dangerous")
    # The person was wrong and says so: nothing is watched, the case is closed, all three hear it.
    r = asyncio.run(page.decide(mid, page.Decision(decision="harmless", note="our supplier"), "ayesha"))
    assert r == {"id": mid, "decision": "harmless", "incident_id": case, "watching": [], "case_closed": True}
    go()
    assert [s["subject"] for s in world.sent[-3:]] == ["That e-mail is all right"] * 3
    assert not x("SELECT 1 FROM case_observables WHERE is_ioc AND incident_id = %s", case)


@needs_db
def test_harmless_is_not_a_free_pass_for_a_copy(world):
    o = clean("Invoice 77", "http://supplier.example/i")
    world.box.add(attached(o))
    go()
    mid = x("SELECT id FROM reported_mails")[0][0]
    asyncio.run(page.decide(mid, page.Decision(decision="harmless"), "ayesha"))
    bad = clean("Invoice 77", "http://paypa1-login.top/i")          # the same id, sender and subject, another link
    bad.replace_header("Message-ID", str(o["Message-ID"]))
    world.box.add(attached(bad, who=f"b@{SITE}"))
    go()
    assert x("SELECT count(*) FROM reported_mails") == [(2,)] and world.sent[-1]["to"] == f"b@{SITE}" and "all right" not in world.sent[-1]["subject"]


@needs_db
def test_strangers_loops_and_broken_messages(world):
    world.box.add(attached(phish(), who="attacker@evil.example"))
    world.box.add(attached(phish(), Auto_Submitted="auto-replied"))
    world.box.add(f"From: ali@{SITE}\nSubject: hi\n\nhello?")
    world.box.add(f"From: ali@{SITE}\nSubject: hi again\n\nhello??")
    world.box.add(b"\xff\xfe\x00 no mail at all \x00")
    big = world.box.add(attached(phish(), who=f"big@{SITE}"))
    world.box.mails[big - 1]["size"] = mailbox.MAX_BYTES + 1
    world.box.add(attached(clean(), who=f"good@{SITE}"))
    assert go()["error"] is None
    assert [r[0] for r in x("SELECT COALESCE(problem, 'fine') FROM mail_reports ORDER BY id")] == ["stranger", "automatic", "empty", "empty", "stranger", "too_big", "fine"]
    assert [s["to"] for s in world.sent] == [f"ali@{SITE}", f"big@{SITE}", f"good@{SITE}"]                 # ali is told once a day how it works
    assert not x("SELECT 1 FROM incidents WHERE correlation_uid LIKE 'mail:%%'")                             # and a clean mail opens no case
    assert asyncio.run(page.reported(100))["last_30_days"]["aside"] == {"stranger": 2, "automatic": 1, "empty": 2, "too_big": 1}


@needs_db
def test_one_account_cannot_flood_the_cases(world, monkeypatch):
    monkeypatch.setattr(mailbox, "CASES_PER_HOUR", 3)
    for n in range(6):
        world.box.add(attached(phish(host=f"paypa1-login{n}.top", subject=f"Case word {'abcdef'[n] * 4}", sender=f"PayPal <s@paypa1-login{n}.top>")))
    go()
    assert x("SELECT count(*) FROM reported_mails") == [(3,)] and x("SELECT count(*) FROM mail_reports WHERE problem = 'too_many'") == [(3,)]


@needs_db
def test_somebody_opened_it(world):
    world.box.add(attached(phish()))
    go()
    mid, case = x("SELECT id, incident_id FROM reported_mails")[0]
    world.met["paypa1-login.top"] = {"events": 2, "hosts": ["lab-pc-2"], "last": "2099-01-01T00:00:00Z"}
    assert go()["opened"] == 0                                       # asked every five minutes
    x("UPDATE reported_mails SET looked_at = now() - interval '6 minutes'")
    assert go()["opened"] == 1
    assert x("SELECT severity FROM incidents WHERE id = %s", case) == [("critical",)] and ("lab-pc-2",) in x("SELECT value FROM case_observables WHERE incident_id = %s AND type = 'host'", case)
    assert x("SELECT title FROM notifications WHERE dedup_key = %s", f"mail:{mid}:met") == [("1 machine met an address or a file from a reported phishing e-mail",)]
    x("UPDATE reported_mails SET looked_at = NULL")
    assert go()["opened"] == 0 and x("SELECT met FROM reported_mails") == [(["lab-pc-2"],)]
    # A machine that knew the address before the message did not learn it from there: only the time since then is searched.
    assert all(s and datetime.now(timezone.utc) - timedelta(hours=2) < datetime.fromisoformat(s) for s in world.asked if s) and any(world.asked)


@needs_db
def test_somebody_opened_one_that_vyrex_was_not_sure_about(world):
    odd = clean("Invoice 5521")
    odd.set_content("Dear Sir, will be suspended within 24 hours: http://pay-office.top/i and http://bit.ly/abc")
    world.box.add(attached(odd))
    world.met["pay-office.top"] = {"events": 1, "hosts": ["lab-pc-9"], "last": "2099-01-01T00:00:00Z"}
    assert go()["opened"] == 1 and x("SELECT severity FROM incidents WHERE correlation_uid LIKE 'mail:%%'") == [("high",)]
    assert ("high", "1 machine met an address or a file from a reported suspicious e-mail") in x("SELECT severity, title FROM notifications WHERE kind = 'reported_mail'")


def test_when_it_was_sent_is_only_believed_when_it_can_be():
    now = datetime.now(timezone.utc)
    assert mailbox._sent(format_datetime(now - timedelta(days=3))) and not any(mailbox._sent(t) for t in (None, "", "Mon", format_datetime(now + timedelta(days=1)), format_datetime(now - timedelta(days=400))))


@needs_db
def test_an_answer_that_does_not_go_out_is_tried_again_and_shown(world, monkeypatch):
    def down(*a, **k):
        raise OSError("connection refused")
    good = delivery._mail
    monkeypatch.setattr(delivery, "_mail", down)
    world.box.add(attached(phish()))
    assert go()["answered"] == 0
    assert x("SELECT told, tries, why_not FROM mail_reports") == [(None, 1, "connection refused")]
    monkeypatch.setattr(delivery, "_mail", good)
    x("UPDATE mail_reports SET next_try_at = now()")
    assert go()["answered"] == 1 and x("SELECT told, why_not FROM mail_reports") == [("dangerous", None)]


@needs_db
def test_a_mailbox_that_cannot_be_read_is_said(world, monkeypatch):
    monkeypatch.setattr(settings, "report_imap_password", "wrong")
    assert "refuses the user name or the password" in go()["error"]
    c = next(c for c in asyncio.run(selfcheck.parts()) if c.name == "mailbox")
    assert c.ok is False and c.title == "Reported e-mails are not being read"
    monkeypatch.setattr(settings, "report_imap_password", pretend_imap.PASSWORD)
    monkeypatch.setattr(settings, "report_imap_folder", "Nope")
    assert "no folder Nope" in go()["error"]
    monkeypatch.setattr(settings, "report_imap_folder", "INBOX")
    assert go()["error"] is None and next(c for c in asyncio.run(selfcheck.parts()) if c.name == "mailbox").ok


@needs_db
def test_the_text_of_the_message_is_not_kept(world):
    m = phish(text="My private words: my mother is ill. http://paypa1-login.top/verify")
    world.box.add(attached(m))
    go()
    assert "mother" not in json.dumps(x("SELECT row_to_json(r) FROM reported_mails r"), default=str) and not re.search("mother", world.sent[0]["body"])


def test_not_set_up_does_nothing(monkeypatch):
    monkeypatch.setattr(settings, "report_imap_host", "")
    assert asyncio.run(mailbox.run_round()) == {"skipped": "not set up"} and mailbox.start() is None and "REPORT_IMAP_HOST" in mailbox.missing()
