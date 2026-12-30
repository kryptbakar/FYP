"""The mailbox people forward suspicious e-mails to.

Anybody at the site forwards a message to one address. VYREX reads it, answers that person in a
minute or so (dangerous, not sure, nothing found), and opens ONE case however many people report the
same message. A person decides in the console; whoever was told something else is told again.

What it holds itself to:

* The mailbox is opened read-only. Nothing in it is changed, moved, marked or deleted.
* Only people of this site are answered. An answer to a stranger would make VYREX send mail to whoever
  a forger wrote into the From line, and would tell attackers which of their messages pass.
* No link is opened, no attachment is run. The text of the message is not stored, only its signs, its
  links and the hashes of its files. The message itself stays in the mailbox.
* It never says "safe". It says that nothing was found, or that a person looked.
* A machine's judgement never puts an address on a watch list. A person's does.
"""
from __future__ import annotations

import asyncio
import base64
import email
import hashlib
import imaplib
import json
import logging
import re
import ssl
import time
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from email import policy
from email.message import Message
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import parseaddr, parsedate_to_datetime

from . import cases, db, delivery, known, mailcheck
from .config import settings

log = logging.getLogger("api.mailbox")
_LOCK = 0x56595245_4D424F58
AT_ONCE = 10                          # messages read in one round
MAX_BYTES = 15_000_000
SAME_FOR = 14                         # days in which another report of the same message joins the first
LOOK_FOR = 3                          # days in which VYREX looks whether anybody opened it
LOOK_EVERY = timedelta(minutes=5)
MAX_TRIES = 5
CASES_PER_HOUR = 20                   # one person (or one stolen account) cannot open more than this
ANSWERS_PER_HOUR = 30
IMAGES = re.compile(r"\.(?:png|jpe?g|gif|bmp|webp|ico)$", re.I)
RANK = {"nothing": 0, "unsure": 1, "dangerous": 2}
SAYS = {"phishing": "dangerous", "suspicious": "unsure", "no sign": "nothing"}
TASKS = ("Decide on the page Reported e-mails whether it is phishing", "Ask the people who reported it whether anybody opened a link or a file, or answered",
         "Take the message out of every mailbox that received it", "If somebody typed a password: change it and end the open sessions")

DDL = """
CREATE TABLE IF NOT EXISTS reported_mails (                -- one message, however many people report it
    id bigserial PRIMARY KEY, subject text NOT NULL, sender text NOT NULL, sent_at text,
    found text NOT NULL,                                   -- dangerous | unsure | nothing: what VYREX found
    decision text, decided_by text, decided_at timestamptz, note text,             -- phishing | harmless: what a person said
    complete boolean NOT NULL DEFAULT false,               -- the original came as an attachment, with its headers
    signs jsonb NOT NULL DEFAULT '[]', links jsonb NOT NULL DEFAULT '[]', files jsonb NOT NULL DEFAULT '[]', iocs jsonb NOT NULL DEFAULT '[]',
    keys text[] NOT NULL DEFAULT '{}', met jsonb NOT NULL DEFAULT '[]', looked_at timestamptz,
    incident_id bigint REFERENCES incidents(id) ON DELETE SET NULL, first_at timestamptz NOT NULL DEFAULT now(), last_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS reported_mails_keys ON reported_mails USING gin (keys);
CREATE INDEX IF NOT EXISTS reported_mails_last ON reported_mails (last_at DESC);
CREATE TABLE IF NOT EXISTS mail_reports (                  -- one person reporting it
    id bigserial PRIMARY KEY, mail_id bigint REFERENCES reported_mails(id) ON DELETE CASCADE, reporter text NOT NULL,
    digest text NOT NULL, message_id text, problem text,   -- why it could not be used: empty | stranger | forged | automatic | too_big | too_many | unreadable
    arrived_at timestamptz NOT NULL, read_at timestamptz NOT NULL DEFAULT now(),
    told text, told_at timestamptz, tries int NOT NULL DEFAULT 0, next_try_at timestamptz NOT NULL DEFAULT now(), why_not text);
CREATE UNIQUE INDEX IF NOT EXISTS mail_reports_once ON mail_reports (digest);
CREATE INDEX IF NOT EXISTS mail_reports_mail ON mail_reports (mail_id);
"""


# ------------------------------------------------------------------------------- is it set up? ---
def ready() -> bool:
    return not missing()


def missing() -> list[str]:
    return [k for k, v in (("REPORT_IMAP_HOST", settings.report_imap_host), ("REPORT_IMAP_USER", settings.report_imap_user),
                           ("REPORT_IMAP_PASSWORD", settings.report_imap_password), ("OWN_DOMAINS", settings.own_domains)) if not v]


def address() -> str:
    """The address people send to."""
    return settings.report_address.strip() or (settings.report_imap_user if "@" in settings.report_imap_user else "")


# ------------------------------------------------------------------------------ the mail server ---
def _connect() -> imaplib.IMAP4:
    ctx = ssl.create_default_context(cafile=settings.report_imap_ca or None)
    if settings.report_imap_tls == "tls":
        box = imaplib.IMAP4_SSL(settings.report_imap_host, settings.report_imap_port, ssl_context=ctx, timeout=15)
    else:
        box = imaplib.IMAP4(settings.report_imap_host, settings.report_imap_port, timeout=15)
        if settings.report_imap_tls == "starttls":
            box.starttls(ctx)
    return box


def _number(box: imaplib.IMAP4, name: str) -> int | None:
    _, got = box.response(name)
    return int(got[0]) if got and got[0] else None


def _uids(answer: tuple) -> list[int]:
    if answer[0] != "OK":
        raise RuntimeError("the mail server did not answer a search")
    return sorted({int(x) for x in b" ".join(p for p in answer[1] if p).split()})


def _one(box: imaplib.IMAP4, uid: int, what: str) -> tuple[str, bytes]:
    """(the line about the message, the message)"""
    ok, got = box.uid("FETCH", str(uid), what)
    line = b" ".join(p[0] if isinstance(p, tuple) else p for p in got or [] if p)
    return line.decode("latin-1"), next((p[1] for p in got or [] if isinstance(p, tuple)), b"") if ok == "OK" else b""


def fetch(state: dict) -> tuple[list[dict], dict]:
    """The messages that came since the last time, oldest first, and where to go on after them.

    The place is kept as a number VYREX remembers, not as the mailbox's "unread" mark: a colleague who
    opens the mailbox in a mail program would otherwise make a report vanish."""
    folder = settings.report_imap_folder
    if re.search(r'["\\\r\n]', folder):
        raise RuntimeError("REPORT_IMAP_FOLDER has a character that no folder name may have")
    box = _connect()
    try:
        try:
            box.login(settings.report_imap_user, settings.report_imap_password)
        except imaplib.IMAP4.error:
            raise RuntimeError("the mail server refuses the user name or the password (REPORT_IMAP_USER, REPORT_IMAP_PASSWORD)") from None
        ok, _ = box.select(f'"{folder}"', readonly=True)
        if ok != "OK":
            raise RuntimeError(f"the mailbox has no folder {folder} (REPORT_IMAP_FOLDER)")
        valid, following = _number(box, "UIDVALIDITY"), _number(box, "UIDNEXT")
        last = state.get("last_uid") if state.get("valid") == valid else None
        if last is None:
            # The first time, or the server numbered everything anew: the unread ones of two days, not years of old mail.
            since = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%d-%b-%Y")
            uids = _uids(box.uid("SEARCH", "UNSEEN", "SINCE", since))
            end = (following or max(_uids(box.uid("SEARCH", "ALL")), default=0) + 1) - 1
        else:
            uids = [u for u in _uids(box.uid("SEARCH", "UID", f"{last + 1}:*")) if u > last]       # "n:*" always names the newest one
            end = max(uids, default=last)
        mails = []
        for uid in uids[:AT_ONCE]:
            line, _ = _one(box, uid, "(RFC822.SIZE INTERNALDATE)")
            size = int(m[1]) if (m := re.search(r"RFC822\.SIZE (\d+)", line)) else 0
            when = imaplib.Internaldate2tuple(line.encode("latin-1"))
            _, raw = _one(box, uid, "(BODY.PEEK[HEADER])" if size > MAX_BYTES else "(BODY.PEEK[])")
            at = datetime.fromtimestamp(time.mktime(when), timezone.utc) if when else datetime.now(timezone.utc)
            mails.append({"uid": uid, "raw": raw, "at": at, "too_big": size > MAX_BYTES})
        return mails, {"valid": valid, "last_uid": uids[AT_ONCE - 1] if len(uids) > AT_ONCE else max(end, *uids, 0)}
    finally:
        with suppress(Exception):
            box.logout()


# --------------------------------------------------------------------- what somebody forwarded ---
_HEAD = re.compile(r"^[>\s*]*(From|Sent|Date|Subject|To|Cc|Reply-To)\s*:\s*\**\s*(.*?)\s*\**\s*$", re.I)
_CUT = re.compile(r"forwarded message|original message|(?:<[^>]{1,200}>\s*)+From:\s*(?:<|&nbsp;)|(?:^|>)\s*From:", re.I)


def _parts(msg: Message):
    """Every part, without going into messages that are attached."""
    if msg.get_content_type() == "message/rfc822" or not msg.is_multipart():
        yield msg
        return
    for p in msg.get_payload():
        yield from _parts(p)


def _inner(part: Message) -> bytes | None:
    """The message in this part, when it is one."""
    if part.get_content_type() == "message/rfc822":
        got = part.get_payload()
        if isinstance(got, list) and got:
            if not got[0].get("From") and isinstance(body := got[0].get_payload(), str):       # some programs pack it in base64
                with suppress(ValueError):
                    return base64.b64decode("".join(body.split()), validate=True) or None
            return got[0].as_bytes()
        return (part.get_payload(decode=True) or b"") or None
    if (part.get_filename() or "").lower().endswith(".eml"):
        data = part.get_payload(decode=True) or b""
        return data if re.match(rb"(?s).{0,20000}?^from:", data, re.I | re.M) else None
    return None


def _header_of(text: str) -> tuple[dict, int] | None:
    """The block "From: ... Subject: ..." a mail program writes above what it forwards, and where the message begins."""
    lines, at = text.splitlines(), 0
    for i, line in enumerate(lines):
        m = _HEAD.match(line)
        if m and m[1].lower() == "from" and "@" in m[2]:
            head, end = {"from": m[2]}, i
            for j in range(i + 1, min(i + 12, len(lines))):
                if n := _HEAD.match(lines[j]):
                    head.setdefault(n[1].lower(), n[2])
                    end = j
                elif not lines[j].strip(" >*") and "subject" in head:
                    break
            if "subject" in head:
                return head, at + sum(len(x) + 1 for x in lines[i:end + 1])
        at += len(line) + 1
    return None


def _rebuilt(msg: Message) -> bytes | None:
    """The original, as far as an ordinary "Forward" keeps it: without the lines that prove who sent it."""
    parts = [p for p in _parts(msg)]
    text = "\n".join(mailcheck._body(p) for p in parts if p.get_content_type() == "text/plain" and not p.get_filename())
    html = "\n".join(mailcheck._body(p) for p in parts if p.get_content_type() == "text/html" and not p.get_filename())
    if not text.strip() and html:
        page = mailcheck._Html()
        page.feed(html[:1_000_000])
        text = "".join(page.text)
    if not (got := _header_of(text)):
        return None
    head, start = got
    clean = lambda v: re.sub(r"[\r\n]+", " ", re.sub(r"\[?mailto:([^\]\s>]+)\]?", r"<\1>", v)).strip()[:500]        # noqa: E731
    lines = [f"{name}: {clean(head[k])}" for name, k in (("From", "from"), ("To", "to"), ("Subject", "subject"), ("Date", "sent"), ("Date", "date")) if head.get(k)]
    top = email.message_from_string("\n".join(dict.fromkeys(lines)) + "\n\n", policy=policy.compat32)
    out = MIMEMultipart()
    for k, v in top.items():
        if k not in out:
            out[k] = v
    out.attach(MIMEText(re.sub(r"(?m)^>+ ?", "", text[start:]), "plain", "utf-8"))
    if html:                 # from the forwarded message on: what the reporter wrote above it, and their signature, is not part of it
        out.attach(MIMEText(html[m.start():] if (m := _CUT.search(html)) else html, "html", "utf-8"))
    for f in (p for p in parts if p.get_filename()):
        out.attach(f)
    return out.as_bytes()


def originals(msg: Message) -> list[tuple[bytes, bool]]:
    """What was reported: (message, did it come whole). Attached messages first; else the forwarded text."""
    whole = [(b, True) for p in _parts(msg) if (b := _inner(p))]
    if whole:
        return whole[:5]
    b = _rebuilt(msg)
    return [(b, False)] if b else []


def _server(msg: Message) -> str:
    """Who wrote the topmost line about what was checked: the mail server that received this message."""
    return str((mailcheck._auth(msg) or {}).get("by") or "").lower()


def judge(raw: bytes, whole: bool, by: str) -> dict:
    """mailcheck.read, with the original's own claims about itself taken out.

    "Authentication-Results: ... dmarc=pass" is worth something when this site's server wrote it. A
    sender can write it too, and where the server adds none, theirs would be the topmost. So it only
    counts when the same server also stamped the report, or when MAIL_AUTH_SERVER names it."""
    msg = email.message_from_bytes(raw, policy=policy.compat32)
    trusted = {x.strip().lower() for x in settings.mail_auth_server.split(",") if x.strip()} or ({by} if by else set())
    if _server(msg) not in trusted:
        del msg["Authentication-Results"]
        raw = msg.as_bytes()
    r = mailcheck.read(raw.decode("utf-8", "surrogateescape"), settings.own_domains)
    # mailcheck names each address once, and the sender first. A link to the sender's own domain is the
    # usual fraud, and there it is the link that somebody can open.
    opens = {k["host"] for k in r["links"]}
    r["iocs"] = [{**i, "where": "link"} if i["value"] in opens else i for i in r["iocs"]]
    r["checked"] = bool(r["auth"])
    r["message_id"] = " ".join(str(msg.get("Message-ID") or "").split())[:300]
    return {**r, "whole": whole}


def keys(r: dict) -> list[str]:
    """What two reports of the same message have in common. Pictures are left out: a logo is in every mail."""
    small = lambda s: re.sub(r"[\W\d_]+", " ", re.sub(r"(?i)^\s*((re|fwd?|aw|wg)\s*:\s*)+", "", s)).strip().lower()        # noqa: E731
    pictures = {f["sha256"] for f in r["attachments"] if IMAGES.search(f["name"])}
    out = [f"id:{r['message_id']}"] if r["message_id"] else []
    out += [f"{i['type']}:{i['value']}" for i in r["iocs"] if (i["where"] == "link" or i["where"].startswith("attachment")) and i["value"] not in pictures]
    if r["address"] and len(small(r["subject"])) >= 4:
        out.append(f"mail:{r['address'].lower()}|{small(r['subject'])}")
    return [k[:400] for k in out][:40]


def safe(text: str, most: int = 200) -> str:
    """Somebody else's text that must not become a link or a second line anywhere."""
    t = " ".join("".join(c for c in str(text or "") if c.isprintable() or c.isspace()).split())
    t = re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1://", t)
    t = re.sub(r"(?<=\w)\.(?=[a-z]{2,}(?:[^a-z]|$))", "[.]", t, flags=re.I)
    return t if len(t) <= most else t[:most - 1] + "…"


# ------------------------------------------------------------------------------- one report ---
def of_this_site(addr: str) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9._%+'=&~-]{1,64}@[A-Za-z0-9.-]{3,253}", addr):
        return False
    d = addr.rsplit("@", 1)[-1].lower()
    return any(d == o or d.endswith("." + o) for o in settings.own_domains)


def problem_of(msg: Message, reporter: str) -> str | None:
    """Why this message is no report, or None."""
    own = {address().lower(), settings.report_imap_user.lower(), parseaddr(settings.smtp_from)[1].lower()}
    if (str(msg.get("Auto-Submitted") or "no").strip().lower() != "no" or str(msg.get("Precedence") or "").strip().lower() in ("bulk", "junk", "auto_reply", "list")
            or str(msg.get("Return-Path") or "").strip() == "<>" or re.match(r"(?i)(mailer-daemon|postmaster|no-?reply)@", reporter) or reporter in own):
        return "automatic"
    if not of_this_site(reporter):
        return "stranger"
    a = mailcheck._auth(msg)
    if a.get("dmarc") == "fail" or (a.get("dmarc") != "pass" and a.get("dkim") != "pass" and a.get("spf") in ("fail", "softfail")):
        return "forged"
    return None


async def take(mail: dict) -> int:
    """One message from the mailbox. Returns how many reported messages were in it. A second look at the same one does nothing."""
    digest = hashlib.sha256(mail["raw"]).hexdigest()
    if await db.fetch_one("SELECT 1 AS x FROM mail_reports WHERE digest = %(d)s", {"d": digest}):
        return 0
    row = {"d": digest, "at": mail["at"], "who": "unknown", "mid": None}

    async def aside(why: str) -> int:
        await db.execute("""INSERT INTO mail_reports (reporter, digest, message_id, problem, arrived_at) VALUES (%(who)s, %(d)s, %(mid)s, %(p)s, %(at)s) ON CONFLICT DO NOTHING""", {**row, "p": why})
        return 0
    try:
        msg = email.message_from_bytes(mail["raw"], policy=policy.compat32)
        row["who"] = parseaddr(str(msg.get("From") or ""))[1].lower()[:320] or "unknown"
        row["mid"] = " ".join(str(msg.get("Message-ID") or "").split())[:300] or None
        if why := problem_of(msg, row["who"]):
            return await aside(why)
        if mail.get("too_big"):
            return await aside("too_big")
        got = await asyncio.to_thread(lambda: [judge(b, whole, _server(msg)) for b, whole in originals(msg)])
    except Exception:  # noqa: BLE001 - one broken message must not stop the ones after it
        log.exception("mailbox: a report could not be read")
        return await aside("unreadable")
    if not got:
        return await aside("empty")
    for n, r in enumerate(got):
        r = await _known(r)
        await _store(r, {**row, "d": f"{digest}:{n}"})
    return len(got)


async def _known(r: dict) -> dict:
    """Is an address in it on a list here? That alone makes it dangerous."""
    k = await known.about(r["iocs"])
    bad = [(i, x) for i in k["iocs"] for x in i["listed"]]
    for i, x in bad:
        r["signs"].insert(0, {"weight": "strong", "title": f"Known as bad: {safe(i['value'])}", "proof": f"{x['by']}" + (f": {x['info']}" if x["info"] else "")})
    return {**r, **mailcheck.verdict(r["signs"], len(bad)), "seen": k["iocs"]}


def _reuse(old: dict, r: dict, found: str) -> bool:
    """May this report join that message? What a person called harmless stays so only for the same thing: a
    copy with a new link, or with more wrong about it, is looked at anew."""
    if old["decision"] != "harmless":
        return True
    return RANK[found] <= RANK[old["found"]] and {i["value"] for i in r["iocs"]} <= {i["value"] for i in old["iocs"]}


async def _store(r: dict, row: dict) -> int | None:
    found, ks = SAYS[r["verdict"]], keys(r)
    subject, sender = " ".join(r["subject"].split())[:300] or "(no subject)", " ".join(r["from"].split())[:300] or "(unknown sender)"
    async with db.transaction() as conn:
        await db.tx_fetch(conn, "SELECT pg_advisory_xact_lock(%(k)s)", {"k": _LOCK + 1})
        if again := await db.tx_execute(conn, "SELECT mail_id FROM mail_reports WHERE digest = %(d)s", row):
            return again["mail_id"]                      # read before, and the place in the mailbox was not kept
        olds = await db.tx_fetch(conn, """SELECT * FROM reported_mails WHERE keys && %(k)s::text[] AND last_at > now() - make_interval(days => %(d)s) ORDER BY (decision = 'phishing') DESC NULLS LAST, id DESC LIMIT 10""", {"k": ks, "d": SAME_FOR})
        old = next((o for o in olds if _reuse(o, r, found)), None)
        lines = {"signs": json.dumps(r["signs"][:40]), "links": json.dumps(r["links"][:40]), "files": json.dumps(r["attachments"][:20]), "iocs": json.dumps([{k: i[k] for k in ("type", "value", "where")} for i in r["iocs"]])}
        if old is None:
            n = await db.tx_execute(conn, "SELECT count(DISTINCT m.id) AS n FROM mail_reports p JOIN reported_mails m ON m.id = p.mail_id WHERE p.reporter = %(who)s AND p.read_at > now() - interval '1 hour'", row)
            if n["n"] >= CASES_PER_HOUR:
                await db.tx_execute(conn, "INSERT INTO mail_reports (reporter, digest, message_id, problem, arrived_at) VALUES (%(who)s, %(d)s, %(mid)s, 'too_many', %(at)s) ON CONFLICT DO NOTHING", row)
                return None
            m = await db.tx_execute(conn, """INSERT INTO reported_mails (subject, sender, sent_at, found, complete, signs, links, files, iocs, keys, first_at)
                VALUES (%(subject)s, %(sender)s, %(sent)s, %(found)s, %(whole)s, %(signs)s::jsonb, %(links)s::jsonb, %(files)s::jsonb, %(iocs)s::jsonb, %(keys)s, %(at)s) RETURNING *""",
                {**lines, "subject": subject, "sender": sender, "sent": r["date"][:100], "found": found, "whole": r["whole"], "keys": ks, "at": row["at"]})
        else:
            better = (r["whole"], RANK[found]) > (old["complete"], RANK[old["found"]])          # a whole message says more than a forwarded text
            m = await db.tx_execute(conn, f"""UPDATE reported_mails SET last_at = now(), found = %(found)s, keys = (SELECT array_agg(DISTINCT k) FROM unnest(keys || %(keys)s::text[]) k),
                   complete = complete OR %(whole)s {', signs = %(signs)s::jsonb, links = %(links)s::jsonb, files = %(files)s::jsonb, iocs = %(iocs)s::jsonb' if better else ''}
                 WHERE id = %(id)s RETURNING *""", {**lines, "id": old["id"], "whole": r["whole"], "keys": ks, "found": max(found, old["found"], key=RANK.get)})
        await db.tx_execute(conn, "INSERT INTO mail_reports (mail_id, reporter, digest, message_id, arrived_at) VALUES (%(m)s, %(who)s, %(d)s, %(mid)s, %(at)s) ON CONFLICT DO NOTHING", {**row, "m": m["id"]})
        if m["decision"] != "harmless" and m["found"] != "nothing":
            await _case(conn, m)
    return m["id"]


async def _case(conn, m: dict, by: str = cases.AUTO) -> int:
    """The one case of this message, opened or brought up to date."""
    n = (await db.tx_execute(conn, "SELECT count(DISTINCT reporter) AS n FROM mail_reports WHERE mail_id = %(i)s", {"i": m["id"]}))["n"]
    sure = m["decision"] == "phishing" or m["found"] == "dangerous"
    severity = {(True, True): "critical", (True, False): "high", (False, True): "high", (False, False): "medium"}[sure, bool(m["met"])]
    title = f"{'Phishing' if sure else 'Suspicious'} e-mail reported by {n} {'person' if n == 1 else 'people'}: {safe(m['subject'], 90)}"
    strong = [f"- {s['title']}: {safe(s['proof'], 160)}" for s in m["signs"] if s["weight"] == "strong"] or [f"- {s['title']}: {safe(s['proof'], 160)}" for s in m["signs"] if s["weight"] == "weak"]
    text = f"From {safe(m['sender'])}\n" + "\n".join(strong[:8]) + (f"\nMachines that met an address or a file from it: {', '.join(m['met'][:10])}" if m["met"] else "") + "\nOpen it on the page Reported e-mails to decide."
    old = await db.tx_execute(conn, "SELECT id, severity, status FROM incidents WHERE id = %(i)s FOR UPDATE", {"i": m["incident_id"]}) if m["incident_id"] else None
    if old:
        await db.tx_execute(conn, "UPDATE incidents SET title = %(t)s, description = %(d)s, updated_at = now() WHERE id = %(i)s", {"t": title[:200], "d": text, "i": old["id"]})
        if old["status"] not in ("resolved", "closed"):
            await cases._raise(conn, old, severity)
        case = old["id"]
    else:
        case = (await db.tx_execute(conn, """INSERT INTO incidents (title, description, severity, status, created_by, correlation_uid, auto_created, sla_due)
            VALUES (%(t)s, %(d)s, %(s)s, 'open', %(by)s, %(u)s, true, now() + make_interval(hours => %(h)s))
            ON CONFLICT (correlation_uid) WHERE correlation_uid IS NOT NULL DO UPDATE SET updated_at = now() RETURNING id""",
            {"t": title[:200], "d": text, "s": severity, "by": by, "u": f"mail:{m['id']}", "h": cases.SLA_HOURS[severity]}))["id"]
        for t in TASKS:
            await db.tx_execute(conn, "INSERT INTO case_tasks (incident_id, title) VALUES (%(i)s, %(t)s)", {"i": case, "t": t})
        await db.tx_execute(conn, "UPDATE reported_mails SET incident_id = %(c)s WHERE id = %(i)s", {"c": case, "i": m["id"]})
    for i in m["iocs"]:            # never as something to watch for: that is a person's word (decide)
        await db.tx_execute(conn, "INSERT INTO case_observables (incident_id, type, value, is_ioc, note) VALUES (%(c)s, %(t)s, %(v)s, false, %(n)s) ON CONFLICT (incident_id, type, value) DO NOTHING",
                            {"c": case, "t": i["type"], "v": i["value"], "n": i["where"][:300]})
    for h in m["met"]:
        await db.tx_execute(conn, "INSERT INTO case_observables (incident_id, type, value, is_ioc) VALUES (%(c)s, 'host', %(v)s, false) ON CONFLICT (incident_id, type, value) DO NOTHING", {"c": case, "v": h})
    # One alert when it is new, one when it turned out dangerous, one when a machine met it.
    step = ("met" if sure else "met-unsure") if m["met"] else "sure" if sure else "new"
    say = f"{len(m['met'])} machine{'s' if len(m['met']) != 1 else ''} met an address or a file from a reported {'phishing' if sure else 'suspicious'} e-mail" if m["met"] else title
    await db.tx_execute(conn, """INSERT INTO notifications (dedup_key, kind, severity, title, body, ref_type, ref_id) VALUES (%(k)s, 'reported_mail', %(s)s, %(t)s, %(b)s, 'incident', %(r)s) ON CONFLICT (dedup_key) DO NOTHING""",
                        {"k": f"mail:{m['id']}:{step}", "s": severity, "t": say[:200], "b": safe(m["subject"]), "r": str(case)})
    return case


# ------------------------------------------------------------------------- a person decides ---
async def decide(mail_id: int, decision: str, who: str, note: str | None, watch: list[str] | None) -> dict | None:
    """"It is phishing" or "it is harmless". Whoever was told something else gets a second answer."""
    async with db.transaction() as conn:
        await db.tx_fetch(conn, "SELECT pg_advisory_xact_lock(%(k)s)", {"k": _LOCK + 1})
        m = await db.tx_execute(conn, """UPDATE reported_mails SET decision = %(d)s, decided_by = %(w)s, decided_at = now(), note = %(n)s WHERE id = %(i)s RETURNING *""",
                                {"d": decision, "w": who, "n": note, "i": mail_id})
        if not m:
            return None
        await db.tx_execute(conn, "UPDATE mail_reports SET tries = 0, next_try_at = now() WHERE mail_id = %(i)s", {"i": mail_id})
        can = [i["value"] for i in watchable(m)]
        chosen = [v for v in can if watch is None or v in watch] if decision == "phishing" else []
        if decision == "phishing":
            m["incident_id"] = await _case(conn, m, who)
        if m["incident_id"]:
            await db.tx_execute(conn, "UPDATE case_observables SET is_ioc = (value = ANY(%(y)s)) WHERE incident_id = %(c)s AND value = ANY(%(a)s)", {"y": chosen, "a": can, "c": m["incident_id"]})
            await db.tx_execute(conn, "UPDATE case_tasks SET status = 'done', completed_at = now() WHERE incident_id = %(c)s AND title = %(t)s", {"c": m["incident_id"], "t": TASKS[0]})
        closed = False
        if decision == "harmless" and m["incident_id"]:
            # Not when there is more in the case than this message: somebody has to look at that.
            closed = await db.tx_execute(conn, """UPDATE incidents i SET status = 'closed', resolved_at = COALESCE(resolved_at, now()), updated_at = now() WHERE id = %(c)s AND status NOT IN ('resolved', 'closed')
                AND NOT EXISTS (SELECT 1 FROM incident_findings f WHERE f.incident_id = i.id) AND NOT EXISTS (SELECT 1 FROM response_actions a WHERE a.incident_id = i.id) RETURNING id""", {"c": m["incident_id"]}) is not None
            await db.tx_execute(conn, "UPDATE notifications SET acknowledged = true WHERE starts_with(dedup_key, %(k)s)", {"k": f"mail:{mail_id}:"})
    return {"id": mail_id, "decision": decision, "incident_id": m["incident_id"], "watching": chosen, "case_closed": closed}


def watchable(m: dict) -> list[dict]:
    """What the detector can look for on every machine: where the links go and the files, not the sender,
    whose domain may be a real company's whose account was stolen."""
    pictures = {f.get("sha256") for f in m["files"] if IMAGES.search(f.get("name") or "")}
    return [i for i in m["iocs"] if (i["where"] == "link" or i["where"].startswith("attachment")) and i["value"] not in pictures]


# ------------------------------------------------------------------------- did anybody open it? ---
def _sent(text: str | None) -> datetime | None:
    """When the message says it was sent, if that is believable: within the two weeks before now."""
    try:
        t = parsedate_to_datetime(text or "")
        t = t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError, IndexError):
        return None
    now = datetime.now(timezone.utc)
    return t if now - timedelta(days=SAME_FOR) < t <= now else None


async def opened() -> int:
    """For three days: has a machine here met a link or a file of a message that is not harmless?"""
    n = 0
    for m in await db.fetch("""SELECT * FROM reported_mails WHERE found <> 'nothing' AND decision IS DISTINCT FROM 'harmless' AND first_at > now() - make_interval(days => %(d)s)
            AND (looked_at IS NULL OR looked_at < now() - %(e)s) ORDER BY looked_at NULLS FIRST LIMIT 10""", {"d": LOOK_FOR, "e": LOOK_EVERY}):
        # Not before the message: a machine that knew the address already did not learn it from here.
        begin = min(m["first_at"], _sent(m["sent_at"]) or m["first_at"]) - timedelta(hours=1)
        k = await known.about(watchable(m), begin.isoformat())
        if not k["searched"]:
            break                                        # the event store does not answer: "nobody" would be a guess
        met = sorted({h for i in k["iocs"] if (i["met"] or {}).get("events") for h in i["met"]["hosts"]} | set(m["met"]))
        had = set(m["met"])
        async with db.transaction() as conn:
            m = await db.tx_execute(conn, "UPDATE reported_mails SET looked_at = now(), met = %(m)s::jsonb WHERE id = %(i)s RETURNING *", {"m": json.dumps(met), "i": m["id"]})
            if set(met) != had and m["decision"] != "harmless":
                await _case(conn, m)
                n += 1
    return n


# ----------------------------------------------------------------------------------- answering ---
HOW = "In Outlook: More actions, Forward as attachment. In Gmail: the three dots of the list, Forward as attachment."


def answer(kind: str, m: dict | None, others: int = 0, again: bool = False) -> tuple[str, str]:
    """(subject, text). Plain words, for people who do not work with computers."""
    contact = settings.report_contact.strip()
    ask = f"Security team: {contact}" if contact else "Ask your security team if you are not sure."
    end = "\n\nVYREX wrote this by itself. It is the site's security system. It never asks for a password."
    if m is None:
        why = {"empty": "I could not find an e-mail inside your message.", "too_big": "Your message is too large for me to read.", "unreadable": "I could not read your message.",
               "too_many": "You sent very many different e-mails within an hour, so I have not read this one. Send it again later."}[kind]
        return "I could not check that e-mail", f"Thank you for writing.\n\n{why} Please forward the suspicious e-mail to this address, best as an attachment.\n{HOW}\n\nUntil then, do not open its links or files.\n\n{ask}{end}"
    about = f"\n\nIt is about: \"{safe(m['subject'], 120)}\"\nfrom {safe(m['sender'], 120)}"
    why = list(dict.fromkeys(safe(s["title"], 120) for s in m["signs"] if s["weight"] == "strong"))[:3]
    why_text = ("\n\nWhat is wrong with it:\n" + "\n".join(f"- {w}" for w in why)) if why else ""
    thanks = "A second answer about the e-mail you reported: a person has looked at it." if again else "Thank you for reporting this e-mail."
    more = f"\n\n{others} other {'person' if others == 1 else 'people'} reported it too." if others else ""
    if kind == "dangerous":
        return "Dangerous: do not open that e-mail", (f"{thanks}\n\nIt is dangerous. Do not open its links or files, do not answer it, and delete it.{about}{why_text}{more}\n\n"
            f"Did you already open a link or a file, or type a password? Tell the security team now, and change that password on another computer. Nobody will be angry with you.\n\n{ask}{end}")
    if kind == "unsure":
        return "Not sure about that e-mail: please wait", (f"{thanks}\n\nI am not sure about it. The security team has been told and a person will decide. You will then get a second answer if it turns out dangerous or harmless.\n"
            f"Until then do not open its links or files and do not answer it.{about}{more}\n\n{ask}{end}")
    if kind == "harmless":
        return "That e-mail is all right", f"{thanks}\n\nA person of the security team found it harmless. You can use it normally.{about}\n\nIt was right to ask. Please do it again.\n\n{ask}{end}"
    part = "" if m["complete"] else f"\n\nI saw only part of it, because it was forwarded as text and not as an attachment. I could not check who really sent it.\n{HOW}"
    return "I found nothing wrong with that e-mail", (f"{thanks}\n\nI found no sign of phishing. That does not prove that it is safe. If it asks for money, a password or a code, ask the sender on a phone number you already know.{about}{part}\n\n{ask}{end}")


def _send(to: str, subject: str, text: str, ref: str | None) -> None:
    """One plain answer to one person. Marked as automatic, so that no other program answers it."""
    more = {"Auto-Submitted": "auto-replied", "X-Auto-Response-Suppress": "All"}
    if ref and re.fullmatch(r"<[^<>\s]{1,250}>", ref):
        more |= {"In-Reply-To": ref, "References": ref}
    delivery._mail(to, subject, text, sender=settings.report_address.strip() or None, headers=more)


async def answers() -> int:
    """Everybody who has not been told yet, or was told something that is no longer so."""
    if not (settings.report_answer and settings.smtp_host):
        return 0
    rows = await db.fetch("""SELECT * FROM (SELECT p.*, m.decision, CASE m.decision WHEN 'phishing' THEN 'dangerous' WHEN 'harmless' THEN 'harmless' ELSE COALESCE(m.found, p.problem) END AS now FROM mail_reports p LEFT JOIN reported_mails m ON m.id = p.mail_id
             WHERE COALESCE(p.problem, '') NOT IN ('stranger', 'forged', 'automatic') AND p.tries < %(t)s AND p.next_try_at <= now() AND p.read_at > now() - interval '30 days') x
        WHERE told IS DISTINCT FROM now ORDER BY id LIMIT 20""", {"t": MAX_TRIES})
    n = 0
    for p in rows:
        said = await db.fetch_one("""SELECT count(*) AS n, count(*) FILTER (WHERE problem IS NOT NULL AND told_at > now() - interval '1 day') AS help FROM mail_reports
                WHERE reporter = %(r)s AND told_at > now() - interval '1 day' AND (told_at > now() - interval '1 hour' OR problem IS NOT NULL)""", {"r": p["reporter"]})
        if p["problem"] and said["help"]:                # once a day is enough, and it ends a loop with another program
            await db.execute("UPDATE mail_reports SET told = %(n)s, told_at = NULL, why_not = 'was told how to forward a message earlier that day' WHERE id = %(i)s", {"i": p["id"], "n": p["now"]})
            continue
        if said["n"] >= ANSWERS_PER_HOUR:
            await db.execute("UPDATE mail_reports SET next_try_at = now() + interval '1 hour', why_not = 'many answers to this person within an hour' WHERE id = %(i)s", {"i": p["id"]})
            continue
        m = await db.fetch_one("SELECT * FROM reported_mails WHERE id = %(i)s", {"i": p["mail_id"]}) if p["mail_id"] else None
        others = (await db.fetch_one("SELECT count(DISTINCT reporter) AS n FROM mail_reports WHERE mail_id = %(m)s AND reporter <> %(r)s", {"m": p["mail_id"], "r": p["reporter"]}))["n"] if m else 0
        subject, text = answer(p["now"], m, others, again=bool(p["told"] and p["decision"]))
        try:
            await asyncio.to_thread(_send, p["reporter"], subject, text, p["message_id"])
        except Exception as e:  # noqa: BLE001 - tried again later, and shown
            await db.execute("UPDATE mail_reports SET tries = tries + 1, next_try_at = now() + make_interval(mins => %(w)s), why_not = %(e)s WHERE id = %(i)s",
                             {"i": p["id"], "w": delivery.WAIT_MIN[min(p["tries"], len(delivery.WAIT_MIN) - 1)], "e": (str(e) or type(e).__name__)[:300]})
            continue
        await db.execute("UPDATE mail_reports SET told = %(n)s, told_at = now(), tries = 0, why_not = NULL WHERE id = %(i)s", {"i": p["id"], "n": p["now"]})
        n += 1
    return n


# ------------------------------------------------------------------------------------- the loop ---
async def forget() -> None:
    await db.execute("DELETE FROM mail_reports WHERE mail_id IS NULL AND read_at < now() - interval '30 days'")
    if settings.report_keep_days > 0:
        await db.execute("DELETE FROM reported_mails WHERE last_at < now() - make_interval(days => %(d)s)", {"d": settings.report_keep_days})


async def _state() -> dict:
    return ((await db.fetch_one("SELECT detail FROM heartbeats WHERE name = 'mailbox'")) or {}).get("detail") or {}


async def _remember(d: dict) -> None:
    await db.execute("INSERT INTO heartbeats (name, detail) VALUES ('mailbox', %(d)s) ON CONFLICT (name) DO UPDATE SET at = now(), detail = EXCLUDED.detail", {"d": json.dumps(d)})


async def run_round() -> dict:
    """Read, answer, look whether anybody opened it. One replica at a time."""
    if not ready():
        return {"skipped": "not set up"}
    async with db.transaction() as conn:
        got = await db.tx_execute(conn, "SELECT pg_try_advisory_xact_lock(%(k)s) AS ok", {"k": _LOCK})
        if not (got and got["ok"]):
            return {"skipped": "another replica is reading"}
        old, now, done = await _state(), datetime.now(timezone.utc).isoformat(timespec="seconds"), {"read": 0, "answered": 0, "opened": 0}
        box = f"{settings.report_imap_user}@{settings.report_imap_host}/{settings.report_imap_folder}"
        new = {**old} if old.get("box") == box else {"box": box}
        try:
            mails, place = await asyncio.to_thread(fetch, new)
            for mail in mails:
                done["read"] += await take(mail)
                new.update(valid=place["valid"], last_uid=mail["uid"])       # one that could not be stored is read again
            new.update(place, ok_at=now, error=None)
        except Exception as e:  # noqa: BLE001 - shown on the page and told by the self-check; the answers still go out
            why = f"{settings.report_imap_host} does not answer ({e})" if isinstance(e, OSError) else str(e) or type(e).__name__
            new.update(error=why[:300], error_at=now)
        done["answered"] = await answers()
        done["opened"] = await opened()
        await forget()
        await _remember(new)
    return {**done, "error": new.get("error")}


async def run_forever() -> None:
    failing = None
    while True:
        try:
            r = await run_round()
            if r.get("error") != failing:
                (log.error if r.get("error") else log.info)("mailbox: %s", r.get("error") or "reading it works again")
            failing = r.get("error")
            if any(r.get(k) for k in ("read", "answered", "opened")):
                log.info("mailbox: %s", r)
        except Exception:  # noqa: BLE001 - a database blip must not end the loop
            log.exception("mailbox: this round failed; trying again")
        await asyncio.sleep(max(5, settings.report_every_s))


def start() -> asyncio.Task | None:
    return asyncio.create_task(run_forever(), name="mailbox") if ready() and settings.duty_interval_s > 0 else None


async def stop(task: asyncio.Task | None) -> None:
    if task is not None:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


def _try() -> int:
    """`make mail`: can the mailbox be opened, and does the mail server take a message? Nothing is stored."""
    ok = True
    if gone := missing():
        print("Not set up:", ", ".join(gone))
        return 1
    try:
        mails, _ = fetch({})
        print(f"The mailbox {settings.report_imap_user} opens. {len(mails)} unread message(s) of the last two days will be read as reports.")
    except Exception as e:  # noqa: BLE001 - the reason is the answer
        ok = False
        print(f"The mailbox does not open: {str(e) or type(e).__name__}")
    if not settings.smtp_host:
        print("Nobody will get an answer: SMTP_HOST is empty.")
        return 1
    try:
        delivery._mail(address() or settings.report_imap_user, "Test from VYREX", "This is a test. VYREX can send e-mail.", sender=settings.report_address.strip() or None, headers={"Auto-Submitted": "auto-generated"})
        print("The mail server took a test message to that mailbox.")
    except Exception as e:  # noqa: BLE001
        ok = False
        print(f"Sending does not work: {str(e) or type(e).__name__}")
    print(f"Done. Tell people to forward suspicious e-mails to {address()}." if ok else "Correct it with make mail.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(_try())
