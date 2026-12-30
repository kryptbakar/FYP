"""What is wrong with this e-mail, with the evidence for each point.

The message is read the way a mail program reads it: headers, parts, encodings, HTML, attachments.
So a link that shows one address and opens another is seen, and so is a body hidden in base64.

Before, the console counted words. A library notice ("sign in", "expires", "Dear Sir") came out
more dangerous than a real fraud mail without such words. Now words alone never make a message
phishing, and they count for nothing when the sender's own server vouches for the message.

Nothing is opened, fetched or executed. Archives are only listed.
"""
from __future__ import annotations

import email
import email.header
import hashlib
import io
import ipaddress
import re
import zipfile
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import parse_qsl, unquote, urlsplit

MAX = 5_000_000
FREE = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "ymail.com", "icloud.com", "aol.com", "proton.me",
        "protonmail.com", "gmx.com", "gmx.net", "mail.ru", "yandex.ru", "yandex.com", "zoho.com", "tutanota.com", "mail.com"}
SHORT = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly", "rb.gy", "t.ly", "shorturl.at", "s.id", "buff.ly"}
# Names that are imitated most, with the domains that really belong to them.
BRANDS = {"paypal": "paypal.com paypalobjects.com", "google": "google.com gmail.com googleapis.com googleusercontent.com googlegroups.com gstatic.com youtube.com",
          "microsoft": "microsoft.com microsoftonline.com office.com office365.com outlook.com live.com sharepoint.com windows.net azure.com",
          "apple": "apple.com icloud.com", "amazon": "amazon.com amazonaws.com amazonses.com", "facebook": "facebook.com fb.com facebookmail.com",
          "instagram": "instagram.com",
          "whatsapp": "whatsapp.com whatsapp.net", "netflix": "netflix.com", "linkedin": "linkedin.com licdn.com lnkd.in", "dropbox": "dropbox.com dropboxusercontent.com",
          "github": "github.com github.io githubusercontent.com githubassets.com",
          "docusign": "docusign.com docusign.net", "adobe": "adobe.com", "dhl": "dhl.com", "fedex": "fedex.com", "binance": "binance.com",
          "easypaisa": "easypaisa.com.pk", "jazzcash": "jazzcash.com.pk", "meezanbank": "meezanbank.com", "nadra": "nadra.gov.pk"}
SECOND = {"com", "co", "edu", "ac", "gov", "org", "net", "mil", "gob", "or", "ne"}
RUNS = {"exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk", "msi", "jar", "cpl", "reg", "pif", "dll", "sh",
        "iso", "img", "vhd", "vhdx", "chm", "apk", "desktop", "one"}
WORDS = [
    ("pressure", r"(?:within|in) (?:the next )?\d+ (?:hours?|minutes?)|immediate(?:ly)? action|act now|final (?:notice|warning)|"
                 r"will be (?:suspended|terminated|closed|deactivated|locked)|last chance|before it is too late", "puts you under time pressure"),
    ("asks for a secret", r"(?:verify|confirm|validate|update) your (?:account|password|identity|login|mailbox|payment)|(?:enter|provide|send|reply with)[^.\n]{0,30}"
                          r"(?:password|one[- ]time code|otp|pin|cnic|card number)|keep (?:the )?same password", "asks for a password, a code or personal data"),
    ("asks for money", r"gift cards?|wire transfer|(?:new|changed|updated) (?:bank|account) (?:details|number)|bitcoin|btc wallet|processing fee|you have won",
     "asks for money or changes where money goes"),
    ("odd contact", r"are you (?:at your desk|available|free) (?:now|right now|at the moment|\?)|are you at your desk|(?:send|reply with|share) (?:me )?your "
                    r"(?:mobile|phone|whatsapp|cell)|keep this (?:between us|confidential|quiet)|handled? (?:it )?(?:quietly|discreetly)|"
                    r"i(?: am|'m) in a meeting", "wants to move you to another channel or keep it quiet"),
]
_URL = re.compile(r"\b(?:h(?:tt|xx)ps?://|www\.)[^\s<>\"')\]]+", re.I)
_DOM = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


# ------------------------------------------------------------------ names of domains ---
def registered(host: str) -> str:
    """The part somebody bought: portal.giki.edu.pk -> giki.edu.pk"""
    p = host.lower().strip(".").split(".")
    n = 3 if len(p) > 2 and len(p[-1]) == 2 and p[-2] in SECOND else 2
    return ".".join(p[-n:])


def readable(host: str) -> str:
    """xn--... as people see it."""
    out = []
    for p in host.split("."):
        try:
            out.append(p.encode().decode("idna") if p.startswith("xn--") else p)
        except UnicodeError:
            out.append(p)
    return ".".join(out)


_TWINS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
                        "ӏ": "l", "ı": "i", "ɡ": "g", "к": "k", "ο": "o", "α": "a", "ν": "v", "ï": "i", "í": "i", "ì": "i", "é": "e", "è": "e",
                        "á": "a", "à": "a", "ó": "o", "ö": "o", "ü": "u", "ú": "u", "ł": "l", "ķ": "k", "ñ": "n"})


def skeleton(label: str) -> str:
    """The same for every spelling that looks the same."""
    return readable(label.lower()).translate(_TWINS).replace("rn", "m").replace("vv", "w").replace("l", "i")


def _one_apart(a: str, b: str) -> bool:
    """One letter changed, added, missing, or two swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or (len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]])
    s, t = sorted((a, b), key=len)
    return any(s == t[:i] + t[i + 1:] for i in range(len(t)))


def imitates(host: str, own: set[str]) -> str | None:
    """The domain this one pretends to be, or None."""
    reg = registered(host)
    real = {d: d.split(".")[0] for d in own if d not in FREE}
    real |= {d.split()[0]: b for b, d in BRANDS.items()}
    if reg in own or any(reg in d.split() for d in BRANDS.values()):
        return None
    label = reg.split(".")[0]
    sk = skeleton(label)
    for domain, name in real.items():
        want = skeleton(name)
        if label == name and domain not in own and len(reg.rsplit(".", 1)[-1]) == 2:
            return None                         # amazon.de: big companies own their name in every country
        if sk == want:
            return domain                       # another spelling, or the same name with another ending
        if len(name) >= 4 and (want in sk.split("-") or (len(name) >= 6 and (_one_apart(sk, want) or sk.startswith(want)))):
            return domain
        if len(name) == 4 and len(label) == 4 and domain in own and _one_apart(label, name):
            return domain
        if domain != reg and host.lower().startswith((domain + ".", "www." + domain + ".")):
            return domain                       # giki.edu.pk.evil.top
    return None


# ------------------------------------------------------------------ the message ---
class _Html(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[list[str]] = []
        self.text: list[str] = []
        self.form = self.password = False
        self._a: list[str] | None = None
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag in ("style", "script"):
            self._skip += 1
        if tag in ("a", "area") and a.get("href"):
            self._a = [a["href"].strip(), ""]
            self.links.append(self._a)
        if tag == "form":
            self.form = True
            if a.get("action"):
                self.links.append([a["action"].strip(), ""])
        if tag == "input" and a.get("type", "").lower() == "password":
            self.password = True
        if tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("style", "script") and self._skip:
            self._skip -= 1
        if tag == "a":
            self._a = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._a is not None:
            self._a[1] += data


def _body(part) -> str:
    raw = part.get_payload(decode=True) or b""
    for cs in (part.get_content_charset(), "utf-8", "latin-1"):
        try:
            return raw.decode(cs)
        except (LookupError, UnicodeDecodeError, TypeError):
            continue
    return raw.decode("latin-1")


def _target(url: str) -> tuple[str, str | None]:
    """Where a link really ends when it goes through a forwarder that carries the target in the address."""
    for k, v in parse_qsl(urlsplit(url).query):
        if k.lower() in ("url", "q", "u", "target", "redirect", "redirect_uri", "goto") and re.match(r"https?://", v, re.I):
            return v, urlsplit(url).hostname
    return url, None


def _link(url: str, shown: str = "") -> dict | None:
    u = re.sub(r"^hxxp", "http", url.replace("[.]", ".").replace("&amp;", "&"), flags=re.I).rstrip(".,;")
    if u.lower().startswith("www."):
        u = "http://" + u
    if not re.match(r"https?://", u, re.I):
        return None
    end, through = _target(u)
    try:
        s = urlsplit(end)
        host = (s.hostname or "").lower()
    except ValueError:
        return None
    return {"url": end[:500], "host": host, "domain": registered(host), "shown": " ".join(shown.split())[:200], "through": through,
            "user": s.username or None} if host else None


def _file(part) -> dict:
    name = part.get_filename() or "no name"
    data = part.get_payload(decode=True) or b""
    f = {"name": name[:200], "size": len(data), "sha256": hashlib.sha256(data).hexdigest() if data else None, "signs": []}
    say = f["signs"].append
    clean = re.sub(r"[\u202a-\u202e\u2066-\u2069]", "", name).lower().strip()
    ext = clean.rsplit(".", 1)[-1] if "." in clean else ""
    if clean != name.lower().strip():
        say(("strong", "The name contains a hidden character that reverses text, so the real file type is not what you read"))
    if ext in RUNS:
        say(("strong", f"A .{ext} file runs a program or opens as a disk"))
        if re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|html?)\s*\." + ext + "$", clean):
            say(("strong", "Two endings: it is dressed up as a document"))
    elif data[:2] == b"MZ" or data[:4] == b"\x7fELF":
        say(("strong", f"The content is a program, although the name ends in .{ext or '?'}"))
    if data[:4] == b"PK\x03\x04":
        try:
            entries = zipfile.ZipFile(io.BytesIO(data)).infolist()[:1000]          # listed, never unpacked
        except (zipfile.BadZipFile, ValueError, NotImplementedError, OSError):
            entries = []
            say(("weak", "The archive is damaged or unusual, so its list of files could not be read"))
        inside = [e.filename for e in entries]
        if any(n.lower().endswith("vbaproject.bin") for n in inside):
            say(("strong", "The document contains macros, which are small programs"))
        bad = [n for n in inside if n.lower().rsplit(".", 1)[-1] in RUNS ] if ext not in ("docx", "xlsx", "pptx", "jar", "apk") else []
        if bad:
            say(("strong", f"The archive contains {bad[0][:80]}, which runs a program"))
        if any(e.flag_bits & 1 for e in entries):
            f["locked"] = True
            say(("weak", "The archive has a password, so no scanner on the way could look inside"))
        f["inside"] = inside[:20]
    elif data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" and b"V\x00B\x00A\x00" in data:
        say(("strong", "The old Office document contains macros, which are small programs"))
    elif data[:5] == b"%PDF-":
        if re.search(rb"/(?:Launch|JavaScript|JS)\b", data):
            say(("strong", "The PDF contains a script or starts a program"))
    elif ext in ("html", "htm", "shtml", "svg"):
        page = _Html()
        page.feed(data[:MAX].decode("utf-8", "replace"))
        say(("strong", "The attached web page asks for a password") if page.password else ("weak", "A web page as attachment, a usual way around link checks"))
    return f


def _auth(msg) -> dict:
    """What the receiving server found out about the sender. Only the topmost header counts: anything below could come from the sender."""
    top = msg.get_all("Authentication-Results") or []
    if not top:
        return {}
    s = " ".join(str(top[0]).split())
    return {"by": s.split(";")[0].split()[0][:100] if s else None,
            **{k: m.group(1).lower() for k in ("spf", "dkim", "dmarc") if (m := re.search(rf"\b{k}=(\w+)", s, re.I))}}


def read(raw: str, ours: list[str] | tuple = ()) -> dict:
    """Every sign in the message, the verdict, and the addresses worth asking VYREX about. `ours`: the domains of this site."""
    raw = raw.lstrip("\ufeff \r\n\t")[:MAX]
    msg = email.message_from_bytes(raw.encode("utf-8", "surrogateescape"), policy=policy.compat32)
    headers = bool(msg.get("From"))
    if not headers:
        msg = email.message_from_string("\n" + raw)
    text, html, files = [], _Html(), []
    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_filename() or part.get_content_disposition() == "attachment":
            files.append(_file(part))
        elif part.get_content_type() == "text/html":
            html.feed(_body(part)[:1_000_000])
        elif part.get_content_maintype() == "text":
            text.append(_body(part))
    words = "\n".join(text + ["".join(html.text)])

    def head(name: str) -> str:
        try:
            return " ".join(str(email.header.make_header(email.header.decode_header(msg.get(name) or ""))).split())
        except (LookupError, UnicodeError, ValueError):
            return " ".join(str(msg.get(name) or "").split())
    name, addr = parseaddr(head("From")[:1000])
    dom = lambda a: a.rsplit("@", 1)[-1].lower().strip("> ") if "@" in a else ""          # noqa: E731
    sender, reply = dom(addr), dom(parseaddr(head("Reply-To"))[1])
    auth = _auth(msg)
    # Who the message was for, when nobody has said which domains are ours. Cc is left out, and with OWN_DOMAINS To is too:
    # a sender could put an imitation there to make it look like a known domain.
    own = set() if ours else {registered(d) for h in ("Delivered-To", "X-Original-To", "To") for a in head(h).split(",")[:50] if (d := dom(parseaddr(a)[1]))} - FREE
    own |= {d.lower() for d in ours} | ({registered(auth["by"])} if _DOM.match((auth.get("by") or "").lower()) else set())

    links, seen = [], set()
    for href, shown in [*html.links, *((u, "") for u in _URL.findall("\n".join(text)))]:
        if (k := _link(href, shown)) and (k["url"], k["shown"]) not in seen:
            seen.add((k["url"], k["shown"]))
            links.append(k)
    links = links[:60]

    signs: list[dict] = []

    def sign(weight: str, title: str, proof: str) -> None:
        if not any(s["title"] == title and s["proof"] == proof for s in signs):
            signs.append({"weight": weight, "title": title, "proof": proof[:400]})

    proven = auth.get("dmarc") == "pass"
    if headers:
        if auth.get("dmarc") == "fail":
            sign("strong", "The sender address is not real", f"{auth['by']} checked: {sender} does not vouch for this message (DMARC failed)")
        elif auth.get("spf") in ("fail", "softfail") and auth.get("dkim") != "pass":
            sign("strong", "Sent from a server that may not send for this domain", f"{auth['by']} checked: SPF {auth['spf']}, no valid signature")
        elif sender and registered(sender) in own and auth and not proven and auth.get("spf") != "pass":
            sign("strong", "Claims to come from your own organisation, without proof", f"{addr}, and {auth['by']} found nothing that proves it")
        if proven:
            sign("good", "The sender address is real", f"{auth['by']} checked: {sender} vouches for this message (DMARC passed)")
        if (m := re.search(r"([\w.-]+\.[a-z]{2,})", name, re.I)) and _DOM.match(m.group(1).lower()) and registered(m.group(1)) != registered(sender):
            sign("strong", "The name shows another address than the real one", f"shown: {name} / real: {addr}")
        if sender in FREE:
            about = (name + " " + addr.split("@")[0]).lower()
            if hit := next((d for d in own if len(d.split('.')[0]) >= 3 and re.search(rf"(?<![a-z]){re.escape(d.split('.')[0])}(?![a-z])", about)), None):
                sign("strong", "Uses the name of your organisation from a free mail account", f"{name or addr} writes from {sender}, not from {hit}")
        if sender and (like := imitates(sender, own)):
            sign("strong", "The sender's domain imitates another one", f"{readable(sender)} looks like {like}")
        if reply and sender and registered(reply) != registered(sender):
            free = reply in FREE and sender not in FREE
            sign("strong" if free else "weak", "Your answer would go to somebody else", f"from {sender}, answers go to {reply}")
    for k in links:
        t = _URL.match(k["shown"]) or re.match(r"^(?:[\w-]+\.)+[a-z]{2,}(?:/\S*)?$", k["shown"], re.I)
        shown = _link(t.group(0) if t.group(0).lower().startswith(("http", "hxxp", "www.")) else "http://" + t.group(0)) if t else None
        if shown and shown["domain"] != k["domain"]:
            sign("strong", "A link shows one address and opens another", f"shown: {shown['host']} / opens: {readable(k['host'])}")
        if like := imitates(k["host"], own | ({registered(sender)} if proven else set())):
            sign("strong", "A link goes to an imitation", f"{readable(k['host'])} looks like {like}")
        if k["user"]:
            sign("strong", "A link hides its target behind an @", unquote(k["url"])[:200])
        try:
            if ipaddress.ip_address(k["host"]).is_global:
                sign("strong", "A link goes to a bare address instead of a name", k["url"][:200])
        except ValueError:
            pass
        if k["domain"] in SHORT:
            sign("weak", "A short link hides where it goes", k["url"][:200])
    if html.password:
        sign("strong", "The message itself contains a password field", "a form inside the e-mail")
    for f in files:
        for weight, why in f["signs"]:
            sign(weight, f"Attachment {f['name']}", why)
        if f.get("locked") and re.search(r"password\s*(?:is|:|=)\s*\S+", words, re.I):
            sign("strong", f"Attachment {f['name']}", "The password for the locked archive is in the message, which only helps to pass scanners")
    subject = head("Subject")
    for key, rx, why in WORDS:
        if m := re.search(rx, subject + "\n" + words, re.I):
            sign("note" if proven else "weak", f"The text {why}", f"\"{' '.join(m.group(0).split())}\"")

    skip = own | FREE | SHORT | {d for v in BRANDS.values() for d in v.split()} | ({registered(sender)} if proven else set())
    iocs: dict[str, dict] = {}
    for kind, value, where in [("domain", sender, "sender"), ("domain", reply, "answers go here"),
                               *((("ip" if re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", k["host"]) else "domain"), k["host"], "link") for k in links),
                               *(("hash", f["sha256"], f"attachment {f['name']}") for f in files if f["sha256"])]:
        if value and (kind != "domain" or (registered(value) not in skip and _DOM.match(value))):
            iocs.setdefault(value, {"type": kind, "value": value, "where": where})
    return {"headers": headers, "from": head("From"), "name": name, "address": addr, "reply_to": head("Reply-To"), "to": head("To"), "subject": subject,
            "date": head("Date"), "own": sorted(own), "auth": auth, "signs": signs, "links": links, "attachments": [{**f, "signs": [s[1] for s in f["signs"]]} for f in files],
            "iocs": list(iocs.values())[:20], **verdict(signs)}


def verdict(signs: list[dict], known_bad: int = 0) -> dict:
    n = {w: sum(s["weight"] == w for s in signs) for w in ("strong", "weak", "good")}
    if known_bad or n["strong"] >= 2 or (n["strong"] and n["weak"] >= 2):
        return {"verdict": "phishing", "level": "HIGH", "text": "Treat this as phishing."}
    if n["strong"] or (n["weak"] >= 2 and not n["good"]):
        return {"verdict": "suspicious", "level": "MEDIUM", "text": "Suspicious. Ask the sender over a channel you already know before you do anything."}
    return {"verdict": "no sign", "level": "LOW", "text": "No sign of phishing was found. That does not prove that the message is safe."}
