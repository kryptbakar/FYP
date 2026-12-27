"""What pasted log lines show, put together per source.

Before, the console compared every line with a list of words. Forty wrong passwords followed by an
accepted one came out like a single typing mistake, an SQL injection (written %27%20UNION in every
real access log) was "no known-bad pattern", and "elevated temperature" was a privileged access.

Now a line is read as what it is (sign-in, web request, sudo, account, service), web addresses are
decoded, and the lines of one source are judged together and in order. Lines in a format VYREX does
not know are counted and shown, because silence about them would look like "nothing found".
"""
from __future__ import annotations

import binascii
import ipaddress
import re
from urllib.parse import unquote_plus

MAX_LINES = 200_000
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}

_SYS = re.compile(r"^(?:<\d+>)?(?P<ts>[A-Z][a-z]{2}\s+\d+ [\d:]{8}|\d{4}-\d\d-\d\d[T ][\d:.,]+(?:Z|[+-]\d\d:?\d\d)?)\s+(?P<host>\S+)\s+(?P<prog>[^\s:\[]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")
_WEB = re.compile(r'(?P<ip>[\da-fA-F:.]+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?:(?P<verb>[A-Z]+) )?(?P<path>[^"]*?)(?: HTTP/[\d.]+)?" (?P<code>\d{3}) (?P<size>\d+|-)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
_AUDIT = re.compile(r"^(?:node=\S+ )?type=(?P<type>\w+) msg=audit\((?P<ts>[\d.]+):\d+\):\s*(?P<msg>.*)$")
_REPEAT = re.compile(r"^message repeated (\d+) times: \[ ?(.*?)\]$")

_FAIL = re.compile(r"Failed (?P<how>\S+) for (?:invalid user )?(?P<user>.*?) from (?P<ip>\S+)")
_PAM = re.compile(r"authentication failure;.*?rhost=(?P<ip>\S+)(?:\s+user=(?P<user>\S+))?")
_OK = re.compile(r"Accepted (?P<how>\S+) for (?P<user>\S+) from (?P<ip>\S+)")
_NEW = re.compile(r"new user: name=(?P<user>[^,\s]+).*?UID=(?P<uid>\d+)", re.I)
_GROUP = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>sudo|wheel|root|adm|docker|shadow)'")
_STOP = re.compile(r"^(?:Stopped|Stopping|Deactivated successfully|(?P<unit>\S+\.service): (?:Deactivated|Succeeded))\s*(?P<what>.*)$")
_GUARDS = re.compile(r"auditd|rsyslog|syslog|journald|falco|suricata|zeek|wazuh|ossec|vyrex|firewall|ufw|nftables|iptables|apparmor|selinux|clamav|crowdsec|fail2ban", re.I)

WEB = [
    ("SQL injection", "T1190", re.compile(r"(?:union(?:\s|/\*[^*]{0,40}\*/){1,9}(?:all\s+)?select|'\s*(?:or|and)\s+['\d(]|\bor\s+1\s*=\s*1|sleep\(\d+\)|benchmark\(|information_schema|';\s*(?:drop|insert|update)|'[^&\n]{0,80}--(?:[\s&]|$)|waitfor\s+delay|extractvalue\()", re.I)),
    ("a way out of the web folder", "T1190", re.compile(r"(?:\.\./){2,}|\.\.\\|/etc/(?:passwd|shadow)|/proc/self/|php://(?:filter|input)|boot\.ini|\.\.%2f", re.I)),
    ("Log4Shell", "T1190", re.compile(r"\$\{(?:jndi|\$\{|lower:|upper:|env:|::-)", re.I)),
    ("a system command in the address", "T1190", re.compile(r"(?:[;|`&]|\$\()\s*(?:cat|id|whoami|wget|curl|bash|sh|nc|ping|uname|python\d?|perl)\b|\bcmd=|[?&](?:exec|command)=|/bin/(?:ba)?sh|\(\)\s*\{\s*:;\s*\}", re.I)),
    ("a script for the visitor's browser", "T1190", re.compile(r"<script|javascript:|onerror\s*=|onload\s*=|<svg", re.I)),
    ("files that must stay private", "T1595.003", re.compile(r"/\.(?:git|env|svn|aws|ssh|htpasswd)(?:/|$|\?)|/(?:wp-config\.php|phpinfo\.php|server-status|actuator/|\.DS_Store)|\.(?:bak|sql|old|swp)(?:\?|$)", re.I)),
]
SCANNERS = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|dirb\b|wpscan|hydra|acunetix|nessus|openvas|feroxbuster|ffuf|wfuzz|burp|havij", re.I)
COMMANDS = [
    ("critical", "opens a shell to another machine", "T1059.004", re.compile(r"/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b.*\s-\w*[ec]\b|\bsocat\b.*exec|import\s+socket.*subprocess|mkfifo .*\|\s*(?:nc|sh|bash)", re.I)),
    ("high", "downloads something and runs it at once", "T1105", re.compile(r"\b(?:curl|wget)\b[^|;&]*(?:\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|(?:&&|;)\s*(?:chmod|(?:ba)?sh)\b)", re.I)),
    ("high", "runs hidden (encoded) text", "T1027", re.compile(r"base64\s+(?:-d|--decode|-D)[^|]*\|\s*(?:ba|z)?sh|\b(?:eval|exec)\b.*b64decode", re.I)),
    ("high", "gives a program root rights for everybody", "T1548.001", re.compile(r"chmod\s+(?:\S*u?\+\S*s|[24-7]\d{3})\b", re.I)),
    ("high", "changes who may become root", "T1548.003", re.compile(r"(?:>>?|tee(?: -a)?|visudo|nano|vim?)\s*/etc/sudoers|NOPASSWD", re.I)),
    ("high", "reads or changes the password file", "T1003.008", re.compile(r"\b(?:cat|less|cp|nano|vim?|tail|head|tee|unshadow)\b.*/etc/shadow", re.I)),
    ("high", "removes traces", "T1070", re.compile(r"history\s+-c|rm\s+(?:-\w+\s+)*\S*(?:/var/log|\.bash_history)|truncate\b.*?/var/log|shred\b.*/var/log|journalctl\s+--vacuum|>\s*/var/log", re.I)),
    ("high", "switches off a guard", "T1685", re.compile(r"(?:systemctl|service)\s+(?:stop|disable|mask)?\s*\S*(?:auditd|rsyslog|falco|suricata|wazuh|vyrex|firewalld|ufw|apparmor|clamav)|ufw\s+disable|setenforce\s+0|iptables\s+-F|nft\s+flush|auditctl\s+-e\s*0", re.I)),
    ("medium", "adds a key that may sign in", "T1098.004", re.compile(r"(?:>>?|tee(?: -a)?)\s*\S*authorized_keys", re.I)),
    ("medium", "adds a job that runs by itself", "T1053.003", re.compile(r"(?:>>?|tee(?: -a)?)\s*/etc/cron|crontab\s+(?!-l)", re.I)),
    ("medium", "installs a tool for scanning or attacking", "T1588.002", re.compile(r"\b(?:apt|apt-get|dnf|yum|pip3?|snap)\b.*\binstall\b.*\b(?:nmap|masscan|hydra|john|hashcat|sqlmap|metasploit\S*|nikto|netcat\S*|socat|responder)\b", re.I)),
    ("critical", "starts a crypto miner", "T1496", re.compile(r"\bxmrig\b|stratum\+tcp|minerd\b|cryptonight", re.I)),
]


def _ip(v: str) -> str | None:
    try:
        return str(ipaddress.ip_address(v.strip("[],")))
    except ValueError:
        return None


def _plain(s: str) -> str:
    """Decoded as often as a server might, because attackers encode twice."""
    for _ in range(3):
        t = unquote_plus(s)
        if t == s:
            break
        s = t
    return s


def _execve(msg: str) -> str:
    args = []
    for m in re.finditer(r'\ba\d+=(?:"([^"]*)"|([0-9A-Fa-f]+))', msg):
        if m.group(1) is not None:
            args.append(m.group(1))
        else:
            try:
                args.append(binascii.unhexlify(m.group(2)).decode("utf-8", "replace"))
            except (binascii.Error, ValueError):
                args.append(m.group(2))
    return " ".join(args)


class _Case:
    """One finding that grows with every line that belongs to it."""

    def __init__(self, sev, title, why, do, attack, source=None):
        self.d = {"severity": sev, "title": title, "why": why, "do": do, "attack": attack, "source": source, "count": 0, "first": None, "last": None, "lines": []}

    def add(self, no: int, ts: str, line: str, n: int = 1) -> "_Case":
        d = self.d
        d["count"] += n
        d["first"] = d["first"] or ts
        d["last"] = ts
        if len(d["lines"]) < 5:
            d["lines"].append({"no": no, "text": line[:400]})
        return self


def _names(users: dict) -> str:
    top = sorted(users, key=users.get, reverse=True)
    return ", ".join(top[:4]) + (f" and {len(top) - 4} more" if len(top) > 4 else "")


def read(text: str) -> dict:
    rows = [(i + 1, x.strip()[:4000]) for i, x in enumerate(text.splitlines()[:MAX_LINES]) if x.strip()]
    logins: dict[str, dict] = {}
    web: dict[str, dict] = {}
    cases: dict[tuple, _Case] = {}
    unread: list[dict] = []
    known = {"sign-in": 0, "web": 0, "system": 0, "audit": 0}
    ips: dict[str, int] = {}

    def case(key: tuple, *a) -> _Case:
        return cases.setdefault(key, _Case(*a))

    def command(no: int, ts: str, line: str, cmd: str, who: str) -> None:
        for sev, what, attack, rx in COMMANDS:
            if rx.search(cmd):
                case(("cmd", what, who), sev, f"A command {what}", f"{who} ran: {cmd[:200]}", "Ask the person whose account ran it. If nobody did, treat the machine as taken over.",
                     attack, who).add(no, ts, line)

    for no, line in rows:
        if w := _WEB.search(line):
            known["web"] += 1
            ip = _ip(w["ip"]) or w["ip"]
            ips[ip] = ips.get(ip, 0) + 1
            code = int(w["code"])
            s = web.setdefault(ip, {"n": 0, "miss": set(), "missed": 0, "first": None, "signin": None})
            s["n"] += 1
            whole = _plain(w["path"] or "") + "\n" + _plain(w["ua"] or "") + "\n" + _plain(w["ref"] or "")
            tool = SCANNERS.search(w["ua"] or "")
            hit = False
            for what, attack, rx in WEB:
                if rx.search(whole):
                    hit = True
                    c = case(("web", what, ip), "medium", f"Tried {what}", "", "", attack, ip).add(no, w["ts"], line)
                    c.d.setdefault("codes", {})[code] = c.d.setdefault("codes", {}).get(code, 0) + 1
                    break
            if tool:
                c = case(("tool", ip), "medium", f"An attack tool ({tool.group(0).lower()})", "The tool names itself in its requests.",
                         "Unless this is your own test, block the source and check what it was answered.", "T1595.002", ip).add(no, w["ts"], line)
            if code in (404, 403) and not hit:
                s["missed"] += 1
                s["miss"].add((w["path"] or "").split("?")[0])
                s["first"] = s["first"] or (no, w["ts"], line)
                s["last"] = w["ts"]
            if w["verb"] == "POST" and re.search(r"login|signin|wp-login|auth|session", w["path"] or "", re.I) and code in (200, 401, 403, 302, 429):
                a = s["signin"] = s["signin"] or {"n": 0, "refused": 0, "first": (no, w["ts"], line)}
                a["n"] += 1
                a["refused"] += code in (401, 403, 429)
                a["last"] = w["ts"]
            continue
        if a := _AUDIT.match(line):
            known["audit"] += 1
            if a["type"] == "EXECVE":
                command(no, a["ts"], line, _execve(a["msg"]), "a program on this machine")
            elif a["type"] == "CONFIG_CHANGE" and re.search(r"audit_enabled=0|op=remove_rule", a["msg"]):
                case(("audit",), "high", "The audit log was switched off or cut", "Somebody told the kernel to stop recording.", "Find out who, and switch it on again.",
                     "T1685", None).add(no, a["ts"], line)
            continue
        m = _SYS.match(line)
        if not m:
            unread.append({"no": no, "text": line[:200]})
            continue
        known["system"] += 1
        ts, prog, msg, times = m["ts"], m["prog"].lower(), m["msg"], 1
        if rep := _REPEAT.match(msg):
            times, msg = int(rep[1]), rep[2]
        if (f := _FAIL.search(msg)) or (p := _PAM.search(msg)):
            g = f or p
            ip = _ip(g["ip"])
            if ip:
                known["sign-in"] += 1
                ips[ip] = ips.get(ip, 0) + times
                s = logins.setdefault(ip, {"fail": 0, "pam": 0, "users": {}, "lines": [], "since": 0, "ok": []})
                s["fail" if f else "pam"] += times
                s["since"] += times if f else 0
                if u := (g["user"] or "").strip():
                    s["users"][u] = s["users"].get(u, 0) + times
                s["first"] = s.get("first") or ts
                s["last"] = ts
                if len(s["lines"]) < 4:
                    s["lines"].append({"no": no, "text": line[:400]})
            continue
        if g := _OK.search(msg):
            known["sign-in"] += 1
            ip = _ip(g["ip"]) or g["ip"]
            ips[ip] = ips.get(ip, 0) + 1
            s = logins.setdefault(ip, {"fail": 0, "pam": 0, "users": {}, "lines": [], "since": 0, "ok": []})
            s["ok"].append({"user": g["user"], "how": g["how"], "ts": ts, "no": no, "line": line[:400], "after": max(s["since"], 0 if s["fail"] else s["pam"])})
            s["since"] = 0
            continue
        if prog == "sudo":
            who = msg.split(":", 1)[0].strip()[:60]
            if "NOT in sudoers" in msg:
                case(("sudoers", who), "high", f"{who} tried to become root without the right", "This account may not use sudo.", "Ask the person. An account that suddenly tries this may be stolen.",
                     "T1548.003", who).add(no, ts, line)
            elif b := re.search(r"(\d+) incorrect password attempt", msg):
                case(("sudopw", who), "medium", f"Wrong sudo passwords by {who}", "Whoever is at this account does not know its password.", "Ask the person.", "T1548.003", who).add(no, ts, line, int(b[1]))
            if c := re.search(r"COMMAND=(.*)$", msg):
                command(no, ts, line, c[1], who)
            continue
        if prog in ("cron", "crond") and (c := re.search(r"\((\S+)\) CMD \((.*)\)$", msg)):
            command(no, ts, line, c[2], f"a timed job of {c[1]}")
        elif g := _NEW.search(msg):
            root = g["uid"] == "0"
            case(("user", g["user"]), "critical" if root else "medium", f"New account {g['user']}" + (" with full root rights" if root else ""),
                 "It has user number 0, so the system treats it as root." if root else "A new account was made on this machine.",
                 "Remove it unless you made it, and look for what created it." if root else "Check that somebody asked for it.", "T1136.001", g["user"]).add(no, ts, line)
        elif g := _GROUP.search(msg):
            case(("group", g["user"]), "high", f"{g['user']} was added to the group {g['group']}", "Members of this group can become root or read secrets.", "Check that somebody asked for it.",
                 "T1098.007", g["user"]).add(no, ts, line)
        elif prog == "passwd" and (g := re.search(r"password changed for (\S+)", msg)):
            case(("pw", g[1]), "medium" if g[1] == "root" else "low", f"The password of {g[1]} was changed", "", "Check that this person did it.", "T1098", g[1]).add(no, ts, line)
        elif prog.startswith("systemd") and (g := _STOP.match(msg)) and _GUARDS.search(msg):
            case(("stop", msg), "high", "A guard was stopped", msg[:200], "Start it again and find out who stopped it. Restarting a machine also writes such lines.", "T1685", m["host"]).add(no, ts, line)
        elif "entered promiscuous mode" in msg:
            case(("promisc", m["host"]), "medium", "A network card started to listen to everything", "Normal for a sensor or a virtual switch, otherwise a sniffer.", "Find out which program did it.",
                 "T1040", m["host"]).add(no, ts, line)
        elif g := re.search(r"Out of memory: Killed process \d+ \((.*?)\)|(\S+)\[\d+\]: segfault at", msg):
            case(("crash", g[1] or g[2]), "low", f"{g[1] or g[2]} crashed", "Usually a fault, not an attack.", "Look again if it repeats or if the program faces the network.", None, m["host"]).add(no, ts, line)

    out = [c.d for c in cases.values()]
    for d in out:
        if "codes" in d:
            good = sum(v for k, v in d["codes"].items() if 200 <= k < 300)
            d["severity"] = "high" if good else "medium"
            if d["title"].endswith("Log4Shell"):           # it works through the log, so the answer says nothing
                d.update(severity="high", why="What the server answered does not show whether it worked.",
                         do="Check whether the machine contacted the address in the request afterwards, and that no old log4j is in use.")
                del d["codes"]
                continue
            d["why"] = (f"{good} of {d['count']} requests were answered normally (code 200), so it may have worked." if good else
                        "The server refused or failed: " + ", ".join(f"{v} x {k}" for k, v in sorted(d["codes"].items())) + ".")
            d["do"] = ("Look at what the server sent back for these requests and at the database or program behind it." if good else "Block the source. Check that the page behind the address is up to date.")
            del d["codes"]

    for ip, s in logins.items():
        n = s["fail"] or s["pam"]              # sshd and PAM both write about the same attempt
        base = {"source": ip, "first": s.get("first"), "last": s.get("last"), "count": n}
        got = next((o for o in s["ok"] if o["after"] >= 5), None)
        if got:
            out.append({**base, "severity": "critical", "title": f"Password guessing that worked: {got['user']}", "attack": "T1110",
                        "why": f"{got['after']} refused sign-ins from {ip}, then {got['user']} was let in at {got['ts']}.",
                        "do": f"Take the machine off the network, change the password of {got['user']}, and look at everything this account did after {got['ts']}.",
                        "last": got["ts"], "lines": [*s["lines"][:3], {"no": got["no"], "text": got["line"]}]})
        elif n >= 5:
            many = len(s["users"]) >= 5
            out.append({**base, "severity": "high" if n >= 10 else "medium", "title": "Tried many account names" if many else "Password guessing", "attack": "T1110.003" if many else "T1110.001",
                        "why": f"{n} refused sign-ins from {ip}" + (f" for {_names(s['users'])}" if s["users"] else "") + ". None was let in in these lines.",
                        "do": f"Block {ip}. Sign-in with keys instead of passwords ends this kind of attack.", "lines": s["lines"]})
        elif n:
            ok = s["ok"][0] if s["ok"] else None
            out.append({**base, "severity": "low", "title": "A few wrong passwords", "attack": None, "lines": s["lines"],
                        "why": f"{n} refused, " + (f"then {ok['user']} signed in. That looks like a typing mistake." if ok else "too few to call it an attack."), "do": "Nothing, unless it repeats."})
        for o in s["ok"]:
            if o["user"] == "root" and o["how"] == "password" and o is not got:
                out.append({"severity": "medium", "title": "root signed in with a password", "attack": "T1078.003", "source": ip, "count": 1, "first": o["ts"], "last": o["ts"],
                            "why": f"From {ip}. Nobody can tell which person that was.", "do": "Forbid it (PermitRootLogin no) and use named accounts with sudo.", "lines": [{"no": o["no"], "text": o["line"]}]})
    for ip, s in web.items():
        if s["missed"] >= 20 and len(s["miss"]) >= 15:
            no, ts, line = s["first"]
            out.append({"severity": "medium", "title": "Looking for pages that are not there", "attack": "T1595.003", "source": ip, "count": s["missed"], "first": ts, "last": s["last"],
                        "why": f"{len(s['miss'])} different addresses that do not exist or are forbidden.", "do": f"Block {ip} unless it is your own scanner.", "lines": [{"no": no, "text": line[:400]}]})
        a = s["signin"]
        if a and a["n"] >= 20:
            no, ts, line = a["first"]
            out.append({"severity": "high" if a["refused"] else "medium", "title": "Many sign-in attempts on a web page", "attack": "T1110", "source": ip, "count": a["n"], "first": ts, "last": a["last"],
                        "why": f"{a['n']} attempts, {a['refused']} of them refused.", "do": f"Block {ip}, limit attempts per minute and ask for a second factor.", "lines": [{"no": no, "text": line[:400]}]})

    out.sort(key=lambda d: (-RANK[d["severity"]], -d["count"]))
    total, serious = len(rows), [d for d in out if d["severity"] != "low"]
    if not total:
        say = "There are no lines to read."
    elif len(unread) == total:
        say = "VYREX does not know this format, so it cannot say anything about these lines."
    elif serious:
        say = serious[0]["title"] + (f", and {len(serious) - 1} more" if len(serious) > 1 else "") + "."
    else:
        say = f"Nothing suspicious in the {total - len(unread)} lines that could be read."
    outside = [i for i in sorted(ips, key=ips.get, reverse=True) if (a := _ip(i)) and not ipaddress.ip_address(a).is_loopback]
    return {"lines": total, "read": total - len(unread), "unread": len(unread), "unread_examples": unread[:3], "kinds": {k: v for k, v in known.items() if v},
            "severity": out[0]["severity"] if out else None, "text": say, "findings": out[:100],
            "iocs": [{"type": "ip", "value": i, "where": f"{ips[i]} line{'s' if ips[i] != 1 else ''}"} for i in outside[:20]]}
