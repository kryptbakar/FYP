"""What the words mean: a small glossary, written by people, so that no language model has to explain them.

Used when a question asks for a meaning ("what is a reverse shell", "explain KEV", "KEV vs EPSS") or
for the first steps ("how do I handle ransomware"). The term must be named exactly; anything else goes
to the questions about this site's own data (intents.py). On 2026-12-27 the 3B model in the chat
explained a reverse shell the wrong way round, which is why this exists.
"""
from __future__ import annotations

import re

# name | other names | meaning | what to do (optional)
_TERMS = """
CVSS | cvss score, common vulnerability scoring system | A score from 0 to 10 for how bad a flaw would be if somebody used it: 4 is medium, 7 is high, 9 is critical. It says nothing about whether anybody does use it, so VYREX combines it with KEV, EPSS and what runs on the host.
KEV | cisa kev, known exploited vulnerabilities, known exploited vulnerability | The list of flaws that CISA, the US cyber security agency, has confirmed to be used in real attacks. A flaw on this list goes first, whatever its CVSS score.
EPSS | exploit prediction scoring system | A daily forecast of the chance, from 0 to 1, that a flaw will be used in an attack within the next 30 days. It helps to rank the many flaws that are severe on paper but not on the KEV list.
CVE | cves, cve number, cve id | The public number of one known flaw, for example CVE-2021-44228. Every tool and vendor uses the same number, so VYREX can recognise that two scanners mean the same thing.
CWE | cwes | A public list of kinds of mistakes in software, for example CWE-89 for SQL injection. A CVE is one concrete flaw, a CWE is the type of mistake behind it.
MITRE ATT&CK | attack, att&ck, mitre, mitre attack | A public catalogue of what attackers do, in order from first access to stealing data, with a number for each technique (T1059 is running commands). VYREX labels its findings with it, so you can see which steps you would notice.
indicator of compromise | ioc, iocs, indicators of compromise, indicator, indicators | A trace that points to a known attack: an address, a domain or the fingerprint of a file. VYREX compares them with what the machines report.
SOC | security operations center, security operations centre | The team, and the room, that watches an organisation's machines, investigates alarms and responds to attacks.
SIEM | siems | A system that collects events from many machines in one place, searches them and raises alarms. VYREX does this and adds vulnerabilities, risk scores and response.
EDR | endpoint detection and response | A program on every machine that watches processes, files and connections and can act there. The VYREX agent has this role.
IDS | intrusion detection system, ips, nids, intrusion prevention system | A sensor that looks at network traffic for signs of an attack. An IDS reports it, an IPS also blocks it. VYREX uses Suricata and Zeek for this.
Sigma | sigma rule, sigma rules | An open format for detection rules on events, such as "a web server started a shell". VYREX runs them against what the agents send.
Suricata | suricata rules | An open network sensor that compares traffic with rules for known attacks.
Zeek | bro | An open network sensor that writes down who talked to whom and how. It gives the background to an alarm.
YARA | yara rule, yara rules | Rules that recognise malicious files by patterns in their content.
MISP | misps | An open platform on which organisations share traces of attacks with each other. VYREX can read them from a MISP on your own network.
osquery | - | An open tool that lets you ask a machine questions as if it were a database, for example which programs listen on a port.
SBOM | software bill of materials, sboms | The list of all components inside a piece of software. When a new flaw is published, it tells you at once whether you have the component.
reverse shell | reverse shells | The attacked machine opens a connection out to the attacker and hands over a command line. Attackers use it because firewalls usually stop connections coming in but let connections going out through. | Block the address, isolate the machine from the network, and keep it switched on, so that its memory can still be examined. Then find out how the attacker got in.
command and control | c2, c&c, command-and-control, beaconing, beacon | The channel through which an attacker steers a machine they have taken over. The machine calls out at regular intervals (beaconing) and asks for orders. | Block the address, isolate the machine, and look for the same address on every other machine.
phishing | phishing mail, phishing email, spear phishing | A message that pretends to come from somebody you trust, to make you give away a password, open a file or pay. Signs are pressure, a sender address that is slightly wrong, and a link that leads somewhere else than it says. | Do not click and do not answer. Report it, and check with the supposed sender by another way. If a password was typed in, change it and look at the logins of that account.
ransomware | ransom ware | Malicious software that encrypts your files and asks for money. Many groups also steal the files first and threaten to publish them. | Take the machine off the network at once but leave it switched on. Check that your backups are safe and offline. Then find the first machine that was hit and how they got in, before you restore anything.
malware | virus, trojan, worm | Any software written to do harm: viruses, trojans, ransomware, spyware. | Isolate the machine, note the file's fingerprint and search all other machines for it.
brute force | brute force attack, brute-force, password spraying, credential stuffing, password spray | Trying many passwords until one works. Password spraying tries one common password on many accounts, credential stuffing tries passwords stolen elsewhere. | Block the source, and check first of all whether one of the attempts succeeded. If so, treat the account as taken over. Second factor and lockout stop the rest.
lateral movement | - | What an attacker does after the first machine: moving on to others, usually with stolen passwords or keys. | Isolate the machine it came from, change the passwords and keys used there, and look at every machine it connected to.
privilege escalation | privesc | Getting more rights than one was given, typically from an ordinary user to administrator (root).
persistence | - | Whatever an attacker leaves behind to come back after a restart or a password change: a new account, a scheduled job, a key in authorized_keys.
exfiltration | data exfiltration, data theft | Copying data out of the organisation. | Stop the connection, keep the records of what was sent and where, and find out which data it was: that decides whom you have to tell.
zero-day | zero day, 0day, 0-day | A flaw that is used in attacks before the maker has published a fix. Until there is one, only a workaround, isolation or close watching helps.
exploit | exploits, proof of concept, poc | A program or a recipe that makes use of a flaw. When one is public, far more people can attack.
remote code execution | rce | A flaw that lets somebody run their own commands on a machine from a distance, often without a password. The worst kind.
SQL injection | sqli, sql injections | Typing database commands into a field of a website that passes them on unchecked, to read or change its database.
denial of service | dos, ddos, dos attack, ddos attack | Flooding a service with requests until it no longer answers. With many senders at once it is called DDoS.
port scan | port scanning, port scans, portscan | Knocking on many network ports of a machine to see which services answer. It is often the first step of an attack, and a normal check by administrators too.
Log4Shell | cve-2021-44228, log4j | CVE-2021-44228 in the Java logging library Log4j, found in December 2021: one line of text in a log entry was enough to run commands on the server. It is fixed in Log4j 2.17.1.
honeypot | decoy, decoys, honeypots, honeytoken, honeytokens, canary | Something that looks worth stealing and that nobody has a reason to touch, such as a file with false passwords. Whoever touches it gives themselves away. The VYREX agent can place such files.
air gap | air-gapped, air gapped, airgap, airgapped | A network without any connection to the internet. VYREX is built for that: updates come in on a checked medium, and nothing goes out.
mTLS | mutual tls | An encrypted connection on which both sides show a certificate. The VYREX agents and the server recognise each other in this way, so nobody can send false events in between.
two-person rule | two person rule, four eyes, two-person approval | A serious step needs the agreement of two different people. In VYREX nothing that cannot undo itself, such as isolating a machine, happens without it.
containment | contain | Stopping an attack from spreading: block an address, freeze a session, isolate a machine. It does not remove the cause.
isolation | network isolation, isolate | Cutting a machine off from the network, except for the line to VYREX. It keeps running, so it can be examined, and it can be connected again.
false positive | false positives, false alarm | An alarm about something harmless. Mark it in VYREX as a false positive with the reason: the ranking learns from it.
triage | - | Deciding in which order to look at alarms: what is dangerous now, what can wait, and what is nothing.
incident response | ir, incident handling | The orderly way through an attack: prepare, notice, contain, remove the cause, restore, and learn from it.
threat hunting | hunting, threat hunt | Looking for attackers without having an alarm, by testing an idea: "if somebody were here, what would I see?"
SLA | slas, service level agreement | The agreed time within which something must be done. In VYREX every incident has one, by severity.
hash | hashes, file hash, sha256, fingerprint | A short fingerprint calculated from data. Change one letter and it is completely different, so it proves whether a file is the same.
hash chain | hash-chained log, audit chain | A log in which every entry contains the fingerprint of the one before. If somebody changes or removes an old entry, every later one no longer fits.
digital signature | signature, ed25519 | A mark made with a secret key that anybody can check with the public one. VYREX signs its commands to the agents and its reports (with Ed25519), so a changed one is recognised.
file integrity monitoring | fim | Watching important files for changes, for example the list of accounts.
hardening | cis benchmark, cis benchmarks, cis | Switching off and tightening what a machine does not need. The CIS benchmarks are lists of such settings, and VYREX checks them.
risk score | score, vyrex score | A number from 0 to 100 that says how soon a finding should be dealt with. It adds up how severe the flaw is, whether it is used in attacks, how important and how exposed the machine is, and how many tools agree. Every finding shows its parts.
blast radius | - | What else would be affected if this machine were taken over or switched off.
blind spot | blind spots, blindspot | A likely attack that none of the deployed rules would notice.
receipt | receipts | A signed record of where a number in VYREX comes from, so that somebody else can check it without trusting VYREX.
VYREX | - | The security system you are using. It watches machines and the network, finds attacks and weaknesses, ranks them, explains why, and helps people respond. It needs no internet connection.
"""


def _norm(s: str) -> str:
    s = re.sub(r"[^\w&\- ]", " ", s.lower())
    return re.sub(r"\s+", " ", re.sub(r"^(?:a|an|the)\s+", "", s.strip())).strip()


TERMS: dict[str, tuple[str, str, str]] = {}          # any name -> (proper name, meaning, what to do)
for _line in _TERMS.strip().splitlines():
    _p = [x.strip() for x in _line.split(" | ")]
    for _n in [_p[0], *_p[1].split(", ")]:
        if _n != "-":
            TERMS.setdefault(_norm(_n), (_p[0], _p[2], _p[3] if len(_p) > 3 else ""))

_MEANS = re.compile(r"^(?:please |can you |could you )?(?:what(?: is|s|'s| are| does)|explain|define|describe|meaning of|tell me what)\s+(.+?)"
                    r"(?:\s+(?:mean|means|stand for|is|are|do|in simple words|simply))?$")
_DO = re.compile(r"^(?:how (?:do|can|should|would) (?:i|we|you)|what (?:do|should|can) (?:i|we) do|what to do|steps)\s+"
                 r"(?:handle|respond to|react to|deal with|stop|fight|treat|against|about|with|in case of|for|after|when there is|if there is)\s+(.+)$")
_BOTH = re.compile(r"^(?:what is the difference between |difference between |compare )?(.+?)\s+(?:vs|versus|and|or)\s+(.+)$")


def lookup(question: str) -> dict | None:
    """The meaning, only when the question asks for one and names the term exactly."""
    q = re.sub(r"\s+", " ", question.lower().strip().strip("?!. "))
    if m := _DO.match(q):
        t = TERMS.get(_norm(re.sub(r"\s+(?:attack|infection|incident|case)$", "", m.group(1)))) or TERMS.get(_norm(m.group(1)))
        return {"term": t[0], "answer": f"{t[0]}, first steps: {t[2]}"} if t and t[2] else None
    m = _MEANS.match(q)
    x = m.group(1) if m else q
    if m and (t := TERMS.get(_norm(x))):
        return {"term": t[0], "answer": f"{t[0]}: {t[1]}" + (f" What to do: {t[2]}" if t[2] else "")}
    if (b := _BOTH.match(re.sub(r"^the difference between ", "", x))) and (m or re.search(r"\b(?:vs|versus|difference)\b", q)):
        two = [TERMS.get(_norm(g)) for g in b.groups()]
        if all(two) and two[0][0] != two[1][0]:
            return {"term": f"{two[0][0]}, {two[1][0]}", "answer": " ".join(f"{t[0]}: {t[1]}" for t in two)}
    return None
