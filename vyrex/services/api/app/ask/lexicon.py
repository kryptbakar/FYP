"""The words Ask VYREX understands.

Each word or phrase maps to a concept. The matcher (match.py) works on concepts, so adding a
synonym is one word here. A word that is in neither table is "unexplained" and stops the
question from being answered: "hosts with KEV vulnerabilities in the finance department" must
not be answered as if the last four words had not been written.

Two kinds of word deserve care:
  * negations and comparisons (NOT, COMPARE) are concepts that almost no intent accepts, so a
    question that turns on "without", "except" or "more than" is refused, not half-read;
  * filler carries no meaning for any intent. When in doubt a word is NOT filler.
"""
from __future__ import annotations

import re
import unicodedata

FILLER = frozenset("""
a an the is are was were be been being am do does did done have has had having i we you me us our ours my
your it its they them their this that these those there here of in on at to for from by with as into onto
any all some each every anything something everything please can could would should will shall may might must
tell show give list display find get see know let want need needs like which what whats and also just only
currently now right still yet already ever so then us ok okay hi hello hey thanks thank vyrex site estate
fleet environment network make made look looking looks go going s listed catalog catalogue exactly actually
such one ones kind type thing things say says said else really quickly out up
""".split())

CONCEPTS: dict[str, str] = {
    "HOST": "host hosts machine machines server servers system systems box boxes endpoint endpoints asset assets "
            "device devices computer computers node nodes workstation workstations vm vms where agent agents",
    "ATTACK": "attack attacks attacked attacking attacker attackers intruder intruders intrusion intrusions hacked hacker "
              "hackers compromised malicious malware suspicious threat threats",
    "SAFE": "safe secure",
    "WRONG": "wrong strange unusual odd",
    "WORKING": "working works broken healthy health alive",
    "DECOY": "decoy decoys honeypot honeypots honeytoken honeytokens canary canaries bait baits",
    "TOUCHED": "touched tripped",
    "BLOCKED": "block blocks blocked isolate isolates isolated contained frozen",
    "VULN": "vulnerability vulnerabilities vuln vulns finding findings issue issues weakness weaknesses flaw flaws "
            "problem problems bug bugs vulnerable",
    "CVE": "cve cves",
    "AFFECT": "affected affects affect impacted impacts present found exist exists detected-on susceptible",
    "KEV": "kev kevs cisa known-exploited",
    "EXPLOIT": "exploit exploits poc pocs weaponised weaponized exploitable",
    "EXPLOITED": "exploited",
    "LIKELY": "likely likeliest predicted predict prediction predictions forecast forecasted",
    "NEXT": "next soon",
    "WHY": "why reason reasons explain explanation justify",
    "RANK": "rank ranked ranks ranking score scored scores scoring priority prioritised prioritized rated rating",
    "RISK": "risk risks risky",
    "TOP": "top first worst highest biggest greatest most urgent important",
    "FIX": "fix fixing fixed remediate remediation remediated address tackle focus start handle",
    "PATCH": "patch patches patching patched unpatched",
    "CHANGE": "change changed changes changing new happened happening happen appeared appear different difference",
    "GHOST": "ghost ghosts unrestarted",
    "RUNNING": "running run runs memory process processes service services using",
    "APPROVED": "approved approval approvals approving authorised authorized",
    "APPROVE": "approve authorise authorize",
    "APPROVER": "approver approvers",
    "ACTION": "action actions containment containments request requests response responses command commands",
    "REJECTED": "rejected refused",
    "PENDING": "pending waiting awaiting outstanding queue queued",
    "BLIND": "blind blindspot blindspots undetected uncovered undetectable",
    "DETECT": "detect detects detection detections rule rules signature signatures coverage cover covered sensor "
              "sensors catch",
    "COMPLIANCE": "compliance compliant hardening benchmark benchmarks",
    "CONTROL": "control controls check checks",
    "FAIL": "fail failed failing fails failure failures noncompliant non-compliant",
    "STATUS": "status state posture result results summary overview standing doing",
    "INCIDENT": "incident incidents case cases ticket tickets",
    "OVERDUE": "overdue late breached breaching breaches missed past beyond",
    "DEADLINE": "deadline deadlines due sla slas",
    "OPEN": "open unresolved active ongoing current unfixed opened",
    "UNASSIGNED": "unassigned unowned nobody",
    "OWNER": "owner owners owns owned own responsible assignee assigned belongs belong team",
    "EXPOSED": "internet internet-facing internet-exposed exposed public-facing externally reachable facing",
    "SILENT": "silent quiet offline reporting report reported seen dark",
    "FEED": "feed feeds intel intelligence mirror mirrors",
    "AGE": "old stale fresh freshness age aged outdated updated update updates synced sync syncing refreshed",
    "RECENT": "last latest recent recently",
    "ACCEPTED": "accept accepted acceptance acceptances waived waiver waivers exception exceptions",
    "INVESTIGATION": "investigation investigations investigated investigate investigator analyst verdict conclude concluded "
                     "conclusion",
    "ADMIN": "admin admins administrator administrators",
    "ROLE": "role roles",
    "USER": "user users account accounts",
    "WHO": "who whom whose anyone someone",
    "WHEN": "when",
    "HOW": "how",
    "COUNT": "count number total many",
    "INFO": "about detail details info information describe serious severe severity cvss epss dangerous bad",
    "NOT": "not no none without never except excluding cannot neither nor lack lacks lacking missing",
    "COMPARE": "than more less fewer above below between versus vs before after average compared if other",
}

# Multi-word phrases, tried longest first, before single words.
PHRASES: dict[str, str] = {
    "known exploited": "KEV", "actively exploited": "KEV", "exploited in the wild": "KEV", "in the wild": "KEV",
    "cisa kev": "KEV", "known to be exploited": "KEV", "being exploited": "KEV", "currently exploited": "KEV",
    "known exploited vulnerabilities catalog": "KEV",
    "public exploit": "EXPLOIT", "public exploits": "EXPLOIT", "working exploit": "EXPLOIT",
    "exploit code": "EXPLOIT", "proof of concept": "EXPLOIT", "exploit available": "EXPLOIT",
    "available exploit": "EXPLOIT", "known exploit": "EXPLOIT", "known exploits": "EXPLOIT",
    "likely to be exploited": "LIKELY", "exploited next": "LIKELY", "exploited soon": "LIKELY",
    "will be exploited": "LIKELY", "most likely": "LIKELY", "probably be exploited": "LIKELY",
    "going to be exploited": "LIKELY", "how likely": "LIKELY",
    "old code": "GHOST", "outdated code": "GHOST", "stale code": "GHOST", "replaced code": "GHOST",
    "old version": "GHOST", "old versions": "GHOST", "old library": "GHOST", "old libraries": "GHOST",
    "stale library": "GHOST", "stale libraries": "GHOST", "outdated libraries": "GHOST",
    "needs a restart": "GHOST", "need a restart": "GHOST", "need restarting": "GHOST", "needs restarting": "GHOST",
    "need to be restarted": "GHOST", "needs to be restarted": "GHOST", "not restarted": "GHOST",
    "not been restarted": "GHOST", "patched but not restarted": "GHOST", "need to restart": "GHOST",
    "in memory": "RUNNING", "how come": "WHY",
    # "vyrex" alone is filler, so its own health needs the words next to it
    "vyrex ok": "WORKING", "vyrex okay": "WORKING", "vyrex itself": "WORKING", "vyrex fine": "WORKING", "vyrex up": "WORKING",
    "everything ok": "WORKING", "everything okay": "WORKING", "everything fine": "WORKING", "up and running": "WORKING",
    "under attack": "ATTACK", "break in": "ATTACK", "broken into": "ATTACK", "all right": "SAFE",
    "signed off": "APPROVED", "needs approval": "PENDING", "need approval": "PENDING", "need approving": "PENDING",
    "can approve": "CANAPPROVE", "may approve": "CANAPPROVE", "allowed to approve": "CANAPPROVE",
    "able to approve": "CANAPPROVE",
    "blind to": "BLIND", "blind spot": "BLIND", "blind spots": "BLIND", "no rule": "BLIND", "no rules": "BLIND",
    "no detection": "BLIND", "no detections": "BLIND", "not detect": "BLIND", "cannot detect": "BLIND",
    "without a rule": "BLIND", "without detection": "BLIND", "without a detection": "BLIND",
    "not covered": "BLIND", "no coverage": "BLIND", "without rules": "BLIND", "cannot see": "BLIND",
    "without coverage": "BLIND", "not have a rule": "BLIND", "not have rules": "BLIND",
    "no detection rule": "BLIND", "no detection rules": "BLIND", "without a detection rule": "BLIND",
    "without detection rules": "BLIND", "not have a detection": "BLIND", "not have detection": "BLIND",
    "not compliant": "FAIL", "out of compliance": "FAIL",
    "how is": "STATUS", "how are": "STATUS", "how compliant": "STATUS", "how well": "STATUS",
    "out of time": "OVERDUE", "past due": "OVERDUE", "past deadline": "OVERDUE",
    "past the deadline": "OVERDUE", "past their deadline": "OVERDUE", "past its deadline": "OVERDUE",
    "past their sla": "OVERDUE", "past sla": "OVERDUE", "past the sla": "OVERDUE",
    "no owner": "UNASSIGNED", "no assignee": "UNASSIGNED", "not assigned": "UNASSIGNED", "no one": "UNASSIGNED",
    "without an owner": "UNASSIGNED", "without an assignee": "UNASSIGNED", "not owned": "UNASSIGNED",
    "exposed to the internet": "EXPOSED", "internet facing": "EXPOSED", "internet exposed": "EXPOSED",
    "public facing": "EXPOSED", "facing the internet": "EXPOSED", "publicly reachable": "EXPOSED",
    "reachable from the internet": "EXPOSED", "on the internet": "EXPOSED", "publicly exposed": "EXPOSED",
    "reachable from outside": "EXPOSED", "accessible from the internet": "EXPOSED",
    "stopped reporting": "SILENT", "not reporting": "SILENT", "not reported": "SILENT", "gone quiet": "SILENT",
    "gone silent": "SILENT", "gone dark": "SILENT", "not checked in": "SILENT", "not been seen": "SILENT",
    "not seen": "SILENT", "last seen": "SILENT", "went quiet": "SILENT", "went silent": "SILENT",
    "stopped sending telemetry": "SILENT", "stopped sending data": "SILENT", "no telemetry": "SILENT",
    "stopped checking in": "SILENT", "checked in": "SILENT", "not sent telemetry": "SILENT",
    "not sent data": "SILENT", "not sending data": "SILENT", "not sending telemetry": "SILENT",
    "threat intel": "FEED", "threat intelligence": "FEED", "threat feeds": "FEED", "threat data": "FEED",
    "vulnerability data": "FEED", "vulnerability feeds": "FEED", "cve data": "FEED", "vulnerability feed": "FEED",
    "up to date": "AGE", "out of date": "AGE", "how old": "AGE", "how stale": "AGE", "how fresh": "AGE",
    "how recent": "AGE", "how current": "AGE",
    "risk accepted": "ACCEPTED", "accepted risk": "ACCEPTED", "accepted risks": "ACCEPTED",
    "risk acceptance": "ACCEPTED", "risk acceptances": "ACCEPTED", "accepted the risk": "ACCEPTED",
    "how many": "COUNT", "how much": "COUNT", "number of": "COUNT",
    "how serious": "INFO", "how severe": "INFO", "how bad": "INFO", "how dangerous": "INFO",
    "do we have": "HAVEWE", "have we got": "HAVEWE", "are there": "HAVEWE", "is there": "HAVEWE",
    "are we affected": "AFFECT", "at risk": "RISK", "to do": "FIX", "work on": "FIX", "deal with": "FIX",
}

# Accepted by every intent: they can help an intent match but never block one.
NEUTRAL = frozenset({"HAVEWE"})

WORD: dict[str, str] = {w: c for c, words in CONCEPTS.items() for w in words.split()}
WORD |= {"riskiest": "TOPRISK"}
MAX_PHRASE = max(len(p.split()) for p in PHRASES)
VOCAB = frozenset(WORD) | FILLER | {w for p in PHRASES for w in p.split()}

# A sentence that starts like this asks, whatever verb follows: "what did you block?" is no order to block.
ASKING = frozenset("what which who whom whose where when why how is are am was were do does did has have had".split())
SEVERITIES = ("critical", "high", "medium", "low")
NUMBER_WORDS = {w: i for i, w in enumerate(
    "one two three four five six seven eight nine ten".split(), start=1)}

# Requests to DO something. Ask VYREX only reads, and says so. Words that also start ordinary
# questions ("open incidents", "patch deadlines missed", "fix first") are left out: those
# sentences fail to match any intent anyway.
COMMANDS = frozenset("approve reject isolate kill quarantine disable delete drop restart close resolve accept "
                     "execute create add remove stop deploy enable release restore reset grant revoke "
                     "assign insert truncate alter shutdown reboot unblock block scan".split())

_CONTRACTIONS = [(r"\bcan't\b", "cannot"), (r"\bwon't\b", "will not"), (r"\b(\w+)n't\b", r"\1 not"),
                 (r"\b(what|who|where|when|how|why|that|there|it)'s\b", r"\1 is"),
                 (r"'(?:re|ve|ll|d|m)\b", " "), (r"'s\b", " ")]


def clean_question(q: str, limit: int) -> str:
    """The question as VYREX reads it: compatibility forms folded, control and invisible
    characters gone, one line, bounded length."""
    q = unicodedata.normalize("NFKC", q or "")[:limit * 4]
    q = q.translate({0x2019: "'", 0x2018: "'", 0x201C: '"', 0x201D: '"', 0x2010: "-", 0x2011: "-",
                     0x2012: "-", 0x2013: "-", 0x2014: "-"})
    q = "".join(" " if unicodedata.category(c) in ("Cc", "Zl", "Zp") else c
                for c in q if unicodedata.category(c) not in ("Cf", "Co", "Cs", "Cn"))
    return re.sub(r"\s+", " ", q).strip()[:limit]


def expand(q: str) -> str:
    q = q.lower()
    for pat, rep in _CONTRACTIONS:
        q = re.sub(pat, rep, q)
    return q


def distance(a: str, b: str, cap: int) -> int:
    """Optimal-string-alignment distance (a swap of neighbours is one edit), or cap + 1."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            d = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                d = min(d, prev2[j - 2] + 1)
            cur.append(d)
        if min(cur) > cap:
            return cap + 1
        prev2, prev = prev, cur
    return min(prev[-1], cap + 1)


def _meaning(word: str) -> str:
    return WORD.get(word) or ("FILLER" if word in FILLER else "PHRASE:" + word)


def correct(word: str) -> str | None:
    """The vocabulary word this is a misspelling of, or None. The first letter must match, and
    every equally close candidate must mean the same thing: an unclear typo stays unexplained."""
    if len(word) < 5 or not word.isascii() or not word.replace("-", "").isalpha():
        return None
    cap = 2 if len(word) >= 8 else 1
    best, found = cap + 1, []
    for v in VOCAB:
        if len(v) < 4 or v[0] != word[0]:
            continue
        d = distance(word, v, cap)
        if d < best:
            best, found = d, [v]
        elif d == best and d <= cap:
            found.append(v)
    if not found or len({_meaning(v) for v in found}) != 1:
        return None
    return sorted(found)[0]
