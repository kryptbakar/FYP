"""Question -> one intent and its slots, or an honest refusal. No model takes part.

The rule that keeps answers truthful: every word must be used. A word that is not vocabulary,
a concept the intent does not accept, or a slot it cannot apply all stop the answer, because
answering while ignoring a word would answer a different question.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..cve_names import NAMES
from . import lexicon as lx

CVE = re.compile(r"\bcve-(\d{4})-(\d{4,7})\b")
NICKNAME = re.compile(r"\b(" + "|".join(sorted(NAMES, key=len, reverse=True)) + r")\b")
NUMBERED = re.compile(r"\b(finding|incident|case|action|request)s?\s*(?:number|no\.?|id)?\s*#?\s*(\d{1,12})\b")
LIMIT = re.compile(r"\b(top|first|worst|riskiest)\s+(\d{1,3}|" + "|".join(lx.NUMBER_WORDS) + r")\b")
LIMIT_REV = re.compile(r"\b(\d{1,3}|" + "|".join(lx.NUMBER_WORDS) + r")\s+(riskiest|worst|highest|biggest|most)\b")
DAYS = re.compile(r"\b(?:in|over|during|within|for)?\s*(?:the\s+)?(?:last|past)\s+(\d{1,3}|"
                  + "|".join(lx.NUMBER_WORDS) + r")?\s*(hour|day|week|month)s?\b")
PERIODS = {"since yesterday": 1, "today": 1, "this week": 7, "this month": 30, "24 hours": 1, "overnight": 1, "last night": 1, "tonight": 1,
           "this morning": 1}
UNIT_DAYS = {"hour": 1 / 24, "day": 1, "week": 7, "month": 30}


@dataclass
class Parsed:
    concepts: set[str] = field(default_factory=set)
    slots: dict = field(default_factory=dict)
    unknown: list[str] = field(default_factory=list)
    corrected: dict[str, str] = field(default_factory=dict)
    command: str | None = None
    words: dict[str, str] = field(default_factory=dict)     # concept -> the word that gave it


def _num(s: str) -> int:
    return lx.NUMBER_WORDS.get(s) or int(s)


def parse(question: str, hosts: dict[str, str]) -> Parsed:
    """`hosts` maps every lower-case name a host is known by to its host_id."""
    p = Parsed()
    q = " " + lx.expand(question) + " "

    def slot(name, value):
        if name in p.slots and p.slots[name] != value:
            p.unknown.append(str(value))            # two different CVEs, hosts...: not one question
        p.slots.setdefault(name, value)

    def take(pattern, use):
        nonlocal q
        q = pattern.sub(lambda m: use(m) or " ", q)

    take(NICKNAME, lambda m: slot("cve", NAMES[m.group(1)]))
    take(CVE, lambda m: slot("cve", m.group(0).strip().upper()))
    take(NUMBERED, lambda m: slot({"case": "incident", "request": "action"}.get(m.group(1), m.group(1)), int(m.group(2))))
    take(LIMIT, lambda m: slot("limit", _num(m.group(2))) or f" {m.group(1)} ")
    take(LIMIT_REV, lambda m: slot("limit", _num(m.group(1))) or f" {m.group(2)} ")
    take(DAYS, lambda m: slot("days", (_num(m.group(1)) if m.group(1) else 1) * UNIT_DAYS[m.group(2)]))
    for text, days in PERIODS.items():
        take(re.compile(rf"\b{text}\b"), lambda _m, d=days: slot("days", d))

    words = [w for w in (t.strip(".,?!;:\"'()[]{}#") for t in q.split()) if w]
    first = next((w for w in words if w not in lx.FILLER), None)
    if first in lx.COMMANDS and not lx.ASKING & set(words[:words.index(first)]):
        p.command = first
    i = 0
    while i < len(words):
        w = words[i]
        if w in hosts and (w not in lx.VOCAB):
            slot("host", hosts[w])
            i += 1
            continue
        for n in range(min(lx.MAX_PHRASE, len(words) - i), 1, -1):
            c = lx.PHRASES.get(" ".join(words[i:i + n]))
            if c:
                p.concepts.add(c)
                p.words.setdefault(c, " ".join(words[i:i + n]))
                i += n
                break
        else:
            i += 1
            if w in lx.SEVERITIES:
                slot("severity", w)
                continue
            if w not in lx.WORD and w not in lx.FILLER:
                fixed = lx.correct(w)
                if fixed is None or (fixed not in lx.WORD and fixed not in lx.FILLER):
                    p.unknown.append(w)
                    continue
                p.corrected[w] = fixed
                w = fixed
            if w in lx.WORD:
                p.concepts.add(lx.WORD[w])
                p.words.setdefault(lx.WORD[w], w)
    p.concepts -= lx.NEUTRAL
    return p


@dataclass
class Match:
    intent: object | None
    near: list = field(default_factory=list)      # intents to offer instead
    unused: list[str] = field(default_factory=list)


def choose(p: Parsed, intents) -> Match:
    fits, near = [], []
    for it in intents:
        if not set(it.slots) <= set(p.slots):
            continue
        need = max((n for n in it.needs if n <= p.concepts), key=len, default=None)
        if need is None:
            continue
        extra = p.concepts - need - it.accepts
        bad_slots = set(p.slots) - set(it.slots) - set(it.optional)
        score = 2 * len(it.slots) + len(need)
        (near if extra or bad_slots else fits).append((score, it, extra, bad_slots))
    if p.unknown or not fits:
        both = sorted(fits + near, key=lambda x: (len(x[2]) + len(x[3]), -x[0]))
        unused = [p.words[c] for c in sorted(both[0][2])] + [str(p.slots[s]) for s in sorted(both[0][3])] if both else []
        return Match(None, [x[1] for x in both[:3]], p.unknown + unused)
    best = max(f[0] for f in fits)
    top = [f[1] for f in fits if f[0] == best]
    return Match(top[0]) if len(top) == 1 else Match(None, top[:3])
