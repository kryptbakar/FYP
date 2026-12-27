"""From one line an analyst can type to a Sigma rule.

    CommandLine contains "/dev/tcp/" and not User is backup
    file starts with "/etc/cron.d/" and not program ends with "/dpkg"
    port is one of 4444, 1337, 31337

A text that already is a Sigma rule (it has `logsource:` and `detection:`) is passed on as it is.
The worker compiles both; only it knows for certain whether a rule can run.
"""
from __future__ import annotations

import json
import re

FIELDS = {"commandline": "CommandLine", "command": "CommandLine", "image": "Image", "program": "Image", "parentimage": "ParentImage",
          "parent": "ParentImage", "parentcommandline": "ParentCommandLine", "user": "User", "currentdirectory": "CurrentDirectory",
          "targetfilename": "TargetFilename", "file": "TargetFilename", "destinationip": "DestinationIp", "address": "DestinationIp",
          "destinationport": "DestinationPort", "port": "DestinationPort"}
FILE, NETWORK = {"TargetFilename"}, {"DestinationIp", "DestinationPort"}
PROCESS_ONLY = {"ParentImage", "ParentCommandLine", "CurrentDirectory"}
OPS = {"is": "", "is one of": "", "equals": "", "contains": "contains", "starts with": "startswith", "startswith": "startswith",
       "ends with": "endswith", "endswith": "endswith", "matches": "re"}
_OP = "|".join(sorted((o.replace(" ", r"\s+") for o in OPS), key=len, reverse=True))
_VALUE = r'"(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s,"\']+'
_CLAUSE = re.compile(rf"\s*(?P<not>not\s+)?(?P<field>[A-Za-z]+)\s+(?P<op>{_OP})\s+(?P<values>(?:{_VALUE})(?:\s*,\s*(?:{_VALUE}))*)\s*", re.I)
_EXAMPLE = 'for example: CommandLine contains "/dev/tcp/" and not User is backup'


class Bad(ValueError):
    pass


def technique(sigma: str) -> str | None:
    m = re.search(r"\battack\.(t\d{4}(?:\.\d{3})?)\b", sigma, re.I)
    return m.group(1).upper() if m else None


def _unquote(v: str) -> str:
    if v[0] == '"':
        return re.sub(r'\\(["\\])', r"\1", v[1:-1])
    return v[1:-1] if v[0] == "'" else v


def clauses(line: str) -> list[tuple[bool, str, str, list[str]]]:
    """[(negated, Sigma field, modifier, values)], or Bad with what is wrong and where."""
    out, at = [], 0
    while True:
        m = _CLAUSE.match(line, at)
        if not m:
            raise Bad(f"could not read '{line[at:at + 40].strip() or 'the end'}'; write field, comparison, value; {_EXAMPLE}")
        name = FIELDS.get(m["field"].lower())
        if name is None:
            raise Bad(f"there is no field '{m['field']}'; the fields are {', '.join(sorted(set(FIELDS.values())))}")
        op = OPS[re.sub(r"\s+", " ", m["op"].lower())]
        values = [_unquote(v) for v in re.findall(_VALUE, m["values"])]
        if any(not v for v in values):
            raise Bad(f"an empty value for {name} would match everything")
        if op in ("contains", "startswith", "endswith") and any(len(v.strip("*?")) < 2 for v in values):
            raise Bad(f"'{min(values, key=len)}' is too short for '{m['op']}': it would match nearly everything")
        if op == "re":
            for v in values:
                try:
                    re.compile(v)
                except re.error as e:
                    raise Bad(f"'{v}' is not a valid pattern: {e}") from e
        if name == "DestinationPort" and (op or any(not v.isdigit() or not 0 < int(v) < 65536 for v in values)):
            raise Bad("a port is a number from 1 to 65535, with 'is' or 'is one of'")
        out.append((bool(m["not"]), name, op, values))
        at = m.end()
        if at >= len(line):
            return out
        joint = re.compile(r"and\b", re.I).match(line, at)
        if not joint:
            if re.compile(r"or\b", re.I).match(line, at):
                raise Bad("'or' between comparisons is not possible in the short form; use 'is one of a, b', or write a full Sigma rule")
            raise Bad(f"expected 'and' before '{line[at:at + 30]}'")
        at = joint.end()


def to_sigma(name: str, tech: str | None, level: str, logic: str) -> str:
    text = logic.strip()
    if not text:
        raise Bad(f"it says nothing to look for; {_EXAMPLE}")
    if re.search(r"(?m)^\s*(detection|logsource)\s*:", text):
        for part in ("logsource", "detection"):
            if not re.search(rf"(?m)^{part}\s*:", text):
                raise Bad(f"the Sigma rule has no '{part}:' section")
        if not re.search(r"(?m)^\s+condition\s*:", text):
            raise Bad("the Sigma rule has no 'condition:'")
        return text + "\n"
    if "\n" in text:
        raise Bad("write one line, or a full Sigma rule")
    parts = clauses(text)
    if all(neg for neg, *_ in parts):
        raise Bad("it only says what to leave out; add what to look for")
    used = {f for _, f, *_ in parts}
    if used & FILE and used & NETWORK:
        raise Bad("one event is either about a file or about a connection; write two rules")
    category = "file_event" if used & FILE else "network_connection" if used & NETWORK else "process_creation"
    if category != "process_creation" and (wrong := used & PROCESS_ONLY):
        raise Bad(f"{', '.join(sorted(wrong))} is only known when a program starts, not for a file or a connection")
    if tech and not re.fullmatch(r"[Tt]\d{4}(\.\d{3})?", tech.strip()):
        raise Bad(f"'{tech}' is not an ATT&CK technique such as T1059.004")
    lines = [f"title: {json.dumps(name.strip(), ensure_ascii=False)}", "status: experimental", "logsource:", "  product: linux", f"  category: {category}", "detection:"]
    want, skip = [], []
    for n, (neg, field, op, values) in enumerate(parts, 1):
        (skip if neg else want).append(f"part{n}")
        vals = [int(v) if field == "DestinationPort" else v for v in values]
        lines += [f"  part{n}:", f"    {field}{'|' + op if op else ''}:"] + [f"    - {json.dumps(v, ensure_ascii=False)}" for v in vals]
    lines += ["  condition: " + " and ".join(want + [f"not {s}" for s in skip]), f"level: {level}"]
    if tech:
        lines += ["tags:", f"- attack.{tech.strip().lower()}"]
    return "\n".join(lines) + "\n"
