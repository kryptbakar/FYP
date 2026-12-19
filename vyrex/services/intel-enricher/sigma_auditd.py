"""SigmaHQ's Linux auditd rules, rewritten onto VYREX telemetry (DECISIONS D-073).

Those rules are written against raw auditd log lines (`type=EXECVE a0="cat" a1="/etc/shadow"`).
The agent reads the same kernel records but ships them as events, so a rule is translated, not
copied and edited: the file in rules/sigmahq stays unmodified, and this module turns it into an
equivalent rule on event fields before pySigma compiles it.

    type: EXECVE                 -> kind: process_event
    type: PATH / name            -> kind: audit_event / payload.path
    type: SYSCALL / SYSCALL      -> kind: audit_event / payload.syscall
    type: SYSCALL, execve        -> kind: process_event
    nametype: CREATE             -> payload.change: created
    type: SERVICE_STOP, ...      -> kind: audit_event / payload.type
    a0 .. a7                     -> payload.a0 .. a7   (single arguments, in position)
    unfielded keywords           -> payload.cmdline contains
"""
from __future__ import annotations

import re

_ARG = re.compile(r"^a[0-7]$")
_FIELDS = {"exe": "payload.exe", "name": "payload.path", "syscall": "payload.syscall",
           "euid": "payload.euid", "unit": "payload.unit", "comm": "payload.name",
           "uid": "payload.uid", "pid": "payload.pid"}


class Untranslatable(ValueError):
    """The rule needs something the agent does not ship."""


def _types(v) -> list[str]:
    return [str(x).upper() for x in (v if isinstance(v, list) else [v])]


def _selection(sel, execve_rule: bool):
    if isinstance(sel, list):
        if all(not isinstance(x, (dict, list)) for x in sel):
            return {"payload.cmdline|contains": [str(x) for x in sel]}
        return [_selection(x, execve_rule) for x in sel]
    if not isinstance(sel, dict):
        return {"payload.cmdline|contains": str(sel)}
    types = _types(sel["type"]) if "type" in sel else (["EXECVE"] if execve_rule else [])
    out: dict = {}
    for k, v in sel.items():
        name, _, mods = str(k).partition("|")
        low = name.lower()
        if name == "":  # '|all': [keywords]
            out["payload.cmdline|contains" + (f"|{mods}" if mods else "")] = v
            continue
        if low == "type":
            calls = {str(v).lower() for k2, v in sel.items() if k2.lower() == "syscall" and not isinstance(v, list)}
            if set(types) == {"EXECVE"} or (types == ["SYSCALL"] and calls == {"execve"}):
                out["kind"] = "process_event"
            elif set(types) <= {"PATH", "SYSCALL"}:
                out["kind"] = "audit_event"
            elif not set(types) & {"TTY", "USER_TTY"}:
                out["kind"], out["payload.type"] = "audit_event", types
            else:
                raise Untranslatable("terminal keystroke records are not collected")
            continue
        if low == "nametype":
            kinds = {"CREATE": "created", "DELETE": "deleted", "NORMAL": "modified"}
            out["payload.change"] = [kinds[t] for t in _types(v) if t in kinds]
            continue
        if low == "syscall" and str(v).lower() == "execve":
            continue  # a process_event is an execve
        if _ARG.match(low):
            if "SYSCALL" in types:
                raise Untranslatable("raw syscall arguments")
            field = f"payload.{low}"
        elif _FIELDS.get(low):
            field = _FIELDS[low]
        else:
            raise Untranslatable(f"audit field {name}")
        out[field + (f"|{mods}" if mods else "")] = v
    return out


def is_auditd(meta: dict) -> bool:
    ls = meta.get("logsource") or {}
    return ls.get("product") == "linux" and ls.get("service") == "auditd"


def translate(meta: dict) -> dict:
    """The same rule on VYREX fields. A selection that cannot be translated is dropped only if
    the condition is a plain `1 of ...` over alternatives; otherwise the rule is unsupported."""
    det = dict(meta.get("detection") or {})
    cond = det.pop("condition", "")
    det.pop("timeframe", None)
    text = str(det).upper()
    execve_rule = "EXECVE" in text or "'A1" in text or "'A0" in text
    out, lost = {}, []
    for name, sel in det.items():
        try:
            out[name] = _selection(sel, execve_rule)
        except Untranslatable as e:
            lost.append((name, str(e)))
    alternatives = isinstance(cond, str) and re.fullmatch(r"1 of \w+\*", cond.strip())
    if lost and (not out or not alternatives):
        raise Untranslatable("; ".join(f"{n}: {w}" for n, w in lost))
    return {**meta, "logsource": {"product": "vyrex", "service": "auditd"},
            "detection": {**out, "condition": cond}}
