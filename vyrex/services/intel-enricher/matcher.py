"""Sigma rules as functions over one telemetry event (DECISIONS D-074).

The first version asked OpenSearch about every rule, every pass, over the whole look-back. Wide
regular expressions then filled the search engine's memory, it refused queries, and a refused
rule was a rule that silently did not run. Here each event is read once and matched in this
process: cost grows with new events only, and no rule can be refused.

pySigma still parses the rules and applies the field mapping (sigma_pipeline.py); this module
turns the resulting condition tree into Python closures. Regular expressions run on RE2, whose
time is linear in the input, so a hostile command line cannot stall the detector.
"""
from __future__ import annotations

import ipaddress
import operator
from typing import Any, Callable

import re2
from sigma.conditions import (ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT,
                              ConditionOR, ConditionValueExpression)
from sigma.types import (SigmaBool, SigmaCasedString, SigmaCIDRExpression,
                         SigmaCompareExpression, SigmaExists, SigmaNull, SigmaNumber,
                         SigmaRegularExpression, SigmaRegularExpressionFlag, SigmaString, SpecialChars)


class View:
    """One event as Sigma sees it: flat "payload.x" names, as written and in lower case (Sigma
    compares text without case). a0..a7 are the first eight arguments, as in auditd rules."""
    __slots__ = ("raw", "low")

    def __init__(self, kind: str, host: str, payload: dict[str, Any]):
        self.raw = {"kind": kind, "host.host_id": host}
        for k, v in payload.items():
            if v is not None and not isinstance(v, dict):
                self.raw["payload." + k] = [_text(x) for x in v] if isinstance(v, list) else _text(v)
        argv = payload.get("argv")
        if isinstance(argv, list):
            for i, x in enumerate(argv[:8]):
                self.raw[f"payload.a{i}"] = _text(x)
        self.low = {k: [x.lower() for x in v] if isinstance(v, list) else v.lower() for k, v in self.raw.items()}


Test = Callable[[View], bool]


def _text(v: Any) -> str:
    return "true" if v is True else "false" if v is False else str(v)


def _re_options() -> re2.Options:
    o = re2.Options()
    o.dot_nl, o.log_errors, o.max_mem = True, False, 64 << 20
    return o


def regex(expr: str, ignore_case: bool = False):
    """Compiled "found anywhere" search. A leading or trailing .* says nothing and is dropped."""
    while expr.startswith(".*") and not expr.startswith((".*?", ".*+")):
        expr = expr[2:]
    while expr.endswith(".*") and not expr.endswith("\\.*"):
        expr = expr[:-2]
    o = _re_options()
    o.case_sensitive = not ignore_case
    try:
        return re2.compile(expr, o)
    except re2.error as e:
        raise ValueError(f"regular expression: {e}") from e


def _string(val: SigmaString, cased: bool) -> Callable[[str], bool]:
    parts = [p if cased or not isinstance(p, str) else p.lower() for p in val.s]
    plain = [p for p in parts if isinstance(p, str)]
    multi, text = SpecialChars.WILDCARD_MULTI, "".join(plain)
    if not any(isinstance(p, SpecialChars) for p in parts):
        return lambda s: s == text
    if len(plain) <= 1 and all(isinstance(p, str) or p is multi for p in parts):
        if not plain:
            return lambda s: True
        lead, tail = parts[0] is multi, parts[-1] is multi
        if lead and tail:
            return lambda s: text in s
        return (lambda s: s.endswith(text)) if lead else (lambda s: s.startswith(text))
    rx = regex("^" + "".join(re2.escape(p) if isinstance(p, str) else ".*" if p is multi else "." for p in parts) + "$")
    return lambda s: rx.search(s) is not None


def _value(val) -> tuple[Callable[[str], bool], bool]:
    """(test for one field value, whether it wants the text as written)."""
    if isinstance(val, SigmaRegularExpression):
        rx = regex(str(val.regexp), SigmaRegularExpressionFlag.IGNORECASE in val.flags)
        return (lambda v: rx.search(v) is not None), True
    if isinstance(val, SigmaCIDRExpression):
        net = ipaddress.ip_network(str(val.cidr), strict=False)

        def cidr(v: str) -> bool:
            try:
                return ipaddress.ip_address(v) in net
            except ValueError:
                return False
        return cidr, True
    if isinstance(val, SigmaCompareExpression):
        n = float(val.number.number)
        op = {"LT": operator.lt, "LTE": operator.le, "GT": operator.gt, "GTE": operator.ge}[val.op.name]

        def compare(v: str) -> bool:
            try:
                return op(float(v), n)
            except ValueError:
                return False
        return compare, True
    if isinstance(val, SigmaBool):
        want = _text(bool(val.boolean))
        return (lambda v: v == want), False
    if isinstance(val, SigmaNumber):
        want = str(val.number)
        return (lambda v: v == want), False
    if isinstance(val, SigmaString):
        cased = isinstance(val, SigmaCasedString)
        return _string(val, cased), cased
    raise ValueError(f"value type {type(val).__name__}")


def _field(path: str, val) -> Test:
    if isinstance(val, SigmaNull):
        return lambda e: not e.raw.get(path)
    if isinstance(val, SigmaExists):
        want = bool(val)
        return lambda e: (path in e.raw) == want
    test, written = _value(val)

    def check(e: View) -> bool:
        v = (e.raw if written else e.low).get(path)
        if v is None:
            return False
        return any(map(test, v)) if isinstance(v, list) else test(v)
    return check


def _keyword(val) -> Test:
    """A value without a field: found anywhere in the payload's text."""
    if isinstance(val, SigmaString) and not any(isinstance(p, SpecialChars) for p in val.s):
        text, written = str(val).lower(), False

        def test(v: str) -> bool:
            return text in v
    else:
        test, written = _value(val)

    def check(e: View) -> bool:
        return any(any(map(test, v)) if isinstance(v, list) else test(v)
                   for k, v in (e.raw if written else e.low).items() if k.startswith("payload."))
    return check


def build(node) -> Test:
    if isinstance(node, ConditionAND):
        fs = [build(a) for a in node.args]
        return lambda e: all(f(e) for f in fs)
    if isinstance(node, ConditionOR):
        fs = [build(a) for a in node.args]
        return lambda e: any(f(e) for f in fs)
    if isinstance(node, ConditionNOT):
        f = build(node.args[0])
        return lambda e: not f(e)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _field(node.field, node.value)
    if isinstance(node, ConditionValueExpression):
        return _keyword(node.value)
    raise ValueError(f"condition {type(node).__name__}")


def kinds(node) -> set[str] | None:
    """The event kinds a rule can match, or None for any: lets the detector skip most rules."""
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return {str(node.value)} if node.field == "kind" and isinstance(node.value, SigmaString) else None
    if isinstance(node, ConditionAND):
        out = None
        for k in map(kinds, node.args):
            if k is not None:
                out = k if out is None else out & k
        return out
    if isinstance(node, ConditionOR):
        ks = [kinds(a) for a in node.args]
        return None if None in ks else set().union(*ks)
    return None
