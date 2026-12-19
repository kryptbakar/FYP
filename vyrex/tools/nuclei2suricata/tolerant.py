"""FR-DET-03: make a generated rule accept the other spellings of its own attack.

Measured on the 186 offered rules (eval/results/d3var-20261220): a rewrite of the URI was mostly
caught, because http.uri is normalised, but a rewritten form, JSON or XML body or a header name in
lower case passed every rule. Suricata can undo most of these itself:

  form body       url_decode, one content per parameter   (escapes, '+', parameter order)
  raw URI         url_decode                              (path traversal, which http.uri would erase)
  JSON, XML, PHP  strip_whitespace                        (spaces the parser ignores)
  header          nocase                                  (names are case-insensitive)
  multipart body  nocase; the boundary is not matched     (the client chooses it)
  Windows path    nocase
  Java path       matched without its last '/' or '?'     (";x=1" may follow a path segment)

A looser rule can raise false alarms, so renormalize.py keeps it only if it still fires on its
template's recorded traffic and stays silent on every benign capture.
"""
from __future__ import annotations

import pathlib
import re
import sys
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # also under python -I
from compile import escape, is_generic  # noqa: E402
from variants import _JAVA, _WINDOWS, body_kind, unescape  # noqa: E402

_PART = re.compile(r'(http\.(?:uri\.raw|uri|header|request_body)); content:"((?:[^"\\]|\\.)*)"(?=;)(?!; nocase)')


def decode(lit: str) -> str:
    """As url_decode does it. The compiler cuts long literals, sometimes inside a %xx: drop the stump."""
    return urllib.parse.unquote_plus(re.sub(r"%[0-9A-Fa-f]?$", "", lit), encoding="latin-1")


def _form(lit: str) -> str:
    pieces = [p for p in lit.split("&") if len(p) >= 2]
    if not any(not is_generic(p) for p in pieces):   # no piece stands out alone: keep it whole
        pieces = [lit]
    decoded = [decode(p) for p in pieces]
    return "; ".join(f'http.request_body; url_decode; content:"{escape(p)}"' for p in decoded if len(p) >= 2 or len(decoded) == 1)


def tolerant(rule: str) -> str:
    parts = [(b, unescape(c).decode("latin-1")) for b, c in _PART.findall(rule)]
    kind = body_kind([c for b, c in parts if b == "http.request_body"])
    uri = "".join(c for b, c in parts if b == "http.uri").encode("latin-1")
    others = [c for b, c in parts if not re.fullmatch(r"-{2,}[-\w]*", c)]

    def sub(m: re.Match) -> str:
        buf, lit = m.group(1), unescape(m.group(2)).decode("latin-1")
        if buf == "http.header":
            return m.group(0) + "; nocase"
        if buf == "http.uri.raw":
            return f'http.uri.raw; url_decode; content:"{escape(decode(lit))}"'
        if buf == "http.uri":
            if _WINDOWS.search(uri):
                return m.group(0) + "; nocase"
            if _JAVA.search(uri) and lit.startswith("/") and len(lit) > 4 and lit[-1] in "/?" and lit.count("/") <= 2:
                return f'http.uri; content:"{escape(lit[:-1])}"'
            return m.group(0)
        if kind == "form":
            return _form(lit)
        if kind in ("xml", "json", "php"):
            return f'http.request_body; strip_whitespace; content:"{escape(re.sub(r"[ \t\r\n]+", "", lit))}"'
        if kind == "multipart":
            return "" if re.fullmatch(r"-{2,}[-\w]*", lit) and others else m.group(0) + "; nocase"
        return m.group(0)

    new = re.sub(r"(; )(?:; )+", r"\1", _PART.sub(sub, rule))
    return re.sub(r"\brev:(\d+);", lambda m: f"rev:{int(m.group(1)) + 1};", new) if new != rule else rule
