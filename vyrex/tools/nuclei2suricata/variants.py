"""FR-DET-03: does a verified rule still fire when the same attack is written differently?

    python3 tools/nuclei2suricata/variants.py --rules eval/results/d2-20261202/verified.rules \
        --run <work dir> --out eval/results/d3var-<stamp>

The D2 harness proves a rule fires on its OWN template's probe. An attacker is not bound to that
template's spelling. For every rule this sends the attack request rebuilt from the rule's own
literals (the BASELINE, a control: if it does not fire, the rule cannot be tested this way), then
variants that an HTTP server treats as the same request but whose bytes differ:

  pct-encode    one unreserved character inside the matched URI literal percent-encoded (RFC 3986 6.2.2.2)
  dot-segment   "./" inserted after a '/' inside the matched URI literal           (RFC 3986 5.2.4)
  double-slash  a '/' inside the matched URI literal doubled (servers collapse it)
  param-first   an extra query parameter placed BEFORE the original ones (literal spans '?')
  chunked       the body sent chunked, split INSIDE the matched body literal
  form-encode   one character of the matched form-body literal percent-encoded (urlencoded bodies)
  header-case   header names lower-cased (header names are case-insensitive, RFC 9110 5.1)
  header-ows    the optional space after a header's colon removed (RFC 9110 5.6.3)
  hex-case      the case of a %xx escape's hex digits flipped              (RFC 3986 6.2.2.1)
  plus-space    %20 written as + in a query string or form body
  param-swap    the first two query parameters swapped (literal spans two parameters)
  form-param-swap  two adjacent form-body parameters swapped (urlencoded body, literal spans '&')
  xml-space     extra whitespace inside the first tag of a matched XML literal
  xml-quote     an attribute's double quotes written as single quotes (XML 1.0 2.3)
  json-space    a space after a ':' or ',' inside a matched JSON literal (RFC 8259 2)
  pct-all       every letter and digit of the matched URI literal percent-encoded (what scanners such as
                Nikto send with "random URI encoding"; RFC 3986 6.2.2.2)
  pct-lower     one character percent-encoded with lower-case hex digits   (RFC 3986 6.2.2.1)
  path-param    ";v=1" after a path segment, which Java servlet containers drop (RFC 3986 3.3; only for
                paths that belong to a Java application)
  win-case      the path in another letter case (only for files served by Windows)
  form-all      every letter and digit of the matched form-body literal percent-encoded
  header-tab    a tab instead of the space after a header's colon           (RFC 9110 5.6.3)
  mp-boundary   another multipart boundary: the client chooses it          (RFC 2046 5.1.1)
  mp-case       the part headers of a multipart body in lower case          (RFC 2045 1)

Every variant edits INSIDE a literal the rule matches, so a variant that "passes" because the
literal is still on the wire unchanged cannot occur (an earlier draft had two such families,
HTTP/1.0 and a leading "/./", and every rule passed them: they tested nothing).

Each request goes to its own port of a catch-all target, tcpdump captures it, Suricata 7
replays the capture with the rules, and an alert counts only if it is the rule's own sid on that
request's port. A testable rule that catches NONE of its >= 3 variants is UNPROVEN: it matches
one spelling of the attack, and the report says so. A rule with fewer than 3 applicable rewrites
is TOO-FEW-VARIANTS and listed by sid with the rewrites it did get (robustness.status()).
`robustness.py annotate` writes each verdict into the rule's own metadata
(`vyrex_robustness unproven`), which is how `make d2-offer` ships it.

These variants are equivalent rewrites of the attack, not independent exploits: they test the
rule's robustness to how a request is written, not whether a real exploit uses the matched path
at all. Independent exploit traffic (Metasploit / ExploitDB PoCs replayed in the lab) is the
remaining part of FR-DET-03; docs/NUCLEI2SURICATA.md says which.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness  # noqa: E402  (suricata(), sh(), image names)
import robustness  # noqa: E402  (status(), MIN_VARIANTS)

FIRST_PORT = 40000
TGT = os.environ.get("VYREX_D3_TARGET", "vyrex-d3-target")   # two runs at once need two names
FAMILIES = ("pct-encode", "dot-segment", "double-slash", "param-first", "param-swap", "hex-case",
            "plus-space", "chunked", "form-encode", "form-param-swap", "xml-space", "xml-quote",
            "json-space", "header-case", "header-ows", "pct-all", "pct-lower", "path-param", "win-case",
            "form-all", "header-tab", "mp-boundary", "mp-case")

_CONTENT = re.compile(r'(http\.(?:method|uri\.raw|uri|request_body|header|host|user_agent|cookie));\s*'
                      r'(?:url_decode;\s*|strip_whitespace;\s*)*'
                      r'((?:content:"(?:[^"\\]|\\.)*";\s*(?:nocase;\s*)?)+)')
_ONE = re.compile(r'content:"((?:[^"\\]|\\.)*)"')


def unescape(c: str) -> bytes:
    """Suricata content -> bytes: |41 42| hex groups, \\" \\; \\\\ escapes."""
    out, i = bytearray(), 0
    while i < len(c):
        if c[i] == "|":
            j = c.index("|", i + 1)
            out += bytes.fromhex(c[i + 1:j].replace(" ", ""))
            i = j + 1
        elif c[i] == "\\" and i + 1 < len(c):
            out += c[i + 1].encode()
            i += 2
        else:
            out += c[i].encode()
            i += 1
    return bytes(out)


def parse_rule(rule: str) -> dict | None:
    sid = re.search(r"\bsid:(\d+);", rule)
    if not sid:
        return None
    parts: dict[str, list[bytes]] = {}
    for buf, block in _CONTENT.findall(rule):
        parts.setdefault(buf, []).extend(unescape(m) for m in _ONE.findall(block))
    cve = re.search(r"reference:cve,([\d-]+);", rule)
    return {"sid": int(sid.group(1)), "cve": f"CVE-{cve.group(1)}" if cve else None, "parts": parts}


def wire(c: bytes) -> bytes:
    """A normalised-buffer (http.uri) literal is DECODED: this is how it goes on the wire, encoded
    wherever a raw byte would not be a legal request-target ('#', space, '%', controls, non-ASCII)."""
    return urllib.parse.quote(c.decode("latin-1"), safe="/?&=:;@!$'()*+,~-._[]{}|^`<>\"",
                              encoding="latin-1").encode()


def base_request(p: dict) -> dict:
    parts = p["parts"]
    method = (parts.get("http.method") or [b"GET"])[0].decode("latin-1")
    norm = [wire(c) for c in parts.get("http.uri") or []]
    raw = parts.get("http.uri.raw") or []
    uris = raw + norm
    q = [c for c in norm if not c.endswith(b"?") and b"?" not in c and not c.startswith(b"/")]
    if q and norm:   # split query params: path?  p1  p2  ->  path?p1&p2
        head = [c for c in uris if c not in q]
        path = b"".join(head) + (b"" if any(h.endswith(b"?") for h in head) else b"?") + b"&".join(q)
    else:
        path = b"".join(uris) or b"/"
    if not path.startswith(b"/"):
        path = b"/vyrex/" + path
    body = b"&".join(parts.get("http.request_body") or [])
    headers = []
    for h in parts.get("http.header") or []:
        h = h.strip(b"\r\n")
        headers.append(h if b":" in h else b"X-Vyrex: " + h)
    return {"method": method, "path": path, "headers": headers, "body": body}


def render(r: dict, port: int, version: str = "HTTP/1.1", chunked: bool | int = False,
           lower_headers: bool = False) -> bytes:
    lines = [f"{r['method']} ".encode() + r["path"] + f" {version}".encode(),
             f"Host: {TGT}:{port}".encode(), b"User-Agent: Mozilla/5.0 (X11; Linux x86_64)"]
    for h in r["headers"]:
        name, _, val = h.partition(b":")
        lines.append((name.lower() if lower_headers else name) + b":" + val)
    body = r["body"]
    if body and chunked:
        half = chunked if isinstance(chunked, int) and not isinstance(chunked, bool) else max(1, len(body) // 2)
        lines.append(b"Transfer-Encoding: chunked")
        body = b"".join(b"%x\r\n%s\r\n" % (len(x), x) for x in (body[:half], body[half:]) if x) + b"0\r\n\r\n"
    elif body:
        lines.append(f"Content-Length: {len(body)}".encode())
    lines.append(b"Connection: close")
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


def _alnum_index(b: bytes, start: int = 0) -> int | None:
    """The last letter or digit that is not part of a %xx (editing one of those breaks the escape)."""
    inside = {i for m in re.finditer(rb"%[0-9A-Fa-f]{0,2}", b) for i in range(*m.span())}
    for i in range(len(b) - 1, start - 1, -1):
        if b[i:i + 1].isalnum() and i not in inside:
            return i
    return None


def body_kind(literals: list[str]) -> str:
    """What a rule's body literals are part of. "other": no rewrite or transform is known to be harmless."""
    text = "\n".join(literals)
    if "Content-Disposition" in text or re.search(r"^--[-\w]{6,}", text, re.M):
        return "multipart"
    if any(lit.lstrip().startswith("<?php") for lit in literals):
        return "php"
    if any(re.match(r"&?[\w.\[\]%-]+=(?![\"'=])", lit) for lit in literals):
        return "form"
    if any(re.match(r"\s*<[?!/\w]", lit) for lit in literals):
        return "xml"
    return "json" if re.search(r'"\s*:', text) or text.lstrip()[:1] in ("{", "[") else "other"


_ESC_OR_ALNUM = re.compile(rb"%[0-9A-Fa-f]{2}|[A-Za-z0-9]")
_JAVA = re.compile(rb"\.(action|do|jspx?|jsf|faces|zul|seam)\b|/(jmx|web|admin)-console\b|/servlets?/")
_WINDOWS = re.compile(rb"\.(aspx?|ashx|asmx)\b|boot\.ini|win\.ini|/winnt/|/windows/", re.I)


def _encode_all(b: bytes) -> bytes:
    """Every letter and digit percent-encoded; escapes that are already there stay as they are."""
    return _ESC_OR_ALNUM.sub(lambda m: m.group(0) if len(m.group(0)) == 3 else b"%%%02X" % m.group(0)[0], b)


def _encode_lower(b: bytes) -> bytes | None:
    """One character as an escape with a lower-case hex letter (j-o, z and the dot have one)."""
    for m in reversed(list(re.finditer(rb"%[0-9A-Fa-f]{2}|[j-oJ-OzZ.]", b))):
        if len(m.group(0)) == 1:
            return b[:m.start()] + b"%%%02x" % m.group(0)[0] + b[m.end():]
    return None


def _inner_slash(b: bytes) -> int | None:
    """Index of a '/' strictly inside b (not its first byte)."""
    k = b.find(b"/", 1)
    return k if 0 < k < len(b) else None


def _in_path(r: dict, content: bytes, edit) -> dict | None:
    """Apply `edit` to the occurrence of `content` in the request path (as written, or in its
    encoded wire form for a decoded http.uri literal); None if not there."""
    at = r["path"].find(content)
    if at < 0:
        content = wire(content)
        at = r["path"].find(content)
    if at < 0:
        return None
    new = edit(content)
    if new is None or new == content:
        return None
    return dict(r, path=r["path"][:at] + new + r["path"][at + len(content):])


def variants(r: dict, parts: dict) -> dict[str, dict]:
    """family -> {req, render options}. Every variant edits INSIDE a literal the rule matches,
    so the rule's bytes are no longer on the wire as written; a server still reads the same
    request (RFC 3986 normalisation, form decoding, chunked framing, case-insensitive header
    names). Families that cannot touch a matched literal of this rule are not generated."""
    out: dict[str, dict] = {}
    uri = sorted(parts.get("http.uri.raw") or parts.get("http.uri") or [], key=len, reverse=True)
    if uri:
        c = uri[0]
        def pct(b):
            i = _alnum_index(b)
            return None if i is None else b[:i] + b"%%%02X" % b[i] + b[i + 1:]
        def dot(b):
            k = _inner_slash(b)
            return None if k is None else b[:k + 1] + b"./" + b[k + 1:]
        def dbl(b):
            k = _inner_slash(b)
            return None if k is None else b[:k] + b"/" + b[k:]
        def param(b):
            head, q, tail = b.partition(b"?")
            k = len(head) - 1 if head.endswith(b"/") and len(head) > 1 else len(head)
            return head[:k] + b";v=1" + head[k:] + q + tail
        fams = [("pct-encode", pct), ("pct-all", _encode_all), ("pct-lower", _encode_lower),
                ("dot-segment", dot), ("double-slash", dbl)]
        if _WINDOWS.search(r["path"]):
            fams.append(("win-case", lambda b: b.partition(b"?")[0].swapcase() + b"".join(b.partition(b"?")[1:])
                         if b"%" not in b else None))
        for fam, fn in fams:
            v = _in_path(r, c, fn)
            if v:
                out[fam] = {"req": v}
        for seg in [x for x in uri if x.startswith(b"/")] if _JAVA.search(r["path"]) else []:
            v = _in_path(r, seg, param)
            if v:
                out["path-param"] = {"req": v}
                break
        if b"?" in c and c.index(b"?") < len(c) - 1:
            p, _, rest = r["path"].partition(b"?")
            out["param-first"] = {"req": dict(r, path=p + b"?vyrexpad=1&" + rest)}
    body = sorted(parts.get("http.request_body") or [], key=len, reverse=True)
    kind = body_kind([c.decode("latin-1") for c in parts.get("http.request_body") or []])
    if body and len(body[0]) >= 2:
        c = body[0]
        at = r["body"].find(c)
        if at >= 0:
            out["chunked"] = {"req": r, "chunked": at + len(c) // 2}
            multipart, formy = kind == "multipart", kind == "form"
            if multipart:   # its text is literal, so percent-encoding it would be another request
                mp = r["body"].replace(b"Content-Disposition", b"content-disposition")
                out["mp-case"] = {"req": dict(r, body=mp)}
                mark = re.search(rb"--[-A-Za-z0-9]{6,}", r["body"])
                if mark:
                    out["mp-boundary"] = {"req": dict(r, body=r["body"].replace(
                        mark.group(0).rstrip(b"-"), b"--vyrexboundary7"))}
            i = _alnum_index(c)
            if formy and i is not None:
                nb = c[:i] + b"%%%02X" % c[i] + c[i + 1:]
                out["form-encode"] = {"req": dict(r, body=r["body"][:at] + nb + r["body"][at + len(c):])}
                out["form-all"] = {"req": dict(r, body=r["body"][:at] + _encode_all(c) + r["body"][at + len(c):])}
            amp = c.find(b"&")
            if formy and 0 < amp < len(c) - 1:
                # a form is an unordered set of parameters: swap the two the literal joins at '&'
                params = r["body"].split(b"&")
                k = r["body"][:at + amp].count(b"&")
                if k + 1 < len(params) and params[k] != params[k + 1]:
                    params[k], params[k + 1] = params[k + 1], params[k]
                    out["form-param-swap"] = {"req": dict(r, body=b"&".join(params))}
    if any(h.split(b":", 1)[0] != h.split(b":", 1)[0].lower() for h in r["headers"]):
        out["header-case"] = {"req": r, "lower_headers": True}
    # --- equivalences that apply to particular literals -----------------------------------
    esc = re.compile(rb"%[0-9A-Fa-f]{2}")
    def hexcase(b):
        m = next((m for m in esc.finditer(b) if m.group(0)[1:] != m.group(0)[1:].swapcase()), None)
        return None if not m else b[:m.start()] + b"%" + m.group(0)[1:].swapcase() + b[m.end():]
    for c in uri:
        v = _in_path(r, c, hexcase)
        if v:
            out["hex-case"] = {"req": v}
            break
    for c in uri:
        w = c if c in r["path"] else wire(c)        # a decoded literal's space is %20 on the wire
        at, qm = r["path"].find(w), r["path"].find(b"?")
        if b"%20" in w and at >= 0 and (w.find(b"%20") > w.find(b"?") >= 0 or at > qm >= 0):
            v = _in_path(r, w, lambda b: b.replace(b"%20", b"+", 1))
            if v:
                out["plus-space"] = {"req": v}
                break
    _, q, query = r["path"].partition(b"?")
    params = query.split(b"&") if q else []
    if len(params) >= 2 and any(b"&" in c or (b"?" in c and c.index(b"?") < len(c) - 1) for c in uri):
        swapped = [params[1], params[0]] + params[2:]
        out["param-swap"] = {"req": dict(r, path=r["path"].partition(b"?")[0] + b"?" + b"&".join(swapped))}
    if body:
        def body_edit(fn):
            for c in body:
                at = r["body"].find(c)
                nb = fn(c) if at >= 0 else None
                if nb and nb != c:
                    return dict(r, body=r["body"][:at] + nb + r["body"][at + len(c):])
            return None
        if kind in ("xml", "php"):
            v = body_edit(lambda b: re.sub(rb"(<[A-Za-z?!][^\s>]*)(\s)", rb"\1 \2", b, count=1))
            if v:
                out["xml-space"] = {"req": v}
            v = body_edit(lambda b: re.sub(rb'=\"([^"<>]*)\"', rb"='\1'", b, count=1))
            if v and kind == "xml":
                out["xml-quote"] = {"req": v}
        if kind == "json":
            v = body_edit(lambda b: re.sub(rb'":(?! )', b'": ', b, count=1) if b'":' in b else
                          re.sub(rb",(?! )", b", ", b, count=1))
            if v:
                out["json-space"] = {"req": v}
        for c in body:
            v = None
            if b"%20" in c and kind == "form":
                v = body_edit(lambda b: b.replace(b"%20", b"+", 1))
            if v:
                out["plus-space"] = out.get("plus-space") or {"req": v}
                break
        v = body_edit(hexcase) if kind == "form" else None
        if v and "hex-case" not in out:
            out["hex-case"] = {"req": v}
    hdr = [h for h in parts.get("http.header") or [] if b": " in h]
    if hdr:
        out["header-ows"] = {"req": dict(r, headers=[h.replace(b": ", b":", 1) if h in hdr else h
                                                       for h in r["headers"]])}
        out["header-tab"] = {"req": dict(r, headers=[h.replace(b": ", b":\t", 1) if h in hdr else h
                                                       for h in r["headers"]])}
    # Guard: a variant that still carries every literal the rule matches tests nothing.
    for fam in list(out):
        if leaves_literals_intact(out[fam], parts):
            del out[fam]
    return out


def leaves_literals_intact(v: dict, parts: dict) -> bool:
    """True if every literal the rule matches (method aside) is still on the wire unchanged, as
    written or, for a decoded http.uri literal, in its encoded wire form."""
    raw = render(v["req"], 1, chunked=v.get("chunked", False), lower_headers=v.get("lower_headers", False))
    lits = [(k, c) for k, cs in parts.items() if k != "http.method" for c in cs]
    return bool(lits) and all(c in raw or (k == "http.uri" and wire(c) in raw) for k, c in lits)


SENDER = r'''
import base64, json, socket, sys, time
for line in open(sys.argv[1]):
    port, raw = line.split(" ", 1)
    try:
        with socket.create_connection((sys.argv[2], int(port)), timeout=3) as s:
            s.sendall(base64.b64decode(raw))
            try: s.recv(4096)
            except socket.timeout: pass
    except OSError as e:
        print("send failed", port, e, flush=True)
    time.sleep(0.01)
print("sent", flush=True)
'''


def replay(run: pathlib.Path, requests: list[bytes]) -> set[tuple[int, int]]:
    """Send each raw request to its own port, capture, replay with run/rules.rules: {(sid, port)} that fired."""
    (run / "requests.txt").write_text("".join(
        f"{FIRST_PORT + i} {base64.b64encode(raw).decode()}\n" for i, raw in enumerate(requests)))
    (run / "sender.py").write_text(SENDER)
    n = len(requests)
    harness.sh("docker", "network", "create", harness.NET, check=False, capture=True)
    harness.sh("docker", "stop", "-t", "1", TGT, check=False, capture=True)
    time.sleep(1)
    harness.sh("docker", "run", "-d", "--rm", "--name", TGT, "--network", harness.NET,
               "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "-v", f"{run}:/r", harness.N2S, "sh", "-c",
               f"tcpdump -i eth0 -U -s 0 -w /r/variants.pcap 'tcp portrange {FIRST_PORT}-{FIRST_PORT + n}' & "
               f"python /n2s/target.py --first-port {FIRST_PORT} --count {n}")
    time.sleep(6)
    harness.sh("docker", "run", "--rm", "--network", harness.NET, "-v", f"{run}:/r", harness.N2S,
               "python", "/r/sender.py", "/r/requests.txt", TGT, check=False)
    time.sleep(3)
    harness.sh("docker", "stop", "-t", "3", TGT, check=False, capture=True)
    harness.RUN_ID = time.strftime("%Y%m%dT%H%M%S")
    alerts = harness.suricata(run, "variants.pcap", "rules.rules", "variants-out")
    return {(al["sid"], al["dest_port"]) for al in alerts}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", type=pathlib.Path, required=True)
    ap.add_argument("--run", type=pathlib.Path, required=True)
    ap.add_argument("--out", type=pathlib.Path, required=True)
    ap.add_argument("--plan-rules", type=pathlib.Path, default=None,
                    help="build the requests from THESE rules (same sids) and replay them against "
                         "--rules: an A/B of two rule sets on identical traffic")
    a = ap.parse_args()
    run, out = a.run.resolve(), a.out.resolve()
    run.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    rules = [r for r in a.rules.read_text().splitlines() if r.startswith("alert ")]
    plan_src = [r for r in (a.plan_rules or a.rules).read_text().splitlines() if r.startswith("alert ")]
    parsed = [p for p in map(parse_rule, plan_src) if p]
    # With --plan-rules the requests come from OTHER rules: a rewrite must also change a literal
    # of the rule actually replayed, or it tests nothing for that rule (review finding 2026-12-19).
    replayed = {p["sid"]: p for p in map(parse_rule, rules) if p}
    (run / "rules.rules").write_text("\n".join(rules) + "\n")

    plan, lines, port = [], [], FIRST_PORT
    for p in parsed:
        base = base_request(p)
        vs = variants(base, p["parts"])
        if p["sid"] in replayed:
            vs = {f: v for f, v in vs.items() if not leaves_literals_intact(v, replayed[p["sid"]]["parts"])}
        for fam, v in [("baseline", {"req": base})] + list(vs.items()):
            raw = render(v["req"], port, v.get("version", "HTTP/1.1"), v.get("chunked", False),
                         v.get("lower_headers", False))
            plan.append({"sid": p["sid"], "cve": p["cve"], "family": fam, "port": port,
                         "request": raw.split(b"\r\n", 1)[0].decode("latin-1")})
            lines.append(raw)
            port += 1
    hit = replay(run, lines)
    for row in plan:
        row["fired"] = (row["sid"], row["port"]) in hit

    per_rule: dict[int, dict] = {}
    for row in plan:
        r = per_rule.setdefault(row["sid"], {"sid": row["sid"], "cve": row["cve"], "baseline": None,
                                             "variants": {}})
        if row["family"] == "baseline":
            r["baseline"] = row["fired"]
        else:
            r["variants"][row["family"]] = row["fired"]
    for r in per_rule.values():
        r["caught"], r["tried"] = sum(r["variants"].values()), len(r["variants"])
        r["status"] = robustness.status(r["baseline"], r["variants"])
    testable = [r for r in per_rule.values() if r["status"] not in ("untestable", "too-few-variants")]
    fam = {f: {"tried": sum(f in r["variants"] for r in testable),
               "caught": sum(bool(r["variants"].get(f)) for r in testable)} for f in FAMILIES}
    status = {s: sum(r["status"] == s for r in per_rule.values())
              for s in ("robust", "partial", "unproven", "too-few-variants", "untestable")}
    report = {"rules": len(per_rule), "requests": len(plan), "status": status, "by_family": fam,
              "replayed_rules": str(a.rules), "plan_rules": str(a.plan_rules) if a.plan_rules else None,
              "min_variants_per_testable_rule": min((r["tried"] for r in testable), default=0),
              "per_rule": sorted(per_rule.values(), key=lambda r: r["sid"])}
    (out / "report.json").write_text(json.dumps(report, indent=1))
    md = ["# FR-DET-03: verified rules against equivalent rewrites of their attack", "",
          f"{len(per_rule)} rules, {len(plan)} requests, Suricata 7 replay. "
          f"Every testable rule got at least {report['min_variants_per_testable_rule']} variants.", "",
          "| status | rules |", "|---|---|"] + [f"| {k} | {v} |" for k, v in status.items()] + [
          "", "| variant | testable rules tried | still fired |", "|---|---|---|"] + [
          f"| {f} | {v['tried']} | {v['caught']} ({100 * v['caught'] // max(1, v['tried'])}%) |"
          for f, v in fam.items()] + ["", "## Unproven rules (fire on no variant)", ""] + [
          f"- sid {r['sid']} {r['cve']}" for r in report["per_rule"] if r["status"] == "unproven"] + [
          "", f"## Too few variants (fewer than {robustness.MIN_VARIANTS} rewrites apply: not judged)", ""] + [
          f"- sid {r['sid']} {r['cve']}: {r['caught']}/{r['tried']} fired ({', '.join(r['variants']) or 'none'})"
          for r in report["per_rule"] if r["status"] == "too-few-variants"] + [
          "", "## Untestable rules (rebuilt baseline did not fire)", ""] + [
          f"- sid {r['sid']} {r['cve']}" for r in report["per_rule"] if r["status"] == "untestable"]
    (out / "summary.md").write_text("\n".join(md) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "per_rule"}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
