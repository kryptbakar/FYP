"""Nuclei HTTP template -> Suricata rule compiler (innovation D2).

    python compile.py --templates <dir or .tgz> --cves CVE-1,CVE-2 [--cve-file f] --out rules.json

A Nuclei template says how to PROBE for a flaw; the requests it sends are the attack's network
signature. For every HTTP request in a template this emits one Suricata rule built only from
the request's LITERAL parts:

  method                -> http.method
  path / raw request line -> http.uri.raw   (exact bytes; not the normalised URI)
  distinctive headers   -> http.header      ("Name: value")
  body                  -> http.request_body

Anything inside {{...}} (BaseURL, random strings, payload variables, DSL helpers) changes per
run, so it splits a literal and is never matched. A request is REJECTED, with the reason,
when what remains is too generic to tell an attack from ordinary traffic (no fragment of at
least MIN_FRAGMENT characters outside a generic list). Matchers are response-side and are not
compiled (a rule fires on the probe, not on the server's answer).

Every rule the compiler emits is UNVERIFIED. harness.py fires the template, and only rules that
alert on the attack and stay silent on benign traffic are kept.
"""
from __future__ import annotations

import argparse
import io
import json
import pathlib
import re
import urllib.parse
import tarfile
from typing import Any, Iterable


SID_BASE = 9_100_000
MIN_FRAGMENT = 6          # at least one literal this long that is not generic
MAX_CONTENTS = 6          # per rule, longest first
# A content longer than this is cut to its first MAX_LITERAL bytes. Found in the first harness
# run: whole multi-kilobyte body lines broke Suricata's signature parser (one rule) and failed to
# match across body-inspection chunks (several). 64 bytes is still far beyond any chance match.
MAX_LITERAL = 64
TEMPLATE_VAR = re.compile(r"\{\{.*?\}\}|§[^§]*§", re.S)
GENERIC = {
    "/", "/index.php", "/index.html", "/admin", "/admin/", "/login", "/login.php", "/api", "/api/",
    "/api/v1/", "/wp-admin/", "/wp-login.php", "/wp-content/", "/cgi-bin/", "/user", "/users",
    "http/1.1", "http/1.0", "application/json", "application/x-www-form-urlencoded", "text/html",
    "keep-alive", "close", "gzip, deflate", "*/*", "en-us,en;q=0.5", "username", "password",
    "localhost", "127.0.0.1", "mozilla/5.0",
}
SKIP_HEADERS = {"host", "user-agent", "accept", "accept-language", "accept-encoding", "connection",
                "content-length", "content-type", "cache-control", "pragma", "upgrade-insecure-requests",
                "referer", "origin", "cookie", "authorization", "te", "dnt"}
NON_HTTP = ("network", "tcp", "dns", "ssl", "file", "headless", "code", "javascript", "websocket", "whois")


def literals(text: str) -> list[str]:
    """The fixed parts of a templated string, in order."""
    return [p for p in TEMPLATE_VAR.split(text or "") if p]


def is_generic(fragment: str) -> bool:
    f = fragment.strip().lower()
    return len(f) < MIN_FRAGMENT or f in GENERIC or f.strip("/?&=") in {g.strip("/") for g in GENERIC}


def escape(fragment: str) -> str:
    """Suricata content: ; \" \\ | and non-printables as |hex|."""
    out = []
    for b in fragment.encode("utf-8", "replace"):
        c = chr(b)
        if c in ';"\\|' or b < 0x20 or b > 0x7e:
            out.append(f"|{b:02X}|")
        else:
            out.append(c)
    return re.sub(r"\|\|", " ", "".join(out))      # adjacent hex groups merge: |0D||0A| -> |0D 0A|


def strip_base(path: str) -> str:
    """'{{BaseURL}}/a?b' -> '/a?b'. Hostname-relative paths keep their leading slash."""
    p = re.sub(r"^\s*\{\{\s*(BaseURL|RootURL|Hostname|Host|FQDN)\s*\}\}", "", path.strip())
    return p if p.startswith("/") or not p else "/" + p


def parse_raw(raw: str) -> dict[str, Any] | None:
    """A Nuclei raw request -> {method, path, headers, body}."""
    text = raw.replace("\r\n", "\n").lstrip("\n")
    head, _, body = text.partition("\n\n")
    lines = head.split("\n")
    m = re.match(r"^\s*([A-Z]+)\s+(\S+)(?:\s+HTTP/\d(?:\.\d)?)?\s*$", lines[0] or "")
    if not m:
        return None
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return {"method": m.group(1), "path": strip_base(m.group(2)), "headers": headers, "body": body}


def requests_of(block: dict) -> Iterable[dict[str, Any]]:
    """Every concrete request a Nuclei http block describes."""
    for raw in block.get("raw") or []:
        r = parse_raw(raw)
        if r:
            yield r
    for p in block.get("path") or []:
        yield {"method": (block.get("method") or "GET").upper(), "path": strip_base(str(p)),
               "headers": block.get("headers") or {}, "body": block.get("body") or ""}


_DOT_SEGMENT = re.compile(r"(^|/)\.\.?(/|$|\?)")


def uri_buffer(lit: str) -> tuple[str, str]:
    """FR-DET-03: which URI buffer a literal is matched in, and in what form.

    Matching the RAW URI byte for byte (http.uri.raw) let one percent-encoded character, a
    "/./" or a doubled slash slip an attack past the rule: measured on the 186 verified rules,
    every URI rewrite evaded every rule (eval/results/d3var-20261218). Suricata's http.uri is
    the URI after libhtp has decoded %xx and removed dot segments, so a literal is matched
    there in its DECODED form. Two exceptions keep the raw buffer: a literal whose decoded form
    has dot segments or doubled slashes (path traversal: normalisation would erase the very
    thing being detected) and one that decodes to non-ASCII bytes."""
    raw = urllib.parse.unquote_to_bytes(lit)
    try:
        dec = raw.decode("ascii")
    except UnicodeDecodeError:
        return "http.uri.raw", lit
    if _DOT_SEGMENT.search(dec) or "//" in dec or "\\" in dec:
        return "http.uri.raw", lit
    return "http.uri", dec


def uri_fragments(lit: str) -> list[tuple[str, str]]:
    """A URI literal as one or more contents. In the normalised buffer the query is split into
    its path and one content per parameter, so the rule no longer depends on parameter order
    or on what else is in the query string (an extra parameter put first, or two swapped, beat
    every rule that matched the whole query as one literal: eval/results/d3var-20261218)."""
    buf, dec = uri_buffer(lit)
    if buf != "http.uri" or "?" not in dec:
        return [(buf, dec)]
    path, _, query = dec.partition("?")
    pieces = ([path + "?"] if path else []) + [p for p in query.split("&") if len(p) >= 2]
    # Split only if a piece is still distinctive on its own; else the whole literal is the
    # signature and splitting would weaken the rule.
    if not any(not is_generic(p) for p in pieces):
        return [(buf, dec)]
    return [(buf, p) for p in pieces]


def fragments(req: dict) -> list[tuple[str, str]]:
    """(buffer, literal) candidates for one request, generic ones dropped."""
    out: list[tuple[str, str]] = []
    for lit in literals(req["path"]):
        if not is_generic(lit):
            out.extend(uri_fragments(lit))
    for k, v in (req.get("headers") or {}).items():
        if k.lower() in SKIP_HEADERS or TEMPLATE_VAR.search(k):
            continue
        for lit in literals(f"{k}: {v}"):
            if not is_generic(lit):
                out.append(("http.header", lit))
    for lit in literals(str(req.get("body") or "")):
        for piece in lit.splitlines():          # Suricata matches within the body; keep lines
            if not is_generic(piece):
                out.append(("http.request_body", piece))
    out = [(buf, lit[:MAX_LITERAL]) for buf, lit in out]
    seen, uniq = set(), []
    for buf, lit in sorted(out, key=lambda x: -len(x[1])):
        if (buf, lit) not in seen:
            seen.add((buf, lit))
            uniq.append((buf, lit))
    return uniq[:MAX_CONTENTS]


def rule_text(sid: int, cve: str, tid: str, req: dict, frags: list[tuple[str, str]]) -> str:
    parts = [f'msg:"VYREX-GEN {cve} probe (nuclei {tid})"', "flow:established,to_server",
             f'http.method; content:"{escape(req["method"])}"']
    for buf, lit in frags:
        parts.append(f'{buf}; content:"{escape(lit)}"')
    num = cve.split("-", 1)[1] if cve.upper().startswith("CVE-") else cve
    parts += [f"reference:cve,{num}", "classtype:web-application-attack",
              f"metadata:generated_by vyrex-nuclei2suricata, nuclei_template {tid}", f"sid:{sid}", "rev:1"]
    return "alert http any any -> any any (" + "; ".join(parts) + ";)"


def compile_template(doc: dict, cve: str, path: str, sid: int) -> dict[str, Any]:
    tid = str(doc.get("id") or pathlib.Path(path).stem)
    blocks = doc.get("http") or doc.get("requests")
    if not blocks:
        proto = next((k for k in NON_HTTP if doc.get(k)), "unknown")
        return {"cve": cve, "template": path, "id": tid, "status": "unsupported", "reason": f"protocol {proto}"}
    rules, rejected = [], []
    for block in blocks if isinstance(blocks, list) else [blocks]:
        if block.get("payloads") and block.get("attack") in ("clusterbomb", "pitchfork") and not block.get("raw"):
            rejected.append("payload-driven fuzzing request")
        for req in requests_of(block):
            frags = fragments(req)
            if not frags:
                rejected.append(f"{req['method']} {req['path'][:60]}: nothing distinctive")
                continue
            rules.append({"sid": sid + len(rules), "request": f"{req['method']} {req['path'][:200]}",
                          "contents": [{"buffer": b, "literal": lit} for b, lit in frags],
                          "rule": rule_text(sid + len(rules), cve, tid, req, frags)})
    return {"cve": cve, "template": path, "id": tid, "status": "compiled" if rules else "rejected",
            "reason": None if rules else "; ".join(rejected[:3]) or "no requests", "rules": rules,
            "rejected_requests": rejected}


def load_templates(src: pathlib.Path, cves: set[str]) -> dict[str, list[tuple[str, dict]]]:
    """{CVE: [(path, parsed template)]} for the wanted CVEs; a .tgz is read in memory."""
    import yaml   # only here: the rule rewriters import this module on hosts without PyYAML

    name_re = re.compile(r"(CVE-\d{4}-\d{4,})\.ya?ml$", re.I)
    out: dict[str, list[tuple[str, dict]]] = {}

    def add(path: str, text: str):
        m = name_re.search(path)
        if not m or m.group(1).upper() not in cves:
            return
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            return
        if isinstance(doc, dict):
            out.setdefault(m.group(1).upper(), []).append((path, doc))

    if src.is_file():
        with tarfile.open(src, "r:gz") as tar:
            for mem in tar:
                if mem.isfile() and name_re.search(mem.name) and mem.size < 2_000_000:
                    rel = mem.name.split("/", 1)[1] if "/" in mem.name else mem.name
                    add(rel, tar.extractfile(mem).read().decode("utf-8", "replace"))
    else:
        for p in src.rglob("*.yaml"):
            add(str(p.relative_to(src)), p.read_text("utf-8", "replace"))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--templates", type=pathlib.Path, required=True)
    ap.add_argument("--cves", default="")
    ap.add_argument("--cve-file", type=pathlib.Path)
    ap.add_argument("--out", type=pathlib.Path, required=True)
    a = ap.parse_args()
    cves = {c.strip().upper() for c in a.cves.split(",") if c.strip()}
    if a.cve_file:
        cves |= {c.strip().upper() for c in a.cve_file.read_text().split() if c.strip()}
    found = load_templates(a.templates, cves)
    results, sid = [], SID_BASE
    for cve in sorted(cves):
        for path, doc in sorted(found.get(cve, []))[:1]:      # one template per CVE (they are)
            r = compile_template(doc, cve, path, sid)
            sid += 100
            results.append(r)
        if cve not in found:
            results.append({"cve": cve, "status": "no-template"})
    a.out.write_text(json.dumps(results, indent=1))
    by = {}
    for r in results:
        by[r["status"]] = by.get(r["status"], 0) + 1
    print(json.dumps(by))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
