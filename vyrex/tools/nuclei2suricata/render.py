"""Fallback request renderer for the D2 harness: sends a template's requests itself.

    python render.py --templates /r/templates --targets /r/render-targets.txt --host vyrex-d2-target

Used only for templates the real Nuclei binary sent NOTHING for against the dummy server:
templates that need an out-of-band callback ({{interactsh-url}}, disabled in the lab), or whose
later requests wait on something a real server would answer. Every {{...}} is filled with a
placeholder (the rules never match those parts: they vary per run), the literal parts are sent
byte for byte. The harness reports rules verified this way separately from Nuclei-verified ones.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import socket

import yaml

from compile import TEMPLATE_VAR, requests_of

FILL = {"interactsh-url": "c0ffee.oast.vyrex.invalid", "randstr": "vyrexr4nd0m", "username": "admin",
        "password": "admin"}


def fill(text: str, hostport: str) -> str:
    def sub(m: re.Match) -> str:
        name = m.group(0).strip("{}§ ").split("(")[0].strip().lower()
        if name in ("hostname", "host", "fqdn"):
            return hostport
        if name in ("baseurl", "rooturl"):
            return f"http://{hostport}"
        if name.startswith("rand"):
            return "vyrexr4nd0m"
        return FILL.get(name, "vyrex")
    return TEMPLATE_VAR.sub(sub, text or "")


def send(host: str, port: int, req: dict) -> None:
    hp = f"{host}:{port}"
    body = fill(str(req.get("body") or ""), hp).replace("\r\n", "\n").replace("\n", "\r\n").encode()
    lines = [f"{req['method']} {fill(req['path'], hp) or '/'} HTTP/1.1", f"Host: {hp}"]
    for k, v in (req.get("headers") or {}).items():
        if k.lower() not in ("host", "content-length"):
            lines.append(f"{fill(k, hp)}: {fill(str(v), hp)}")
    if body:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    data = ("\r\n".join(lines) + "\r\n\r\n").encode() + body
    with socket.create_connection((host, port), timeout=5) as s:
        s.sendall(data)
        try:
            s.recv(4096)
        except socket.timeout:
            pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--templates", type=pathlib.Path, required=True)
    ap.add_argument("--targets", type=pathlib.Path, required=True)
    ap.add_argument("--host", required=True)
    a = ap.parse_args()
    sent = 0
    for line in a.targets.read_text().splitlines():
        port, cve = line.split()
        doc = yaml.safe_load((a.templates / f"{cve}.yaml").read_text())
        blocks = doc.get("http") or doc.get("requests") or []
        for block in blocks if isinstance(blocks, list) else [blocks]:
            for req in requests_of(block):
                try:
                    send(a.host, int(port), req)
                    sent += 1
                except OSError:
                    pass
    print(f"rendered {sent} requests", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
