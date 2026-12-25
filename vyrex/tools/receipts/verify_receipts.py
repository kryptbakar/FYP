#!/usr/bin/env python3
"""Check a VYREX report or receipt on another machine, with only the public key.

    python verify_receipts.py report.json --keys keys.json

`keys.json` is the answer of GET /receipts/keys, and must reach you by a route you trust: a
report and a key taken from the same place prove nothing about each other. This file imports no
VYREX code, only the `cryptography` package, so an auditor can read all of it.

It proves the report is as the platform issued it. It cannot tell whether the data behind a
number has changed since; the platform answers that (GET /reports/{id}/verify).
Exit code: 0 as issued, 1 changed, 2 cannot be checked.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

RECEIPT, MANIFEST = b"vyrex-receipt-v1\n", b"vyrex-report-manifest-v1\n"
FILE, MARK = b"vyrex-incident-report-v1\n", b"\n<!-- vyrex-signature "


class Bad(Exception):
    """The content is not what was signed."""


class Unknown(Exception):
    """Nothing can be said, for example because the key is not in the trust file."""


def normal(v):
    if isinstance(v, float):
        return int(v) if v == int(v) else v
    if isinstance(v, dict):
        return {k: normal(x) for k, x in v.items()}
    return [normal(x) for x in v] if isinstance(v, list) else v


def digest(o) -> str:
    return hashlib.sha256(json.dumps(normal(o), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def load_keys(doc: dict) -> dict:
    """The key id is recomputed from the key, so a file cannot relabel one."""
    out = {}
    for k in doc["keys"]:
        raw = base64.b64decode(k["pubkey"], validate=True)
        out[hashlib.sha256(raw).hexdigest()[:16]] = (Ed25519PublicKey.from_public_bytes(raw), k.get("retired_at"))
    return out


def opened(prefix: bytes, signed: dict, keys: dict) -> dict:
    try:
        payload, sig = json.loads(signed["payload"]), base64.b64decode(signed["sig"], validate=True)
        kid, issued = payload["kid"], datetime.fromisoformat(payload["issued_at"])
    except (KeyError, TypeError, ValueError) as e:
        raise Bad(f"not a readable receipt ({type(e).__name__})") from None
    if kid not in keys:
        raise Unknown(f"signed by key {kid}, which is not in the trust file")
    pub, retired = keys[kid]
    try:
        pub.verify(sig, prefix + signed["payload"].encode())
    except InvalidSignature:
        raise Bad("the signature does not match") from None
    if retired and issued > datetime.fromisoformat(retired):
        raise Bad("dated after its key was retired")
    return payload


def at(content, path: str):
    for k in path.split("."):
        if not isinstance(content, dict) or k not in content:
            raise Bad(f"the number at {path} is missing")
        content = content[k]
    return content


def check_report(content: dict, keys: dict) -> list[dict]:
    """The report's numbers with their receipts' facts. Raises Bad or Unknown."""
    prov = content.get("provenance")
    if not isinstance(prov, dict):
        raise Unknown("this report was issued without receipts")
    manifest = opened(MANIFEST, prov.get("manifest"), keys)
    entries = prov.get("entries") or []
    if manifest["entries"] != [[e.get("path"), digest(e.get("receipt"))] for e in entries]:
        raise Bad("receipts were added, removed or moved")
    rows = []
    for e in entries:
        p = opened(RECEIPT, e["receipt"], keys)
        if normal(at(content, e["path"])) != normal(p["value"]):
            raise Bad(f"the number shown at {e['path']} is not the number signed")
        rows.append({"path": e["path"], "metric": p["metric"], "value": p["value"], "rows": p["rows"]["count"],
                     "issued_at": p["issued_at"], "code": p["code"]})
    if manifest["content_sha256"] != digest({k: v for k, v in content.items() if k != "provenance"}):
        raise Bad("text or lists in the report were changed after it was issued")
    return rows


def check_file(raw: bytes, keys: dict) -> dict:
    """An incident report (HTML): the signature on its last line covers every byte before it."""
    page, mark, tail = raw.rpartition(MARK)
    if not mark:
        raise Unknown("there is no signature at the end of this file")
    if not tail.endswith(b" -->\n"):
        raise Bad("something follows the signature")
    try:
        signed = json.loads(tail[:-len(b" -->\n")])
    except ValueError:
        raise Bad("the signature line is not readable") from None
    p = opened(FILE, signed, keys)
    if p["file_sha256"] != hashlib.sha256(page).hexdigest():
        raise Bad("the page was changed after it was signed")
    return p


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check a VYREX report offline")
    ap.add_argument("file", help="a report (JSON), a single receipt, or an incident report (HTML)")
    ap.add_argument("--keys", required=True, help="the trust file: GET /receipts/keys")
    a = ap.parse_args(argv)
    with open(a.file, "rb") as f:
        raw = f.read()
    with open(a.keys, encoding="utf-8") as f:
        keys = load_keys(json.load(f))
    try:
        if raw.lstrip()[:1] == b"<":
            p = check_file(raw, keys)
            print(f"AS ISSUED  report of incident {p['incident']}, issued {p['issued_at']}")
            return 0
        doc = json.loads(raw)
        if "payload" in doc:
            p = opened(RECEIPT, doc, keys)
            print(f"AS ISSUED  {p['metric']} = {p['value']}  from {p['rows']['count']} rows at {p['issued_at']}")
            return 0
        rows = check_report(doc.get("content", doc), keys)
    except Bad as e:
        print(f"CHANGED  {e}")
        return 1
    except Unknown as e:
        print(f"CANNOT CHECK  {e}")
        return 2
    print(f"AS ISSUED  {len(rows)} numbers, all signed")
    for r in rows:
        shown = r["value"] if not isinstance(r["value"], (list, dict)) else f"({len(r['value'])} entries)"
        print(f"  {r['path']:<28} {shown!s:>12}   {r['rows']} rows   {r['issued_at']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
