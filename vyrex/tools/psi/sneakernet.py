#!/usr/bin/env python3
"""Learn which attacker indicators two air-gapped sites share, by carrying one file each way.

    1  A  sneakernet.py request  --home A --partner b.pub --label "Site B" --indicators ours.json --out usb/
    2  B  sneakernet.py respond  --home B --partner a.pub --label "Site A" --indicators ours.json --in usb/x.request.psi --out usb/
    3  A  sneakernet.py open     --home A --in usb/x.answer.psi --out usb/
    4  B  sneakernet.py confirm  --home B --in usb/x.confirm.psi        (optional, with the next courier)

First, once: `sneakernet.py keygen --home A`. The two sites exchange `site.pub` in person and
compare the fingerprint it prints. `ours.json` is the answer of GET /sharing/indicators, or a
text file with one indicator per line. Every step leaves a signed record in <home>/records for
POST /sharing/records, which puts it in the audit chain and next to matching findings.

Run it on a workstation, not in the API: it holds the site's exchange key.
docs/SNEAKERNET-SHARING.md explains the protocol, what it hides and what it does not.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "services/api"), str(ROOT / "services/feed-sync"), str(Path(__file__).resolve().parent)]

import cache_auth  # noqa: E402
import psi  # noqa: E402
from app import minisign, sharing  # noqa: E402

MAGIC = b"VYREXPSI"
VALID_DAYS = 60
WIDTHS = {"request": (psi.POINT,), "answer": (psi.POINT, psi.TAG), "confirm": (psi.TAG,)}


class Refused(Exception):
    """The file or the step is not acceptable; nothing was changed."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


# ----------------------------------------------------------------------------- site folder ---
class Home:
    """The site's private folder: its key, one-time secrets of open exchanges, signed records."""

    def __init__(self, path) -> None:
        self.path = Path(path)
        self.key, self.pub_path = self.path / "site.secret.json", self.path / "site.pub"
        if not self.key.exists():
            raise Refused(f"no exchange key in {self.path}: run keygen first")
        self.pub = self.pub_path.read_text()
        self.fp = sharing.fingerprint(self.pub)

    @staticmethod
    def create(path) -> "Home":
        p = Path(path)
        for d in (p, p / "open", p / "seen", p / "records"):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
        if (p / "site.secret.json").exists():
            raise Refused("this site already has an exchange key; partners pinned it, so it is not replaced")
        cache_auth.keygen(p / "site.secret.json", p / "site.pub")
        return Home(p)

    def sign(self, data: bytes, note: str) -> str:
        return cache_auth.sign_bytes(data, self.key, note)

    def record(self, header: dict, event: str, partner_pub: str, label: str, own: int, sent: int, received: int,
               matches: list[tuple[str, str]] | None = None) -> Path:
        rec = {"kind": sharing.RECORD_KIND, "version": 1, "event": event, "exchange": header["exchange"],
               "site_key": self.fp, "partner_key": sharing.fingerprint(partner_pub), "partner_label": label,
               "created_at": _now().isoformat(timespec="seconds"), "own_count": own, "sent_items": sent,
               "received_items": received}
        if matches is not None:
            rec["matches"] = [{"type": t, "value": v} for t, v in matches]
        data = sharing.record_bytes(rec)
        sig = self.sign(data, f"vyrex sharing record {event}")
        sharing.verify_record(data.decode(), sig, self.pub)          # never leave a record the API would refuse
        out = self.path / "records" / f"{header['exchange']}.{event}.json"
        _write_private(out, json.dumps({"record": data.decode(), "signature": sig}).encode())
        return out

    def state(self, exchange: str) -> Path:
        return self.path / "open" / f"{exchange}.json"


# ----------------------------------------------------------------------------- media files ---
def pack(home: Home, kind: str, header: dict, *parts: list[bytes]) -> tuple[bytes, str]:
    header = header | {"kind": f"vyrex-psi-{kind}", "version": 1, "from": home.fp, "counts": [len(p) for p in parts]}
    head = json.dumps(header, sort_keys=True).encode()
    data = MAGIC + len(head).to_bytes(4, "big") + head + b"".join(b"".join(p) for p in parts)
    return data, home.sign(data, f"vyrex psi {kind} {header['exchange']}")


def unpack(path: Path, kind: str, partner_pub: str, home: Home) -> tuple[dict, list[list[bytes]], str]:
    """(header, parts, sha256 of the file). The signature is checked before anything is parsed."""
    limit = 200 + 4096 + sum(WIDTHS[kind]) * psi.MAX_ITEMS
    if path.stat().st_size > limit:
        raise Refused("the file is larger than any valid exchange")
    data = path.read_bytes()
    try:
        sig = Path(f"{path}.minisig").read_text()
        minisign.verify(data, sig, partner_pub)
    except FileNotFoundError:
        raise Refused(f"{path.name}.minisig is missing") from None
    except minisign.BadSignature as e:
        raise Refused(f"not signed by this partner: {e}") from None
    try:
        if data[:8] != MAGIC:
            raise ValueError("not a VYREX exchange file")
        n = int.from_bytes(data[8:12], "big")
        header, body = json.loads(data[12:12 + n]), data[12 + n:]
        if header["kind"] != f"vyrex-psi-{kind}" or header["version"] != 1:
            raise ValueError(f"expected version 1 of a {kind}")
        counts = header["counts"]
        if len(counts) != len(WIDTHS[kind]) or not all(type(c) is int and 0 <= c <= psi.MAX_ITEMS for c in counts):
            raise ValueError("sizes out of range")
        if len(body) != sum(c * w for c, w in zip(counts, WIDTHS[kind])):
            raise ValueError("the length does not match the header")
        if not all(c in "0123456789abcdef" for c in header["exchange"]) or len(header["exchange"]) != 32:
            raise ValueError("bad exchange id")
        expires = datetime.fromisoformat(header["expires"])
        to = header["to"]
    except (KeyError, TypeError, ValueError) as e:
        raise Refused(f"malformed file: {e}") from None
    if to != home.fp:
        raise Refused("this file is addressed to another site")
    if expires < _now():
        raise Refused(f"expired on {expires:%Y-%m-%d}: start a new exchange")
    parts, at = [], 0
    for c, w in zip(counts, WIDTHS[kind]):
        parts.append([body[i:i + w] for i in range(at, at + c * w, w)])
        at += c * w
    return header, parts, hashlib.sha256(data).hexdigest()


def write_media(out: Path, name: str, data: bytes, sig: str) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    path = out / name
    path.write_bytes(data)
    Path(f"{path}.minisig").write_text(sig)
    return path


def load_indicators(path) -> tuple[list[tuple[str, str]], dict[str, int]]:
    text = Path(path).read_text(encoding="utf-8")
    try:
        doc = json.loads(text)
        values = [i["value"] if isinstance(i, dict) else i for i in (doc["indicators"] if isinstance(doc, dict) else doc)]
    except ValueError:
        values = [ln.split("#")[0].strip() for ln in text.splitlines()]
    items, left_out = sharing.canonical_set(v for v in values if v)
    if not items:
        raise Refused(f"no shareable indicator in {path}: {left_out or 'the file is empty'}")
    if len(items) > psi.MAX_ITEMS:
        raise Refused(f"{len(items)} indicators; at most {psi.MAX_ITEMS} per exchange")
    return items, left_out


def _domain(exchange: str, asker_fp: str, answerer_fp: str) -> bytes:
    """Ties every point and tag to this exchange and these two sites."""
    return hashlib.sha256(f"{exchange}|{asker_fp}|{answerer_fp}".encode()).digest()


# ---------------------------------------------------------------------------------- steps ---
def request(home: Home, partner_pub: str, label: str, indicators, out) -> dict:
    items, left_out = load_indicators(indicators)
    partner = sharing.fingerprint(partner_pub)
    if partner == home.fp:
        raise Refused("that is this site's own key")
    x = secrets.token_hex(16)
    a, slots, points = psi.ask([psi.encode(*i) for i in items], _domain(x, home.fp, partner))
    header = {"exchange": x, "to": partner, "expires": (_now() + timedelta(days=VALID_DAYS)).isoformat()}
    data, sig = pack(home, "request", header, points)
    _write_private(home.state(x), json.dumps({
        "a": a, "slots": slots, "items": items, "partner_pub": partner_pub, "label": label,
        "request_sha256": hashlib.sha256(data).hexdigest()}).encode())
    path = write_media(Path(out), f"{x[:8]}.request.psi", data, sig)
    rec = home.record(header, "requested", partner_pub, label, len(items), len(points), 0)
    return {"exchange": x, "file": str(path), "bytes": len(data), "ours": len(items), "left_out": left_out, "record": str(rec)}


def respond(home: Home, partner_pub: str, label: str, indicators, file, out) -> dict:
    header, (points,), digest = unpack(Path(file), "request", partner_pub, home)
    x = header["exchange"]
    items, left_out = load_indicators(indicators)
    try:                       # one answer per request: a second would give a second round of guesses
        _write_private(home.path / "seen" / x, digest.encode())
    except FileExistsError:
        raise Refused("this request was already answered") from None
    try:
        evaluated, tags, confirm = psi.answer(points, [psi.encode(*i) for i in items], _domain(x, header["from"], home.fp))
    except ValueError as e:
        (home.path / "seen" / x).unlink()
        raise Refused(f"invalid request: {e}") from None
    back = {"exchange": x, "to": header["from"], "expires": (_now() + timedelta(days=VALID_DAYS)).isoformat(),
            "request_sha256": digest}
    data, sig = pack(home, "answer", back, evaluated, tags)
    _write_private(home.state(x), json.dumps({"confirm": {t.hex(): items[n] for t, n in confirm.items()}, "own": len(items),
                                              "partner_pub": partner_pub, "label": label}).encode())
    path = write_media(Path(out), f"{x[:8]}.answer.psi", data, sig)
    rec = home.record(header, "answered", partner_pub, label, len(items), len(tags), len(points))
    return {"exchange": x, "file": str(path), "bytes": len(data), "ours": len(items), "left_out": left_out, "record": str(rec)}


def _state_for(home: Home, file, field: str) -> dict:
    """Which open exchange a file belongs to. Its header is read unverified only to find the
    partner's pinned key; unpack() then checks everything under that key."""
    try:
        with open(file, "rb") as f:
            head = f.read(12)
            x = json.loads(f.read(min(int.from_bytes(head[8:12], "big"), 4096)))["exchange"]
        path = home.state(x if len(x) == 32 and x.isalnum() else "none")
        state = json.loads(path.read_text())
    except (ValueError, KeyError, TypeError):
        raise Refused("not a VYREX exchange file") from None
    except FileNotFoundError:
        raise Refused("no open exchange for this file: it was already used, or never started here") from None
    if field not in state:
        raise Refused("this file belongs to the other side of the exchange")
    return state | {"path": path}


def open_(home: Home, file, out=None) -> dict:
    st = _state_for(home, file, "a")
    header, (evaluated, tags), _ = unpack(Path(file), "answer", st["partner_pub"], home)
    if header.get("request_sha256") != st["request_sha256"]:
        raise Refused("this answers a different request")
    items = [tuple(i) for i in st["items"]]
    domain = _domain(header["exchange"], home.fp, header["from"])
    try:
        hits, proofs = psi.open_answer(st["a"], st["slots"], [psi.encode(*i) for i in items], evaluated, tags, domain)
    except ValueError as e:
        raise Refused(f"invalid answer: {e}") from None
    matches = [items[i] for i in hits]
    rec = home.record(header, "opened", st["partner_pub"], st["label"], len(items), len(st["slots"]), len(tags), matches)
    st["path"].unlink()                    # the one-time secret has done its job
    res = {"exchange": header["exchange"], "matches": [{"type": t, "value": v} for t, v in matches], "record": str(rec)}
    if out:
        back = {"exchange": header["exchange"], "to": header["from"],
                "expires": (_now() + timedelta(days=VALID_DAYS)).isoformat()}
        res["file"] = str(write_media(Path(out), f"{header['exchange'][:8]}.confirm.psi",
                                      *pack(home, "confirm", back, sorted(proofs))))
    return res


def confirm(home: Home, file) -> dict:
    st = _state_for(home, file, "confirm")
    header, (proofs,), _ = unpack(Path(file), "confirm", st["partner_pub"], home)
    unknown = [p for p in proofs if p.hex() not in st["confirm"]]
    if unknown or len(set(proofs)) != len(proofs):
        raise Refused(f"{len(unknown) or 'repeated'} confirmation(s) do not belong to this exchange")
    matches = sorted(tuple(st["confirm"][p.hex()]) for p in proofs)
    rec = home.record(header, "confirmed", st["partner_pub"], st["label"], st["own"], 0, len(proofs), matches)
    st["path"].unlink()
    return {"exchange": header["exchange"], "matches": [{"type": t, "value": v} for t, v in matches], "record": str(rec)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Private indicator matching over removable media")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("keygen", "request", "respond", "open", "confirm"):
        p = sub.add_parser(name)
        p.add_argument("--home", required=True, help="this site's private folder (not the USB stick)")
        if name in ("request", "respond"):
            p.add_argument("--partner", required=True, help="the partner's site.pub, checked in person")
            p.add_argument("--label", required=True, help="what we call this partner")
            p.add_argument("--indicators", required=True)
        if name in ("respond", "open", "confirm"):
            p.add_argument("--in", dest="file", required=True)
        if name in ("request", "respond"):
            p.add_argument("--out", required=True, help="folder on the media")
        if name == "open":
            p.add_argument("--out", help="also write a confirmation that tells the partner what matched")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "keygen":
            h = Home.create(a.home)
            res = {"public_key": str(h.pub_path), "fingerprint": h.fp,
                   "next": "give site.pub to the partner in person and compare fingerprints; set SHARING_SITE_PUBKEY to it"}
        else:
            h = Home(a.home)
            res = (request(h, Path(a.partner).read_text(), a.label, a.indicators, a.out) if a.cmd == "request" else
                   respond(h, Path(a.partner).read_text(), a.label, a.indicators, a.file, a.out) if a.cmd == "respond" else
                   open_(h, a.file, a.out) if a.cmd == "open" else confirm(h, a.file))
    except (Refused, OSError, minisign.BadSignature, sharing.BadRecord) as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
