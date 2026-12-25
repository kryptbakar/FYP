#!/usr/bin/env python3
"""The weekly intelligence update, small enough to send as light (innovation C2, trust half).

Staging host (online):
    pack.py make   --cache feed-cache --state site.json --key signing.json --out update.bin
    pack.py accept --state site.json                 # once the site says the update went in
Inside the gap:
    pack.py unpack --in received.bin --pubkey feed.pub --out carried/
    then: feed-sync --from-cache --feeds <the list it prints>

An update is an ordinary signed feed cache (services/feed-sync/cache_auth.py) that holds only
what changed since the last ACCEPTED update, compressed. Signature, allow-list and rollback
protection are therefore the ones the disk route already uses; nothing here replaces them.

What differs from a full cache: `base_as_of` in the signed manifest says which state the changes
start from. If the site is behind that, an update was missed and the import is refused, because
applying it would leave old rows in place that nobody would notice.

`site.json` is the staging host's record of what the site holds. There is no return channel, so
it moves forward only when a person runs `accept`. Forgetting to only makes the next update larger.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import lzma
import os
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "services/feed-sync"))
import cache_auth  # noqa: E402
import integrity  # noqa: E402

MAX_UNPACKED = 512 * 1024 * 1024
# A forecast change below this is not sent. The site's value is then off by less than the
# threshold, and never by more: the comparison is with what the SITE holds, not last week's file.
EPSS_STEP, RANK_STEP = 0.001, 0.01
KEYS = {"nvd": ("cve_id",), "exploit": ("cve_id", "source", "ref")}      # upsert feeds: changed rows are enough


class Refused(Exception):
    pass


def _digest(row: dict) -> str:
    return hashlib.sha256(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _read(cache: Path, feed: str) -> list[dict]:
    rows = json.loads((cache / f"{feed}.json").read_text())
    integrity.verify(cache, feed, rows)
    return rows


def _moved(old: float, new: float, step: float) -> bool:
    return round(abs(old - new), 6) >= step          # EPSS has five decimals; 0.011 - 0.010 is not 0.00099999


def changes(cache: Path, state: dict) -> tuple[dict[str, list[dict]], dict]:
    """(rows to send per feed, the site's state once they are in)."""
    send: dict[str, list[dict]] = {}
    after = {"as_of": dict(state.get("as_of", {})), "epss": dict(state.get("epss", {})),
             "rows": {f: dict(state.get("rows", {}).get(f, {})) for f in KEYS}}
    if (cache / "kev.json").exists():                 # replaced as a whole: small, and entries can be removed
        send["kev"] = _read(cache, "kev")
    if (cache / "epss.json").exists():
        out = []
        for r in _read(cache, "epss"):
            have = after["epss"].get(r["cve_id"])
            now = [float(r["epss"]), float(r["percentile"])]
            if have is None or _moved(have[0], now[0], EPSS_STEP) or _moved(have[1], now[1], RANK_STEP):
                out.append(r)
                after["epss"][r["cve_id"]] = now
        send["epss"] = out
    for feed, key in KEYS.items():
        if (cache / f"{feed}.json").exists():
            out = []
            for r in _read(cache, feed):
                k, d = "|".join(str(r.get(c)) for c in key), _digest(r)
                if after["rows"][feed].get(k) != d:
                    out.append(r)
                    after["rows"][feed][k] = d
            send[feed] = out
    return send, after


def make(cache: Path, state_path: Path, key: Path, out: Path) -> dict:
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    source = json.loads((cache / cache_auth.MANIFEST).read_text())["feeds"]
    send, after = changes(cache, state)
    if not send:
        raise Refused(f"no kev, epss, nvd or exploit feed in {cache}")
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        for feed, rows in send.items():
            (d / f"{feed}.json").write_text(json.dumps(rows, separators=(",", ":"), default=str))
            integrity.write_manifest(d, feed, rows)
        manifest = cache_auth.write_manifest(d, {f: source[f]["as_of"] for f in send})
        for feed in send:
            after["as_of"][feed] = source[feed]["as_of"]
            base = state.get("as_of", {}).get(feed)
            if base and feed != "kev":
                manifest["feeds"][feed]["base_as_of"] = base
        (d / cache_auth.MANIFEST).write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
        cache_auth.sign_cache(d, key)
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for p in sorted(d.iterdir()):
                info = tarfile.TarInfo(p.name)
                info.size = p.stat().st_size
                with p.open("rb") as f:
                    tar.addfile(info, f)
    data = lzma.compress(raw.getvalue(), preset=6)
    out.write_bytes(data)
    Path(f"{state_path}.pending").write_text(json.dumps(after))
    return {"file": str(out), "bytes": len(data), "unpacked_bytes": len(raw.getvalue()),
            "rows": {f: len(r) for f, r in send.items()}, "first_update": not state}


def accept(state_path: Path) -> dict:
    pending = Path(f"{state_path}.pending")
    if not pending.exists():
        raise Refused("no update is waiting to be accepted")
    os.replace(pending, state_path)
    return {"site_now_has": json.loads(state_path.read_text())["as_of"]}


def unpack(path: Path, pubkey: str, out: Path) -> dict:
    """Extract into a NEW folder and verify the signature. On any problem the folder is removed."""
    if out.exists():
        raise Refused(f"{out} exists; choose a new folder")
    try:
        lz = lzma.LZMADecompressor(memlimit=256 * 1024 * 1024)
        raw = lz.decompress(path.read_bytes(), max_length=MAX_UNPACKED + 1)
        if len(raw) > MAX_UNPACKED:
            raise Refused("unpacks to more than any real update")
        if not lz.eof or lz.unused_data:
            raise Refused("the file is cut short or has something appended")
        files = {}
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
            for m in tar:
                if not m.isfile() or not cache_auth._TOP.match(m.name) or m.name in files:
                    raise Refused(f"unexpected entry {m.name[:60]!r}")
                files[m.name] = tar.extractfile(m).read()
    except (lzma.LZMAError, tarfile.TarError) as e:
        raise Refused(f"not an update file: {e}") from None
    out.mkdir(parents=True)
    try:
        for name, data in files.items():
            (out / name).write_bytes(data)
        manifest = cache_auth.verify_cache(out, pubkey)
    except (cache_auth.CacheRejected, OSError) as e:
        for name in files:
            (out / name).unlink(missing_ok=True)
        out.rmdir()
        raise Refused(f"rejected: {e}") from None
    return {"folder": str(out), "feeds": {f: m["as_of"] for f, m in sorted(manifest["feeds"].items())},
            "next": f"feed-sync --from-cache --feeds {','.join(sorted(manifest['feeds']))}"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Pack and unpack a signed weekly intelligence update")
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make")
    m.add_argument("--cache", type=Path, required=True)
    m.add_argument("--state", type=Path, required=True)
    m.add_argument("--key", type=Path, required=True)
    m.add_argument("--out", type=Path, required=True)
    sub.add_parser("accept").add_argument("--state", type=Path, required=True)
    u = sub.add_parser("unpack")
    u.add_argument("--in", dest="file", type=Path, required=True)
    u.add_argument("--pubkey", type=Path, required=True)
    u.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    try:
        res = (make(a.cache, a.state, a.key, a.out) if a.cmd == "make" else accept(a.state) if a.cmd == "accept"
               else unpack(a.file, a.pubkey.read_text(), a.out))
    except (Refused, OSError, KeyError, ValueError) as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
