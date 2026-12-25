#!/usr/bin/env python3
"""Turn a file into one offline HTML page that plays it as light.

    python -m optical.player.make_player update.bin player.html [--grid 2] [--fps 12]      (from tools/)

The page holds every frame already drawn, so the sending machine needs nothing but a browser and
loads nothing from anywhere. It loops for ever: the receiver can start at any moment and simply
collects frames until it has enough. A frame missed in one round is shown again in the next.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

import numpy as np

from ..codec import DEFAULT_SYMBOL, OVERHEAD, Encoder

PAGE = Path(__file__).with_name("player.html")
QUIET = 4               # blank modules around a code; the QR standard asks for four
SPARE = 1.5             # frames made, as a multiple of the minimum


def qr(frame: bytes) -> np.ndarray:
    """One frame as a square of 0 (light) and 1 (dark). Error correction is the lowest level:
    the fountain code already replaces whole lost frames, at a lower price."""
    import zxingcpp
    code = zxingcpp.create_barcode(frame, zxingcpp.BarcodeFormat.QRCode, ec_level="L")
    img = np.asarray(code.to_image(scale=1, add_quiet_zones=False))
    if img.ndim == 3:
        img = img[:, :, 0]
    return (img < 128).astype(np.uint8)


def build(data: bytes, name: str, grid: int = 2, fps: int = 12, symbol_size: int = DEFAULT_SYMBOL,
          spare: float = SPARE) -> tuple[str, dict]:
    enc = Encoder(data, symbol_size)
    count = int(enc.k * spare) + 16
    count += -count % (grid * grid)
    codes = [qr(enc.frame(i)) for i in range(count)]
    side = codes[0].shape[0]
    assert all(c.shape == (side, side) for c in codes), "equal frames must give equal codes"
    packed = b"".join(np.packbits(c).tobytes() for c in codes)
    meta = {"name": name, "bytes": len(data), "transfer": enc.transfer_id.hex(), "needed": enc.k, "count": count,
            "side": side, "stride": (side * side + 7) // 8, "quiet": QUIET, "grid": grid, "fps": fps,
            "payload_per_second": symbol_size * grid * grid * fps}
    page = PAGE.read_text(encoding="utf-8")
    # </script> cannot occur: "<" is escaped in the JSON and is not in the base64 alphabet.
    page = page.replace("/*META*/null", json.dumps(meta).replace("<", "\\u003c"))
    return page.replace("/*FRAMES*/", base64.b64encode(packed).decode()), meta


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Make an offline page that plays a file as light")
    ap.add_argument("file", type=Path)
    ap.add_argument("page", type=Path)
    ap.add_argument("--grid", type=int, default=2, choices=(1, 2, 3), help="codes per row and column on the screen")
    ap.add_argument("--fps", type=int, default=12, help="pictures per second; keep it below half the camera's rate")
    a = ap.parse_args(argv)
    page, meta = build(a.file.read_bytes(), a.file.name, a.grid, a.fps)
    a.page.write_text(page, encoding="utf-8")
    print(f"{a.page}: {meta['count']} codes, {len(page) / 1e6:.1f} MB. If no picture were lost it would take "
          f"{meta['bytes'] / meta['payload_per_second']:.0f} s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
