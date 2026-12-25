#!/usr/bin/env python3
"""Rebuild a file from a camera or a recorded video of the player page.

    python -m optical.receiver.receive --camera 0 --out received.bin                         (from tools/)
    python -m optical.receiver.receive --video clip.mp4 --out received.bin

The result is checked against the hash inside the transfer. That shows it arrived whole, not who
sent it: verify the signature (optical/pack) before using it.
"""
from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Iterable, Iterator
from pathlib import Path

import numpy as np

from ..codec import CodecError, Decoder


def read_codes(picture: np.ndarray) -> list[bytes]:
    import zxingcpp
    found = zxingcpp.read_barcodes(picture, formats=zxingcpp.BarcodeFormat.QRCode)
    return [bytes(c.bytes) for c in found if c.valid]


def pictures(source: int | str) -> Iterator[np.ndarray]:
    import cv2
    cap = cv2.VideoCapture(source)
    if not cap.isOpened():
        raise SystemExit(f"cannot open {'camera' if isinstance(source, int) else 'video'} {source}")
    try:
        if isinstance(source, int):
            cap.set(cv2.CAP_PROP_FRAME_WIDTH, 1920)
            cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 1080)
        while True:
            ok, img = cap.read()
            if not ok:
                return
            yield cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    finally:
        cap.release()


def receive(source: Iterable[np.ndarray], decoder: Decoder | None = None, on_progress=None) -> tuple[Decoder, dict]:
    """Feed pictures to the decoder until the file is complete or the source ends."""
    dec, seen, empty = decoder or Decoder(), 0, 0
    for img in source:
        seen += 1
        codes = read_codes(img)
        empty += not codes
        for c in codes:
            dec.add(c)
        if on_progress:
            on_progress(dec, seen)
        if dec.done:
            break
    return dec, {"pictures": seen, "pictures_without_a_code": empty, **dec.stats}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Receive a file sent as light")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--camera", type=int)
    src.add_argument("--video")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.out.exists():
        ap.error(f"{a.out} exists; choose a new name")
    start, last = time.monotonic(), [0.0]

    def show(dec: Decoder, seen: int) -> None:
        now = time.monotonic()
        if now - last[0] > 0.5:
            last[0] = now
            print(f"\r{dec.progress:6.1%}  {dec.received} of {dec.needed or '?'} frames, {seen} pictures", end="", file=sys.stderr)

    dec, stats = receive(pictures(a.camera if a.camera is not None else a.video), on_progress=show)
    print(file=sys.stderr)
    try:
        data = dec.result()
    except CodecError as e:
        print(f"NOT RECEIVED: {e}. {stats}", file=sys.stderr)
        return 1
    a.out.write_bytes(data)
    seconds = time.monotonic() - start
    print(f"{a.out}: {len(data)} bytes in {seconds:.1f} s ({len(data) / seconds / 1000:.1f} kB/s). "
          "Complete, but not yet authenticated: check its signature next.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
