"""A camera in software: what the receiver would see of the player's screen.

It models a tilted view, limited resolution, blur, sensor noise, uneven light, and pictures that
are lost, repeated, or caught halfway through a screen change. It does not model moire, auto-focus
hunting or compression, so results from it are labelled simulated and never stand for a real camera.
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

import numpy as np

from ..player.make_player import QUIET, qr


@dataclass(frozen=True)
class Camera:
    width: int = 1920
    height: int = 1080
    fill: float = 0.92          # share of the picture height the screen takes
    tilt: float = 0.03          # corner displacement, as a share of the size
    blur: float = 0.7           # Gaussian sigma in camera pixels
    noise: float = 6.0          # standard deviation, grey levels of 255
    shade: float = 0.25         # how much darker one side is
    lost: float = 0.10          # pictures lost
    repeated: float = 0.10      # pictures that show the previous screen again
    torn: float = 0.05          # pictures half old, half new


def screen(frames: list[bytes], grid: int) -> np.ndarray:
    cells = [np.pad(qr(f), QUIET) for f in frames]
    return ((1 - np.vstack([np.hstack(cells[r * grid:(r + 1) * grid]) for r in range(grid)])) * 255).astype(np.uint8)


def look(scr: np.ndarray, cam: Camera, rng: np.random.Generator) -> np.ndarray:
    import cv2
    n, h = scr.shape[0], cam.height * cam.fill
    x0, y0 = (cam.width - h) / 2, (cam.height - h) / 2
    corners = np.float32([[x0, y0], [x0 + h, y0], [x0 + h, y0 + h], [x0, y0 + h]])
    corners += rng.uniform(-cam.tilt, cam.tilt, (4, 2)).astype(np.float32) * h / 2
    up = 8                                      # draw modules large first, as a screen does
    big = cv2.resize(scr, None, fx=up, fy=up, interpolation=cv2.INTER_NEAREST)
    m = cv2.getPerspectiveTransform(np.float32([[0, 0], [n * up, 0], [n * up, n * up], [0, n * up]]), corners)
    big = cv2.GaussianBlur(big, (0, 0), max(0.1, 0.4 * up * n / h))      # each camera pixel averages an area
    img = cv2.warpPerspective(big, m, (cam.width, cam.height), flags=cv2.INTER_LINEAR, borderValue=90).astype(np.float32)
    if cam.blur:
        img = cv2.GaussianBlur(img, (0, 0), cam.blur)
    img = 30 + img * 0.75 * np.linspace(1, 1 - cam.shade, cam.width, dtype=np.float32)
    img += rng.normal(0, cam.noise, img.shape).astype(np.float32)
    return np.clip(img, 0, 255).astype(np.uint8)


def film(frames: Iterator[bytes], grid: int, cam: Camera, seed: int = 0) -> Iterator[np.ndarray]:
    """What the camera delivers, one picture per screen change."""
    rng, before = np.random.default_rng(seed), None
    while True:
        batch = [f for _, f in zip(range(grid * grid), frames)]
        if len(batch) < grid * grid:
            return
        now, r = screen(batch, grid), rng.random()
        if r >= cam.lost:
            shown = now
            if before is not None and r < cam.lost + cam.repeated:
                shown = before
            elif before is not None and r < cam.lost + cam.repeated + cam.torn:
                half = now.shape[0] // 2
                shown = np.vstack([now[:half], before[half:]])
            yield look(shown, cam, rng)
        before = now
