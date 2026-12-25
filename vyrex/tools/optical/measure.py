"""Measure the light channel in simulation. python -m optical.measure [out.json]     (from tools/)"""
from __future__ import annotations

import json
import random
import statistics
import sys
import time

from .codec import DEFAULT_SYMBOL, Decoder, Encoder, encode
from .receiver.receive import receive
from .receiver.simulate import Camera, film

FPS = 12


def main() -> None:
    out: dict = {"data": "random bytes; camera and screen simulated, no real camera involved"}
    over = []
    for loss in (0.0, 0.2, 0.5):
        extra = []
        for seed in range(20):
            rng, d = random.Random(seed), Decoder()
            for f in encode(rng.randbytes(100_000), symbol_size=512, forever=True):
                if rng.random() >= loss:
                    d.add(f)
                if d.done:
                    break
            extra.append(d.stats["accepted"] - d.needed)
        over.append({"frames_lost": loss, "extra_frames_mean": statistics.mean(extra), "extra_frames_max": max(extra), "minimum_frames": d.needed})
    out["frames_beyond_the_minimum"] = over
    cam = []
    for name, c in (("good view", Camera(lost=0, repeated=0, torn=0)), ("default", Camera()),
                    ("poor view", Camera(blur=1.4, noise=14, tilt=.06, lost=.25))):
        for grid in (1, 2, 3):
            data, shown = random.Random(1).randbytes(150_000), [0]

            def counted(frames=encode(data, forever=True), shown=shown):
                for i, f in enumerate(frames):
                    if i > 3000:
                        return
                    shown[0] += 1
                    yield f
            dec, st = receive(film(counted(), grid, c))
            cam.append({"camera": name, "codes_per_picture": grid * grid, "received": dec.done, "screens_shown": shown[0] // grid ** 2,
                        "simulated_kB_per_s_at_12_fps": round(150 / (shown[0] / grid ** 2 / FPS), 1) if dec.done else None})
    out["through_the_simulated_camera"] = cam
    sizes = []
    for mb in (1, 5, 20):
        data = random.Random(2).randbytes(mb * 1_000_000)
        t = time.perf_counter()
        e = Encoder(data)
        t1 = time.perf_counter()
        d, i = Decoder(), 0
        frames = [e.frame(j) for j in range(e.k + 60)]
        t2 = time.perf_counter()
        while not d.done:
            d.add(frames[i])
            i += 1
        sizes.append({"MB": mb, "frames_needed": i, "prepare_s": round(t1 - t, 1), "decode_s": round(time.perf_counter() - t2, 1),
                      "screen_seconds_if_nothing_is_lost_2x2_12fps": round(mb * 1e6 / (DEFAULT_SYMBOL * 4 * FPS))})
    out["file_sizes"] = sizes
    text = json.dumps(out, indent=2)
    print(text)
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w") as f:
            f.write(text + "\n")


if __name__ == "__main__":
    main()
