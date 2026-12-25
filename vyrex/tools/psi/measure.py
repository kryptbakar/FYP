"""Time and media size of one exchange, on generated indicators. python tools/psi/measure.py [out.json]"""
from __future__ import annotations

import json
import os
import platform
import sys
import time

import psi


def main() -> None:
    rows = []
    for n in (1_000, 10_000, 100_000):
        xs = [psi.encode("domain", f"d{i}.example.com") for i in range(n)]
        ys = [psi.encode("domain", f"d{i}.example.com") for i in range(n - n // 10, 2 * n - n // 10)]     # 10% in common
        t0 = time.perf_counter()
        a, slots, q = psi.ask(xs, b"m")
        t1 = time.perf_counter()
        ev, tags, _ = psi.answer(q, ys, b"m")
        t2 = time.perf_counter()
        hits, _ = psi.open_answer(a, slots, xs, ev, tags, b"m")
        t3 = time.perf_counter()
        rows.append({"indicators_each": n, "correct": {xs[i] for i in hits} == set(xs) & set(ys), "matches": len(hits),
                     "request_bytes": 32 * len(q), "answer_bytes": 32 * len(ev) + 16 * len(tags),
                     "request_s": round(t1 - t0, 2), "answer_s": round(t2 - t1, 2), "open_s": round(t3 - t2, 2)})
    text = json.dumps({"data": "generated domains", "machine": f"{platform.machine()}, {os.cpu_count()} cores", "rows": rows}, indent=2)
    print(text)
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w") as f:
            f.write(text + "\n")


if __name__ == "__main__":
    main()
