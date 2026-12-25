#!/usr/bin/env python3
"""Write measured values for a lab step: python3 scripts/lab/measure.py "$STEP_OUT" p95_ms=88.1 lost=0 --note lost="after recount"

Adds to $STEP_OUT/measurements.json. `name=` with nothing after it means "tried, no value": it is
stored as null and the report prints "not measured". true and false are yes/no values.
"""
import argparse
import json
import os
import sys
from pathlib import Path


def parse(text: str):
    if text == "":
        return None
    if text in ("true", "false"):
        return text == "true"
    for kind in (int, float):
        try:
            return kind(text)
        except ValueError:
            pass
    return text


def record(folder: str | Path, values: dict, notes: dict | None = None, counts: dict | None = None) -> None:
    f = Path(folder) / "measurements.json"
    have = json.loads(f.read_text()) if f.exists() else {}
    for k, v in values.items():
        have[k] = {"value": v, **({"n": counts[k]} if counts and k in counts else {}), **({"note": notes[k]} if notes and k in notes else {})}
    tmp = f.with_suffix(".tmp")
    tmp.write_text(json.dumps(have, indent=1, allow_nan=False))
    os.replace(tmp, f)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("folder")
    ap.add_argument("values", nargs="+", metavar="name=value")
    ap.add_argument("--note", action="append", default=[], metavar="name=text")
    ap.add_argument("--n", action="append", default=[], metavar="name=count")
    a = ap.parse_args()
    if any("=" not in x for x in a.values + a.note + a.n):
        ap.error("write every item as name=value")
    pairs = lambda xs: dict(x.split("=", 1) for x in xs)
    record(a.folder, {k: parse(v) for k, v in pairs(a.values).items()}, pairs(a.note), {k: parse(v) for k, v in pairs(a.n).items()})
    return 0


if __name__ == "__main__":
    sys.exit(main())
