#!/usr/bin/env python3
"""Pull measured numbers out of a benchmark's own output into measurements.json.

    collect.py <step_out> <file> name='<regex with one group>' [name.min='...' name.median='...'] ...

`name` takes the last match; `.min .max .median .sum .count` combine all matches. A pattern that
matches nothing writes nothing, so the report says "not measured": a number is never assumed.
"""
from __future__ import annotations

import re
import statistics
import sys
from pathlib import Path

from measure import parse, record

COMBINE = {"min": min, "max": max, "median": statistics.median, "sum": sum}


def extract(text: str, specs: list[str]) -> tuple[dict, dict]:
    values, counts = {}, {}
    for spec in specs:
        name, pattern = spec.split("=", 1)
        name, _, how = name.partition(".")
        found = [parse(m.replace(",", "")) for m in re.findall(pattern, text, re.M)]
        if how == "count":
            values[name] = len(found)
        elif found:
            values[name] = COMBINE[how](found) if how else found[-1]
            counts[name] = len(found)
    return values, counts


def main() -> int:
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    values, counts = extract(Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace"), sys.argv[3:])
    if values:
        record(sys.argv[1], values, {}, counts)
    print("collected:", values or "nothing matched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
