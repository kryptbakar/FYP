#!/usr/bin/env python3
"""Summarise a soak (loadgen.py soak -> soak.json) against NFR-PERF-08's soak criterion:
"memory growth <= 10% and 0 lost".

    python3 scripts/loadtest/soak_report.py OUT_DIR/soak.json [--markdown]

The growth measure was fixed BEFORE the 6 h run's results were read (2026-12-19, minute 13 of
360), because the 1 h soak showed NATS climbing for its first ~20 minutes while JetStream's
file-store cache filled:

- warm-up = the first 30 minutes, excluded;
- baseline = mean memory over minutes 31-60;
- end = mean memory over the last 30 minutes;
- growth = (end - baseline) / baseline, per container and for the three together.
- the criterion is judged on the three together (the pipeline's memory); per-container growth
  is reported beside it, because a 9 MB container moves 10% on noise alone.

`lost` counts events never stored. loadgen.py recounts every chunk after the run; events that
were only slower than the 30 s count of their own minute are `late`. Files from before that
recount (no `late` field) say "not recounted": their `lost` may include late events.

The naive first-10 vs last-10 comparison is printed too, labelled as such. Standard library
only, so it runs on any host.
"""
from __future__ import annotations

import argparse
import json
import statistics as st
import sys

WARMUP_MIN, WINDOW_MIN, LIMIT = 30, 30, 0.10


def _mean(xs):
    return st.fmean(xs) if xs else float("nan")


def summarise(chunks: list[dict]) -> dict:
    n = len(chunks)
    names = sorted({k for c in chunks for k in (c.get("memory_mb") or {})})
    # A minute counts for memory only if EVERY container was sampled; series stay indexed by
    # minute (None = not sampled), so a missing sample neither adds 0 to the total nor shifts
    # the windows.
    def sampled(c):
        m = c.get("memory_mb") or {}
        return all(m.get(k) is not None for k in names)
    mem = {k: [c["memory_mb"][k] if sampled(c) else None for c in chunks] for k in names}
    total = [sum(c["memory_mb"][k] for k in names) if sampled(c) else None for c in chunks]
    incomplete = sum(1 for c in chunks if not sampled(c))

    def ok(xs):
        return [x for x in xs if x is not None]

    def growth(series):
        if len(series) < WARMUP_MIN + 2 * WINDOW_MIN:
            return None   # too short for the pre-set windows
        base_w, end_w = ok(series[WARMUP_MIN:WARMUP_MIN + WINDOW_MIN]), ok(series[-WINDOW_MIN:])
        if len(base_w) < WINDOW_MIN // 2 or len(end_w) < WINDOW_MIN // 2:
            return None   # too few sampled minutes in a window to judge
        base, end, every = _mean(base_w), _mean(end_w), ok(series)
        return {"baseline_mb": round(base, 1), "end_mb": round(end, 1),
                "growth": round((end - base) / base, 4), "min_mb": round(min(every), 1),
                "max_mb": round(max(every), 1), "minutes_in_windows": [len(base_w), len(end_w)],
                "naive_first10_mb": round(_mean(ok(series[:10])), 1),
                "naive_last10_mb": round(_mean(ok(series[-10:])), 1)}

    per = {k: growth(v) for k, v in mem.items()}
    tot = growth(total)
    hours = []
    for h in range(0, n, 60):
        part = chunks[h:h + 60]
        hours.append({"hour": h // 60 + 1, "minutes": len(part),
                      "sent": sum(c["sent"] for c in part), "stored": sum(c["stored"] for c in part),
                      "lost": sum(c["lost"] for c in part), "late": sum(c.get("late", 0) for c in part), "rejected": sum(c["rejected"] for c in part),
                      "request_errors": sum(c.get("request_errors", 0) for c in part),
                      "e2e_p95_median_ms": round(st.median(c["e2e_p95_ms"] for c in part), 1),
                      "e2e_p95_worst_ms": round(max(c["e2e_p95_ms"] for c in part), 1),
                      "e2e_p99_worst_ms": round(max(c["e2e_p99_ms"] for c in part), 1),
                      "e2e_max_ms": round(max(c["e2e_max_ms"] for c in part), 1),
                      "achieved_rate_min": round(min(c["achieved_rate"] for c in part), 1),
                      "memory_total_mean_mb": round(_mean(ok(total[h:h + 60])), 1)})
    lost = sum(c["lost"] for c in chunks)
    sent = sum(c["sent"] for c in chunks)
    accepted = sum(c["accepted"] for c in chunks)
    stored = sum(c["stored"] for c in chunks)
    growth_ok = None if tot is None else tot["growth"] <= LIMIT
    return {"minutes": n, "minutes_without_full_memory_sample": incomplete, "target_rate": chunks[0]["target_rate"] if chunks else None,
            "sent": sent, "accepted": accepted, "stored": stored, "lost": lost,
            "late": sum(c.get("late", 0) for c in chunks),
            "recounted": bool(chunks) and all("late" in c for c in chunks),
            "rejected": sum(c["rejected"] for c in chunks),
            "request_errors": sum(c.get("request_errors", 0) for c in chunks),
            "e2e_p95_median_ms": round(st.median(c["e2e_p95_ms"] for c in chunks), 1) if chunks else None,
            "e2e_p95_worst_ms": max((c["e2e_p95_ms"] for c in chunks), default=None),
            "memory": per, "memory_total": tot, "hours": hours,
            "fit": {"zero_lost": lost == 0 and accepted == stored,
                    "memory_growth_le_10pct": growth_ok,
                    "p95_le_1s_every_minute": all(c["e2e_p95_ms"] <= 1000 for c in chunks)}}


def markdown(s: dict) -> str:
    out = [f"{s['minutes']} one-minute chunks at {s['target_rate']:.0f}/s.", "",
           "| Sent | Accepted | Stored | Lost | Late (over 30 s) | Rejected | Request errors |", "|---|---|---|---|---|---|---|",
           f"| {s['sent']:,} | {s['accepted']:,} | {s['stored']:,} | **{s['lost']}** | {s['late'] if s['recounted'] else 'not recounted'} | {s['rejected']} | {s['request_errors']} |",
           "", "| Hour | Minutes | Lost | Late | e2e p95 median (ms) | p95 worst | p99 worst | slowest event | min rate/s | memory, all three (MB) |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for h in s["hours"]:
        out.append(f"| {h['hour']} | {h['minutes']} | {h['lost']} | {h['late']} | {h['e2e_p95_median_ms']} | {h['e2e_p95_worst_ms']} | "
                   f"{h['e2e_p99_worst_ms']} | {h['e2e_max_ms']} | {h['achieved_rate_min']} | {h['memory_total_mean_mb']} |")
    out += ["", f"Memory growth (pre-set: minutes {WARMUP_MIN + 1}-{WARMUP_MIN + WINDOW_MIN} vs the last {WINDOW_MIN}; limit {LIMIT:.0%}):", "",
            "| Container | Baseline (MB) | End (MB) | Growth | Min-max (MB) | Naive first 10 / last 10 |", "|---|---|---|---|---|---|"]
    rows = list(s["memory"].items()) + [("all three", s["memory_total"])]
    for k, g in rows:
        if g is None:
            out.append(f"| {k} | - | - | run too short | - | - |")
            continue
        out.append(f"| {k} | {g['baseline_mb']} | {g['end_mb']} | {g['growth']:+.1%} | {g['min_mb']}-{g['max_mb']} | "
                   f"{g['naive_first10_mb']} / {g['naive_last10_mb']} |")
    f = s["fit"]
    out += ["", f"Fit (soak part only): 0 lost {'MET' if f['zero_lost'] else 'NOT met'}; memory growth <= 10% "
            f"{ {True: 'MET', False: 'NOT met', None: 'not measurable (run too short)'}[f['memory_growth_le_10pct']] }"
            f" (all three together); p95 <= 1 s in every minute "
            f"{'yes' if f['p95_le_1s_every_minute'] else 'no'}."]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("soak_json")
    ap.add_argument("--markdown", action="store_true")
    a = ap.parse_args(argv)
    with open(a.soak_json) as f:
        chunks = json.load(f)
    s = summarise(chunks)
    print(markdown(s) if a.markdown else json.dumps(s, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
