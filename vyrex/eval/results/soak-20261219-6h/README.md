# Soak at 500 events/s, 19 December 2026

Planned for 6 hours with `scripts/loadtest/loadtest.sh soak 500 360`, cut at 226 minutes.
One laptop (8 GB, Docker VM 4.8 GB), one worker, isolated pipeline. `report.md` has the tables.

| Result | Value |
|---|---|
| Accepted / stored | 6,390,000 / 6,390,000 in 213 full one-minute chunks |
| **Lost** | **0** (0 dead-lettered, 0 retried) |
| Late: stored more than 30 s after their minute ended | 18,346 (0.29%), slowest about 81 s |
| Memory growth, pre-set measure | -11.3% for the three containers together (limit +10%) |
| p95 at most 1 s | 204 of 213 minutes |

A 214th chunk was cut by the stop; the 16,500 events of it that were stored are not counted above.

## Correction of the first reading

The log says `lost: 9647` and `lost: 8699` for minutes 148.6 and 150.2. That counter meant "not
stored within 30 s of the end of the minute". The test database survived the cut, so every
chunk was counted again on the same day (`loadgen.py recount`): all 213 hold exactly 30,000
events. `soak.json` has the recounted values; `soak.log` is the original output, unchanged.

## Cause of the stall (22:50:10 to 22:53:20 UTC)

The worker's time per batch, from its log and the rows' `stored_at`:

| 30 s from | Batches | TimescaleDB insert, after its first row (ms per batch) | OpenSearch (ms per batch) |
|---|---|---|---|
| 22:42:00 (normal) | 417 | 2 | 9 |
| 22:50:30 | 139 | 37 | 153 |
| 22:51:00 | 35 | 160 | 617 |
| 22:52:00 | 302 | 20 | 65 |
| 22:54:30 (normal) | 433 | 4 | 15 |

Both stores slowed down together, by a factor of 70 to 80 at the worst point, which points at
the host and not at one store. The session log shows why: the ingest-edge Go tests were being
compiled and run on the same machine, started at 22:50:09 and again at 22:51:38, and no
other build or test ran in those minutes. This is a match in time, not a controlled experiment. OpenSearch (512 MB
heap) reported garbage collection pauses of 1 to 2 seconds in the same minutes.

The pipeline behaved as designed: the edge kept accepting at 500/s, the broker held the
backlog, and the worker drained it while new events kept arriving: the delay was back under 2 s
by 22:54.

## What this run does not show

- The fit criterion of NFR-PERF-08 is 24 hours at the rated load on lab hardware. Not done.
- p95 was above 1 s in 9 minutes: the 3 of the stall, the one at 143.8 and 5 between 161 and
  183. The cause of those 6 others was not examined; the machine was shared with other work for
  the whole run.

## Check of the recount

The same tool was then run for one minute at 500/s with the worker paused from about second 35
to second 105 (`docker pause`). At the 30 s count 15,348 of 30,000 events were missing; the
recount after the worker resumed gave `late=15348 lost=0`.
