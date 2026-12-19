213 one-minute chunks at 500/s.

| Sent | Accepted | Stored | Lost | Late (over 30 s) | Rejected | Request errors |
|---|---|---|---|---|---|---|
| 6,390,000 | 6,390,000 | 6,390,000 | **0** | 18346 | 0 | 0 |

| Hour | Minutes | Lost | Late | e2e p95 median (ms) | p95 worst | p99 worst | slowest event | min rate/s | memory, all three (MB) |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 60 | 0 | 0 | 133.0 | 150.3 | 568.3 | 915.2 | 500.6 | 142.7 |
| 2 | 60 | 0 | 0 | 133.0 | 135.1 | 454.7 | 710.1 | 500.4 | 140.2 |
| 3 | 60 | 0 | 18346 | 142.4 | 42326.6 | 42985.2 | 43572.5 | 500.2 | 137.3 |
| 4 | 33 | 0 | 0 | 133.2 | 780.8 | 1236.8 | 1456.4 | 500.6 | 141.8 |

Memory growth (pre-set: minutes 31-60 vs the last 30; limit 10%):

| Container | Baseline (MB) | End (MB) | Growth | Min-max (MB) | Naive first 10 / last 10 |
|---|---|---|---|---|---|
| vyrexload-ledge-1 | 16.0 | 16.8 | +5.0% | 8.4-21.9 | 9.7 / 15.3 |
| vyrexload-lnats-1 | 105.7 | 90.7 | -14.2% | 47.1-128.1 | 70.8 / 92.9 |
| vyrexload-lworkers-1 | 37.4 | 33.7 | -10.0% | 31.6-39.4 | 36.7 / 33.4 |
| all three | 159.1 | 141.2 | -11.3% | 91.3-182.1 | 117.3 / 141.7 |

Fit (soak part only): 0 lost MET; memory growth <= 10% MET (all three together); p95 <= 1 s in every minute no.

