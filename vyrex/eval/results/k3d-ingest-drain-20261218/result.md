# k3d ingest drain drill (2026-12-18T13:48:13Z)
k3s v1.36.4+k3s1, nodes: 3

PASS  ingest-edge replicas on two different agents (got 2)
PASS  drain completed, both replicas Running on the other agent (got 2)
PASS  replicas spread over both agents before the node kill (got 2)
PASS  replacement replica Ready on the surviving agent (got 1)

| phase | events sent | accepted | failed (re-sent by a real agent) | failed window (s) |
|---|---:|---:|---:|---:|
| baseline | 3940 | 3940 | 0 | 0 |
| 1 node drain (PDB) | 4200 | 4200 | 0 | 0 |
| 2 rolling restart | 3600 | 3600 | 0 | 0 |
| re-spread (one pod delete) | 4800 | 4800 | 0 | 0 |
| 3 hard node loss | 19040 | 17780 | 1260 | 50 |

totals: sent 35580, accepted 34320, stored in JetStream 34320, LOST 0, failed 1260

PASS  accepted events lost across all faults (NFR-REL-04) (got 0)
PASS  every accepted event is in the stream (stored >= accepted) (got yes)
PASS  no failed requests at baseline (got 0)
PASS  no failed requests through the node drain (got 0)
PASS  no failed requests through the rolling restart (got 0)

hard node loss: 1260 events failed (delayed: an agent re-sends them), 0 accepted events may be lost

9 passed, 0 failed
