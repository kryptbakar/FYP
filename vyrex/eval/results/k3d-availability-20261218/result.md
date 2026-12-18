# k3d availability drill (2026-12-18T12:42:15Z)
k3s v1.36.4+k3s1, nodes: 3

PASS  three nodes Ready (NFR-QUA-07) (got 3)
PASS  api replicas on two different nodes (topologySpreadConstraints) (got 2)
PASS  drain completed with both replicas Running on the remaining agent (got 2)
PASS  replicas spread over both agents again before the node kill (got 2)
PASS  killed node reported NotReady/Unknown (got yes)
PASS  replacement replica Ready on the surviving agent (got 1)

| phase | requests | failed | failure rate | failed window (s) |
|---|---:|---:|---:|---:|
| baseline | 93 | 0 | 0.0% | 0 |
| 1 graceful pod delete | 103 | 0 | 0.0% | 0 |
| 2 node drain (PDB) | 112 | 0 | 0.0% | 0 |
| 3 rolling restart | 131 | 0 | 0.0% | 0 |
| re-spread (one pod delete) | 121 | 0 | 0.0% | 0 |
| 4 hard node loss | 317 | 39 | 12.3% | 54 |

hard node loss: replacement replica Ready 92 s after the kill

PASS  no failed requests at baseline (got 0)
PASS  no failed requests through a graceful pod delete (got 0)
PASS  no failed requests through the node drain (PDB) (got 0)
PASS  no failed requests through a rolling restart (got 0)

hard node loss: 39 failed requests, replacement Ready after 92 s (re-spread step: 0 failed)

10 passed, 0 failed
