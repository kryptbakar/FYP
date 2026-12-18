# k3d availability drill (2026-12-18T12:36:33Z)
k3s v1.36.4+k3s1, nodes: 3

PASS  three nodes Ready (NFR-QUA-07) (got 3)
PASS  api replicas on two different nodes (topologySpreadConstraints) (got 2)
PASS  drain completed with both replicas Running on the remaining agent (got 2)
FAIL  after the restart the replicas are spread again (expected 2, got 1)
PASS  killed node reported NotReady/Unknown (got yes)
PASS  replacement replica Ready on the surviving agent (got 1)

| phase | requests | failed | failure rate | failed window (s) |
|---|---:|---:|---:|---:|
| baseline | 94 | 0 | 0.0% | 0 |
| 1 graceful pod delete | 98 | 0 | 0.0% | 0 |
| 2 node drain (PDB) | 235 | 4 | 1.7% | 35 |
| 3 hard node loss | 186 | 107 | 57.5% | 91 |

hard node loss: replacement replica Ready 91 s after the kill

PASS  no failed requests at baseline (got 0)
FAIL  no failed requests through the node drain (PDB) (expected 0, got 4)

graceful pod delete: 0 failed requests; hard node loss: 107 failed requests, recovered in 91 s

6 passed, 2 failed
