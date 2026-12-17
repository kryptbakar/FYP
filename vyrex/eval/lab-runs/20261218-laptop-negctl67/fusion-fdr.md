## Fusion clusters under a permutation null (survey Eq. 10-11)

### Live findings

1068 findings, 1047 with host + observable on 7 hosts. Component clusters match fusion's multi-source clusters: True (4 vs 4).

Claimed clusters (>= 2 independent sources): 4. Validated, selection-aware (estimated false share <= 5%): **0**. Validated by BH over the claimed clusters' p-values (Eq. 11 as written): 1.

| host | observable | sources | T | p (Eq. 10) | BH | chance clusters with >= T sources | est. false share | validated |
|---|---|---|---|---|---|---|---|---|
| lab-vm-01 | 203.0.113.45:4444 | endpoint-agent, host-logs, threat-intel | 3 | 0.006 | yes | 0.30 | 0.30 | no |
| host-lab-01 | 203.0.113.16:4444 | host-logs, threat-intel | 2 | 0.530 | no | 2.59 | 0.65 | no |
| host-lab-01 | 203.0.113.149:4444 | host-logs, threat-intel | 2 | 0.567 | no | 2.59 | 0.65 | no |
| host-lab-01 | 203.0.113.7:4444 | host-logs, threat-intel | 2 | 0.581 | no | 2.59 | 0.65 | no |

### Synthetic estate (known answer)

200 hosts, 400 peers, 30 planted two-source incidents, 300 unrelated reports per tool (agent, misp, sigma). Of 34 claimed clusters, **4 are chance coincidences** (true false share 0.12); the permutation null expects 4.1. BH over the claimed clusters validates 34, of which 4 false: it does not control the false share, because those keys were selected by forming clusters.

Claimed clusters (>= 2 independent sources): 34. Validated, selection-aware (estimated false share <= 5%): **1**. Validated by BH over the claimed clusters' p-values (Eq. 11 as written): 34.

| host | observable | sources | T | p (Eq. 10) | BH | chance clusters with >= T sources | est. false share | validated |
|---|---|---|---|---|---|---|---|---|
| h3 | 198.51.1.124:443 | endpoint-agent, host-logs, threat-intel | 3 | 0.001 | yes | 0.01 | 0.01 | yes |
| h189 | 198.51.0.183:443 | endpoint-agent, threat-intel | 2 | 0.001 | yes | 4.06 | 0.12 | no |
| h176 | 198.51.1.128:443 | endpoint-agent, threat-intel | 2 | 0.001 | yes | 4.06 | 0.12 | no |
| h7 | 198.51.0.238:443 | endpoint-agent, threat-intel | 2 | 0.001 | yes | 4.06 | 0.12 | no |
| h198 | 198.51.0.127:443 | endpoint-agent, threat-intel | 2 | 0.001 | yes | 4.06 | 0.12 | no |
| h40 | 198.51.0.57:443 | endpoint-agent, threat-intel | 2 | 0.001 | yes | 4.06 | 0.12 | no |
