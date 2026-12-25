# Exposure paths: the fewest fixes that protect the crown jewels (A5)

**What it does.** It joins three things VYREX already holds: which hosts really talk to each other, which open CVEs are likely to be exploited, and which assets are critical. From these it draws the routes an attacker could take from an internet-facing host to a critical one. Then it finds the smallest set of package upgrades that cuts every route.

**How to run it.** `GET /exposure/paths` for the fleet, `GET /exposure/hosts/{id}/paths` for one host. Useful parameters: `days`, `min_rank`, `min_tier`, and `foothold` (assume a host is already breached, which is the usual question on a closed network with no internet entry). It only reads. An upgrade it suggests still goes through the two-person approval.

**How it works.** Each fix (one package on one host) is a point every path using it must cross. The smallest set that cuts all paths is a minimum vertex cut, found with max-flow (Dinic). The flow equals the size of the cut, which proves no smaller set exists for that graph. A flaw with no released fix is avoided when upgrades alone can do the job, and otherwise listed as "mitigate".

**How it is tested.** A graph solved by hand; brute force over every subset of fixes on 400 random graphs; full enumeration of paths on 150; and the endpoint on real rows. `pytest tests/test_exposure.py`.

**Measured on generated networks** (`eval/bench/exposure/generated-20261225.json`, 10 networks per size, laptop):

| Hosts | Median time | Minimum cut | Fixes needed in CVSS order |
|---|---|---|---|
| 50 | 0.02 s | 2 | 74.5 |
| 200 | 0.09 s | 13 | 718 |
| 1,000 | 0.69 s | 65.5 | 4,069 |

These networks are random, and the CVSS column is a team patching the whole estate highest score first. They show how the method behaves and must not be quoted as a saving at a real site. **The real-site figure is not yet measured (lab).**

**Limits.** Only connections the agents observed are in the graph, so "no path found" is not proof of safety. The agent sees IPv4 TCP, sampled. Path strengths are ranks used for ordering, not probabilities. Stolen passwords and misconfiguration are not modelled. The API returns these limits with every answer.
