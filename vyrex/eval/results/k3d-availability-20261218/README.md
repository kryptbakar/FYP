# k3d availability drill (2026-12-18)

`result.md` (run 2), `probe.log`, and `run1-*` (run 1) are the raw output of
`deploy/smoke/k3d-availability.sh`. Read them with this in mind.

## What it shows

API availability through a pod delete, a node drain, a rolling restart and a hard node loss
(NFR-REL-04), on a 3-node k3d cluster (1 server, 2 agents).

## What it does not show

- The line "three nodes Ready (NFR-QUA-07)" counts nodes. Nothing else in the run is
  NFR-QUA-07 evidence.
- From the rendered chart, the drill deploys only the api Deployment and its
  PodDisruptionBudget, with the container adapted to run on its own against a throwaway
  Postgres (`k3d-availability.sh`, the `helm template` extraction step).
- The full chart and `make demo` have not been run on a cluster.
