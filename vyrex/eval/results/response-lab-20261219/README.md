# Response labs, 2026-12-19 (laptop, throwaway containers)

| File | Command | What it shows |
|---|---|---|
| `isolate.txt` | `bash scripts/lab/isolate-lab.sh` | FR-RSP-06, FR-RSP-08: signed isolate and release over the wire. Before: 3/3 outside addresses reachable. Isolated: 0/3, while one telemetry POST (mutual TLS) and one command poll succeed. After release the nftables rule set is byte-identical. |
| `account.txt` | `bash scripts/lab/account-lab.sh` | FR-RSP-08: disable and enable three accounts on a real sshd. The old password-only lock left SSH-key sign-in working; it is now refused, and every account entry comes back identical. |

Limits: containers on one machine, Debian 12 only; disabling an account does not end sessions that are already open.
The agent command route on K3s is in `../agent-command-k3d-20261219.txt` (`bash deploy/smoke/k3d-agent-command.sh`).
