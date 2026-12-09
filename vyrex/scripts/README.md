# scripts/

Helper scripts. Most are reached through the [Makefile](../Makefile) (`make help` lists
every target); Windows users have the same targets in `dev.ps1`.

| Script | What it does | Usual entry point |
|---|---|---|
| `demo.sh` | Brings the stack up for a demo and **proves** it works: ingest probe through the real mTLS edge (cleaned up afterwards), scoring, exploitation ranking, both hash chains, console proxy, air-gap check. Safe to re-run: never deletes data, never forces a rebuild, seeds only an empty database | `make demo` |
| `test-live.sh` | Runs the test suites that need real infrastructure (API, workers, enrichment, feed-sync, NATS, bridges, orchestrator, Go agent, Go ingest-edge) against throwaway databases and a throwaway broker, never the demo data | `bash scripts/test-live.sh all` |
| `gen-certs.sh` | Creates the development PKI for mTLS and command signing in `certs/`; issues only certificates that are missing, so it never re-keys a deployed one | `make certs` |
| `dev.ps1` | The Makefile's targets for Windows PowerShell | `pwsh scripts/dev.ps1 <target>` |
| `clone-references.sh`, `clone-references-tools.sh` | Shallow-clone the study-only reference repositories into `reference/` (gitignored, never committed) | `make clone-refs` |

`certs/` holds private keys and is gitignored; `.env` (secrets) is gitignored too. Neither
is ever committed.
