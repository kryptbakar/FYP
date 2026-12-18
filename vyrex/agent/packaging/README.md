# Agent packaging: hardened unit and signed install (FR-AGT-02)

| File | What |
|---|---|
| `vyrex-agent.service` | systemd unit: root, but a bounded capability set and a read-only system around it |
| `check-unit.sh` | scores the unit with `systemd-analyze security --offline` in a container; fails above 4.0 |
| `systemd-analyze-security.txt` | the latest score table (2026-12-18: **3.4**, "OK"; 3.3 before FR-DET-02 allowed input devices) |
| `sign-agent.sh` | release side: `genkey` (Ed25519, OpenSSL 3) and `sign` a binary → `.sig` |
| `install-agent.sh` | installs only a binary whose signature verifies against the **pinned** key |
| `test-install.sh` | installer test in a container |

## (a) The unit

The agent is the one component that keeps root (THREAT-MODEL, accepted risks): it kills
processes, loads the nftables isolation table, locks accounts with `usermod`, and moves files
into quarantine. Root stays, but `CapabilityBoundingSet` cuts it to eight capabilities (the
unit lists each with its reason), `NoNewPrivileges`, a system-service syscall filter,
`ProtectSystem=strict` with writable paths only where a responder acts, and the kernel,
clock, hostname, devices and namespaces locked away.

Measured, 2026-12-18:
- `systemd-analyze security --offline`: exposure **3.4** (fit: ≤ 4.0; `DeviceAllow=char-input r` for FR-DET-02 cost 0.1). `./check-unit.sh`.
- Under the unit, booted by systemd in a privileged Debian trixie container, every
  responder's tool ran: `kill` of another user's process, `nft` add/list/delete of the
  isolation table, `usermod -L/-U`, moving another user's 0600 file into and out of
  quarantine, reading `/proc/1/maps` and `/etc/shadow`. The agent itself ran with 0 restarts:
  5 collectors enabled (the runtime collector read 27 process samples, which needs ptrace),
  batches spooled to `StateDirectory` while ingest was unreachable, no seccomp kill.
- Not measured here: osquery under the filter (not installed in the container). Check
  `journalctl -u vyrex-agent` for `osquery` errors on the first lab host.

Set `QUARANTINE_DIR=/var/lib/vyrex-agent/quarantine` in `agent.env`: the built-in default
`/quarantine` is outside every writable path. If a site does not use a responder, delete its
paths from `ReadWritePaths` (e.g. drop `/etc` when `user_disable` is not allowed).

## (b) Signed install

```sh
# release machine (key kept offline)
agent/packaging/sign-agent.sh genkey /secure/agent-release
agent/packaging/sign-agent.sh sign /secure/agent-release/agent-release.key dist/vyrex-agent
# each host, once, out of band: /etc/vyrex/agent-release.pub
sudo agent/packaging/install-agent.sh dist/vyrex-agent        # reads dist/vyrex-agent.sig
```

The key that verifies is never taken from beside the binary. The installer verifies, copies,
**re-verifies the copy**, then renames it into place, so the file that runs is the file that
was checked. `./test-install.sh`, 2026-12-18: 6/6. A signed binary installs; an unsigned
binary, a one-byte alteration, a binary signed by another key, a valid signature from a
different binary, and a missing pinned key are all refused, with no file left behind.
