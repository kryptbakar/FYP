# Agent packaging: hardened unit and signed install (FR-AGT-02)

| File | What |
|---|---|
| `vyrex-agent.service` | systemd unit: root, but a bounded capability set and a read-only system around it |
| `check-unit.sh` | scores the unit with `systemd-analyze security --offline` in a container; fails above 4.0 |
| `systemd-analyze-security.txt` | the latest score table (2026-12-18: **3.4**, "OK"; 3.3 before FR-DET-02 allowed input devices) |
| `sign-agent.sh` | release side: `genkey` (Ed25519, OpenSSL 3) and `sign` a binary → `.sig` |
| `install-agent.sh` | installs only a binary whose signature verifies against the **pinned** key |
| `test-install.sh` | installer test in a container |
| `update-agent.sh` | (c) applies a signed release: newer versions only, health check, automatic rollback |
| `test-update.sh` | (c) update test in a container with **no network** |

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

## (c) Signed updates with no network

Release side: `sign-agent.sh release <release.key> <binary> <X.Y.Z> <out-dir>` writes the
binary, its signature, and a signed `RELEASE` file holding the version and the binary's
SHA-256. Set `AGENT_RELEASE_DIR=<out-dir>` when running `make bundle`, and the release
travels inside the offline bundle, covered by the bundle's cosign signature (FR-AIR-02).
On each host:

```sh
sudo agent-release/update-agent.sh agent-release      # from the unpacked bundle
```

`update-agent.sh` refuses the update, and leaves the running agent untouched, when:

- `RELEASE` is not signed by the pinned key;
- the binary's hash differs from the one in `RELEASE`, or the binary's own signature fails;
- the version is not newer than the installed one (`/etc/vyrex/agent-version`);
- an agent is installed but its version was never recorded.

The version check matters because a validly signed old binary with known bugs is otherwise a
perfectly signed downgrade.

It first copies the release into a private folder (mode 0700) and reads only that copy, so
files swapped in the release folder between its checks are never installed. To apply an
update, it stages the binary, re-checks the staged copy, keeps the old binary as
`vyrex-agent.prev`, swaps, restarts, and checks that the unit is active after 10 s. If that
check fails, the previous binary is put back and restarted.

The first install still goes through `install-agent.sh`, which also installs the unit. Run it on
the binary inside its signed release folder: it records the version from the signed `RELEASE`
if that names this binary. Installed from a bare binary, no version is recorded (with a
warning) and updates are refused until it is reinstalled from the release folder. Before
2026-12-19 such a host counted as 0.0.0, so its first update could be any signed version,
including a downgrade (found in review).

`./test-update.sh`, 2026-12-19: 20/20 (13/13 on 2026-12-18; the old scripts fail 5 of the 7 new
checks), in a container started with `--network none` (the test
first proves it has no DNS and no route). It covers:

- the update path 1.0.0 → 1.1.0 (the real agent binary from the `vyrex-agent` image,
  installed byte for byte) → 1.2.0 → 1.3.0;
- these cases, refused with the installed binary and version unchanged:
  - the same version again;
  - a validly signed downgrade;
  - `RELEASE` edited to claim 9.9.9;
  - a swapped binary;
  - a release signed by another key;
  - a missing `RELEASE.sig`;
- a release that fails its health check, which is rolled back to 1.2.0;
- a host installed by `install-agent.sh` (version recorded; signed downgrade refused), and one
  installed from a bare binary (no version, update refused);
- a race: `testdata/race-openssl` rewrites `RELEASE` and swaps the binary between the
  signature checks; the old updater installed the unsigned binary, the new one installs the
  signed 1.3.0.

## (d) Re-enrolment after a key compromise (FR-SEC-07 c)

`sudo ./rekey-agent.sh <kit-dir>` resets what an installed agent trusts. Use it when the
command-signing key, the agent's credential, or its certificate is stolen. The in-band
`key_trust`/`key_retire` rollover is not enough once the command key is stolen: the attacker
can add a key of their own, which survives the rollover. Full procedure:
`docs/runbooks/KEY-COMPROMISE.md`.

The kit holds:
- `command_keys.pub`: the new pinned key(s); required.
- `retire.pub`: extra keys to retire; optional.
- `ca.crt`, `agent.crt`, `agent.key`: a new mTLS identity, all three together; optional.
- `agent_api_token`: a new credential; optional.

The script does the following:
- pins only the kit's keys, clears in-band keys, and retires permanently every key the agent
  knew before;
- installs the identity and the credential;
- restarts the agent, then checks it;
- restores every file if the check fails.

A kit that fails any check changes nothing.

`sh test-rekey.sh` runs the tests in a container with no network: 20/20.
