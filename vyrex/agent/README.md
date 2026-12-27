# agent

**Built in:** Phase 2 · **Language:** Go (zero external deps) · **Target:** Linux

A lightweight, resource-capped endpoint agent. It runs a set of **collectors** and
ships the results to `ingest-edge` over **mutual TLS** using the versioned telemetry
envelope every other layer speaks. Linux-first by design (reads `/proc`, runs osquery);
Windows parity is a later roadmap item.

## Collectors

| Collector | Kind(s) emitted | Source | Status |
|-----------|-----------------|--------|--------|
| `sysinfo` | `system_info` | `/proc/stat`, `/proc/meminfo`, `/proc/loadavg`, self RSS | ✅ |
| `network` | `network_flow` | `/proc/net/tcp` (listening + established) | ✅ |
| `osquery` | `osquery_result` | shells out to `osqueryi --json` (os_version, listening_ports, deb_packages, kernel_info, logged_in_users) | ✅ (degrades if osqueryi absent) |
| `fim` | `fim_event` | polling SHA-256 + mode/owner baseline over watched paths (globs allowed); `attr` on chmod/chown (setuid); setuid/setgid-only watch on `/tmp`, `/var/tmp`, `/dev/shm` | ✅ |
| `procmon` | `process_event`, `audit_event` | Linux kernel Audit; without it the process-event connector; without that a `/proc` poll | ✅ on by default (see "Kernel audit source" and "Process starts") |
| `runtime` | `runtime_package` | `/proc/<pid>/maps` + dpkg: packages in use, ghost libraries | ✅ |
| `yara` | `yara_match` | pure-Go literal/hex IOC scan of `/tmp`, `/var/tmp`, `/dev/shm` | 🟡 off by default |
| `device` | `device_event` | `/sys/bus/usb/devices` diff (interface class: storage / keyboard); key-press **timing** of a newly attached keyboard from `/dev/input/eventN` (never key content) | ✅ FR-DET-02 (fixture-tested; lab re-enactment needs hardware) |

## Architecture

```
collectors ──Sample──▶ scheduler ──Envelope──▶ shipper ──mTLS batch POST──▶ ingest-edge
 (per-interval)        (1 goroutine each)      (bounded buffer + retry)
```

- **`Collector` interface** (`collector.go`) — `Name/Interval/Collect`. Add a source =
  add a Collector; the scheduler/shipper don't change. eBPF/YARA are wired in as
  stage-in stubs to make the extension points concrete.
- **mTLS shipper** (`shipper.go`) — batches, flushes on size/time, retries with
  exponential backoff. A bounded channel gives the agent its own back-pressure.
- **Resource caps** (`main.go`) — `GOMAXPROCS` + `debug.SetMemoryLimit`, plus
  container `cpus`/`mem_limit`. Measured: ~8 MiB RSS, ~0.1% CPU.

## Containment and its reversal (signed commands, two-person approved)

| Action | What the agent does | Reversal (FR-RSP-08) |
|---|---|---|
| `process_kill` | kills the PID | none (not reversible) |
| `file_quarantine` | moves the file to `QUARANTINE_DIR` under a unique name, mode 000, with a manifest (original path, mode, sha256) | `file_restore`: puts it back with its mode; refuses to overwrite, or to restore a file whose hash changed |
| `user_disable` | `usermod -L` | `user_enable`: `usermod -U` |
| `network_isolate` (FR-RSP-06) | loads ONE nftables table `inet vyrex_isolate` (priority -150, policy drop) that keeps only loopback, established replies, DNS to the host's resolvers, and the VYREX API + ingest addresses; refuses if nft is missing or an endpoint does not resolve; verifies the table is present | `network_release`: deletes only that table, then checks the host's ruleset (`nft -s list ruleset`) is identical to the snapshot taken before isolating |
| `service_restart` | restarts an allow-listed unit (ghost vulnerabilities) | none |
| `ip_block` | drops one address in both directions in its own nftables table `inet vyrex_block`; the kernel's own timer ends it | ends by itself, or `ip_unblock` |
| `session_pause` | stops (SIGSTOP) every process of one login session | ends by itself, or `session_resume` |
| `file_rollback` | puts the kept copy of a changed configuration file back, if the file is still the version people saw (`MEND_PATHS`) | `rollback_undo` |
| `reflex_arm` | keeps a standing order: do one of the two timed actions when a decoy is opened or the recorder is attacked, also without the server | ends by itself, or `reflex_disarm` |
| `drill` | reports a harmless marker event for a fire drill | none needed |

Only `ip_block`, `session_pause`, ending one of them early and a drill can be signed without two people. The first two end by themselves (docs/AUTONOMOUS-DEFENSE.md, D-083). The agent refuses to block what the host needs (itself, gateway, DNS, the VYREX server, `DEFENSE_NEVER_BLOCK`) and to freeze a session that runs a service or belongs to an account in `DEFENSE_NEVER_PAUSE`. With every poll it tells the server which of the two it could not do, and why (`X-Agent-Cannot`). Results and notes that the server could not take are kept on disk and sent again. `RESPONSE_WAIT_SEC` lets the server hold a poll open, so that a command arrives at once.

A reversal is requested against the original (`params.reverses = <action id>`); the server copies
the target from the original and links both actions in the audit chain. Real-kernel test (a
privileged throwaway container on the compose network): `bash scripts/lab/isolate-lab.sh`;
measured 2026-12-17: 3/3 internet addresses cut, the API still reachable, ruleset restored
exactly.

## Run

```bash
make agent-run                 # build + launch against the local stack
pwsh scripts/dev.ps1 agent-run # Windows
docker compose logs -f agent   # watch it collect + ship
```

Trigger a FIM event:
```bash
docker compose exec agent sh -c 'echo x >> /watch/test.sh'   # next scan emits a fim_event
```

## Config (env)

Identity: `AGENT_ID`, `AGENT_HOST_ID`. Shipping: `INGEST_URL`, `INGEST_AGENT_TOKEN`,
`CA_CERT`, `CLIENT_CERT`, `CLIENT_KEY`, `AGENT_BATCH_SIZE`, `AGENT_FLUSH_SEC`.
Toggles: `ENABLE_SYSINFO|NETWORK|OSQUERY|FIM|PROCMON|YARA|DEVICE` (`ENABLE_EBPF` is the old name for `ENABLE_PROCMON`). `ENABLE_AUDIT` (true): the kernel audit source; `AUDIT_READ_PATHS`, `AUDIT_WRITE_PATHS` add paths to watch. Procmon: `PROCMON_INTERVAL_SEC` (1, how often queued exec events are shipped), `PROCMON_POLL_SEC` (5, fallback poll). Device: `DEVICE_INTERVAL_SEC` (2), `DEVICE_KEY_WINDOW_SEC` (30). Intervals:
`*_INTERVAL_SEC`; package/OS inventory: `OSQUERY_INVENTORY_INTERVAL_SEC` (default 3600, whole package list with source package, sent as one numbered snapshot). FIM: `FIM_PATHS` (default: `/etc`, root's and users' `.ssh`, `.bashrc`, `.profile`, `/var/spool/cron`, `/usr/local/bin`, `/usr/bin`, `/usr/sbin`), `FIM_MAX_FILES` (per path; files over it are counted in the `fim_files_unwatched` metric). `FIM_SETID_PATHS` (default `/tmp,/var/tmp,/dev/shm`): busy directories that are only stat'ed, never hashed; a file there that gains setuid/setgid (or is created with it) is reported as `attr` with its mode. Content changes and deletions there are not reported. Caps: `AGENT_MAX_PROCS`,
`AGENT_MEM_LIMIT_MB`.

### Kernel audit source (NFR-VAL-02, DECISIONS D-073)

The agent speaks to the Linux audit subsystem itself, over netlink and in plain Go: no `auditd`,
no kernel module, no eBPF. It reports:

- every program start as a `process_event`, complete even for a process that lives a
  millisecond, with all arguments, the chain of parent programs (`lineage`), the account that
  logged in (`login_user`, kept through `sudo` and `su`) and the login session;
- as `audit_event`: who read a credential file, who wrote a file that matters (accounts, sudo,
  PAM, cron, systemd, shell start-up files, SSH keys, logs, system programs), outbound
  connections and listening ports with the program behind them, one program contacting many
  ports, raw and packet sockets, eBPF programs, ptrace, memory written into another process, kernel modules, `memfd`, setuid bits,
  namespaces, mounts, clock and host name changes, and the login and account records that PAM
  and the account tools write.

How it behaves on a real host:
- **It never slows the host.** `backlog_wait_time` is set to 0: if the agent falls behind, the
  kernel drops audit records and counts them, and the agent ships the count
  (`audit_records_lost`).
- **It works beside `auditd`.** If an audit daemon is registered, the agent only adds its rules
  and listens on the read-only multicast group. Otherwise it registers itself. Its rules carry
  the key prefix `vyrex-` and are removed when it stops.
- **It notices when it is being blinded.** If someone switches auditing off (`auditctl -e 0`),
  throttles it, or removes the agent's rules (`auditctl -D`), the agent reports `sensor_tamper`
  with the login that did it and puts everything back within a second. A check every 5 s covers
  changes the kernel does not announce. It cannot undo a locked configuration (`auditctl -e 2`);
  that is reported once and lasts until the host restarts.
- **Silencing it leaves a trace.** When it is stopped, it first sends what it still holds, which
  includes the command that stopped it. When it is killed, systemd starts it again after 5 s and
  it reports `sensor_tamper` / `agent_killed`. Stopping `journald` does not affect it.
- To use `auditd` as well, let it start first (the unit is ordered after it). The kernel accepts
  one registered daemon, so an `auditd` started later fails until the agent is restarted after it.
- **It does not report itself**, nor the files that `dpkg` and `rpm` unpack under `/usr`.
- It needs CAP_AUDIT_CONTROL and CAP_AUDIT_READ (granted by the unit) and the initial PID
  namespace, so it runs on hosts and VMs but not inside an ordinary container. Without it the
  agent falls back to the connector described below, and the log line `procmon source` says so.
- On systemd hosts `journald` also copies audit records into the journal. If that is not wanted:
  `systemctl mask --now systemd-journald-audit.socket`.

Not visible: commands that a shell carries out itself (`history -c`, `unset HISTFILE`) when they
arrive on standard input, because no program is started. They are seen when given as `sh -c '...'`
or when they touch a watched file.

`vyrex-agent record` prints the envelopes as JSON lines instead of shipping them, for testing
rules against a real host.

### Process starts without audit (item 49)

`procmon` subscribes to the kernel's process-event connector (`NETLINK_CONNECTOR`,
`CN_IDX_PROC`) and reads `/proc/<pid>` as soon as an exec event arrives. Short-lived commands
(`cat /etc/shadow`, a one-line reverse shell) are therefore reported. Each `process_event`
carries `name`, `cmdline` (up to 8 KiB), `exe`, `cwd`, `user`/`uid`, and the parent's
`parent_name`, `parent_exe` and `parent_cmdline`. These map onto the Sigma Linux
`process_creation` fields (`services/intel-enricher/sigma_pipeline.py`).

The connector needs three things:
- CAP_NET_ADMIN, which the unit grants;
- the initial PID namespace. The kernel silently ignores listeners in any other namespace, so
  the agent checks rather than trusts. A container agent needs `--pid=host`;
- a kernel built with `CONFIG_PROC_EVENTS`. Ubuntu, Debian and RHEL kernels are; Docker
  Desktop's LinuxKit kernel is not.

Without the connector the collector falls back to diffing `/proc` every `PROCMON_POLL_SEC`. That
misses most processes that start and exit between two polls. The agent log line
`procmon source procmon_mode=...` says which source is running, and why.

Measure capture on a host:
`VYREX_PROCMON_LIVE=1 go test -run LiveCapture -v .`, as root or in
`docker run --pid=host --cap-add NET_ADMIN`.

Every telemetry kind the agent emits has a contract sample (`contract_test.go`). The edge suite
validates each one against the schema the edge enforces. Before item 49, `process_event` and
`runtime_package` envelopes were rejected at admission.

### Removable media and keystroke injection (FR-DET-02)

`col_device.go` diffs the USB device list every 2 s and reports each attach/detach with the
class of every interface, so a stick that is also a keyboard (the BadUSB shape) shows both.
When a keyboard appears, the agent reads its evdev node for 30 s and keeps only the times of
key presses: count, median and minimum gap. At least 15 presses with a median gap under 25 ms
is flagged as `injection_suspected`; people rarely sustain gaps under 60 ms. The schema
rejects any extra payload field, so key content cannot be shipped even by a modified agent.
`services/intel-enricher/devices.py` turns the events into findings:
- `dev.keystroke_injection`: CRITICAL, T1200;
- `dev.composite_storage_hid`: HIGH, T1200;
- `dev.usb_storage`: MEDIUM, T1091;
- `dev.new_keyboard`: LOW, context.

The hardened unit allows `DeviceAllow=char-input r` for this (exposure 3.4).

Limits:
- Polling can miss a device plugged in and out within 2 s.
- A payload typed before the poll that sees the keyboard is not timed.
- A udev/netlink listener closes both gaps without changing the Collector contract.

See [../docs/DECISIONS.md](../docs/DECISIONS.md) D-015…D-017 for rationale (polling FIM,
osqueryi vs Thrift, dual-layer resource caps).

## Decoy files

`DECOY_FILES=/home/deploy/.aws/credentials=aws,/srv/app/.env=env` makes the agent plant files that look worth stealing and report any program that touches one. Kinds: `aws`, `pgpass`, `env`, `sshkey`. Off by default.

- An existing file is never overwritten. The secrets inside are random and unlock nothing.
- Reads are seen through the kernel audit stream. Without it (`ENABLE_AUDIT=false`, or another audit daemon owns the stream) only a changed or deleted decoy is noticed, and the console says so.
- A touch raises the critical finding "Decoy File Touched". What follows depends on the level of autonomous defense: by default two people are asked.
- Exclude the decoy's path from backup and antivirus programs that read every file.
- To remove a decoy, take it out of `DECOY_FILES`, restart the agent and delete the file.
