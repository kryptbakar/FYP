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
| `procmon` | `process_event` | kernel process-event connector (exec, in real time), `/proc` poll fallback | ✅ on by default (see "Process starts") |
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
Toggles: `ENABLE_SYSINFO|NETWORK|OSQUERY|FIM|PROCMON|YARA|DEVICE` (`ENABLE_EBPF` is the old name for `ENABLE_PROCMON`). Procmon: `PROCMON_INTERVAL_SEC` (1, how often queued exec events are shipped), `PROCMON_POLL_SEC` (5, fallback poll). Device: `DEVICE_INTERVAL_SEC` (2), `DEVICE_KEY_WINDOW_SEC` (30). Intervals:
`*_INTERVAL_SEC`; package/OS inventory: `OSQUERY_INVENTORY_INTERVAL_SEC` (default 3600, whole package list with source package, sent as one numbered snapshot). FIM: `FIM_PATHS` (default: `/etc`, root's and users' `.ssh`, `.bashrc`, `.profile`, `/var/spool/cron`, `/usr/local/bin`, `/usr/bin`, `/usr/sbin`), `FIM_MAX_FILES` (per path; files over it are counted in the `fim_files_unwatched` metric). `FIM_SETID_PATHS` (default `/tmp,/var/tmp,/dev/shm`): busy directories that are only stat'ed, never hashed; a file there that gains setuid/setgid (or is created with it) is reported as `attr` with its mode. Content changes and deletions there are not reported. Caps: `AGENT_MAX_PROCS`,
`AGENT_MEM_LIMIT_MB`.

### Process starts (NFR-VAL-02, item 49)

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
