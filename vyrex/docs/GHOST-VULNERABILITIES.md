# Ghost vulnerabilities: patched on disk, still running in memory (innovation A1)

When a library such as libssl is upgraded, every process that loaded it before keeps running the
**old** code until it restarts. The kernel shows the replaced file in `/proc/<pid>/maps` as
`(deleted)`.

Trivy, Grype and every package-database scanner (VYREX's own package view included) read the
package list. So they report the vulnerability as fixed: correct for the disk, wrong for what is
actually executing.

## What VYREX does

**1. Agent (`agent/col_runtime.go`, hourly with the inventory).** It reads:
- every process's executable file mappings and socket inodes;
- the listening sockets;
- the dpkg file lists, to name each mapped file's package;
- `/var/log/dpkg.log`, to find the version a process still runs: the old side of the first
  upgrade after the process started.

It ships one `runtime_package` snapshot. Processes in another mount namespace (containers) are
skipped rather than misattributed.

**2. Enrichment (`domains.assess_runtime`).** For each process still mapping a replaced file, it
matches the running version and the on-disk version with the same distro-first matcher. A
ghost is a CVE that affects the running version but not the on-disk one: exactly what the
upgrade fixed and the missing restart left open.
- It produces finding `runtime/ghost/<CVE>`, with the processes, ports, in-memory and on-disk
  versions, KEV, EPSS and the exploitation forecast.
- If dpkg.log does not say which version is running, it produces `runtime/ghost-unversioned`
  (LOW, no invented CVE).
- A ghost closes automatically once a runtime snapshot shows the process restarted. A cycle
  with no snapshot never closes it.

**3. Response.** `service_restart` is a signed, two-person action:
- the API accepts only a unit name;
- the agent restarts only names on its own allow-list (`RESTART_ALLOWED_SERVICES`);
- no shell is involved.

**4. Console.** The finding carries a "running old code" chip. Every package finding also shows
its runtime tier (A2): "not loaded", "loaded", or "loaded · listening".

## Benchmark (`bash eval/bench/ghost/run_ghost_bench.sh`)

**Setup.**
1. Debian 12.0 as released, with nginx and OpenSSH from snapshot.debian.org (2023-06-12).
2. Running nginx, sshd, a perl listener on :8080 and a sleep.
3. A full upgrade from today's bookworm and bookworm-security: 63 packages, nothing
   restarted.
4. Scans: Trivy 0.58.1 and Grype 0.122.1 on the upgraded image (offline, pinned DBs), and
   VYREX's agent inside the running host.

**Result (2026-12-01, `eval/results/ghost-20261201/`).**

| | |
|---|---|
| Processes running replaced code | nginx, sshd, perl, sleep |
| **CVEs still running that the files on disk no longer have** | **166** (190 package/CVE pairs) |
| Reported by Trivy / Grype | **0 / 0** |
| In CISA KEV | 2: CVE-2023-4911 (Looney Tunables, libc6), CVE-2023-44487 (HTTP/2 Rapid Reset, nginx) |
| In forecast #1's top 1% | 22, including CVE-2024-6387 (regreSSHion, sshd), CVE-2023-48795 (Terrapin), CVE-2024-2961 (glibc iconv), CVE-2025-15467 (OpenSSL) |
| By package | libssl3 52 · nginx 30 · libc6 20 · perl-base 17 · openssh-server 16 · Kerberos libs 8 each · libsystemd0 8 · libpcre2 7 · … |
| After restarting nginx and sshd | **37** left: libc6 and perl-base, in perl and sleep, which were not restarted |

**What the comparison shows, and what it does not.**
- **Trivy and Grype are not wrong.** They answer "which packages are installed"; the host is
  fully patched on disk. The 0 is the gap, not a scanner bug.
- **"Still running" means the vulnerable code is mapped in a live process.** Whether a given
  CVE is reachable through that process is a separate question (A2's tiers, and "loaded" does
  not mean "called").
- **On-disk counts differ by policy.** Trivy 447, Grype 446, VYREX 61: VYREX reports unfixed
  CVEs only when significant (`ENRICH_UNFIXED`). This is unrelated to the ghost comparison.

## Honest limits

- **Root required:** reading other processes' maps needs root (the agent runs privileged).
- **Containers:** processes in another mount namespace are skipped; per-container attribution
  is future work.
- **Old version unknown:** if dpkg.log has rotated past the upgrade, the running version is
  unknown. The finding says so instead of guessing.
- **Kernel not covered:** the running kernel is not a mapped file, so a kernel upgrade without
  reboot is the classic case of the same problem and needs a separate check.

---

# Runtime tiers and evidence-backed VEX (innovation A2)

The same runtime snapshot answers a broader question: **is this package's code running at all?**

**Tiers.** Every package finding gets a tier. A finding is never hidden because of its tier:

| Tier | Meaning |
|---|---|
| `installed` | No process was seen loading the package |
| `loaded` | A running process maps it |
| `listening` | A process that maps it has a network port open |
| *(empty)* | Not observed: no runtime snapshot. This is not the same as "not loaded" |

**Score.** The composite gains an **optional** factor, `runtime` (weight 0.06):
- `listening` scores 1.0, `loaded` 0.6, `installed` 0.15;
- the factor counts only when the agent observed the host, so every other finding scores
  exactly as before;
- the ten core weights and the weight-sensitivity results (C4) are untouched;
- `installed` is never 0: "not loaded" is an observation, not proof.

**OpenVEX** (`GET /assets/{host}/openvex`) produces one statement per open package CVE. It is
validated against the official OpenVEX 0.2.0 schema in the tests.

| Status | When |
|---|---|
| `affected` | The code is loaded, or it is a ghost. Comes with an action statement |
| `not_affected` (`vulnerable_code_not_in_execute_path`) | Loaded by no process in every snapshot of a full observation window (default: 140 hourly snapshots, about 6 days of a 7-day window). The impact statement gives the window |
| `under_investigation` | Anything less |

**Lab, one snapshot (the ghost host above, four services running).** Of VYREX's 61 on-disk
CVE findings:
- 31 are in packages loaded by a listening process;
- 0 are in packages loaded only by non-listening processes;
- **30 (49%) are in packages no running process loaded.**

This is a single snapshot. The plan's headline needs 7 days of hourly observation on the lab
hosts, which is the honest version of this number and is still to come.
