# Detection confirmation run, v2.1 (20 December 2026)

Plan and criteria: [CONFIRMATION.md](../../../deploy/smoke/attack-sim/v2/CONFIRMATION.md). Frozen state:
commit `4fed0dd`. Both sets were run once, after that commit.

## Result

| Criterion (fixed in advance) | Result | Met |
|---|---|---|
| 1. At most 2% of `benign-fresh` commands raise MEDIUM or above | **10 of 767 = 1.3%** (95% CI 0.7 to 2.4) | yes |
| 2. At least 70% of valid `rta` scripts detected, any severity | **28 of 59 = 47.5%** (95% CI 35.3 to 60.0) | **no** |
| 3. Median time to detect at most 5 minutes | **7.5 s** (longest 11.7 s) | yes |

MEDIUM or above on `rta`: 20 of 59 (33.9%). Techniques: 17 of 32. Of all 85 attempted scripts, 53 (62.4%)
raised a finding. Empty windows: 0 of 17. Benign commands that raised a finding of any severity: 248 of
767 (32.3%).

So the false-alarm fault of the first sealed run is fixed, and a third author's attacks found a new
weakness.

## Why criterion 2 was missed

This part was written after the scripts were unsealed. It explains the number; it does not replace it.

| What the script does on the victim | Valid | Detected |
|---|---|---|
| starts at least one program | 13 | 13 |
| works only inside its own Python process | 46 | 15 |

The 31 misses:
- **26 forge packets with a raw socket** (`SOCK_RAW`): SMB "from the internet", DNS tunnelling, NFS, DHCP and
  SIP traffic. Elastic wrote them for a network sensor, and the victim had none. But the agent did not
  report that a program opened a raw socket either, and that is a gap: packet sniffers, ICMP tunnels and
  BPF backdoors do the same.
- 3 send forged firewall log lines over UDP, and 1 speaks Redis to its own loopback address. They need a
  network sensor or the log source itself.
- 1 rewrites `/etc/hosts`. The agent reported the write and no rule looked at it.

26 scripts were invalid. The selection was meant to leave out those that need Elastic's x86-64 helper,
but it knew only one of the ways to call it. 25 of the 26 raised a finding before they stopped. They are
counted only in the attempted rate.

## False alarms (10)

Two are `find -user john`, read as the password cracker John the Ripper. The others are searches for
setuid or world-writable files and for `wp-config.php`, copies into `/tmp` or with mode 666, a shell
`trap`, and one group of three weak signals.

## Earlier sets with the v2.1 rules (post-hoc)

Scored again from the recorded telemetry, to see whether narrowing the rules cost anything. These are not
results: the rules were changed after these sets had been looked at.

| Set | v2, sealed: any / MEDIUM+ | v2.1, post-hoc: any / MEDIUM+ |
|---|---|---|
| `holdout`, standard input | 40 / 26 of 45 | 41 / 26 of 45 |
| `holdout`, `sh -c` | 42 / 30 of 45 | 43 / 30 of 45 |
| `caldera`, standard input | 22 / 8 of 29 | 23 / 8 of 29 |
| `caldera`, `sh -c` | 22 / 9 of 29 | 23 / 9 of 29 |
| `benign-holdout`, MEDIUM+ | 14 of 427 (3.3%) | 5 of 427 (1.2%) |

## Files

`result.md` and `result.json` (every test, miss and rule), `runlog-*.json`, `trace.jsonl.gz`,
`findings.json`, `telemetry-counts.txt`, `detector.txt` (its one failed pass is the first, before the
database answered and before any test). The victims are clones of the same VM with the same agent binary
as in the [first sealed run](../detection-v2-20261220/README.md).

The VM login name in the evidence was replaced by `labuser`.
