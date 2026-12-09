# Vulnerability matching: VYREX vs Trivy vs Grype

*Run 2026-11-29. Reproduce with `bash eval/bench/run_bench.sh <dir>`. Raw result:
`eval/bench/report-20261129.json`; exact package lists: `eval/bench/inputs-20261129/`.*

## Question

Does VYREX's air-gapped matcher find the same OS-package vulnerabilities as the two most
widely used open-source container scanners, on the same machines?

## Method

- **Four real images**, chosen to cover patched and unpatched hosts on both supported
  distro families:
  - Debian 12 and Ubuntu 22.04, each fully updated on 2026-11-29 with the same 15 common
    packages (OpenSSH, curl, sudo, systemd, perl, sqlite, gnutls, krb5, ...);
  - each distro's untouched **release-day** image (`debian:12.0`, `ubuntu:jammy-20220428`).
- **Baselines:** Trivy 0.58.1 and Grype 0.122.1. Each tool downloaded its vulnerability
  database **once** (both built on 2026-11-29), so all four images were scanned against the
  same snapshot. OS packages only.
- **VYREX** ran its production matcher (`services/enrichment/matcher.py`, the same code that
  assesses live hosts) over the exact package list each scanner saw. It used the local
  mirror:
  - all of NVD: **433,490 CVEs, 2.16 million affected ranges**;
  - Debian and Ubuntu fix verdicts for 5 releases (~200k).
- **Unit of comparison:** a (CVE, binary package) pair. Two classes are compared separately,
  because the tools handle them differently:
  - **fixable**: the distro has released a fix that is not installed;
  - **unfixed**: no fix has been released yet.
- **Reference:** neither scanner is ground truth. Where Trivy and Grype agree, that is the
  strongest available reference, so **recall is measured against their intersection and
  precision against their union.** Every disagreement was read by hand.

## Results

### Fixable vulnerabilities: the ones an analyst can act on

| Image | Packages | VYREX | Trivy | Grype | All three agree |
|---|---|---|---|---|---|
| Debian 12, fully updated | 146 | **0** | 0 | 0 | — |
| Ubuntu 22.04, fully updated | 143 | **0** | 0 | 0 | — |
| Debian 12.0, release day | 88 | **142** | 142 | 142 | 142 |
| Ubuntu 22.04, release day | 101 | **441** | 441 | 441 | 441 |

**Recall 1.000 and precision 1.000 against both scanners on every image:** identical
(CVE, package) sets. VYREX does this offline, from a mirror any air-gapped site can carry in.
Across both runs that is 8 images and 1,108 fixable vulnerabilities, every one matched.

### Held-out validation: images the rules were never tuned on

Run on 2026-11-30, after all the fixes below and with **no further code change**:
- **Images:** Debian 13 and Ubuntu 24.04, fully updated, plus their release-day images
  (`debian:13.0`, `ubuntu:noble-20240423`).
- **Scanners:** the same database snapshots as above.
- **Data:** `eval/bench/report-heldout-20261130.json` and `eval/bench/inputs-heldout-20261130/`.

| Image | Packages | VYREX | Trivy | Grype | All three agree |
|---|---|---|---|---|---|
| Debian 13, fully updated | 137 | **0** | 0 | 0 | — |
| Ubuntu 24.04, fully updated | 145 | **0** | 0 | 0 | — |
| Debian 13.0, release day | 78 | **274** | 274 | 274 | 274 |
| Ubuntu 24.04, release day | 90 | **251** | 251 | 251 | 251 |

Identical fixable sets again: recall and precision 1.000 against both scanners. Unfixed CVEs:
VYREX's list again contains Grype's on every image (509/509, 183/183, 198/198, 74/74), and no
unconfirmed NVD-only match remained. Before the change, the NVD-only matcher produced 223
false matches on the fully updated Debian 13 and 255 on the fully updated Ubuntu 24.04.

### Unfixed CVEs: where VYREX deliberately differs

| Image | VYREX, all | Grype | Trivy | VYREX ⊇ Grype? | VYREX reported (default policy) |
|---|---|---|---|---|---|
| Debian 12, updated | 635 | 626 | 627 | yes (626/626) | **73** |
| Ubuntu 22.04, updated | 188 | 187 | 63 | yes (187/187) | **55** |
| Debian 12.0, release day | 237 | 232 | 233 | yes (232/232) | **31** |
| Ubuntu 22.04, release day | 113 | 112 | 34 | yes (112/112) | **24** |

- **Completeness:** VYREX knows every unfixed CVE Grype does, on every image.
- **Reporting:** it reports only the ones that matter (`ENRICH_UNFIXED=significant`):
  - KEV, or CVSS ≥ 7.0, or EPSS ≥ 0.1;
  - never an issue the distro's own security team rated unimportant, negligible or minor
    ("no DSA"), unless it is KEV.
- **Effect:** on a fully patched Debian 12 that is **635 → 73 (−88%)**. The other 562 are
  still visible with `ENRICH_UNFIXED=all`.

This is a prioritisation choice, not a detection gap. Printing 635 unfixable items for a
fully patched server is the alert fatigue a SOC platform exists to reduce.

### Before and after this work

The matcher used to check NVD's upstream version ranges only, through a 17-entry
package-to-product table. Run that way against the same full mirror, on the same images:

| Image | Old: NVD-range matches | New: fixable | New: reported in total |
|---|---|---|---|
| Debian 12, updated | 343 | 0 | 73 |
| Ubuntu 22.04, updated | 454 | 0 | 55 |
| Debian 12.0, release day | 112 | 142 | 173 |
| Ubuntu 22.04, release day | 192 | 441 | 465 |

The old approach was wrong in **both** directions:
- **False positives on patched hosts:** 343 on a fully updated Debian 12.
- **Real vulnerabilities missed on unpatched ones:** 192 matches against 441 real fixable
  vulnerabilities on Ubuntu's release-day image.

## What the benchmark caught in VYREX, and the fixes it drove

The benchmark was run before it was written up, and it changed the code four times. Each fix
has a test written as the failure it prevents (`services/enrichment/tests/`).

1. **Wrong version compared on Ubuntu.** Canonical's OVAL compares the *binary* package
   version; Debian's tracker publishes *source* versions. VYREX compared source versions for
   both. Ubuntu's `bsdutils` binary carries an epoch its source lacks, so long-fixed
   util-linux CVEs came back: **56 false findings on the fully updated Ubuntu.** Fixed: the
   compared version is now chosen per distro.
2. **An epoch that belongs to a sibling binary.** Canonical publishes one fix version per
   source package, and for util-linux it carries `bsdutils`' epoch (`1:2.37.2-4ubuntu2`).
   The fix is unreachable for siblings such as `libblkid1` (no epoch), which left **48
   more.** Fixed: on Ubuntu, a fix epoch that the installed binary does not have is dropped.
3. **Product-name collisions in NVD.** With the full mirror, NVD records for *other*
   software with the same product name matched distro packages:
   - uutils' Rust `coreutils` (20 CVEs against GNU coreutils);
   - node-tar against GNU tar;
   - Plotly Dash against the `dash` shell;
   - a Cloudflare zlib fork against zlib.

   Fixed two ways:
   - when the distro files the CVE under a **different** source package, that is positive
     evidence and the match is dropped (`other_package`);
   - when the distro has listed nothing for a CVE public for over 30 days
     (`DISTRO_LAG_DAYS`), its silence is taken as its answer (`distro_silent`).

   CVEs newer than that, and anything in KEV, are still reported, because the distro may
   not have triaged them yet. Trivy and Grype ignore NVD for distro packages altogether.
4. **Version-less NVD records on old CVEs** (curl CVE-2013-2617, glibc CVE-2010-4756,
   OpenSSH CVE-2007-2768). These records match every version ever released. The 30-day
   silence rule removes them as well.

**After the fixes, the fixable sets were identical on all four images, and no unconfirmed
NVD-only match remained.**

## How to read this honestly

- **Agreement is not truth.** Matching two scanners that read the same distro trackers
  shows VYREX reads those trackers correctly; it does not prove the trackers are complete.
- **Four images, two distro families,** OS packages only. RPM distributions, language
  packages (pip, npm, ...) and the Linux kernel's own CVEs are out of scope. Kernel packages
  are matched like any other, but no kernel-specific logic was tested.
- **Container images, not full servers.** The package sets are realistic but smaller than
  a typical host (88–146 packages).
- **Trivy shows fewer unfixed Ubuntu CVEs** than Grype and VYREX (63 vs 187 on updated
  22.04). Trivy appears to drop some Ubuntu triage states; this was not investigated further.
- **The unfixed policy is a judgement.** It is explicit, configurable and stated above; the
  complete list is always one setting away.
- **The rules that came out of this benchmark** (items 1–4) were tuned on the first four
  images. The held-out run on four images they had never seen (Debian 13, Ubuntu 24.04)
  agreed exactly as well, so the result is not an artefact of tuning. Both sets are still
  two distro families, and both scanners read the same upstream trackers.

## Alert volume

On the demo's three inventoried hosts, fusion groups 1,068 findings into 652 clusters (−39%),
for example one CVE on `libc6` and on `libc-bin`. With the real EPSS feed (414,215 scores)
and CVSS, the composite risk puts 946 of them in the low band and 14 high or critical, which
is the short list an analyst starts from.

## Performance

On the full mirror, one assessment cycle over all hosts takes about **2 seconds**.
Enrichment uses about **70 MB** of memory, because nothing loads whole: NVD ranges load per
product and distro verdicts per source package, as packages need them. The old matcher
loaded every NVD range into memory on every 2-minute cycle; with the full feed that is
2.16 million rows.

## Ghost column: what the running processes still have (A1, 2026-12-01)

On the benchmark images above, every tool reads the same package list, so they agree. A
package list cannot show code that is still **running** after an upgrade.

| Host | Trivy | Grype | VYREX package view | **VYREX ghosts (still running)** |
|---|---|---|---|---|
| Debian 12.0 + nginx/OpenSSH, fully upgraded, nothing restarted | 447 | 446 | 61 | **166 CVEs** (0 of them reported by Trivy or Grype) |

The first three columns are CVE findings for the files on disk; they differ by unfixed-CVE
policy. Method, per-package breakdown and limits:
[GHOST-VULNERABILITIES.md](GHOST-VULNERABILITIES.md). Reproduce:
`bash eval/bench/ghost/run_ghost_bench.sh`.
