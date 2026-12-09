# enrichment

**Built in:** Phase 3 · **Language:** Python · **Role:** the assessment engine

Turns raw host telemetry into **explainable findings**, reading only local stores
(no internet). For each asset it pulls the latest host state from TimescaleDB and
runs three assessment domains against the local feed mirror in Postgres, writing
findings (and an asset inventory) back to Postgres.

```
TimescaleDB (host state) ─┐
                          ├─▶ matcher + 3 domains ─▶ findings (Postgres)
Postgres mirror (NVD/EPSS/KEV) ─┘
```

## Domains

| Domain | What it checks | Output |
|--------|----------------|--------|
| **application** | each osquery package `(name, version)` → matched CVEs via `pkg_product_alias` + version-range; enriched with CVSS + EPSS + KEV | one finding per asset×CVE×package |
| **system** | rule-based hardening gaps (auditd, host firewall, auto-updates, insecure services) — CIS-flavoured | one finding per failed rule |
| **network** | exposed sensitive ports + suspicious egress (e.g. :4444) from flow telemetry | one finding per asset×port |

Every finding carries `evidence` (matched range, CVSS vector, sample IPs…) so it's
**explainable**. The *composite* risk score + SHAP explanations come in Phase 5; the
`risk_score` column is reserved for it.

## Compliance engine (Phase 4)

The same engine also runs a **compliance pass**: `compliance.py` grades CIS-Benchmark +
org-policy rules against the host's osquery state → **pass / fail / partial /
not_applicable**, and `evidence.py` writes each evaluation to a **hash-chained,
append-only evidence log** (`compliance_evidence`) for tamper-evident audit. Results are
in `compliance_results`.

A record is appended when a rule's result or its observed evidence changes, and an unchanged
result is re-attested at least every `EVIDENCE_HEARTBEAT_HOURS` (default 24; 0 = every
run). It used to append ~33 records per host every 2 minutes even when nothing had changed
(~24,000 a day on the demo stack). The decision reads the latest record in the chain itself,
not the editable results table. `compliance_results.evaluated_at` still says when a result
was last confirmed. Verify the chain any time:

```
GET /compliance/summary           # per-asset score
GET /compliance/results?status=fail
GET /compliance/evidence/verify    # recomputes the hash chain; flags tampering
```

## Matching (the hard part)

`matcher.py` loads the mirror into memory and answers "which CVEs affect this
`(package, version)`?". Distro package names are mapped to upstream CPE products via
`pkg_product_alias`; versions are compared with a best-effort upstream-version
normalizer (`version.py`) — approximate for the MVP (D-019), enough to place
glibc `2.36` inside `[2.34, 2.39)` while keeping zlib `1.2.13` out of `(-inf, 1.2.12)`.

**Distro backports.** Each NVD match is then checked against the host's distro release
(osquery `os_version.codename`) in the mirror's `distro_fixes` (feed-sync `--feeds distro`),
by SOURCE package (osquery `deb_packages.source`) with exact dpkg version ordering. It is
dropped only when the distro says fixed at or below the installed version, or never
affected; otherwise it is kept and its evidence says why (`evidence.distro.verdict`:
vulnerable + `fixed_version`, no_fix_yet + the distro's triage, no_verdict,
release_not_mirrored, release_unknown). Packages are read from the agent's newest complete
inventory snapshot, so an upgrade clears its findings on the next run.

**Distro-first matching** (2026-11-29). For a host whose release the mirror covers, every CVE
the distro lists for the installed **source** package is judged directly. This is how
distro-aware scanners (Trivy, Grype) work. The old path reached a CVE only through NVD's
product name, which for distro packages meant a 17-entry hand-made alias table. NVD now
supplies the CVE's details (CVSS, CWE, description). Its version ranges still match software
the distros do not track. Findings say which path found them (`evidence.distro.matched_by`).

**Unfixed CVEs** (the distro has released no fix) are reported only when they matter
(`ENRICH_UNFIXED`):
- `significant` (default): KEV, or CVSS ≥ 7.0, or EPSS ≥ 0.1, and never one the distro itself
  rates "unimportant" / "negligible" unless it is KEV;
- `all`: every unfixed CVE, as scanners print without `--ignore-unfixed`;
- `none`: no unfixed CVEs.

**Loaded on demand.** The full mirror (430k+ CVEs) is never loaded whole. NVD ranges load per
product, distro verdicts per source package, and CVE details in batches, each the first time
an installed package needs them.

**"Not installed" needs a complete package list.** System and compliance checks only claim a
package is absent when the agent's inventory snapshot arrived whole. Otherwise the result is
unknown (no finding, compliance `not_applicable`). A package that is present is reported from
any data.

## Run

```bash
make feeds-seed   # populate the mirror first
make assess       # one-shot assessment now   (pwsh scripts/dev.ps1 assess)
```
As a service it re-assesses every `ASSESS_INTERVAL` seconds (default 120). Findings
upsert by fingerprint, so re-runs refresh rather than duplicate, and analyst-owned
`status` is never overwritten.

View results: `GET /findings`, `/assets`, `/stats/summary` on the API.
