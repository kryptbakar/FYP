# feed-sync

**Built in:** Phase 3 · **Language:** Python · **Role:** the *only* internet-facing job

Mirrors the free vulnerability feeds into the local Postgres store. Every other
service reads that mirror and **never** makes an outbound call — that's the
air-gapped design (D-018).

| Feed | Source | Mirror table |
|------|--------|--------------|
| CISA KEV | `known_exploited_vulnerabilities.json` | `kev` |
| FIRST EPSS | daily `epss_scores-current.csv.gz` | `epss` |
| NVD CVE 2.0 | incremental `lastModStartDate/EndDate` window | `nvd_cve` + `nvd_affected` |
| Exploit-DB | `files_exploits.csv` (date, Metasploit, verified, remote/web-app) | `exploit_refs` |
| PoC-in-GitHub | nomi-sec index, from codeload (`--feeds poc`) | `poc_refs` |

`pkg_product_alias` (curated) maps distro package names → upstream CPE product names.

## Modes

```bash
make feeds-seed                 # offline: load bundled fixtures (deterministic, dev/CI)
make feeds-sync                 # online: fetch live (KEV + EPSS + NVD window)
# replay a shipped cache on an air-gapped site:
docker compose --profile feeds run --rm feed-sync --feeds kev,epss,nvd --from-cache
docker compose --profile feeds run --rm feed-sync --feeds distro   # Debian/Ubuntu fix verdicts
```

Online runs also **cache** the normalized rows to a volume (`/feeds-cache`), so an
air-gapped site can carry the cache in and replay it with `--from-cache`.

## Config (env)
`POSTGRES_*`, `NVD_API_KEY` (recommended — raises NVD rate limit), `NVD_SYNC_DAYS`
(default 7), `EPSS_LIMIT`, `FEED_CACHE_DIR`.

## Fixtures
`fixtures/` holds a small, real CVE set (glibc Looney-Tunables, bash, openssl, zlib)
targeting actual Debian-bookworm packages plus EPSS scores and a KEV subset — enough to
exercise all three assessment domains offline. One KEV entry is **labelled a lab demo**
(`CVE-2023-4911`) so the KEV-enrichment join can be shown end-to-end.

## Not yet
MISP and abuse.ch (URLhaus/MalwareBazaar/ThreatFox) are approved sources but stubbed for
the MVP; they slot in as additional fetchers writing IOC tables.

## Distro fix verdicts (`--feeds distro`)

NVD ranges are upstream versions; Debian and Ubuntu fix stable releases by backporting and
bumping only the package revision, so without the distros' own verdicts every patched host
is reported vulnerable. `distro.py` mirrors them into `distro_fixes` / `distro_binaries` /
`distro_coverage`:

- **Debian:** the Security Tracker JSON (`security-tracker.debian.org/tracker/data/json`,
  ~90 MB, all releases): fixed at version X, never affected (`fixed_version` "0"), or open
  (kept with Debian's urgency / no-DSA note).
- **Ubuntu:** Canonical's per-release CVE OVAL
  (`security-metadata.canonical.com/oval/com.ubuntu.<codename>.cve.oval.xml.bz2`, ~14 MB),
  stream-parsed: fixed at version X or "may need fixing" (kept with Ubuntu's priority), plus
  each source package's binary names.

Releases: `DISTRO_RELEASES` (default `debian:bookworm,debian:trixie,ubuntu:focal,ubuntu:jammy,ubuntu:noble`).
A full sync (online or `--from-cache`) replaces each release it carries; `--seed` only
upserts its sample (real verdicts for the CVEs in `nvd_seed.json`) and never wipes a real
sync. About 200k rows / 74 MB for the default releases. OSV's per-release exports were
considered and rejected: `Debian:12` and `Ubuntu:22.04:LTS` stopped updating in Oct 2024.

## The whole NVD catalogue (`--feeds nvd --nvd-full`)

`docker compose --profile feeds run --rm feed-sync --feeds nvd --nvd-full` mirrors every
CVE (433,486 on 2026-11-29; millions of affected ranges). It streams 2,000-CVE pages, so the
feed never has to fit in memory:
- **Cache:** each page is written to `/feeds-cache/nvd-full/page-NNNNNNN.json` with its own
  SHA-256 manifest.
- **Load:** each page is bulk-loaded with `COPY`.
- **Retries:** rate-limited pages (NVD answers 403/429) are retried with backoff.
- **Resuming:** `--resume` reloads the verified cached pages and continues from there.

Air-gapped sites replay the cache with `--feeds nvd --nvd-full --from-cache`; every page is
verified before import. Pages can shift while CVEs are published during a long run, so follow
a full mirror with the usual incremental sync (`--feeds nvd`, `NVD_SYNC_DAYS`). Set
`NVD_API_KEY` for a much faster download.

## EPSS

`--feeds epss` mirrors the full daily FIRST EPSS file (414,215 CVEs on 2026-11-29, about
3 MB compressed), bulk-loaded in seconds. The feed moved from `epss.cyentia.com`, which now
redirects, to `epss.empiricalsecurity.com`. Enrichment reads each CVE's score along with its
other details, rather than loading the whole table.

The files from 30 and 90 days before are fetched as well (`epss_prev`, `epss_prev90`). The
exploitation model uses the trend, not only today's level.

## Exploit evidence for the exploitation model (`--feeds exploit,poc`)

- **`exploit`:** Exploit-DB, with each exploit's publication date, whether it is a Metasploit
  module, whether it is verified, and whether it is remote or web-app.
- **`poc`:** the PoC-in-GitHub index (about 29,700 non-fork repositories), stored with each
  repository's **creation date** only.
  - Star counts are not stored: they grow after a CVE becomes famous, so they would leak
    hindsight into the model.
  - The archive is parsed in memory, never extracted to disk.
  - Each sync replaces the table, so a deleted repository does not linger.
  - Which repositories count as evidence is decided by `ml/exploit_model.poc_filter`.

## Carried caches are signed (FR-VIN-05)

`--from-cache` imports only a cache whose `MANIFEST.json` is signed with the staging key
pinned in `FEED_SIGNING_PUBKEY`, whose files all match the manifest and are allow-listed
types, and whose feeds are not older than the last import. See `cache_auth.py` and
docs/AIRGAP.md §3. `FEED_REQUIRE_SIGNATURE=0` turns this off for development only.

