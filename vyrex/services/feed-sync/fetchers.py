"""Online feed fetchers — the ONLY code in the platform that calls the internet.

Each returns rows already normalized to the mirror's shape (see db.py). Raw
responses are cached to disk so an air-gapped site can ship the cache and replay
it with `--from-cache` instead of reaching out.

Verify endpoints/format before relying on them (NVD/EPSS/CISA change paths):
- NVD 2.0:  https://services.nvd.nist.gov/rest/json/cves/2.0
- EPSS CSV: https://epss.cyentia.com/epss_scores-current.csv.gz
- CISA KEV: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
"""
from __future__ import annotations

import csv
import gzip
import io
import logging
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any

import httpx

log = logging.getLogger("feed-sync.fetch")

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# FIRST EPSS moved from epss.cyentia.com (which now redirects) to empiricalsecurity.com.
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# Exploit-DB ships a master CSV; its `codes` column carries the CVE id(s) an exploit covers.
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"


def get_archive(client: httpx.Client, url: str, tries: int = 4, timeout: float = 600) -> bytes:
    """GET a large archive, retrying a dropped transfer. Forecast #1's PoC index was lost to
    one 'incomplete chunked read' on a flaky link; one retry would have saved it."""
    for k in range(tries):
        try:
            r = client.get(url, timeout=timeout, follow_redirects=True)
            r.raise_for_status()
            return r.content
        except httpx.HTTPError as e:
            if k == tries - 1 or (isinstance(e, httpx.HTTPStatusError) and e.response.status_code < 500):
                raise
            log.warning("download of %s failed (%s); retry %d/%d", url, e, k + 1, tries - 1)
            time.sleep(5 * (k + 1))
    raise RuntimeError("unreachable")


# ------------------------------------------------------------ Exploit-DB ------
def fetch_exploit_refs(client: httpx.Client) -> list[dict[str, Any]]:
    """Map CVE -> public exploit availability from the Exploit-DB master CSV.
    Each EDB row's `codes` field may list one or more CVE ids; we emit one ref per CVE."""
    r = client.get(EXPLOITDB_URL, timeout=120)
    r.raise_for_status()
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for row in csv.DictReader(io.StringIO(r.text)):
        codes = (row.get("codes") or "")
        if "CVE-" not in codes:
            continue
        edb_id = row.get("id") or ""
        title = (row.get("description") or "").strip()[:200]
        published = (row.get("date_published") or "")[:10] or None
        msf = ("metasploit" in (row.get("author") or "").lower() or "metasploit" in (row.get("tags") or "").lower()
               or (row.get("file") or "").endswith(".rb"))
        verified = (row.get("verified") or "").strip() == "1"
        remote = (row.get("type") or "").strip().lower() in ("remote", "webapps")
        for token in codes.replace(",", ";").split(";"):
            token = token.strip()
            if not token.startswith("CVE-"):
                continue
            key = (token, edb_id)
            if key in seen:
                continue
            seen.add(key)
            rows.append({"cve_id": token, "source": "exploit-db", "ref": f"EDB-{edb_id}",
                         "type": "exploit", "title": title, "published": published, "msf": msf,
                         "verified": verified, "remote": remote})
    log.info("Exploit-DB: %d CVE->exploit refs", len(rows))
    return rows


# ------------------------------------------------------- PoC-in-GitHub ------
# nomi-sec/PoC-in-GitHub indexes public GitHub repositories per CVE (one JSON file per CVE).
# The archive comes from codeload (GitHub's release CDN is not needed).
POC_URL = "https://codeload.github.com/nomi-sec/PoC-in-GitHub/tar.gz/refs/heads/master"


def parse_poc_archive(blob: bytes) -> list[dict[str, Any]]:
    """(cve, repo, created) for every NON-FORK repository. Read in memory, never extracted:
    the archive is untrusted input. Stars/forks are ignored on purpose (they accrue later)."""
    import json
    import re
    import tarfile
    rows: list[dict[str, Any]] = []
    name_re = re.compile(r"(CVE-\d{4}-\d{4,})\.json$", re.I)
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        for m in tar:
            hit = name_re.search(m.name)
            if not (m.isfile() and hit) or m.size > 20_000_000:
                continue
            try:
                repos = json.loads(tar.extractfile(m).read())
            except (ValueError, AttributeError):
                continue
            for r in repos if isinstance(repos, list) else []:
                if not isinstance(r, dict) or r.get("fork"):
                    continue
                created = r.get("created_at")
                repo = r.get("full_name") or r.get("html_url")
                if isinstance(created, str) and len(created) >= 10 and repo:
                    rows.append({"cve_id": hit.group(1).upper(), "repo": str(repo)[:300], "created": created[:10]})
    return rows


def fetch_poc_refs(client: httpx.Client) -> list[dict[str, Any]]:
    rows = parse_poc_archive(get_archive(client, POC_URL))
    log.info("PoC-in-GitHub: %d non-fork repositories", len(rows))
    return rows


# ---------------------------------------------------------------- KEV --------
def fetch_kev(client: httpx.Client) -> list[dict[str, Any]]:
    r = client.get(KEV_URL, timeout=60)
    r.raise_for_status()
    data = r.json()
    rows = []
    for v in data.get("vulnerabilities", []):
        rows.append(
            {
                "cve_id": v.get("cveID"),
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "name": v.get("vulnerabilityName"),
                "date_added": v.get("dateAdded"),
                "due_date": v.get("dueDate"),
                "known_ransomware": v.get("knownRansomwareCampaignUse"),
                "notes": v.get("notes"),
            }
        )
    log.info("KEV: %d entries", len(rows))
    return rows


# --------------------------------------------------------------- EPSS --------
def fetch_epss(client: httpx.Client, limit: int = 0) -> list[dict[str, Any]]:
    r = client.get(EPSS_URL, timeout=120, follow_redirects=True)   # the "current" URL redirects to a dated file
    r.raise_for_status()
    raw = gzip.decompress(r.content).decode("utf-8", errors="replace")
    score_date = None
    rows: list[dict[str, Any]] = []
    reader = csv.reader(io.StringIO(raw))
    header_seen = False
    for line in reader:
        if not line:
            continue
        if line[0].startswith("#"):  # e.g. "#model_version:...,score_date:2026-06-01T00:00:00+0000"
            for tok in ",".join(line).split(","):
                if "score_date" in tok:
                    score_date = tok.split(":", 1)[1].strip()[:10]
            continue
        if not header_seen:  # the "cve,epss,percentile" header row
            header_seen = True
            continue
        if len(line) < 3:
            continue
        rows.append(
            {"cve_id": line[0], "epss": float(line[1]), "percentile": float(line[2]), "score_date": score_date}
        )
        if limit and len(rows) >= limit:
            break
    log.info("EPSS: %d scores (score_date=%s)", len(rows), score_date)
    # The exploitation model also uses the TREND: the scores 30 and 90 days before this file.
    if score_date:
        for days, key in ((30, "epss_prev"), (90, "epss_prev90")):
            prev = (date.fromisoformat(score_date) - timedelta(days=days)).isoformat()
            try:
                r = client.get(EPSS_URL.replace("current", prev), timeout=120, follow_redirects=True)
                r.raise_for_status()
                before = {line.split(",")[0]: float(line.split(",")[1])
                          for line in gzip.decompress(r.content).decode("utf-8", "replace").splitlines()
                          if line.startswith("CVE-") and line.count(",") >= 2}
                for row in rows:
                    row[key] = before.get(row["cve_id"])
                log.info("EPSS %s: %d earlier scores for the trend", prev, len(before))
            except (httpx.HTTPError, OSError, ValueError) as e:
                log.warning("EPSS %s unavailable (%s): trend left empty", prev, e)
    return rows


# ---------------------------------------------------------------- NVD --------
def fetch_nvd(client: httpx.Client, days: int, api_key: str | None) -> list[dict[str, Any]]:
    """Incremental NVD pull over the last `days` (lastModStartDate/EndDate window)."""
    headers = {"apiKey": api_key} if api_key else {}
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    page_size = 2000
    sleep = 0.7 if api_key else 6.5  # respect NVD rate limits
    out: list[dict[str, Any]] = []
    start_index = 0
    while True:
        params = {
            "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": page_size,
            "startIndex": start_index,
        }
        r = client.get(NVD_URL, params=params, headers=headers, timeout=120)
        r.raise_for_status()
        data = r.json()
        for item in data.get("vulnerabilities", []):
            out.append(_parse_nvd_cve(item.get("cve", {})))
        total = data.get("totalResults", 0)
        start_index += page_size
        log.info("NVD: %d/%d", min(start_index, total), total)
        if start_index >= total:
            break
        time.sleep(sleep)
    return out


def iter_nvd_pages(client: httpx.Client, api_key: str | None, start_index: int = 0,
                   page_size: int = 2000, max_retries: int = 8):
    """The WHOLE NVD catalogue, one page at a time: yields (start_index, total, rows).

    Streaming, because the full feed (430k+ CVEs in 2026) does not fit in memory as one
    list. NVD answers rate-limited calls with 403/429 (and sometimes 5xx), so each page is
    retried with backoff instead of failing a run that has been going for an hour. The
    listing is by NVD's own order; CVEs published during the run may shift page edges, so a
    full mirror is followed by the usual incremental (--nvd-days) sync."""
    headers = {"apiKey": api_key} if api_key else {}
    pause = 0.7 if api_key else 6.5
    total = None
    while total is None or start_index < total:
        for attempt in range(max_retries):
            try:
                r = client.get(NVD_URL, params={"resultsPerPage": page_size, "startIndex": start_index},
                               headers=headers, timeout=180)
                if r.status_code in (403, 429) or r.status_code >= 500:
                    raise httpx.HTTPStatusError(f"NVD {r.status_code}", request=r.request, response=r)
                r.raise_for_status()
                data = r.json()
                break
            except (httpx.HTTPError, ValueError) as e:
                wait = min(120, pause * (2 ** attempt))
                log.warning("NVD page %d: %s; retry %d in %.0fs", start_index, e, attempt + 1, wait)
                time.sleep(wait)
        else:
            raise RuntimeError(f"NVD page {start_index} failed {max_retries} times")
        total = data.get("totalResults", 0)
        rows = [_parse_nvd_cve(v.get("cve", {})) for v in data.get("vulnerabilities", [])]
        yield start_index, total, rows
        start_index += page_size
        if start_index < total:
            time.sleep(pause)


def _parse_nvd_cve(cve: dict[str, Any]) -> dict[str, Any]:
    desc = ""
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    score, severity, vector = _best_cvss(cve.get("metrics", {}))
    cwe = None
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            v = d.get("value", "")
            if v.startswith("CWE-"):
                cwe = v
                break
        if cwe:
            break
    return {
        "cve_id": cve.get("id"),
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "cvss_score": score,
        "cvss_severity": severity,
        "cvss_vector": vector,
        "cwe": cwe,
        "description": desc,
        "affected": _parse_configs(cve.get("configurations", [])),
    }


def _best_cvss(metrics: dict[str, Any]):
    for key in ("cvssMetricV31", "cvssMetricV30"):
        arr = metrics.get(key)
        if arr:
            d = arr[0].get("cvssData", {})
            return d.get("baseScore"), d.get("baseSeverity"), d.get("vectorString")
    arr = metrics.get("cvssMetricV2")
    if arr:
        d = arr[0].get("cvssData", {})
        return d.get("baseScore"), arr[0].get("baseSeverity"), d.get("vectorString")
    return None, None, None


def _parse_configs(configs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    affected: list[dict[str, Any]] = []
    for cfg in configs:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable", False):
                    continue
                parts = (m.get("criteria") or "").split(":")
                if len(parts) < 6:
                    continue
                vendor, product, exact = parts[3], parts[4], parts[5]
                row = {"vendor": vendor, "product": product,
                       "version_start": None, "version_start_incl": True,
                       "version_end": None, "version_end_excl": True}
                if m.get("versionStartIncluding"):
                    row["version_start"], row["version_start_incl"] = m["versionStartIncluding"], True
                elif m.get("versionStartExcluding"):
                    row["version_start"], row["version_start_incl"] = m["versionStartExcluding"], False
                if m.get("versionEndIncluding"):
                    row["version_end"], row["version_end_excl"] = m["versionEndIncluding"], False
                elif m.get("versionEndExcluding"):
                    row["version_end"], row["version_end_excl"] = m["versionEndExcluding"], True
                if exact not in ("*", "-") and not row["version_start"] and not row["version_end"]:
                    # One named version: the range is [exact, exact], BOTH ends included.
                    # This used to set end_excl=True, i.e. [exact, exact), which contains
                    # nothing, so every CVE that NVD lists by exact version never matched.
                    row["version_start"] = row["version_end"] = exact
                    row["version_start_incl"], row["version_end_excl"] = True, False
                affected.append(row)
    return affected
