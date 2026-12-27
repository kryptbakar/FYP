"""feed-sync — mirror NVD / EPSS / CISA-KEV into the local Postgres store.

THE ONLY INTERNET-FACING JOB. Everything else reads the mirror it produces.

Feeds: kev, epss, nvd, exploit, poc (GitHub PoC index), distro (Debian/Ubuntu fix verdicts; see distro.py),
       detections (Suricata/Sigma/Nuclei content per CVE, upstream and deployed; see detections.py).

Modes:
  (default, online)  fetch live, write the mirror, and cache normalized rows to disk
  --from-cache       replay the on-disk cache (air-gapped sites ship the cache). The cache must be
                     signed on the staging host and newer than what was imported (FR-VIN-05,
                     cache_auth.py); FEED_SIGNING_PUBKEY pins the key.
  --seed             load the bundled fixtures (offline, deterministic; good for dev/CI)

Examples:
  python sync.py --seed
  python sync.py --feeds kev,epss
  python sync.py --feeds kev,epss,nvd --from-cache
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

import httpx

import cache_auth
import db
import detections
import distro
import fetchers
import integrity

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("feed-sync")

HERE = Path(__file__).parent
FIXTURES = HERE / "fixtures"
CACHE_DIR = Path(os.getenv("FEED_CACHE_DIR", "/feeds-cache"))


def dsn() -> str:
    return (
        f"host={os.getenv('POSTGRES_HOST', 'postgres')} port={os.getenv('POSTGRES_PORT_INTERNAL', '5432')} "
        f"dbname={os.getenv('POSTGRES_DB', 'soc_central')} user={os.getenv('POSTGRES_USER', 'soc')} "
        f"password={os.getenv('POSTGRES_PASSWORD', 'soc')}"
    )


# --------------------------------------------------------------- loaders -----
def load_fixture_nvd() -> list[dict]:
    return json.loads((FIXTURES / "nvd_seed.json").read_text())


def load_fixture_epss() -> list[dict]:
    rows = []
    with (FIXTURES / "epss_seed.csv").open() as f:
        for row in csv.DictReader(f):
            rows.append(
                {"cve_id": row["cve"], "epss": float(row["epss"]),
                 "percentile": float(row["percentile"]), "score_date": row.get("score_date")}
            )
    return rows


def load_fixture_kev() -> list[dict]:
    data = json.loads((FIXTURES / "kev_seed.json").read_text())
    out = []
    for v in data.get("vulnerabilities", []):
        out.append(
            {"cve_id": v["cveID"], "vendor": v.get("vendorProject"), "product": v.get("product"),
             "name": v.get("vulnerabilityName"), "date_added": v.get("dateAdded"), "due_date": v.get("dueDate"),
             "known_ransomware": v.get("knownRansomwareCampaignUse"), "notes": v.get("notes")}
        )
    return out


def load_fixture_exploit() -> list[dict]:
    data = json.loads((FIXTURES / "exploit_seed.json").read_text())
    return data.get("exploits", [])


def load_fixture_distro() -> tuple[list[dict], list[dict]]:
    data = json.loads((FIXTURES / "distro_seed.json").read_text())
    return data["fixes"], data["binaries"]


def load_aliases() -> dict[str, str]:
    return json.loads((FIXTURES / "pkg_alias_seed.json").read_text())


REFRESHED: dict[str, str] = {}      # feeds written to the cache this run -> as_of
CARRIED: dict[str, str] = {}        # what the signed manifest says about the lists that were carried in
READ_FROM_CACHE: set[str] = set()    # feeds imported from a carried cache this run


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def cache_write(name: str, rows: list[dict]) -> None:
    REFRESHED[name] = _now()
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    (CACHE_DIR / f"{name}.json").write_text(json.dumps(rows, default=str))
    # Stamp an integrity manifest so the cache can be verified after crossing the gap.
    integrity.write_manifest(CACHE_DIR, name, rows)


def cache_read(name: str) -> list[dict]:
    READ_FROM_CACHE.add(name)
    rows = json.loads((CACHE_DIR / f"{name}.json").read_text())
    # Fail closed on a tampered / unstamped cache (mirror-poisoning, THREAT-MODEL TB4).
    # Set FEED_VERIFY_CACHE=0 only to migrate a legacy cache built before manifests.
    if os.getenv("FEED_VERIFY_CACHE", "1") != "0":
        integrity.verify(CACHE_DIR, name, rows)
    return rows


def nvd_full(conn, client, mode: str, resume: bool) -> int:
    """Stream the whole NVD catalogue: each page is cached with its OWN integrity manifest
    (so a 400k-CVE cache never has to be held in memory to be verified) and bulk-loaded."""
    cdir = CACHE_DIR / "nvd-full"
    n = 0
    if mode == "cache":
        READ_FROM_CACHE.add("nvd-full")
        pages = sorted(cdir.glob("page-*.json"))
        if not pages:
            raise SystemExit(f"no NVD pages in {cdir}")
        for p in pages:
            rows = json.loads(p.read_text())
            if os.getenv("FEED_VERIFY_CACHE", "1") != "0":
                integrity.verify(cdir, p.stem, rows)
            n += db.bulk_load_cves(conn, rows)
        log.info("NVD full mirror from cache: %d CVEs from %d pages", n, len(pages))
        return n
    cdir.mkdir(parents=True, exist_ok=True)
    REFRESHED["nvd-full"] = _now()
    start = 0
    if resume:
        done = sorted(cdir.glob("page-*.json"))
        for p in done:
            rows = json.loads(p.read_text())
            integrity.verify(cdir, p.stem, rows)
            n += db.bulk_load_cves(conn, rows)
        start = len(done) * 2000
        log.info("NVD resume: %d cached pages reloaded, continuing at %d", len(done), start)
    for idx, total, rows in fetchers.iter_nvd_pages(client, os.getenv("NVD_API_KEY") or None, start):
        name = f"page-{idx:07d}"
        (cdir / f"{name}.json").write_text(json.dumps(rows, default=str))
        integrity.write_manifest(cdir, name, rows)
        n += db.bulk_load_cves(conn, rows)
        log.info("NVD full: %d/%d", min(idx + len(rows), total), total)
    return n


DEPLOYED_RULES_DIR = Path(os.getenv("DEPLOYED_RULES_DIR", "/deployed"))


def load_fixture_detections() -> list[dict]:
    return json.loads((FIXTURES / "detections_seed.json").read_text())


def by_source(rows: list[dict]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for r in rows:
        out.setdefault(r["source"], []).append(r)
    return out


def sync_detections(conn, client, mode: str) -> None:
    """D3: detection content per CVE. Never aborts the sync. The deployed scan reads the rule
    folders mounted at DEPLOYED_RULES_DIR; when nothing is mounted the deployed set is left
    as it was rather than wiped."""
    try:
        if mode == "seed":
            upstream = by_source(load_fixture_detections())
        elif mode == "cache":
            upstream = by_source(cache_read("detections"))
        else:
            upstream = detections.fetch_upstream(client)
            if upstream:
                cache_write("detections", [r for rows in upstream.values() for r in rows])
        deployed = detections.scan_deployed(DEPLOYED_RULES_DIR) if DEPLOYED_RULES_DIR.is_dir() else None
        n = db.replace_detections(conn, upstream, deployed)
        db.record_sync(conn, "detections", n, mode, _as_of("detections", mode))
        log.info("detections: %d rows (upstream sources: %s; deployed rows: %s)", n,
                 ",".join(sorted(upstream)) or "none", "not mounted" if deployed is None else len(deployed))
    except (FileNotFoundError, httpx.HTTPError, ValueError, OSError) as e:
        conn.rollback()
        log.warning("detections feed skipped (%s): the blind-spot view keeps its previous data", e)


# ------------------------------------------------- carried-cache authenticity ---
def _pinned_key() -> str:
    text = os.getenv("FEED_SIGNING_PUBKEY", "").strip()
    path = os.getenv("FEED_SIGNING_PUBKEY_FILE", "").strip()
    if not text and path and Path(path).is_file():
        text = Path(path).read_text()
    return text


def authenticate_cache(conn) -> dict | None:
    """FR-VIN-05: verify the whole carried cache BEFORE any of it is parsed. Fail closed."""
    if os.getenv("FEED_REQUIRE_SIGNATURE", "1") == "0":
        log.warning("FEED_REQUIRE_SIGNATURE=0: importing an UNAUTHENTICATED cache (development only)")
        return None
    if os.getenv("FEED_CACHE_REQUIRE_READONLY", "0") == "1" and os.access(CACHE_DIR, os.W_OK):
        raise SystemExit(f"refused: {CACHE_DIR} is writable; mount the carried media read-only")
    key = _pinned_key()
    if not key:
        raise SystemExit("refused: no pinned feed-signing key (FEED_SIGNING_PUBKEY or FEED_SIGNING_PUBKEY_FILE)")
    try:
        m = cache_auth.verify_cache(CACHE_DIR, key, db.import_state(conn))
    except cache_auth.CacheRejected as e:
        log.error("carried cache REJECTED: %s", e)
        raise SystemExit(f"refused: {e}") from e
    log.info("carried cache authentic: %d files, signed manifest of %s; feeds %s", len(m["files"]),
             m["created_at"], ", ".join(f"{k}@{v['as_of']}" for k, v in sorted(m["feeds"].items())))
    return m


def seal_cache() -> None:
    """Online (staging host): rewrite the manifest over the cache, and sign it when the
    staging key is available here. Otherwise sign it with `python cache_auth.py sign`."""
    cache_auth.write_manifest(CACHE_DIR, REFRESHED)
    key = os.getenv("FEED_SIGNING_KEY_FILE", "").strip()
    if key and Path(key).is_file():
        cache_auth.sign_cache(CACHE_DIR, Path(key))
        log.info("cache manifest written and signed (%s)", CACHE_DIR / cache_auth.SIGNATURE)
    else:
        log.warning("cache manifest written but NOT signed: sign it on the staging host "
                    "(python cache_auth.py sign %s <secret>) before carrying it in", CACHE_DIR)


def _in_cache(feed: str) -> bool:
    if feed == "nvd-full":
        return any((CACHE_DIR / "nvd-full").glob("page-*.json"))
    if feed == "nvd":
        return (CACHE_DIR / "nvd.json").exists() or _in_cache("nvd-full")
    return all((CACHE_DIR / f"{n}.json").exists() for n in (("distro", "distro_bin") if feed == "distro" else (feed,)))


def _as_of(feed: str, mode: str) -> datetime | None:
    """When this list left its source: now for a live fetch, the manifest's date for a carried one,
    nothing for the samples (nobody should read an age into them)."""
    if mode == "seed":
        return None
    if mode == "online":
        return datetime.now(timezone.utc)
    read = [f for f in ((feed, "nvd-full") if feed == "nvd" else (feed,)) if f in READ_FROM_CACHE]
    dates = [datetime.fromisoformat(CARRIED[f]) for f in read if f in CARRIED]
    return max(dates) if dates else None


def _newer(manifest: dict | None, a: str, b: str) -> bool:
    dates = {f: m.get("as_of", "") for f, m in (manifest or {}).get("feeds", {}).items()}
    return (CACHE_DIR / f"{a}.json").exists() and dates.get(a, "") > dates.get(b, "")


# ----------------------------------------------------------------- main ------
def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--feeds", default="kev,epss,nvd,exploit,poc,distro,detections",
                    help="comma list: kev,epss,nvd,exploit,poc,distro,detections")
    ap.add_argument("--seed", action="store_true", help="load bundled fixtures (offline)")
    ap.add_argument("--from-cache", action="store_true", help="replay the on-disk cache (offline)")
    ap.add_argument("--nvd-days", type=int, default=int(os.getenv("NVD_SYNC_DAYS", "7")))
    ap.add_argument("--nvd-full", action="store_true",
                    help="mirror the WHOLE NVD catalogue (paged, streamed; cache under nvd-full/)")
    ap.add_argument("--resume", action="store_true",
                    help="with --nvd-full online: reuse pages already cached and verified")
    ap.add_argument("--epss-limit", type=int, default=int(os.getenv("EPSS_LIMIT", "0")))
    args = ap.parse_args()
    feeds = {f.strip() for f in args.feeds.split(",") if f.strip()}
    mode = "seed" if args.seed else ("cache" if args.from_cache else "online")

    conn = db.connect(dsn())
    db.ensure_schema(conn)
    manifest = authenticate_cache(conn) if mode == "cache" else None
    CARRIED.clear()
    CARRIED.update({f: m["as_of"] for f, m in (manifest or {}).get("feeds", {}).items() if m.get("as_of")})

    full = args.nvd_full
    if mode == "cache":
        # What the site was given is what is loaded. A list that did not travel used to stop the
        # import with a crash halfway, and the full catalogue was ignored unless a flag asked for it.
        absent = [f for f in sorted(feeds) if not _in_cache(f)]
        for f in absent:
            log.warning("%s is not in this cache: what was loaded before stays", f)
        feeds -= set(absent)
        full = full or _in_cache("nvd-full")
        if not feeds and set(absent) - {"poc", "detections"}:      # those two are extra evidence
            raise SystemExit(f"no vulnerability list in {CACHE_DIR}: nothing was loaded")

    # Package->product aliases are our curated config, refreshed every run.
    n = db.upsert_aliases(conn, load_aliases())
    log.info("aliases: %d", n)

    client = None if mode != "online" else httpx.Client(headers={"User-Agent": "vyrex-feed-sync/0.3"})
    try:
        if "kev" in feeds:
            rows = load_fixture_kev() if mode == "seed" else (cache_read("kev") if mode == "cache" else fetchers.fetch_kev(client))
            if mode == "online":
                cache_write("kev", rows)
            # A full sync replaces the mirror (the catalogue is authoritative); --seed only upserts.
            n = db.upsert_kev(conn, rows) if mode == "seed" else db.replace_kev(conn, rows)
            db.record_sync(conn, "kev", n, mode, _as_of("kev", mode))

        if "epss" in feeds:
            if mode == "seed":
                rows = load_fixture_epss()
            elif mode == "cache":
                rows = cache_read("epss")
            else:
                rows = fetchers.fetch_epss(client, limit=args.epss_limit)
                cache_write("epss", rows)
            db.record_sync(conn, "epss", (db.upsert_epss if mode == "seed" else db.bulk_load_epss)(conn, rows), mode, _as_of("epss", mode))

        if "nvd" in feeds and full and mode != "seed":
            n = nvd_full(conn, client, mode, args.resume)
            if mode == "cache" and _newer(manifest, "nvd", "nvd-full"):
                n += db.bulk_load_cves(conn, cache_read("nvd"))      # what changed after the full catalogue was made
            db.record_sync(conn, "nvd", n, f"{mode}-full", _as_of("nvd", mode))
        elif "nvd" in feeds:
            if mode == "seed":
                rows = load_fixture_nvd()
            elif mode == "cache":
                rows = cache_read("nvd")
            else:
                rows = fetchers.fetch_nvd(client, days=args.nvd_days, api_key=os.getenv("NVD_API_KEY") or None)
                cache_write("nvd", rows)
            db.record_sync(conn, "nvd", db.upsert_cves(conn, rows), mode, _as_of("nvd", mode))

        if "exploit" in feeds:
            rows = load_fixture_exploit() if mode == "seed" else (
                cache_read("exploit") if mode == "cache" else fetchers.fetch_exploit_refs(client))
            if mode == "online":
                cache_write("exploit", rows)
            db.record_sync(conn, "exploit", db.upsert_exploit_refs(conn, rows), mode, _as_of("exploit", mode))

        if "distro" in feeds:
            if mode == "seed":
                fixes, bins = load_fixture_distro()
            elif mode == "cache":
                fixes, bins = cache_read("distro"), cache_read("distro_bin")
            else:
                fixes, bins = distro.fetch(client, distro.parse_releases(
                    os.getenv("DISTRO_RELEASES", distro.DEFAULT_RELEASES)))
                cache_write("distro", fixes)
                cache_write("distro_bin", bins)
            db.record_sync(conn, "distro", db.load_distro(conn, fixes, bins, mode), mode, _as_of("distro", mode))
            log.info("distro coverage: %s", ", ".join(f"{d}:{r}" for d, r in distro.coverage(fixes)) or "none")

        # Optional evidence for the exploitation model: it runs LAST and can never abort the
        # sync. A cache shipped before this feed existed has no poc.json, and an online fetch
        # can time out; either used to raise and stop the whole run (the distro verdicts were
        # never loaded). An empty snapshot never replaces the table (review finding).
        if "poc" in feeds and mode != "seed":       # no seed fixture: online or from the cache
            try:
                rows = cache_read("poc") if mode == "cache" else fetchers.fetch_poc_refs(client)
                if mode != "cache":
                    cache_write("poc", rows)
                db.record_sync(conn, "poc", db.replace_poc_refs(conn, rows), mode, _as_of("poc", mode))
            except (FileNotFoundError, httpx.HTTPError, ValueError, OSError) as e:
                conn.rollback()
                log.warning("poc feed skipped (%s): the exploitation model keeps its previous PoC data", e)

        if "detections" in feeds:
            sync_detections(conn, client, mode)
    finally:
        if client:
            client.close()

    if mode == "online" and REFRESHED:
        seal_cache()
    if manifest is not None:
        db.record_import_state(conn, {f: m["as_of"] for f, m in manifest.get("feeds", {}).items()
                                      if f in READ_FROM_CACHE or (f == "distro_bin" and "distro" in READ_FROM_CACHE)})

    with conn.cursor() as cur:
        cur.execute("SELECT feed, rows, mode, synced_at FROM feed_sync_log ORDER BY feed")
        for feed, rows_n, m, ts in cur.fetchall():
            log.info("mirror: %-5s rows=%-8s mode=%s at=%s", feed, rows_n, m, ts)
    conn.close()
    log.info("feed-sync done (mode=%s feeds=%s)", mode, ",".join(sorted(feeds)))


if __name__ == "__main__":
    main()
