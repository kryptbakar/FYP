"""Local mirror store (PostgreSQL). feed-sync writes here; enrichment reads here.

The whole point of the air-gapped design: feed-sync is the ONLY component that
touches the internet, and it lands everything in these tables. Every other
service reads the mirror and never makes an outbound call.
"""
from __future__ import annotations

import logging
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

log = logging.getLogger("feed-sync.db")

DDL = """
CREATE TABLE IF NOT EXISTS nvd_cve (
    cve_id        text PRIMARY KEY,
    published     timestamptz,
    last_modified timestamptz,
    cvss_score    numeric,
    cvss_severity text,
    cvss_vector   text,
    cwe           text,
    description   text,
    source        text DEFAULT 'nvd',
    synced_at     timestamptz DEFAULT now()
);
ALTER TABLE nvd_cve ADD COLUMN IF NOT EXISTS cwe text;

CREATE TABLE IF NOT EXISTS nvd_affected (
    id                 bigserial PRIMARY KEY,
    cve_id             text REFERENCES nvd_cve(cve_id) ON DELETE CASCADE,
    vendor             text,
    product            text NOT NULL,
    version_start      text,
    version_start_incl boolean DEFAULT true,
    version_end        text,
    version_end_excl   boolean DEFAULT true
);
CREATE INDEX IF NOT EXISTS nvd_affected_product ON nvd_affected (product);
-- upsert_cves replaces each CVE's ranges with DELETE ... WHERE cve_id: without this index every
-- one of the ~7,000 weekly CVEs scanned all ~2.1M rows (the weekly sync took hours).
CREATE INDEX IF NOT EXISTS nvd_affected_cve ON nvd_affected (cve_id);

CREATE TABLE IF NOT EXISTS epss (
    cve_id     text PRIMARY KEY,
    epss       numeric,
    percentile numeric,
    score_date date
);

CREATE TABLE IF NOT EXISTS kev (
    cve_id             text PRIMARY KEY,
    vendor             text,
    product            text,
    name               text,
    date_added         date,
    due_date           date,
    known_ransomware   text,
    notes              text
);

-- Exploit availability mirror (Exploit-DB / Metasploit / public PoC). Turns a CVE id into
-- "is there a working exploit?" — a stronger prioritisation signal than CVSS alone, and the
-- piece the Cve-Extractor reference contributes. One CVE can have several refs.
CREATE TABLE IF NOT EXISTS exploit_refs (
    cve_id  text NOT NULL,
    source  text NOT NULL,            -- exploit-db | metasploit | github-poc | nuclei
    ref     text NOT NULL,            -- EDB-id / msf module path / PoC URL
    type    text,                     -- exploit | metasploit | poc
    title   text,
    PRIMARY KEY (cve_id, source, ref)
);
CREATE INDEX IF NOT EXISTS exploit_refs_cve ON exploit_refs (cve_id);
-- When the exploit code became public, and what kind: the exploitation model's strongest
-- signals (ml/exploit_model.py). NULL for sources that do not say.
ALTER TABLE exploit_refs ADD COLUMN IF NOT EXISTS published date;
ALTER TABLE exploit_refs ADD COLUMN IF NOT EXISTS msf boolean;
ALTER TABLE exploit_refs ADD COLUMN IF NOT EXISTS verified boolean;
ALTER TABLE exploit_refs ADD COLUMN IF NOT EXISTS remote boolean;     -- Exploit-DB type remote / webapps
-- EPSS 30 and 90 days earlier: the model uses the trend, not only today's level.
ALTER TABLE epss ADD COLUMN IF NOT EXISTS epss_prev numeric;
ALTER TABLE epss ADD COLUMN IF NOT EXISTS epss_prev90 numeric;
-- Public proof-of-concept repositories on GitHub (nomi-sec/PoC-in-GitHub), non-forks only,
-- with the date each repository was CREATED (its stars grow after exploitation is known and
-- are deliberately not stored: the model may only use what was knowable at the time).
CREATE TABLE IF NOT EXISTS poc_refs (
    cve_id  text NOT NULL,
    repo    text NOT NULL,
    created date,
    PRIMARY KEY (cve_id, repo)
);

-- Maps a distro package name (what osquery reports) to the upstream product
-- name used in NVD CPEs (what CVEs are keyed on). The hard part of CVE matching.
CREATE TABLE IF NOT EXISTS pkg_product_alias (
    deb_name text PRIMARY KEY,
    product  text NOT NULL
);

-- Distro verdicts (distro.py): has this Debian/Ubuntu release already fixed the CVE?
-- NVD ranges speak upstream versions; distros backport fixes and bump only the revision,
-- so without this every patched stable host matches NVD's "vulnerable" range forever.
CREATE TABLE IF NOT EXISTS distro_fixes (
    distro        text NOT NULL,           -- debian | ubuntu
    release       text NOT NULL,           -- codename: bookworm, jammy, ...
    package       text NOT NULL,           -- SOURCE package (glibc, not libc6)
    cve_id        text NOT NULL,
    status        text NOT NULL CHECK (status IN ('fixed', 'not_affected', 'open')),
    fixed_version text,                    -- dpkg version that carries the fix (status fixed)
    note          text,
    PRIMARY KEY (distro, release, package, cve_id)
);
CREATE INDEX IF NOT EXISTS distro_fixes_cve ON distro_fixes (cve_id);

-- Binary -> source package (Ubuntu OVAL lists these; Debian agents report the source
-- themselves via osquery's deb_packages.source).
CREATE TABLE IF NOT EXISTS distro_binaries (
    distro      text NOT NULL,
    release     text NOT NULL,
    binary_name text NOT NULL,
    source      text NOT NULL,
    PRIMARY KEY (distro, release, binary_name)
);

-- Which releases the mirror actually holds verdicts for. "No row for this CVE" means
-- something different for a covered release (the distro says nothing) than for one
-- that was never synced (we know nothing), so coverage is recorded explicitly.
CREATE TABLE IF NOT EXISTS distro_coverage (
    distro    text NOT NULL,
    release   text NOT NULL,
    rows      integer NOT NULL,
    mode      text,
    synced_at timestamptz DEFAULT now(),
    PRIMARY KEY (distro, release)
);

-- Detection content per CVE (D3, detections.py): which CVEs a Suricata rule, a Sigma rule or
-- a Nuclei probe references, and whether that content is DEPLOYED on our sensors.
CREATE TABLE IF NOT EXISTS detection_content (
    cve_id   text NOT NULL,
    source   text NOT NULL,          -- et-open | sigmahq | nuclei | suricata:<file> | sigma:<file>
    ref      text NOT NULL,          -- sid:N | Sigma rule id | template path
    kind     text NOT NULL,          -- network | host-log | scanner (a probe, not a detection)
    deployed boolean NOT NULL DEFAULT false,
    enabled  boolean NOT NULL DEFAULT true,
    title    text,
    PRIMARY KEY (cve_id, source, ref)
);
CREATE INDEX IF NOT EXISTS detection_content_cve ON detection_content (cve_id);

-- Bookkeeping: when each feed last synced and how many rows.
CREATE TABLE IF NOT EXISTS feed_sync_log (
    feed       text PRIMARY KEY,
    rows       integer,
    mode       text,
    synced_at  timestamptz DEFAULT now()
);
-- When the DATA was fetched from its source. A cache carried in today can be a month old, and
-- counting its age from the import made it read "0 days old" (2026-12-27).
ALTER TABLE feed_sync_log ADD COLUMN IF NOT EXISTS as_of timestamptz;

-- FR-VIN-05: the newest carried cache imported per feed (its as_of, from the signed
-- manifest). A cache older than this is a rollback and is refused.
CREATE TABLE IF NOT EXISTS feed_import_state (
    feed        text PRIMARY KEY,
    as_of       timestamptz NOT NULL,
    imported_at timestamptz DEFAULT now()
);
"""


def connect(dsn: str) -> psycopg.Connection:
    conn = psycopg.connect(dsn, autocommit=True)
    return conn


def ensure_schema(conn: psycopg.Connection) -> None:
    with conn.cursor() as cur:
        cur.execute(DDL)
    log.info("mirror schema ready")


def upsert_cves(conn: psycopg.Connection, cves: list[dict[str, Any]]) -> int:
    if not cves:
        return 0
    with conn.cursor() as cur:
        for c in cves:
            cur.execute(
                """
                INSERT INTO nvd_cve (cve_id, published, last_modified, cvss_score,
                                     cvss_severity, cvss_vector, cwe, description, source)
                VALUES (%(cve_id)s, %(published)s, %(last_modified)s, %(cvss_score)s,
                        %(cvss_severity)s, %(cvss_vector)s, %(cwe)s, %(description)s, %(source)s)
                ON CONFLICT (cve_id) DO UPDATE SET
                    last_modified = EXCLUDED.last_modified,
                    cvss_score    = EXCLUDED.cvss_score,
                    cvss_severity = EXCLUDED.cvss_severity,
                    cvss_vector   = EXCLUDED.cvss_vector,
                    cwe           = EXCLUDED.cwe,
                    description   = EXCLUDED.description,
                    synced_at     = now()
                """,
                {"source": "nvd", "cwe": None, **c},
            )
            # Replace affected ranges for this CVE.
            cur.execute("DELETE FROM nvd_affected WHERE cve_id = %s", (c["cve_id"],))
            for a in c.get("affected", []):
                cur.execute(
                    """
                    INSERT INTO nvd_affected (cve_id, vendor, product, version_start,
                                              version_start_incl, version_end, version_end_excl)
                    VALUES (%(cve_id)s, %(vendor)s, %(product)s, %(version_start)s,
                            %(version_start_incl)s, %(version_end)s, %(version_end_excl)s)
                    """,
                    {
                        "cve_id": c["cve_id"],
                        "vendor": a.get("vendor"),
                        "product": a["product"],
                        "version_start": a.get("version_start"),
                        "version_start_incl": a.get("version_start_incl", True),
                        "version_end": a.get("version_end"),
                        "version_end_excl": a.get("version_end_excl", True),
                    },
                )
    return len(cves)


def bulk_load_cves(conn: psycopg.Connection, cves: list[dict[str, Any]]) -> int:
    """upsert_cves for thousands at a time (the full NVD mirror): COPY into temp tables, then
    one upsert and one affected-range replacement per page, in a single transaction."""
    if not cves:
        return 0
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("""CREATE TEMP TABLE _nc (cve_id text, published timestamptz, last_modified timestamptz,
                       cvss_score numeric, cvss_severity text, cvss_vector text, cwe text, description text)
                       ON COMMIT DROP""")
        cur.execute("""CREATE TEMP TABLE _na (cve_id text, vendor text, product text, version_start text,
                       version_start_incl boolean, version_end text, version_end_excl boolean) ON COMMIT DROP""")
        with cur.copy("COPY _nc FROM STDIN") as cp:
            for c in cves:
                cp.write_row((c["cve_id"], c.get("published"), c.get("last_modified"), c.get("cvss_score"),
                              c.get("cvss_severity"), c.get("cvss_vector"), c.get("cwe"), c.get("description")))
        with cur.copy("COPY _na FROM STDIN") as cp:
            for c in cves:
                for a in c.get("affected", []):
                    cp.write_row((c["cve_id"], a.get("vendor"), (a.get("product") or "").lower(),
                                  a.get("version_start"), a.get("version_start_incl", True),
                                  a.get("version_end"), a.get("version_end_excl", True)))
        cur.execute("""INSERT INTO nvd_cve (cve_id, published, last_modified, cvss_score, cvss_severity,
                                            cvss_vector, cwe, description, source)
                       SELECT DISTINCT ON (cve_id) cve_id, published, last_modified, cvss_score, cvss_severity,
                              cvss_vector, cwe, description, 'nvd' FROM _nc
                       ON CONFLICT (cve_id) DO UPDATE SET last_modified = EXCLUDED.last_modified,
                           cvss_score = EXCLUDED.cvss_score, cvss_severity = EXCLUDED.cvss_severity,
                           cvss_vector = EXCLUDED.cvss_vector, cwe = EXCLUDED.cwe,
                           description = EXCLUDED.description, synced_at = now()""")
        cur.execute("DELETE FROM nvd_affected WHERE cve_id IN (SELECT cve_id FROM _nc)")
        cur.execute("""INSERT INTO nvd_affected (cve_id, vendor, product, version_start, version_start_incl,
                                                 version_end, version_end_excl)
                       SELECT DISTINCT cve_id, vendor, product, version_start, version_start_incl,
                              version_end, version_end_excl FROM _na WHERE product <> ''""")
    return len(cves)


def bulk_load_epss(conn: psycopg.Connection, rows: list[dict[str, Any]]) -> int:
    """The full daily EPSS file (~300k CVEs) in one COPY + upsert, not 300k round trips."""
    if not rows:
        return 0
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("""CREATE TEMP TABLE _ep (cve_id text, epss numeric, percentile numeric, score_date date,
                       epss_prev numeric, epss_prev90 numeric) ON COMMIT DROP""")
        with cur.copy("COPY _ep FROM STDIN") as cp:
            for r in rows:
                cp.write_row((r["cve_id"], r["epss"], r["percentile"], r.get("score_date"), r.get("epss_prev"),
                              r.get("epss_prev90")))
        cur.execute("""INSERT INTO epss (cve_id, epss, percentile, score_date, epss_prev, epss_prev90)
                       SELECT DISTINCT ON (cve_id) cve_id, epss, percentile, score_date, epss_prev, epss_prev90 FROM _ep
                       ON CONFLICT (cve_id) DO UPDATE SET epss = EXCLUDED.epss, percentile = EXCLUDED.percentile,
                           score_date = EXCLUDED.score_date,
                           -- a historical file that failed to download must not wipe the trend
                           epss_prev = COALESCE(EXCLUDED.epss_prev, epss.epss_prev),
                           epss_prev90 = COALESCE(EXCLUDED.epss_prev90, epss.epss_prev90)""")
    return len(rows)


def upsert_epss(conn: psycopg.Connection, rows: list[dict[str, Any]]) -> int:
    if not rows:
        return 0
    with conn.cursor() as cur:
        cur.executemany(
            """
            INSERT INTO epss (cve_id, epss, percentile, score_date)
            VALUES (%(cve_id)s, %(epss)s, %(percentile)s, %(score_date)s)
            ON CONFLICT (cve_id) DO UPDATE SET
                epss = EXCLUDED.epss, percentile = EXCLUDED.percentile, score_date = EXCLUDED.score_date
            """,
            rows,
        )
    return len(rows)


def replace_kev(conn: psycopg.Connection, rows: list[dict[str, Any]]) -> int:
    """A full sync (online / --from-cache) REPLACES the table: the catalogue is the
    authority on what is in it. Upserting alone kept entries the real catalogue does not
    have (the seed once listed runc and xz), so findings stayed flagged KEV wrongly."""
    if not rows:
        raise ValueError("refusing to replace the KEV mirror with an empty catalogue")
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("DELETE FROM kev")
        n = upsert_kev(conn, rows)
    return n


def upsert_kev(conn: psycopg.Connection, rows: list[dict[str, Any]]) -> int:
    if not rows:
        return 0
    with conn.cursor() as cur:
        cur.executemany(
            """
            INSERT INTO kev (cve_id, vendor, product, name, date_added, due_date, known_ransomware, notes)
            VALUES (%(cve_id)s, %(vendor)s, %(product)s, %(name)s, %(date_added)s, %(due_date)s,
                    %(known_ransomware)s, %(notes)s)
            ON CONFLICT (cve_id) DO UPDATE SET
                name = EXCLUDED.name, due_date = EXCLUDED.due_date,
                known_ransomware = EXCLUDED.known_ransomware, notes = EXCLUDED.notes
            """,
            rows,
        )
    return len(rows)


def upsert_exploit_refs(conn: psycopg.Connection, rows: list[dict[str, Any]]) -> int:
    if not rows:
        return 0
    with conn.cursor() as cur:
        cur.executemany(
            """
            INSERT INTO exploit_refs (cve_id, source, ref, type, title, published, msf, verified, remote)
            VALUES (%(cve_id)s, %(source)s, %(ref)s, %(type)s, %(title)s, %(published)s, %(msf)s, %(verified)s,
                    %(remote)s)
            ON CONFLICT (cve_id, source, ref) DO UPDATE SET
                type = EXCLUDED.type, title = EXCLUDED.title, published = EXCLUDED.published,
                msf = EXCLUDED.msf, verified = EXCLUDED.verified, remote = EXCLUDED.remote
            """,
            [{"published": None, "msf": None, "verified": None, "remote": None, **r} for r in rows],
        )
    return len(rows)


def replace_poc_refs(conn: psycopg.Connection, rows: list[dict[str, Any]]) -> int:
    """The PoC-in-GitHub index is a full snapshot each time: replace, in one transaction.
    Like the KEV mirror, an EMPTY snapshot (a changed archive layout, a broken download) is
    refused rather than allowed to wipe the table."""
    if not rows:
        raise ValueError("refusing to replace the PoC mirror with an empty snapshot")
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("DELETE FROM poc_refs")
        with cur.copy("COPY poc_refs (cve_id, repo, created) FROM STDIN") as cp:
            for r in {(r["cve_id"], r["repo"]): r for r in rows}.values():
                cp.write_row((r["cve_id"], r["repo"], r.get("created")))
    return len(rows)


def upsert_aliases(conn: psycopg.Connection, aliases: dict[str, str]) -> int:
    if not aliases:
        return 0
    with conn.cursor() as cur:
        cur.executemany(
            """
            INSERT INTO pkg_product_alias (deb_name, product) VALUES (%s, %s)
            ON CONFLICT (deb_name) DO UPDATE SET product = EXCLUDED.product
            """,
            list(aliases.items()),
        )
    return len(aliases)


def load_distro(conn: psycopg.Connection, fixes: list[dict[str, Any]], binaries: list[dict[str, Any]],
                mode: str) -> int:
    """Store distro verdicts. A full sync (online/cache) REPLACES each release it carries,
    so verdicts the distro withdrew do not linger; --seed only upserts its sample rows and
    never wipes a release a real sync loaded."""
    releases = sorted({(r["distro"], r["release"]) for r in fixes})
    with conn.transaction(), conn.cursor() as cur:
        for d, rel in releases:
            if mode != "seed":
                cur.execute("DELETE FROM distro_fixes WHERE distro=%s AND release=%s", (d, rel))
                cur.execute("DELETE FROM distro_binaries WHERE distro=%s AND release=%s", (d, rel))
        cur.execute("CREATE TEMP TABLE _df (LIKE distro_fixes) ON COMMIT DROP")
        with cur.copy("COPY _df (distro, release, package, cve_id, status, fixed_version, note) FROM STDIN") as cp:
            for r in fixes:
                cp.write_row((r["distro"], r["release"], r["package"], r["cve_id"], r["status"],
                              r.get("fixed_version"), r.get("note")))
        cur.execute("""INSERT INTO distro_fixes SELECT DISTINCT ON (distro, release, package, cve_id) * FROM _df
                       ON CONFLICT (distro, release, package, cve_id) DO UPDATE SET
                         status = EXCLUDED.status, fixed_version = EXCLUDED.fixed_version,
                         note = EXCLUDED.note""")
        cur.execute("CREATE TEMP TABLE _db (LIKE distro_binaries) ON COMMIT DROP")
        with cur.copy("COPY _db (distro, release, binary_name, source) FROM STDIN") as cp:
            for b in binaries:
                cp.write_row((b["distro"], b["release"], b["binary_name"], b["source"]))
        cur.execute("""INSERT INTO distro_binaries SELECT DISTINCT ON (distro, release, binary_name) * FROM _db
                       ON CONFLICT (distro, release, binary_name) DO UPDATE SET source = EXCLUDED.source""")
        for d, rel in releases:
            cur.execute("SELECT count(*) FROM distro_fixes WHERE distro=%s AND release=%s", (d, rel))
            n = cur.fetchone()[0]
            cur.execute("""INSERT INTO distro_coverage (distro, release, rows, mode, synced_at)
                           VALUES (%s, %s, %s, %s, now())
                           ON CONFLICT (distro, release) DO UPDATE SET rows = EXCLUDED.rows,
                             mode = EXCLUDED.mode, synced_at = now()""", (d, rel, n, mode))
    return len(fixes)


def replace_detections(conn: psycopg.Connection, upstream: dict[str, list[dict[str, Any]]],
                       deployed: list[dict[str, Any]] | None) -> int:
    """Upstream sources are replaced one by one, and only those present in `upstream` (a source
    that failed keeps its previous snapshot). The deployed set, when given, is replaced as a
    whole: it is a scan of the local rule folders, so empty is a legitimate answer."""
    cols = ("cve_id", "source", "ref", "kind", "deployed", "enabled", "title")
    n = 0
    with conn.transaction(), conn.cursor() as cur:
        batches = []
        for source, rows in upstream.items():
            cur.execute("DELETE FROM detection_content WHERE source = %s AND NOT deployed", (source,))
            batches.append(rows)
        if deployed is not None:
            cur.execute("DELETE FROM detection_content WHERE deployed")
            batches.append(deployed)
        with cur.copy(f"COPY detection_content ({', '.join(cols)}) FROM STDIN") as cp:
            seen = set()
            for rows in batches:
                for r in rows:
                    key = (r["cve_id"], r["source"], r["ref"])
                    if key in seen:
                        continue
                    seen.add(key)
                    cp.write_row(tuple(r.get(c) for c in cols))
                    n += 1
    return n


def import_state(conn: psycopg.Connection) -> dict[str, str]:
    with conn.cursor() as cur:
        cur.execute("SELECT feed, as_of FROM feed_import_state")
        return {f: t.isoformat() for f, t in cur.fetchall()}


def record_import_state(conn: psycopg.Connection, as_of: dict[str, str]) -> None:
    """Remember the newest imported cache per feed; never moves backwards (GREATEST)."""
    with conn.cursor() as cur:
        for feed, t in as_of.items():
            cur.execute(
                """INSERT INTO feed_import_state (feed, as_of) VALUES (%s, %s)
                   ON CONFLICT (feed) DO UPDATE
                   SET as_of = GREATEST(feed_import_state.as_of, EXCLUDED.as_of), imported_at = now()""",
                (feed, t))


def record_sync(conn: psycopg.Connection, feed: str, rows: int, mode: str, as_of=None) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO feed_sync_log (feed, rows, mode, synced_at, as_of)
            VALUES (%s, %s, %s, now(), %s)
            ON CONFLICT (feed) DO UPDATE SET rows = EXCLUDED.rows, mode = EXCLUDED.mode, synced_at = now(), as_of = EXCLUDED.as_of
            """,
            (feed, rows, mode, as_of),
        )


# Silence "unused import" while keeping Jsonb handy for future evidence columns.
_ = Jsonb
