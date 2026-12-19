"""The matcher's on-demand SQL paths against a real database (a miniature mirror built in the
throwaway EV_TEST_DSN database). The unit tests elsewhere prefill the caches; these prove the
queries behind them, which is what runs against the full 430k-CVE mirror."""
from __future__ import annotations

import os

import psycopg
import pytest

import domains
from matcher import Matcher

DSN = os.environ.get("EV_TEST_DSN", "")
pytestmark = pytest.mark.skipif(not DSN, reason="needs EV_TEST_DSN (scripts/test-live.sh enrichment)")

MIRROR = """
CREATE TABLE IF NOT EXISTS nvd_cve (cve_id text PRIMARY KEY, published timestamptz, last_modified timestamptz,
  cvss_score numeric, cvss_severity text, cvss_vector text, cwe text, description text, source text, synced_at timestamptz);
CREATE TABLE IF NOT EXISTS nvd_affected (id bigserial PRIMARY KEY, cve_id text, vendor text, product text NOT NULL,
  version_start text, version_start_incl boolean DEFAULT true, version_end text, version_end_excl boolean DEFAULT true);
CREATE TABLE IF NOT EXISTS epss (cve_id text PRIMARY KEY, epss numeric, percentile numeric, score_date date);
CREATE TABLE IF NOT EXISTS kev (cve_id text PRIMARY KEY, vendor text, product text, name text, date_added date,
  due_date date, known_ransomware text, notes text);
CREATE TABLE IF NOT EXISTS pkg_product_alias (deb_name text PRIMARY KEY, product text NOT NULL);
CREATE TABLE IF NOT EXISTS distro_fixes (distro text, release text, package text, cve_id text, status text,
  fixed_version text, note text, PRIMARY KEY (distro, release, package, cve_id));
CREATE TABLE IF NOT EXISTS distro_binaries (distro text, release text, binary_name text, source text,
  PRIMARY KEY (distro, release, binary_name));
CREATE TABLE IF NOT EXISTS distro_coverage (distro text, release text, rows integer, mode text, synced_at timestamptz,
  PRIMARY KEY (distro, release));
"""


@pytest.fixture()
def conn():
    c = psycopg.connect(DSN, autocommit=True)
    c.execute(MIRROR)
    c.execute("DELETE FROM nvd_cve WHERE cve_id LIKE 'CVE-MDB-%'")
    c.execute("DELETE FROM nvd_affected WHERE cve_id LIKE 'CVE-MDB-%'")
    c.execute("DELETE FROM distro_fixes WHERE release = 'mdbrel'")
    c.execute("DELETE FROM distro_binaries WHERE release = 'mdbrel'")
    c.execute("DELETE FROM distro_coverage WHERE release = 'mdbrel'")
    c.execute("INSERT INTO nvd_cve (cve_id, cvss_score, cvss_severity, description) VALUES "
              "('CVE-MDB-1', 9.8, 'CRITICAL', 'upstream range bug'), ('CVE-MDB-2', 7.5, 'HIGH', 'distro-only bug')")
    c.execute("INSERT INTO nvd_affected (cve_id, product, version_start, version_end) VALUES "
              "('CVE-MDB-1', 'mdbprod', '1.0', '2.0')")
    c.execute("INSERT INTO pkg_product_alias VALUES ('libmdb1', 'mdbprod') ON CONFLICT DO NOTHING")
    c.execute("DELETE FROM epss WHERE cve_id LIKE 'CVE-MDB-%'")
    c.execute("INSERT INTO epss VALUES ('CVE-MDB-1', 0.42, 0.97, '2026-11-29'), ('CVE-MDB-2', 0.03, 0.5, '2026-11-29')")
    c.execute("INSERT INTO distro_coverage VALUES ('debian', 'mdbrel', 2, 'test', now())")
    c.execute("INSERT INTO distro_binaries VALUES ('debian', 'mdbrel', 'libmdb1', 'mdb')")
    c.execute("INSERT INTO distro_fixes VALUES ('debian', 'mdbrel', 'mdb', 'CVE-MDB-1', 'fixed', '1.5-1+deb1u1', NULL),"
              " ('debian', 'mdbrel', 'mdb', 'CVE-MDB-2', 'fixed', '1.5-2', NULL)")
    yield c
    c.execute("DELETE FROM distro_fixes WHERE release = 'mdbrel'")
    c.execute("DELETE FROM distro_coverage WHERE release = 'mdbrel'")
    c.close()


def test_both_paths_through_the_real_queries(conn):
    m = Matcher.load(conn)
    rel = ("debian", "mdbrel")
    hits = {x.cve_id: x for x in m.match_package("libmdb1", "1.5-1", None, rel)}
    assert hits["CVE-MDB-1"].distro["matched_by"] == "nvd" and hits["CVE-MDB-1"].distro["verdict"] == "vulnerable"
    assert hits["CVE-MDB-2"].distro["matched_by"] == "distro", "found via the source package, binary map from SQL"
    assert hits["CVE-MDB-2"].cvss_score == 7.5 and hits["CVE-MDB-2"].description == "distro-only bug"
    assert hits["CVE-MDB-1"].epss == 0.42 and hits["CVE-MDB-2"].epss == 0.03, "EPSS arrives with each CVE (no bulk load)"
    patched = m.match_package("libmdb1", "1.5-2", None, rel)
    assert [x for x in patched if not x.suppressed] == [], "fixed in the distro: nothing reported"


def test_only_the_rows_a_package_needs_are_loaded(conn):
    m = Matcher.load(conn)
    assert m.by_product == {} and m.cve_meta == {}, "nothing loaded up front"
    m.match_package("libmdb1", "1.5-1", None, ("debian", "mdbrel"))
    assert set(m.by_product) <= {"libmdb1", "mdbprod"} and set(m.cve_meta) <= {"CVE-MDB-2"}
    assert domains.assess_application("h", [{"name": "libmdb1", "version": "1.5-1"}], m, ("debian", "mdbrel"))


def test_a_fresh_install_without_a_mirror_is_reported_not_a_crash(conn):
    """K3s drill, 2026-12-19: enrichment (every 6 h) runs before the first weekly feed-sync."""
    conn.execute("CREATE SCHEMA IF NOT EXISTS fresh_install")
    conn.execute("SET search_path TO fresh_install")
    try:
        assert Matcher.load(conn).has_mirror is False          # no tables at all
        conn.execute(MIRROR)
        assert Matcher.load(conn).has_mirror is False          # tables, no rows
        conn.execute("INSERT INTO distro_coverage VALUES ('debian', 'x', 2, 'test', now())")
        assert Matcher.load(conn).has_mirror is True           # a distro feed alone is enough
    finally:
        conn.execute("SET search_path TO public")
        conn.execute("DROP SCHEMA fresh_install CASCADE")
