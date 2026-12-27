"""A hole is tagged with the way it can be used, not with "public-facing" whatever it is."""
from __future__ import annotations

import os

import attack
import db
import pytest

needs_db = pytest.mark.skipif(not os.getenv("INTEL_TEST_DSN"), reason="needs a throwaway Postgres (INTEL_TEST_DSN)")

FLAWS = [  # cve, vector, tool, tagged before, technique now
    ("CVE-A", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "agent", "T1190", "T1068"),       # `mount`, wrongly tagged by the old version
    ("CVE-B", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "agent", None, "T1190"),
    ("CVE-C", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "trivy", None, "T1203"),
    ("CVE-D", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "agent", None, "T1203"),
    ("CVE-E", "AV:A/AC:L/Au:N/C:P/I:P/A:P", "agent", None, "T1210"),
    ("CVE-F", None, "agent", None, None),                                                       # not known: no guess
    ("CVE-G", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "nuclei", None, "T1190"),         # found from outside
    ("CVE-H", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "suricata", "T1210", "T1210"),    # the sensor named it itself
]


@needs_db
def test_the_way_in_is_read_from_the_vector():
    pg = db.connect(os.environ["INTEL_TEST_DSN"])
    try:
        with pg.transaction(force_rollback=True), pg.cursor() as cur:
            cur.execute("CREATE TABLE IF NOT EXISTS public.nvd_cve (cve_id text PRIMARY KEY, cvss_vector text)")
            cur.execute("CREATE TEMP TABLE nvd_cve (cve_id text PRIMARY KEY, cvss_vector text) ON COMMIT DROP")
            cur.execute("""CREATE TEMP TABLE findings (id bigserial PRIMARY KEY, asset_id text, domain text, rule_id text, title text, severity text,
                           cve_id text, source_tool text, attack text, fingerprint text) ON COMMIT DROP""")
            for cve, vector, tool, before, _ in FLAWS:
                cur.execute("INSERT INTO nvd_cve VALUES (%s, %s)", (cve, vector))
                cur.execute("""INSERT INTO findings (asset_id, domain, rule_id, title, severity, cve_id, source_tool, attack, fingerprint)
                               VALUES (NULL, 'application', 'cve.x', %s, 'HIGH', %s, %s, %s, %s)""", (cve, cve, tool, before, "tag-" + cve))
            attack.run(pg)
            cur.execute("SELECT cve_id, attack FROM findings WHERE fingerprint LIKE 'tag-%%'")
            assert {r["cve_id"]: r["attack"] for r in cur.fetchall()} == {f[0]: f[4] for f in FLAWS}
            assert attack.by_vector(pg) == 0          # a second pass changes nothing
    finally:
        pg.close()


@needs_db
def test_a_site_without_the_list_still_tags_the_rest():
    pg = db.connect(os.environ["INTEL_TEST_DSN"])
    try:
        with pg.transaction(force_rollback=True), pg.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS public.nvd_cve")
            assert attack.by_vector(pg) == 0
    finally:
        pg.close()
