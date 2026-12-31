#!/usr/bin/env python3
"""Create VYREX's tables in an empty TEST database.

The API reads findings, hosts and compliance results, but other services own those tables.
test-live.sh used to copy them from the demo database, which a new machine does not have, so there
every such test failed. Here each owner creates its own tables with its own code, in
its own process (they all have a `db` module).
The API's own come last: tests that look for them before the suite starts skipped themselves.

  POSTGRES_HOST/PORT/USER/PASSWORD as for the services, POSTGRES_DB must end in `_test`.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
OWNERS = (("services/enrichment", "ensure_schema"), ("services/intel-enricher", "ensure"), ("ml", "ensure_schema"))
MAKE = """
import os, sys, psycopg
sys.path.insert(0, sys.argv[1])
import db
e = os.environ
with psycopg.connect(host=e.get("POSTGRES_HOST", "postgres"), port=e.get("POSTGRES_PORT", "5432"),
                     user=e.get("POSTGRES_USER", "soc"), password=e.get("POSTGRES_PASSWORD"),
                     dbname=e["POSTGRES_DB"]) as c:
    getattr(db, sys.argv[2])(c)
"""

if not os.environ.get("POSTGRES_DB", "").endswith("_test"):
    sys.exit("test-tables: POSTGRES_DB must name a test database (…_test)")
for folder, function in OWNERS:
    subprocess.run([sys.executable, "-c", MAKE, str(ROOT / folder), function], check=True)
subprocess.run([sys.executable, "-c", "from app import schema; schema.ensure_schema()"], cwd=ROOT / "services" / "api", check=True)
