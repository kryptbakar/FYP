"""FR-RSK-04 (c) publication tooling (ml/forecast_publish.py).

Pure parts run everywhere. The tag and timestamp checks need git and ssh-keygen (the host;
skipped in the ML container) and use a stand-in `ots` that behaves like the real client's
verify output, so no network is touched."""
from __future__ import annotations

import gzip
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import forecast_publish as FP  # noqa: E402

HAVE_GIT = bool(shutil.which("git") and shutil.which("ssh-keygen"))


def make_forecast(root: pathlib.Path, d="2027-01-08") -> tuple[pathlib.Path, str]:
    folder = root / d
    folder.mkdir(parents=True)
    with gzip.open(folder / "ranking.csv.gz", "wt") as fh:
        fh.write("rank,cve_id\n1,CVE-2026-0001\n")
    (folder / "meta.json").write_text(json.dumps({"forecast_date": d, "population": 2, "model_sha256": "d890fca2f0f1be12" + "0" * 48}))
    r, m = FP.sha256_file(folder / "ranking.csv.gz"), FP.sha256_file(folder / "meta.json")
    (root / "LEDGER.md").write_text(
        "| Forecast date | EPSS/feed date | CVEs ranked | ranking | meta | model |\n|---|---|---|---|---|---|\n"
        f"| {d} | {d} | 2 | `{r}` | `{m}` | `d890fca2f0f1be12…` |\n"
        "| 2027-01-15 | missed | - | - | - | - |\n")
    return folder, r


class Pure(unittest.TestCase):
    def test_ledger_parsing_skips_missed_weeks_and_reads_the_real_ledger(self):
        real = FP.parse_ledger((FP.FORECASTS / "LEDGER.md").read_text())
        self.assertEqual(real[0]["date"], "2026-12-01")
        self.assertEqual(real[0]["ranking_sha256"], "0ee1435f133be1d2279e7c9620f09fb4960865f943bc3e0099f8bcf87e10cb47")
        self.assertEqual(real[0]["model_prefix"], "d890fca2f0f1be12")
        with tempfile.TemporaryDirectory() as t:
            make_forecast(pathlib.Path(t))
            self.assertEqual([e["date"] for e in FP.parse_ledger((pathlib.Path(t) / "LEDGER.md").read_text())], ["2027-01-08"])

    def test_statement_is_canonical_and_checked_against_ledger_and_files(self):
        with tempfile.TemporaryDirectory() as t:
            root = pathlib.Path(t)
            folder, r = make_forecast(root)
            text = FP.statement(folder)
            self.assertIn(f"ranking.csv.gz sha256: {r}", text)
            self.assertIn("outcome_window: KEV additions from 2027-01-09 to 2027-04-08", text)
            (folder / FP.STATEMENT).write_text(text)
            entry = FP.parse_ledger((root / "LEDGER.md").read_text())[0]
            self.assertEqual(FP.check_statement(entry, folder), [])
            # a changed ranking file is caught, against the statement and the ledger
            with gzip.open(folder / "ranking.csv.gz", "wt") as fh:
                fh.write("rank,cve_id\n1,CVE-2026-9999\n")
            self.assertIn("STATEMENT.txt does not match the forecast files", FP.check_statement(entry, folder))

    def test_a_back_dated_meta_fails_even_if_the_ledger_hashes_it(self):
        with tempfile.TemporaryDirectory() as t:
            root = pathlib.Path(t)
            folder, r = make_forecast(root)
            (folder / "meta.json").write_text(json.dumps({"forecast_date": "2026-11-01", "population": 2,
                                                          "model_sha256": "d890fca2f0f1be12" + "0" * 48}))
            m = FP.sha256_file(folder / "meta.json")
            (root / "LEDGER.md").write_text(
                "| Forecast date | EPSS/feed date | CVEs ranked | ranking | meta | model |\n|---|---|---|---|---|---|\n"
                f"| 2027-01-08 | 2027-01-08 | 2 | `{r}` | `{m}` | `d890fca2f0f1be12…` |\n")
            (folder / FP.STATEMENT).write_text(FP.statement(folder))
            entry = FP.parse_ledger((root / "LEDGER.md").read_text())[0]
            self.assertEqual(FP.check_statement(entry, folder),
                             ["forecast_date 2026-11-01 is not the ledger date 2027-01-08"])

    def test_ots_date_parsing(self):
        self.assertEqual(FP._OTS_OK.search("Success! Bitcoin block 812345 attests existence as of 2027-01-08 UTC").group(1), "2027-01-08")


FAKE_OTS = """#!/bin/sh
# stand-in for the OpenTimestamps client: `stamp F` writes F.ots holding the date to attest;
# `verify F.ots` prints what the real client prints for a confirmed proof.
case "$1" in
  stamp) printf '%s' "${FAKE_OTS_DATE}" > "$2.ots"; echo "Submitting to remote calendars";;
  verify) d=$(cat "$2"); [ -n "$d" ] || { echo "Pending confirmation in Bitcoin blockchain"; exit 1; }
          echo "Assuming target filename is '${2%.ots}'"; echo "Success! Bitcoin block 900000 attests existence as of $d UTC";;
esac
"""


@unittest.skipUnless(HAVE_GIT, "needs git and ssh-keygen")
class WithGit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = pathlib.Path(self.tmp.name)
        self.fc = t / "forecasts"
        self.folder, _ = make_forecast(self.fc)
        bin_ = t / "bin"; bin_.mkdir()
        (bin_ / "ots").write_text(FAKE_OTS); (bin_ / "ots").chmod(stat.S_IRWXU)
        self.env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"}
        # a public repo with SSH tag signing, as the staging host would have
        self.repo = t / "public"; self.repo.mkdir()
        key = t / "k"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "vyrex-forecast", "-f", str(key)], check=True)
        (t / "allowed").write_text("vyrex@forecast " + (t / "k.pub").read_text())
        g = lambda *a: subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True)
        g("init", "-q"); g("config", "user.name", "t"); g("config", "user.email", "vyrex@forecast")
        g("config", "gpg.format", "ssh"); g("config", "user.signingkey", str(key))
        g("config", "gpg.ssh.allowedSignersFile", str(t / "allowed"))
        g("commit", "-q", "--allow-empty", "-m", "ledger")
        self.cli = lambda *a, **kw: subprocess.run([sys.executable, FP.__file__, *a, "--forecasts", str(self.fc)],
                                                   env={**self.env, **kw}, capture_output=True, text=True)

    def tearDown(self):
        self.tmp.cleanup()

    def test_full_cycle_passes_the_fit(self):
        d = "2027-01-08"
        self.assertEqual(self.cli("statement", d).returncode, 0)
        self.assertEqual(self.cli("stamp", d, FAKE_OTS_DATE=d).returncode, 0)
        r = self.cli("tag", d, "--repo", str(self.repo))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        a = self.cli("audit", "--repo", str(self.repo))
        self.assertEqual(a.returncode, 0, a.stdout + a.stderr)
        self.assertIn("1/1 forecasts pass; fit met", a.stdout)
        # a tag is never moved, a statement never rewritten with different content
        self.assertNotEqual(self.cli("tag", d, "--repo", str(self.repo)).returncode, 0)

    def test_late_timestamp_unsigned_tag_and_no_proof_fail(self):
        d = "2027-01-08"
        self.cli("statement", d)
        self.cli("stamp", d, FAKE_OTS_DATE="2027-01-09")          # the day the window opened
        subprocess.run(["git", "tag", "-a", f"forecast-{d}", "-m", (self.folder / FP.STATEMENT).read_text()],
                       cwd=self.repo, check=True, capture_output=True)   # annotated but NOT signed
        a = self.cli("audit", "--repo", str(self.repo))
        self.assertEqual(a.returncode, 1)
        self.assertIn("signature does not verify", a.stdout)
        self.assertIn("after the window opened", a.stdout)
        (self.folder / (FP.STATEMENT + ".ots")).unlink()
        self.assertIn("no timestamp proof", self.cli("audit", "--repo", str(self.repo)).stdout)

    def test_a_tag_whose_message_differs_fails(self):
        d = "2027-01-08"
        self.cli("statement", d); self.cli("stamp", d, FAKE_OTS_DATE=d)
        subprocess.run(["git", "tag", "-s", f"forecast-{d}", "-m", "something else"], cwd=self.repo, check=True, capture_output=True)
        self.assertIn("message is not the statement", self.cli("audit", "--repo", str(self.repo)).stdout)


if __name__ == "__main__":
    unittest.main()
