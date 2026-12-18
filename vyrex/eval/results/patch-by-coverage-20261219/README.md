# Patch-by coverage of live CVE findings (FR-RSK-04 b2), 2026-12-19

**Clause.** "Every CVE finding shows its patch-by date."

**Result: 1,009 of 1,029 open CVE findings (98.1%) have a date, so the clause is not met.**
By CVE that is 393 of 398. Of the dated findings, 994 (384 CVEs) have a date from the model
and 15 (9 CVEs) are dated as known exploited (CISA KEV).

**The 20 findings with no date** belong to 5 CVEs, 4 findings each:

- CVE-2026-71199
- CVE-2026-71200
- CVE-2026-107364
- CVE-2026-107884
- CVE-2026-118380

Only the Debian and Ubuntu krb5 advisories (`distro_fixes`) know these CVEs. They have no
NVD, EPSS or KEV record in the mirror, so the curve models have no features to score and
`exploit-predict` gives them no date. It does not invent one. The console shows no
"patch by" chip on these findings.

**Files.**
- `coverage.sql`: the read-only query, run against the demo database (`soc_central`) on the
  date printed at the top of the output.
- `coverage.txt`: its output.

Reproduce it with:

    docker exec -i vyrex-postgres-1 psql -U soc -d soc_central < coverage.sql

**Reported from now on.** `ml/exploit_score.py::deadline_coverage` adds a `coverage` block
to `patch_by` in `exploit-predict`'s output. It gives:

- the number of finding CVEs that have a date and the number that do not;
- the cause for those without one: not in the NVD mirror, or in the mirror but outside the
  scored population;
- a sample of up to 20 IDs.

This makes the gap visible on every run. Test:
`ml/tests/test_exploit_score.py::test_deadline_coverage_reports_the_gap_and_its_cause`.

**Closing the gap (owner decision).** CVEs outside the NVD mirror need a rule of their own.
One option is a fallback date from the distro's severity, with its own `patch_by_basis` (for
example `distro_severity`), so it is never mistaken for a model date. Another is to show the
finding as "no deadline: not in the NVD mirror".
