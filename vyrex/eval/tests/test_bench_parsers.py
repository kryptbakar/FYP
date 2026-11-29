"""The benchmark's readers for Trivy and Grype output (eval/bench_matcher.py). A misread
status (fixed vs unfixed) would silently skew every comparison, so the shapes are pinned."""
from __future__ import annotations

import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
psycopg = pytest.importorskip("psycopg")       # bench_matcher imports the enrichment matcher
import bench_matcher as B  # noqa: E402


def test_trivy_fixed_vs_unfixed(tmp_path):
    p = tmp_path / "t.json"
    p.write_text(json.dumps({"Results": [{"Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "libc6", "Status": "fixed", "FixedVersion": "2.36-9+deb12u3"},
        {"VulnerabilityID": "CVE-2", "PkgName": "libc6", "Status": "affected"},
        {"VulnerabilityID": "CVE-3", "PkgName": "bash", "Status": "will_not_fix"},
        {"VulnerabilityID": "TEMP-0001", "PkgName": "bash", "Status": "affected"},
        {"VulnerabilityID": "CVE-4", "PkgName": "tar", "FixedVersion": "1.35"}]}]}))
    fix, unf = B.trivy(p)
    assert fix == {("CVE-1", "libc6"), ("CVE-4", "tar")}
    assert unf == {("CVE-2", "libc6"), ("CVE-3", "bash")}, "TEMP ids are not CVEs"


def test_grype_fixed_vs_unfixed_and_related_cve(tmp_path):
    p = tmp_path / "g.json"
    p.write_text(json.dumps({"matches": [
        {"vulnerability": {"id": "CVE-1", "fix": {"state": "fixed"}}, "artifact": {"name": "libc6"}},
        {"vulnerability": {"id": "CVE-2", "fix": {"state": "not-fixed"}}, "artifact": {"name": "bash"}},
        {"vulnerability": {"id": "GHSA-x", "fix": {"state": "fixed"}},
         "relatedVulnerabilities": [{"id": "CVE-9"}], "artifact": {"name": "perl"}},
        {"vulnerability": {"id": "CVE-3", "fix": {"state": "wont-fix"}}, "artifact": {"name": "tar"}}]}))
    fix, unf = B.grype(p)
    assert fix == {("CVE-1", "libc6"), ("CVE-9", "perl")}
    assert unf == {("CVE-2", "bash"), ("CVE-3", "tar")}


def test_comparison_arithmetic():
    v, t, g = {("a", "p"), ("b", "p"), ("z", "p")}, {("a", "p"), ("b", "p"), ("c", "p")}, {("a", "p"), ("c", "p")}
    r = B.cmp(v, t, g)
    assert r["trivy_and_grype"] == 2 and r["all_three"] == 1
    assert r["recall_vs_scanner_consensus"] == 0.5 and r["precision_vs_scanner_union"] == round(2 / 3, 3)
