"""version.dpkg_compare must order versions EXACTLY as dpkg does.

It decides whether an installed package already carries a distro's backported fix. One
wrong answer either hides a real vulnerability or reports a patched one. So beyond the
hand-picked cases, every pair is checked against the real `dpkg --compare-versions`
when dpkg is on the PATH (the enrichment image is Debian-based, so it is under
scripts/test-live.sh).
"""
from __future__ import annotations

import itertools
import random
import shutil
import subprocess

import pytest

import version as ver

CASES = [
    # (a, b, expected sign)
    ("2.36-9+deb12u14", "2.36-9+deb12u3", 1),      # numeric, not lexical: u14 > u3
    ("3.0.2-0ubuntu1.15", "3.0.2-0ubuntu1.8", 1),
    ("2.36-9", "2.36-9+deb12u3", -1),             # the unpatched build
    ("1.0~rc1", "1.0", -1),                       # ~ sorts before the end of the string
    ("1.0~~", "1.0~", -1),
    ("1:1.0", "2.0", 1),                          # epoch wins
    ("0:1.0", "1.0", 0),
    ("1.0", "1.0-0", 0),                          # missing revision == "0"
    ("1.0a", "1.0+", -1),                         # letters before other symbols
    ("1.2.13.dfsg-1", "1.2.13.dfsg-1+deb12u1", -1),
    ("2:8.2.3995-1ubuntu2.4", "2:8.2.3995-1ubuntu2.15", -1),
    ("1.1.1f-1ubuntu2.20", "3.0.2-0ubuntu1.8", -1),
    ("10", "9", 1),
    ("1.001", "1.1", 0),                          # leading zeros are ignored
    ("7.88.1-10+deb12u5", "7.88.1-10+deb12u12", -1),
    ("1:9.18.28-1~deb12u2", "1:9.18.28-1", -1),
]


@pytest.mark.parametrize("a,b,sign", CASES)
def test_known_orderings(a, b, sign):
    assert ver.dpkg_compare(a, b) == sign
    assert ver.dpkg_compare(b, a) == -sign


def _dpkg_says(a: str, b: str) -> int:
    def rel(op):
        return subprocess.run(["dpkg", "--compare-versions", a, op, b]).returncode == 0
    return -1 if rel("lt") else (1 if rel("gt") else 0)


def _corpus() -> list[str]:
    rnd = random.Random(20261129)
    alphabet = "0123456789abz.+~-"
    out = {v for pair in CASES for v in pair[:2]}
    while len(out) < 55:
        s = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(1, 7)))
        s = s.strip("-")
        if not s or not s[0].isdigit():
            s = "1" + s
        if rnd.random() < 0.2:
            s = f"{rnd.randint(0, 2)}:{s}"
        out.add(s)
    return sorted(out)


@pytest.mark.skipif(shutil.which("dpkg") is None, reason="needs the real dpkg (Debian image)")
def test_matches_real_dpkg_on_every_pair():
    vals = _corpus()
    mismatches = []
    for a, b in itertools.combinations(vals, 2):
        mine, theirs = ver.dpkg_compare(a, b), _dpkg_says(a, b)
        if mine != theirs:
            mismatches.append((a, b, mine, theirs))
    assert not mismatches, mismatches[:10]
