"""Best-effort version comparison for matching package versions to CVE ranges.

Distro versions are messy (epochs `1:`, Debian revisions `-2+deb12u3`, `~rc`),
and NVD CPE ranges use upstream versions. We strip distro decoration down to the
leading dotted-numeric upstream version and compare component-wise. This is
deliberately approximate for the MVP — a production system would use full dpkg
version semantics (libapt) — and it's enough to place e.g. glibc 2.36 inside
[2.34, 2.39). See DECISIONS D-019.
"""
from __future__ import annotations

import re

_LEAD_NUM = re.compile(r"\d+(?:\.\d+)*")


def normalize(v: str | None) -> tuple[int, ...]:
    """Reduce a version string to a tuple of ints from its leading numeric part."""
    if not v:
        return ()
    v = v.strip()
    if ":" in v:                      # drop epoch  (1:2.38.1 -> 2.38.1)
        v = v.split(":", 1)[1]
    v = re.split(r"[-+~]", v, 1)[0]   # drop Debian revision / suffixes
    m = _LEAD_NUM.match(v)
    if not m:
        return ()
    return tuple(int(p) for p in m.group(0).split("."))


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def in_range(
    version: str,
    start: str | None,
    start_incl: bool,
    end: str | None,
    end_excl: bool,
) -> bool:
    """Is `version` within [start, end) (with the given inclusivity flags)?

    A range with neither bound matches any version (product-level CVE).
    Unparseable versions conservatively do NOT match a bounded range.
    """
    v = normalize(version)
    if not v:
        return start is None and end is None
    if start:
        c = _cmp(v, normalize(start))
        if c < 0 or (c == 0 and not start_incl):
            return False
    if end:
        c = _cmp(v, normalize(end))
        if c > 0 or (c == 0 and end_excl):
            return False
    return True


# ------------------------------------------------------- exact dpkg ordering -----
# The upstream-only comparison above is right for NVD ranges, which speak upstream
# versions. It is WRONG for distro fix versions: Debian and Ubuntu fix CVEs by
# backporting the patch and bumping only the revision (glibc 2.36-9 -> 2.36-9+deb12u3),
# so "2.36" stays inside NVD's vulnerable range forever. Deciding whether an installed
# package already carries the distro's fix needs dpkg's own ordering, implemented here
# exactly as lib/dpkg/version.c does it (epoch, then upstream, then revision; `~` sorts
# before everything, even the end of the string; letters before other symbols).

def _dpkg_split(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    upstream, _, revision = v.rpartition("-") if "-" in v else (v, "", "")
    return epoch, upstream, revision


def _order(c: str) -> int:
    if not c or c.isdigit():
        return 0
    if c.isascii() and c.isalpha():
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        first_diff = 0
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ac = _order(a[i]) if i < la else 0
            bc = _order(b[j]) if j < lb else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        while i < la and a[i].isdigit() and j < lb and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < la and a[i].isdigit():
            return 1
        if j < lb and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def dpkg_compare(a: str, b: str) -> int:
    """<0, 0, >0 as `dpkg --compare-versions a lt|eq|gt b` would say."""
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _verrevcmp(ua, ub)
    if c:
        return -1 if c < 0 else 1
    c = _verrevcmp(ra, rb)
    return -1 if c < 0 else (1 if c > 0 else 0)
