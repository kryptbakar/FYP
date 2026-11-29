"""NVD configuration parsing (fetchers._parse_configs): the ranges the matcher relies on."""
import sys
import types

try:                      # parsing needs no network client; stub it only where it is absent
    import httpx  # noqa: F401
except ImportError:
    sys.modules["httpx"] = types.ModuleType("httpx")

from fetchers import _parse_configs  # noqa: E402


def _cfg(**m):
    return [{"nodes": [{"cpeMatch": [{"vulnerable": True, **m}]}]}]


def test_an_exact_version_cpe_is_a_range_that_contains_that_version():
    """Before: [3.0.2, 3.0.2) - an empty range, so CVEs listed by exact version never matched."""
    (r,) = _parse_configs(_cfg(criteria="cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*"))
    assert (r["version_start"], r["version_start_incl"], r["version_end"], r["version_end_excl"]) == \
        ("3.0.2", True, "3.0.2", False)


def test_explicit_bounds_are_kept_as_published():
    (r,) = _parse_configs(_cfg(criteria="cpe:2.3:a:gnu:glibc:*:*:*:*:*:*:*:*",
                               versionStartIncluding="2.34", versionEndExcluding="2.39"))
    assert (r["version_start"], r["version_start_incl"], r["version_end"], r["version_end_excl"]) == \
        ("2.34", True, "2.39", True)
    (r,) = _parse_configs(_cfg(criteria="cpe:2.3:a:gnu:bash:*:*:*:*:*:*:*:*", versionEndIncluding="5.2"))
    assert (r["version_start"], r["version_end"], r["version_end_excl"]) == (None, "5.2", False)


def test_non_vulnerable_entries_and_any_version_cpes():
    assert _parse_configs([{"nodes": [{"cpeMatch": [{"vulnerable": False,
                                                    "criteria": "cpe:2.3:o:debian:debian_linux:12:*"}]}]}]) == []
    (r,) = _parse_configs(_cfg(criteria="cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*"))
    assert r["version_start"] is None and r["version_end"] is None
