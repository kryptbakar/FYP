"""FR-VIN-05 end to end: sync.py --from-cache imports only an authentic, newer cache.

Runs the real import against the throwaway database (scripts/test-live.sh feeds).
"""
from __future__ import annotations

import json
import os
import sys
from datetime import timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cache_auth as CA  # noqa: E402
import integrity  # noqa: E402

DSN = os.environ.get("FEED_TEST_DSN", "")
needs_db = pytest.mark.skipif(not DSN, reason="needs FEED_TEST_DSN (scripts/test-live.sh feeds)")
KEV = [{"cve_id": "CVE-TESTAUTH-1", "vendor": "v", "product": "p", "name": "n", "date_added": "2026-12-01",
        "due_date": "2026-12-22", "known_ransomware": "Unknown", "notes": ""}]


def _signed_cache(root: Path, sk: Path, as_of: str) -> Path:
    d = root / f"cache-{as_of[:10]}"
    d.mkdir(parents=True)
    (d / "kev.json").write_text(json.dumps(KEV))
    integrity.write_manifest(d, "kev", KEV)
    CA.write_manifest(d, {"kev": as_of})
    CA.sign_cache(d, sk)
    return d


@pytest.fixture()
def env(tmp_path, monkeypatch):
    import db
    import sync
    c = db.connect(DSN)
    db.ensure_schema(c)
    c.execute("DELETE FROM feed_import_state WHERE feed='kev'")
    sk, pk = tmp_path / "staging.json", tmp_path / "feed.pub"
    CA.keygen(sk, pk)
    monkeypatch.setattr(sync, "dsn", lambda: DSN)
    monkeypatch.setenv("FEED_SIGNING_PUBKEY", pk.read_text())
    monkeypatch.delenv("FEED_REQUIRE_SIGNATURE", raising=False)
    sync.READ_FROM_CACHE.clear()
    yield sync, c, sk, tmp_path
    c.execute("DELETE FROM feed_import_state WHERE feed='kev'")
    c.close()


def _run(sync, monkeypatch, cache: Path):
    monkeypatch.setattr(sync, "CACHE_DIR", cache)
    monkeypatch.setattr(sys, "argv", ["sync.py", "--feeds", "kev", "--from-cache"])
    sync.READ_FROM_CACHE.clear()
    sync.main()


@needs_db
def test_an_authentic_cache_imports_and_records_its_date(env, monkeypatch):
    sync, c, sk, tmp = env
    _run(sync, monkeypatch, _signed_cache(tmp, sk, "2026-12-14T09:00:00+00:00"))
    got = c.execute("SELECT as_of FROM feed_import_state WHERE feed='kev'").fetchone()[0]
    assert got.astimezone(timezone.utc).isoformat().startswith("2026-12-14T09:00:00")
    assert c.execute("SELECT 1 FROM kev WHERE cve_id='CVE-TESTAUTH-1'").fetchone()


@needs_db
def test_last_weeks_cache_is_refused_after_this_weeks(env, monkeypatch):
    sync, c, sk, tmp = env
    _run(sync, monkeypatch, _signed_cache(tmp, sk, "2026-12-14T09:00:00+00:00"))
    with pytest.raises(SystemExit, match="rollback refused.*2026-12-07"):
        _run(sync, monkeypatch, _signed_cache(tmp, sk, "2026-12-07T09:00:00+00:00"))


@needs_db
def test_an_unsigned_or_tampered_cache_imports_nothing(env, monkeypatch):
    sync, c, sk, tmp = env
    d = _signed_cache(tmp, sk, "2026-12-14T09:00:00+00:00")
    (d / CA.SIGNATURE).unlink()
    with pytest.raises(SystemExit, match="not signed"):
        _run(sync, monkeypatch, d)
    assert c.execute("SELECT 1 FROM feed_import_state WHERE feed='kev'").fetchone() is None


@needs_db
def test_no_pinned_key_refuses(env, monkeypatch):
    sync, c, sk, tmp = env
    monkeypatch.delenv("FEED_SIGNING_PUBKEY")
    with pytest.raises(SystemExit, match="no pinned feed-signing key"):
        _run(sync, monkeypatch, _signed_cache(tmp, sk, "2026-12-14T09:00:00+00:00"))


@needs_db
def test_writable_media_is_refused_when_read_only_is_required(env, monkeypatch):
    sync, c, sk, tmp = env
    monkeypatch.setenv("FEED_CACHE_REQUIRE_READONLY", "1")
    with pytest.raises(SystemExit, match="read-only"):
        _run(sync, monkeypatch, _signed_cache(tmp, sk, "2026-12-14T09:00:00+00:00"))


def _cache(root: Path, sk: Path, lists: dict[str, list], as_of: dict[str, str]) -> Path:
    d = root / "carried"
    (d / "nvd-full").mkdir(parents=True)
    for rel, rows in lists.items():
        f = d / f"{rel}.json"
        f.write_text(json.dumps(rows))
        integrity.write_manifest(f.parent, f.stem, rows)
    CA.write_manifest(d, as_of)
    CA.sign_cache(d, sk)
    return d


def _cve(name: str, score: float) -> dict:
    return {"cve_id": name, "published": "2026-01-01T00:00:00Z", "last_modified": "2026-12-01T00:00:00Z", "cvss_score": score,
            "cvss_severity": "HIGH", "cvss_vector": None, "cwe": None, "description": "d", "affected": []}


@needs_db
@pytest.mark.parametrize("weekly,score", [("2026-12-20T00:00:00+00:00", 9.1), ("2026-10-01T00:00:00+00:00", 5.0)])
def test_the_whole_catalogue_is_loaded_when_it_travelled_and_missing_lists_do_not_stop_it(env, monkeypatch, caplog, weekly, score):
    """`make feeds-load` used to read the week's changes and leave 430,000 CVEs lying in the cache."""
    sync, c, sk, tmp = env
    c.execute("DELETE FROM feed_import_state WHERE feed IN ('nvd', 'nvd-full')")
    c.commit()
    try:
        d = _cache(tmp, sk, {"kev": KEV, "nvd-full/page-0000000": [_cve("CVE-TESTFULL-1", 5.0), _cve("CVE-TESTFULL-2", 6.0)],
                             "nvd": [_cve("CVE-TESTFULL-1", 9.1)]},
                   {"kev": "2026-12-20T00:00:00+00:00", "nvd-full": "2026-11-30T00:00:00+00:00", "nvd": weekly})
        monkeypatch.setattr(sync, "CACHE_DIR", d)
        monkeypatch.setattr(sys, "argv", ["sync.py", "--from-cache"])
        sync.READ_FROM_CACHE.clear()
        with caplog.at_level("WARNING"):
            sync.main()
        assert "distro is not in this cache" in caplog.text and "epss is not in this cache" in caplog.text
        got = dict(c.execute("SELECT cve_id, cvss_score::float FROM nvd_cve WHERE cve_id LIKE 'CVE-TESTFULL-%'").fetchall())
        # A week's list that is OLDER than the catalogue must not undo it.
        assert got == {"CVE-TESTFULL-1": score, "CVE-TESTFULL-2": 6.0}
        mode, as_of = c.execute("SELECT mode, as_of FROM feed_sync_log WHERE feed = 'nvd'").fetchone()
        assert mode == "cache-full"
        # Its age counts from the day the list was fetched, not from the day it was carried in.
        assert as_of.astimezone(timezone.utc).isoformat() == max(weekly, "2026-11-30T00:00:00+00:00")
    finally:
        c.rollback()
        c.execute("DELETE FROM nvd_cve WHERE cve_id LIKE 'CVE-TESTFULL-%'")
        c.execute("DELETE FROM feed_import_state WHERE feed IN ('nvd', 'nvd-full')")
        c.commit()


def test_an_empty_cache_says_that_nothing_was_loaded(tmp_path, monkeypatch):
    import sync
    monkeypatch.setattr(sync, "CACHE_DIR", tmp_path)
    assert not sync._in_cache("nvd") and not sync._in_cache("distro")
    (tmp_path / "distro.json").write_text("[]")
    assert not sync._in_cache("distro")          # half of it is not it
