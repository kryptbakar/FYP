"""The weekly update (C2, trust half): only changes travel, and nothing unverified is applied.

The end-to-end test goes staging cache -> pack -> lossy light channel -> unpack -> the real
feed-sync import -> Postgres (FEED_TEST_DSN; skipped without it).
"""
from __future__ import annotations

import io
import json
import lzma
import os
import pathlib
import random
import sys
import tarfile

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "services/feed-sync")]
import cache_auth  # noqa: E402
import integrity  # noqa: E402
from optical.codec import Decoder, encode  # noqa: E402
from optical.pack import pack as P  # noqa: E402

DSN = os.environ.get("FEED_TEST_DSN", "")
W = ["2026-12-01T00:00:00+00:00", "2026-12-08T00:00:00+00:00", "2026-12-15T00:00:00+00:00"]


def staging(root, week, scores, kev=("CVE-2099-0001",)):
    """What `sync.py` leaves on the staging host after an online run."""
    d = root / f"cache{week}"
    d.mkdir()
    feeds = {
        "kev": [{"cve_id": c, "vendor": "v", "product": "p", "name": "n", "date_added": "2026-12-01", "due_date": None,
                 "known_ransomware": "Unknown", "notes": ""} for c in kev],
        "epss": [{"cve_id": c, "epss": e, "percentile": p, "score_date": W[week][:10]} for c, (e, p) in scores.items()],
        "exploit": [{"cve_id": "CVE-2099-0001", "source": "edb", "ref": str(i), "type": "remote", "title": "t"} for i in range(week + 1)]}
    for f, rows in feeds.items():
        (d / f"{f}.json").write_text(json.dumps(rows))
        integrity.write_manifest(d, f, rows)
    cache_auth.write_manifest(d, {f: W[week] for f in feeds})
    return d


SCORES = [{"CVE-2099-0001": (0.10, 0.90), "CVE-2099-0002": (0.0100, 0.50)},
          {"CVE-2099-0001": (0.80, 0.99), "CVE-2099-0002": (0.0105, 0.50), "CVE-2099-0003": (0.02, 0.60)},
          {"CVE-2099-0001": (0.80, 0.99), "CVE-2099-0002": (0.0110, 0.50), "CVE-2099-0003": (0.02, 0.60)}]


@pytest.fixture
def site(tmp_path):
    cache_auth.keygen(tmp_path / "k.json", tmp_path / "k.pub")
    made = []
    for w in range(3):
        made.append(P.make(staging(tmp_path, w, SCORES[w]), tmp_path / "site.json", tmp_path / "k.json", tmp_path / f"u{w}.bin"))
        P.accept(tmp_path / "site.json")
    return tmp_path, made


def carried(tmp, w, name="in"):
    return P.unpack(tmp / f"u{w}.bin", (tmp / "k.pub").read_text(), tmp / f"{name}{w}")


def test_only_changed_rows_travel_and_drift_never_exceeds_the_threshold(site):
    tmp, made = site
    assert [m["rows"]["epss"] for m in made] == [2, 2, 1]      # week 2: 0002 has drifted by 0.001 in TWO small steps
    assert [m["rows"]["exploit"] for m in made] == [1, 1, 1]
    m = json.loads((pathlib.Path(carried(tmp, 1)["folder"]) / "MANIFEST.json").read_text())
    assert m["feeds"]["epss"] == {"as_of": W[1], "base_as_of": W[0]} and "base_as_of" not in m["feeds"]["kev"]


def test_an_update_nobody_accepted_is_included_in_the_next(tmp_path):
    cache_auth.keygen(tmp_path / "k.json", tmp_path / "k.pub")
    args = tmp_path / "site.json", tmp_path / "k.json"
    P.make(staging(tmp_path, 0, SCORES[0]), *args, tmp_path / "u0.bin")
    P.accept(tmp_path / "site.json")
    P.make(staging(tmp_path, 1, SCORES[1]), *args, tmp_path / "u1.bin")          # lost on the way
    assert P.make(staging(tmp_path, 2, SCORES[2]), *args, tmp_path / "u2.bin")["rows"]["epss"] == 3


def test_a_missed_update_and_a_replay_are_refused(site):
    tmp, _ = site
    d, key = pathlib.Path(carried(tmp, 2)["folder"]), (tmp / "k.pub").read_text()
    at = lambda t: {f: t for f in ("kev", "epss", "exploit")}      # noqa: E731
    cache_auth.verify_cache(d, key, at(W[1]))
    for state in (at(W[0]), {}):
        with pytest.raises(cache_auth.CacheRejected, match="missed"):
            cache_auth.verify_cache(d, key, state)
    with pytest.raises(cache_auth.CacheRejected, match="rollback"):
        cache_auth.verify_cache(pathlib.Path(carried(tmp, 1)["folder"]), key, at(W[2]))


def repack(path, change):
    with tarfile.open(fileobj=io.BytesIO(lzma.decompress(path.read_bytes()))) as t:
        files = {m.name: t.extractfile(m).read() for m in t}
    change(files)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        for n, b in files.items():
            i = tarfile.TarInfo(n)
            i.size = len(b)
            t.addfile(i, io.BytesIO(b))
    path.write_bytes(lzma.compress(raw.getvalue()))


@pytest.mark.parametrize("change,why", [
    (lambda f: f.update({"kev.json": f["kev.json"].replace(b"0001", b"0009")}), "tampering"),
    (lambda f: f.pop("MANIFEST.json.minisig"), "not signed"),
    (lambda f: f.pop("epss.json"), "missing"),
    (lambda f: f.update({"MANIFEST.json": f["MANIFEST.json"].replace(b"2026", b"2027")}), "does not verify"),
    (lambda f: f.update({"../evil.json": b"[]"}), "unexpected entry"),
    (lambda f: f.update({"run.sh": b"x"}), "unexpected entry")])
def test_tampering_leaves_nothing_behind(site, change, why):
    tmp, _ = site
    repack(tmp / "u1.bin", change)
    with pytest.raises(P.Refused, match=why):
        carried(tmp, 1)
    assert not (tmp / "in1").exists()


def test_another_key_a_cut_file_and_a_bomb_are_refused(site, monkeypatch):
    tmp, _ = site
    cache_auth.keygen(tmp / "x.json", tmp / "x.pub")
    with pytest.raises(P.Refused, match="signed by key"):
        P.unpack(tmp / "u0.bin", (tmp / "x.pub").read_text(), tmp / "o")
    whole = (tmp / "u0.bin").read_bytes()
    for bad in (whole[:-20], whole + b"x", b"hello"):
        (tmp / "bad.bin").write_bytes(bad)
        with pytest.raises(P.Refused):
            P.unpack(tmp / "bad.bin", (tmp / "k.pub").read_text(), tmp / "o")
    monkeypatch.setattr(P, "MAX_UNPACKED", 1000)
    with pytest.raises(P.Refused, match="more than any"):
        P.unpack(tmp / "u0.bin", (tmp / "k.pub").read_text(), tmp / "o")


@pytest.mark.skipif(not DSN, reason="FEED_TEST_DSN not set")
def test_from_staging_through_light_into_the_database(site, monkeypatch):
    import db
    import psycopg
    import sync
    tmp, _ = site
    monkeypatch.setattr(sync, "dsn", lambda: DSN)
    monkeypatch.setenv("FEED_SIGNING_PUBKEY", (tmp / "k.pub").read_text())
    monkeypatch.setenv("FEED_REQUIRE_SIGNATURE", "1")
    monkeypatch.setattr(sync, "READ_FROM_CACHE", set())

    def deliver(w, tries=[0]):      # noqa: B006
        tries[0] += 1
        rng, d = random.Random(w), Decoder()
        for frame in encode((tmp / f"u{w}.bin").read_bytes(), symbol_size=64, forever=True):
            if rng.random() > 0.4:
                d.add(frame)
            if d.done:
                break
        (tmp / f"u{w}.bin").write_bytes(d.result())
        info = carried(tmp, w, f"site{tries[0]}-")
        monkeypatch.setattr(sync, "CACHE_DIR", pathlib.Path(info["folder"]))
        monkeypatch.setattr(sys, "argv", ["sync", *info["next"].split()[1:]])
        sync.main()

    deliver(0)
    with pytest.raises(SystemExit, match="missed"):
        deliver(2)
    deliver(1)
    deliver(2)
    with psycopg.connect(DSN) as c:
        got = dict(c.execute("SELECT cve_id, epss::float FROM epss WHERE cve_id LIKE 'CVE-2099-000%'").fetchall())
        assert db.import_state(c)["epss"].startswith("2026-12-15")
    assert got == {"CVE-2099-0001": 0.8, "CVE-2099-0002": 0.011, "CVE-2099-0003": 0.02}
