"""Private threat sharing (C4): the protocol, its files, and every way to misuse them."""
from __future__ import annotations

import json
import pathlib
import random
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import psi  # noqa: E402
import sneakernet as S  # noqa: E402

COMMON = ["evil.example.com", "203.0.113.9", "a" * 64]


@pytest.fixture
def two(tmp_path):
    a, b = S.Home.create(tmp_path / "A"), S.Home.create(tmp_path / "B")
    (tmp_path / "a.txt").write_text("\n".join(["EVIL[.]example.com.", "203.0.113.9", "a" * 64, "only-a.example.org", "10.0.0.1"]))
    (tmp_path / "b.txt").write_text("\n".join(COMMON + ["only-b.example.org", "198.51.100.7"]))
    return a, b, tmp_path


def run(a, b, t):
    q = S.request(a, b.pub, "Site B", t / "a.txt", t / "usb")
    return q, S.respond(b, a.pub, "Site A", t / "b.txt", q["file"], t / "usb")


def values(res):
    return sorted(m["value"] for m in res["matches"])


def test_both_sides_learn_the_intersection_and_only_that(two):
    a, b, t = two
    q, r = run(a, b, t)
    assert q["ours"] == 4 and q["left_out"] == {"internal or reserved address": 1}
    o = S.open_(a, r["file"], t / "usb")
    assert values(o) == sorted(COMMON)
    assert values(S.confirm(b, o["file"])) == sorted(COMMON)
    media = b"".join(p.read_bytes() for p in (t / "usb").iterdir())
    for word in COMMON + ["only-a", "only-b", "198.51.100.7", "Site"]:
        assert word.encode() not in media
    assert not list((t / "A/open").iterdir()) and not list((t / "B/open").iterdir())       # secrets are gone


def test_random_sets_match_plain_set_intersection():
    rng = random.Random(4)
    for _ in range(5):
        pool = [psi.encode("domain", f"d{i}.example.com") for i in range(60)]
        xs, ys = rng.sample(pool, rng.randint(1, 40)), rng.sample(pool, rng.randint(1, 40))
        a, slots, q = psi.ask(xs, b"d")
        ev, tags, confirm = psi.answer(q, ys, b"d")
        hits, proofs = psi.open_answer(a, slots, xs, ev, tags, b"d")
        assert {xs[i] for i in hits} == set(xs) & set(ys)
        assert {ys[confirm[p]] for p in proofs} == set(xs) & set(ys)
        assert len(q) == len(tags) == psi.MIN_PAD


def test_the_same_list_looks_different_every_time(two):
    a, b, t = two
    f = [pathlib.Path(S.request(a, b.pub, "B", t / "a.txt", t / f"u{i}")["file"]).read_bytes()[-psi.POINT * 1024:] for i in (1, 2)]
    pts = [{x[i:i + 32] for i in range(0, len(x), 32)} for x in f]
    assert not pts[0] & pts[1]


def test_replay_wrong_partner_and_tampering_are_refused(two, tmp_path):
    a, b, t = two
    q, r = run(a, b, t)
    with pytest.raises(S.Refused, match="already answered"):
        S.respond(b, a.pub, "Site A", t / "b.txt", q["file"], t / "usb")
    c = S.Home.create(tmp_path / "C")
    with pytest.raises(S.Refused, match="another site"):
        S.respond(c, a.pub, "Site A", t / "b.txt", q["file"], t / "usb")
    with pytest.raises(S.Refused, match="not signed by this partner"):
        S.respond(b, c.pub, "Site C", t / "b.txt", q["file"], t / "usb")
    p = pathlib.Path(r["file"])
    good = p.read_bytes()
    p.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
    with pytest.raises(S.Refused, match="not signed"):
        S.open_(a, p)
    p.write_bytes(good)
    S.open_(a, p)                                              # a refused file did not burn the exchange
    with pytest.raises(S.Refused, match="already used"):
        S.open_(a, p)


def test_an_answer_to_another_request_is_refused(two):
    a, b, t = two
    q1, r1 = run(a, b, t)
    st = json.loads(a.state(q1["exchange"]).read_text()) | {"request_sha256": "0" * 64}
    a.state(q1["exchange"]).write_text(json.dumps(st))
    with pytest.raises(S.Refused, match="different request"):
        S.open_(a, r1["file"])


def test_expired_and_hostile_files_are_refused(two, monkeypatch):
    a, b, t = two
    monkeypatch.setattr(S, "VALID_DAYS", -1)
    q = S.request(a, b.pub, "B", t / "a.txt", t / "usb")
    with pytest.raises(S.Refused, match="expired"):
        S.respond(b, a.pub, "A", t / "b.txt", q["file"], t / "usb")
    monkeypatch.setattr(S, "VALID_DAYS", 5)
    head = {"exchange": "ab" * 16, "to": b.fp, "expires": "2999-01-01T00:00:00+00:00"}
    for points, why in (([b"\xff" * 32] * 2, "repeats"), ([b"\xff" * 32], "invalid request")):   # 2^256-1 is no field element
        f = S.write_media(t / "bad", "x.request.psi", *S.pack(a, "request", head, points))
        with pytest.raises(S.Refused, match=why):
            S.respond(b, a.pub, "A", t / "b.txt", f, t / "usb")
    data, _ = S.pack(a, "request", head, [b"\x01" * 32])
    f = S.write_media(t / "bad", "x.request.psi", data + b"!", a.sign(data + b"!", "x"))
    with pytest.raises(S.Refused, match="length"):
        S.respond(b, a.pub, "A", t / "b.txt", f, t / "usb")


def test_a_partner_cannot_confirm_what_it_did_not_match(two):
    a, b, t = two
    q, _ = run(a, b, t)
    head = {"exchange": q["exchange"], "to": b.fp, "expires": "2999-01-01T00:00:00+00:00"}
    f = S.write_media(t / "usb", "c.psi", *S.pack(a, "confirm", head, [b"\x00" * 16]))
    with pytest.raises(S.Refused, match="do not belong"):
        S.confirm(b, f)


def test_the_key_is_never_silently_replaced(two):
    a, _, t = two
    with pytest.raises(S.Refused, match="already has"):
        S.Home.create(a.path)
    assert (a.key.stat().st_mode & 0o777) == 0o600
    assert S.main(["open", "--home", str(a.path), "--in", str(t / "a.txt")]) == 1
