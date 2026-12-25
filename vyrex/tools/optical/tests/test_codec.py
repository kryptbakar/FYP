"""The light channel (C2): fountain code, frames, player page and receiver behind a simulated camera."""
from __future__ import annotations

import base64
import json
import pathlib
import random
import re
import sys

import numpy as np
import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from optical.codec import OVERHEAD, CodecError, Decoder, Encoder, encode  # noqa: E402


def blob(n, seed=1):
    return random.Random(seed).randbytes(n)


@pytest.mark.parametrize("n", [1, 31, 64, 5_000, 120_000])
@pytest.mark.parametrize("loss", [0.0, 0.3, 0.6])
def test_any_large_enough_subset_rebuilds_the_file(n, loss):
    data, rng, d = blob(n), random.Random(n), Decoder()
    for f in encode(data, symbol_size=256, forever=True):
        if rng.random() >= loss:
            d.add(f)
        if d.done:
            break
    assert d.result() == data and d.stats["accepted"] <= d.needed + 12


def test_order_duplicates_and_a_late_start_do_not_matter():
    data = blob(20_000)
    frames = list(encode(data, symbol_size=256, start=10_000, count=130)) * 2
    random.Random(3).shuffle(frames)
    d = Decoder()
    for f in frames:
        d.add(f)
    assert d.result() == data and d.stats["duplicate"] > 0


def test_damage_foreign_frames_and_hostile_headers_are_rejected():
    data, d = blob(5_000), Decoder()
    good = list(encode(data, symbol_size=256))
    d.add(good[0])
    bent = bytearray(good[1])
    bent[40] ^= 1
    assert d.add(bytes(bent)) == "corrupt" and d.add(b"hello") == "corrupt" and d.add(b"") == "corrupt"
    assert d.add(next(encode(blob(5_000, 9), symbol_size=256))) == "foreign"
    huge = Encoder(b"x" * 1_000_000, 256)
    assert Decoder(max_bytes=1_000).add(huge.frame(0)) == "corrupt"
    with pytest.raises(CodecError):
        d.result()
    for f in good:
        d.add(f)
    assert d.result() == data


def test_a_forged_frame_with_a_valid_checksum_cannot_change_the_file():
    import struct
    import zlib
    data = blob(5_000)
    e = Encoder(data, 256)
    body = bytearray(e.frame(0)[:-4])
    body[30] ^= 0xFF
    d = Decoder()
    d.add(bytes(body) + struct.pack(">I", zlib.crc32(bytes(body))))
    for i in range(1, 400):
        d.add(e.frame(i))
        if d.done:
            break
    assert d.result() == data and d.stats["hash_failures"] >= 1


def test_the_page_is_self_contained_and_its_codes_carry_the_frames():
    pytest.importorskip("zxingcpp")
    from optical.player.make_player import build
    from optical.receiver.receive import read_codes
    data = blob(3_000)
    page, meta = build(data, "</script><b>x", grid=2, symbol_size=256)
    assert not re.search(r"(src|href)\s*=|https?://|fetch\(|import\s*\(", page)
    assert page.count("</script>") == 1
    packed = base64.b64decode(re.search(r'atob\("([^"]+)"\)', page).group(1))
    assert json.loads(re.search(r"const M = (\{.*?\});", page).group(1))["name"] == "</script><b>x"
    d = Decoder()
    for i in range(meta["count"]):
        raw = np.frombuffer(packed[i * meta["stride"]:(i + 1) * meta["stride"]], np.uint8)
        img = np.pad(np.unpackbits(raw)[:meta["side"] ** 2].reshape(meta["side"], -1), 4)
        d.add(read_codes(np.kron(255 - img * 255, np.ones((4, 4), np.uint8)).astype(np.uint8))[0])
        if d.done:
            break
    assert d.result() == data


def test_through_a_poor_simulated_camera():
    pytest.importorskip("cv2")
    pytest.importorskip("zxingcpp")
    from optical.receiver.receive import receive
    from optical.receiver.simulate import Camera, film
    data = blob(30_000)
    dec, stats = receive(film(encode(data, forever=True), 2, Camera(lost=0.3, repeated=0.2, torn=0.1)))
    assert dec.result() == data and stats["duplicate"] > 0
    assert OVERHEAD == 25
