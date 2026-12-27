"""The QR code is read back by an independent reader, for every size that can come up."""
from __future__ import annotations

import pytest

from app import mfa, qr


def test_it_is_a_square_with_the_three_corners():
    m = qr.matrix("hello")
    assert len(m) == 21 and {len(r) for r in m} == {21} and set("".join(m)) == {"0", "1"}
    for r, c in ((0, 0), (0, 14), (14, 0)):
        assert m[r][c:c + 7] == "1111111" and m[r + 3][c:c + 7] == "1011101"
    with pytest.raises(ValueError):
        qr.matrix("x" * 214)


def read(rows):
    z, np = pytest.importorskip("zxingcpp"), pytest.importorskip("numpy")
    a = np.array([[255 * (c == "0") for c in r] for r in rows], dtype=np.uint8)
    a = np.pad(a, 4, constant_values=255).repeat(4, 0).repeat(4, 1)
    return [b.text for b in z.read_barcodes(a)]


@pytest.mark.parametrize("n", [1, 14, 15, 26, 42, 62, 84, 85, 106, 122, 123, 152, 180, 181, 213])
def test_another_program_reads_what_was_written(n):
    text = ("otpauth://totp/VYREX%3A" + "aB3-9_." * 40)[:n]
    assert read(qr.matrix(text)) == [text]


def test_the_address_of_an_authenticator_app_fits_for_the_longest_name():
    uri = mfa.otpauth_uri("n" * 64, b"12345678901234567890")
    assert read(qr.matrix(uri)) == [uri]
