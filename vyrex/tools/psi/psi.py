"""Private set intersection for one media round trip (innovation C4): the cryptography.

A = the site that asks, B = the partner that answers. H(x) maps an indicator to a point of the
P-256 curve; ^ is scalar multiplication; every site secret is fresh for each exchange.

    A -> B   H(x)^a            for each of A's indicators, shuffled and padded
    B -> A   H(x)^ab           same order
             tag(y, H(y)^b)    for each of B's indicators, shuffled and padded
    A        removes a: H(x)^b, and looks tag(x, H(x)^b) up among B's tags

A learns which of ITS indicators B also has. B learns only how many A asked about. This is the
2HashDH oblivious pseudorandom function (Jarecki, Kiayias, Krawczyk 2014), the usual basis of
"compromised password" checks.

Why not exchange plain hashes: there are only 2^32 IPv4 addresses, so a hash list of addresses
is reversed on a laptop in minutes. Here a guess can only be tested by someone who holds b, so
the partner's non-matching tags stay meaningless even after the exchange.

Curve arithmetic is done by OpenSSL through `cryptography`; none is written here. ECDH returns
the x coordinate only, which is enough: x names the pair {P, -P}, and scalar
multiplication respects it. P-256 has prime order and OpenSSL rejects an x that is not on the
curve, so there are no small subgroups or twist points to leak a bit through.
"""
from __future__ import annotations

import hashlib
import os
import secrets
from concurrent.futures import ProcessPoolExecutor

from cryptography.hazmat.primitives.asymmetric import ec

CURVE, ECDH = ec.SECP256R1(), ec.ECDH()
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
POINT, TAG = 32, 16
MIN_PAD = 1024          # small sets all look alike
MAX_ITEMS = 1 << 17     # per exchange: caps how many guesses a dishonest partner gets


def _point(x: bytes) -> ec.EllipticCurvePublicKey:
    """Raises ValueError when x is not the x coordinate of a curve point."""
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, b"\x02" + x)


def _hash_x(item: bytes, domain: bytes) -> bytes:
    """Hash to the curve by try-and-increment. Its running time depends on the item, which does
    not matter here: the partner sees a file on a disk days later, never the timing."""
    for i in range(256):
        x = hashlib.sha256(b"VYREX-PSI v1 point" + domain + bytes([i]) + item).digest()
        try:
            _point(x)
            return x
        except ValueError:
            continue
    raise AssertionError("no curve point in 256 tries (probability 2^-256)")


def new_secret() -> int:
    return secrets.randbelow(ORDER - 1) + 1


def _mul_chunk(job) -> list[bytes]:
    k, xs = job
    key = ec.derive_private_key(k, CURVE)
    return [key.exchange(ECDH, _point(x)) for x in xs]


def _hash_chunk(job) -> list[bytes]:
    domain, items = job
    return [_hash_x(i, domain) for i in items]


def _spread(fn, first, items: list, size: int = 2000) -> list[bytes]:
    jobs = [(first, items[i:i + size]) for i in range(0, len(items), size)]
    if len(jobs) <= 2:
        return [y for j in jobs for y in fn(j)]
    with ProcessPoolExecutor(min(len(jobs), os.cpu_count() or 1)) as pool:
        return [y for part in pool.map(fn, jobs) for y in part]


def multiply(k: int, xs: list[bytes]) -> list[bytes]:
    return _spread(_mul_chunk, k, xs)


def padded_size(n: int) -> int:
    """Next power of two, so the file size shows only the order of magnitude."""
    size = MIN_PAD
    while size < n:
        size *= 2
    if size > MAX_ITEMS:
        raise ValueError(f"at most {MAX_ITEMS} indicators per exchange")
    return size


def encode(kind: str, value: str) -> bytes:
    return f"{kind}:{value}".encode()


def tag(item: bytes, y: bytes, domain: bytes, use: bytes = b"match") -> bytes:
    return hashlib.sha256(b"VYREX-PSI v1 " + use + b"\0" + domain + y + item).digest()[:TAG]


def ask(items: list[bytes], domain: bytes) -> tuple[int, list[int | None], list[bytes]]:
    """(secret a, slot -> index of our item or None for padding, blinded points)."""
    a, size = new_secret(), padded_size(len(items))
    slots: list[int | None] = list(range(len(items))) + [None] * (size - len(items))
    secrets.SystemRandom().shuffle(slots)
    # Padding is a random string hashed like an indicator, so blinded padding looks like the rest.
    plain = [items[s] if s is not None else b"pad:" + secrets.token_bytes(16) for s in slots]
    return a, slots, multiply(a, _spread(_hash_chunk, domain, plain))


def answer(blinded: list[bytes], items: list[bytes], domain: bytes) -> tuple[list[bytes], list[bytes], dict[bytes, int]]:
    """(H(x)^ab in the order received, our padded and sorted tags, confirmation tag -> our item).
    b is not returned: nobody needs it again, and keeping it would only be a risk."""
    if len(set(blinded)) != len(blinded):
        raise ValueError("the request repeats a point")
    b = new_secret()
    evaluated = multiply(b, blinded)
    ours = multiply(b, _spread(_hash_chunk, domain, items))
    tags = [tag(i, y, domain) for i, y in zip(items, ours)]
    tags += [secrets.token_bytes(TAG) for _ in range(padded_size(len(items)) - len(items))]
    # Sorting random-looking values removes the order of our list, like a shuffle would.
    return evaluated, sorted(tags), {tag(i, y, domain, b"confirm"): n for n, (i, y) in enumerate(zip(items, ours))}


def open_answer(a: int, slots: list[int | None], items: list[bytes], evaluated: list[bytes], tags: list[bytes],
                domain: bytes) -> tuple[list[int], list[bytes]]:
    """(indices of our items the partner also has, confirmation tags for the partner)."""
    if len(evaluated) != len(slots):
        raise ValueError("the answer does not have one value per question")
    real = [(s, e) for s, e in zip(slots, evaluated) if s is not None]
    plain = multiply(pow(a, -1, ORDER), [e for _, e in real])
    theirs = set(tags)
    hits = sorted((s, y) for (s, _), y in zip(real, plain) if tag(items[s], y, domain) in theirs)
    return [s for s, _ in hits], [tag(items[s], y, domain, b"confirm") for s, y in hits]
