"""Rateless erasure code (a Raptor-style fountain code) for a channel with no way to ask for a resend.

K source blocks are extended with S sparse and H dense parity blocks (the precode). Every transmitted symbol
is the XOR of a few of those L = K + S + H blocks, chosen by a generator seeded with the symbol number alone.
There are 2^32 symbol numbers, so the sender never has to repeat itself and the receiver does not care which
ones it missed: any set slightly larger than K rebuilds the file.

The structure follows the published Raptor idea (precode + short LT rows + decoding by peeling with
inactivation) but this is NOT RFC 6330 and does not interoperate with it. This is the only encoder: the player
page is generated with its frames already drawn (player/make_player.py).
"""
from __future__ import annotations

import math

import numpy as np

M32 = 0xFFFFFFFF
GOLDEN = 0x9E3779B9

# Cumulative degree distribution scaled to 2^20: P(degree <= d) = CDF[d-1] / 2^20. Mean about 4.8, maximum 30.
CDF = (5243, 529531, 704294, 791675, 844104, 879057, 904023, 922747, 937311, 948962, 958494, 966438, 973160,
       978921, 983914, 988283, 992138, 995565, 998631, 1001391, 1003887, 1006157, 1008229, 1010129, 1011876,
       1013490, 1014983, 1016370, 1017662, 1048576)


def mix32(x: int) -> int:
    """The murmur3 finaliser: cheap, and identical in Python integers and in JavaScript's Math.imul."""
    x &= M32
    x = ((x ^ (x >> 16)) * 0x85EBCA6B) & M32
    x = ((x ^ (x >> 13)) * 0xC2B2AE35) & M32
    return x ^ (x >> 16)


def rnd(seed: int, i: int) -> int:
    """Counter-based random word i of stream `seed`; no state, so it vectorises and ports cleanly."""
    return mix32(seed + (i + 1) * GOLDEN)


def rnd_words(seed: int, n: int) -> np.ndarray:
    """rnd(seed, 0..n-1) as an array."""
    x = (np.arange(1, n + 1, dtype=np.uint64) * GOLDEN + seed).astype(np.uint32)
    x = (x ^ (x >> np.uint32(16))) * np.uint32(0x85EBCA6B)
    x = (x ^ (x >> np.uint32(13))) * np.uint32(0xC2B2AE35)
    return x ^ (x >> np.uint32(16))


def next_prime(n: int) -> int:
    n = max(n, 2)
    while any(n % p == 0 for p in range(2, int(math.isqrt(n)) + 1)):
        n += 1
    return n


class Code:
    """The code for K source blocks. Everything here is a pure function of K."""

    def __init__(self, k: int):
        if k < 1:
            raise ValueError("k must be at least 1")
        self.k = k
        self.s = next_prime(k // 100 + math.isqrt(2 * k) + 3)      # sparse parity blocks
        self.h = 12 + math.isqrt(k) // 2                           # dense parity blocks
        self.w = k + self.s
        self.l = self.w + self.h
        self.wp = next_prime(self.w)
        self.hp = next_prime(self.h)

    def sparse_rows(self, i: int) -> tuple[int, int, int]:
        """The three sparse parities that source block i feeds."""
        a, b = 1 + (i // self.s) % (self.s - 1), i % self.s
        return b, (b + a) % self.s, (b + 2 * a) % self.s

    def dense_columns(self, h: int) -> np.ndarray:
        """Which of the first W blocks feed dense parity h (about half of them)."""
        words = rnd_words(mix32(0x48000000 + h), (self.w + 31) // 32)
        bits = np.unpackbits(words.astype("<u4").view(np.uint8), bitorder="little")
        return np.flatnonzero(bits[:self.w])

    def row(self, esi: int) -> tuple[list[int], list[int]]:
        """Blocks XORed into symbol `esi`: (indices below W, indices in the dense part W..L-1)."""
        seed = mix32(esi ^ 0x56595245)
        v = rnd(seed, 0) >> 12
        d = 1
        while v >= CDF[d - 1]:
            d += 1
        d = min(d, self.w)
        # Stepping by a fixed amount modulo a prime visits distinct blocks without a lookup.
        a, b = 1 + rnd(seed, 1) % (self.wp - 1), rnd(seed, 2) % self.wp
        sparse = []
        while len(sparse) < d:
            if b < self.w:
                sparse.append(b)
            b = (b + a) % self.wp
        d2 = 2 + (rnd(seed, 3) & 1 if d < 4 else 0)
        a, b = 1 + rnd(seed, 4) % (self.hp - 1), rnd(seed, 5) % self.hp
        dense = []
        while len(dense) < d2:
            if b < self.h:
                dense.append(self.w + b)
            b = (b + a) % self.hp
        return sparse, dense

    def intermediate(self, source: np.ndarray) -> np.ndarray:
        """Source blocks (K x T bytes) -> all L blocks."""
        c = np.zeros((self.l, source.shape[1]), np.uint8)
        c[:self.k] = source
        for i in range(self.k):
            for r in self.sparse_rows(i):
                c[self.k + r] ^= source[i]
        for h in range(self.h):
            c[self.w + h] = np.bitwise_xor.reduce(c[self.dense_columns(h)], axis=0)
        return c

    def symbol(self, c: np.ndarray, esi: int) -> np.ndarray:
        sparse, dense = self.row(esi)
        return np.bitwise_xor.reduce(c[sparse + dense], axis=0)


def solve(code: Code, esis: list[int], payload) -> np.ndarray | None:
    """Rebuild the K source blocks from symbols `esis`, or None if they do not determine the file yet.

    `payload(i)` returns symbol i as a uint8 array; it is only called once the structure is known to be
    solvable, so a failed attempt costs no data movement.

    1. Peel: a row with one unknown left gives that block. When none is left, declare a block "inactive"
       (carry it as a symbol) and continue.
    2. The unused rows and the dense parities form a small dense system in the inactive blocks: eliminate.
    3. Replay the peeling order with the inactive blocks known.
    """
    n = len(esis)
    if n < code.k:
        return None
    k, w = code.k, code.w
    rows: list[list[int]] = []
    masks: list[int] = []                       # which inactive blocks each row carries, as a bit set
    for e in esis:
        sparse, dense = code.row(e)
        rows.append(sparse)
        masks.append(sum(1 << (x - w) for x in dense))
    parity: list[list[int]] = [[k + r] for r in range(code.s)]
    for i in range(k):
        for r in code.sparse_rows(i):
            parity[r].append(i)
    rows += parity
    masks += [0] * code.s

    touching: list[list[int]] = [[] for _ in range(w)]
    left = [len(r) for r in rows]               # unknown blocks left in the row ...
    acc = [0] * len(rows)                       # ... and the XOR of their indices: with one left, its index
    for r, cols in enumerate(rows):
        x = 0
        for c in cols:
            touching[c].append(r)
            x ^= c
        acc[r] = x

    var_mask: list[int | None] = [None] * w
    inactive: list[int] = list(range(w, code.l))
    order: list[tuple[int, int]] = []           # (block, the row that gives it)
    is_pivot = bytearray(len(rows))
    ready = [r for r in range(len(rows)) if left[r] == 1]
    pairs = [r for r in range(len(rows)) if left[r] == 2]
    fallback = iter(sorted(range(w), key=lambda c: -len(touching[c])))

    def eliminate(c: int, m: int) -> None:
        var_mask[c] = m
        for r in touching[c]:
            left[r] -= 1
            acc[r] ^= c
            masks[r] ^= m
            if left[r] == 1:
                ready.append(r)
            elif left[r] == 2:
                pairs.append(r)

    known = 0
    while known < w:
        if ready:
            r = ready.pop()
            if left[r] != 1:
                continue
            c = acc[r]
            is_pivot[r] = 1
            order.append((c, r))
            eliminate(c, masks[r])
        else:
            # Inactivating one end of a two-block row frees the other end at once; prefer the busier end.
            c = None
            while pairs and c is None:
                r = pairs.pop()
                if left[r] == 2:
                    c = max((x for x in rows[r] if var_mask[x] is None), key=lambda x: len(touching[x]))
            if c is None:
                c = next(x for x in fallback if var_mask[x] is None)
            eliminate(c, 1 << len(inactive))
            inactive.append(c)
        known += 1

    # Dense system: pick |inactive| independent equations, looking at structure only.
    size = len(inactive)
    equations = [(masks[r], ("row", r)) for r in range(len(rows)) if not is_pivot[r]]
    for h in range(code.h):
        m = 1 << h
        for c in code.dense_columns(h):
            m ^= var_mask[c]
        equations.append((m, ("dense", h)))
    basis: dict[int, int] = {}                  # leading bit -> reduced mask
    chosen: list[tuple[int, tuple[str, int]]] = []
    for m, src in equations:
        x = m
        while x:
            top = x.bit_length() - 1
            if top not in basis:
                basis[top] = x
                chosen.append((m, src))
                break
            x ^= basis[top]
        if len(chosen) == size:
            break
    if len(chosen) < size:
        return None

    # From here on the data moves.
    first = payload(0)
    t = first.shape[0]
    zero = np.zeros(t, np.uint8)
    data = [payload(i) for i in range(n)] + [zero] * code.s
    xor = np.bitwise_xor.reduce
    x = np.zeros((code.l, t), np.uint8)
    for c, r in order:                          # inactive blocks still read as zero here
        x[c] = xor(x[rows[r]], axis=0) ^ data[r]
    rhs = np.zeros((size, t), np.uint8)
    for i, (_, (kind, r)) in enumerate(chosen):
        rhs[i] = xor(x[rows[r]], axis=0) ^ data[r] if kind == "row" else xor(x[code.dense_columns(r)], axis=0)

    lhs = [m for m, _ in chosen]
    for bit in range(size):
        p = next(i for i in range(bit, size) if lhs[i] >> bit & 1)
        if p != bit:
            lhs[bit], lhs[p] = lhs[p], lhs[bit]
            rhs[[bit, p]] = rhs[[p, bit]]
        hit = [i for i in range(size) if i != bit and lhs[i] >> bit & 1]
        for i in hit:
            lhs[i] ^= lhs[bit]
        rhs[hit] ^= rhs[bit]

    x[:] = 0
    x[inactive] = rhs
    for c, r in order:
        dense = code.row(esis[r])[1] if r < n else []
        x[c] = xor(x[rows[r] + dense], axis=0) ^ data[r]
    return x[:k]
