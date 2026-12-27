"""A QR code (ISO/IEC 18004, bytes, error correction M, up to 213 characters) without a library or a website.

It carries the secret of somebody's second factor, so no other program may see it, and a sealed site
has no website to ask. `matrix` gives rows of "0" and "1"; the console draws them.
"""
from __future__ import annotations

# version: (error-correction bytes per block, [(blocks, data bytes in each)], centres of the small squares)
_V = {1: (10, [(1, 16)], []), 2: (16, [(1, 28)], [6, 18]), 3: (26, [(1, 44)], [6, 22]), 4: (18, [(2, 32)], [6, 26]),
      5: (24, [(2, 43)], [6, 30]), 6: (16, [(4, 27)], [6, 34]), 7: (18, [(4, 31)], [6, 22, 38]), 8: (22, [(2, 38), (2, 39)], [6, 24, 42]),
      9: (22, [(3, 36), (2, 37)], [6, 26, 46]), 10: (26, [(4, 43), (1, 44)], [6, 28, 50])}
_MASK = [lambda r, c: (r + c) % 2 == 0, lambda r, c: r % 2 == 0, lambda r, c: c % 3 == 0, lambda r, c: (r + c) % 3 == 0,
         lambda r, c: (r // 2 + c // 3) % 2 == 0, lambda r, c: r * c % 2 + r * c % 3 == 0,
         lambda r, c: (r * c % 2 + r * c % 3) % 2 == 0, lambda r, c: ((r + c) % 2 + r * c % 3) % 2 == 0]

_EXP, _LOG = [1] * 512, [0] * 256
for _i in range(1, 255):
    _EXP[_i] = _EXP[_i - 1] << 1 ^ (0x11D if _EXP[_i - 1] & 128 else 0)
for _i in range(255):
    _EXP[_i + 255], _LOG[_EXP[_i]] = _EXP[_i], _i


def _correction(data: list[int], n: int) -> list[int]:
    gen = [1]
    for i in range(n):
        gen = [(_EXP[_LOG[a] + i] if a else 0) ^ b for a, b in zip([*gen, 0], [0, *gen])]
    # `gen` is built lowest power first: turn it round for the division
    gen = gen[::-1]
    rest = [*data, *[0] * n]
    for i in range(len(data)):
        if f := rest[i]:
            for j, g in enumerate(gen):
                if g:
                    rest[i + j] ^= _EXP[_LOG[f] + _LOG[g]]
    return rest[len(data):]


def _bch(value: int, generator: int, bits: int) -> int:
    v = value << bits
    while v.bit_length() > bits:
        v ^= generator << (v.bit_length() - bits - 1)
    return value << bits | v


def _codewords(text: bytes) -> tuple[int, list[int]]:
    for ver, (ec, groups, _) in _V.items():
        room = sum(n * k for n, k in groups)
        head = 4 + (8 if ver < 10 else 16)
        if head + 8 * len(text) <= 8 * room:
            break
    else:
        raise ValueError("too long for a QR code")
    bits = "0100" + format(len(text), f"0{head - 4}b") + "".join(format(b, "08b") for b in text)
    bits += "0" * min(4, 8 * room - len(bits))
    bits += "0" * (-len(bits) % 8)
    data = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    data += [0xEC, 0x11] * room
    blocks, at = [], 0
    for n, k in groups:
        for _ in range(n):
            blocks.append(data[at:at + k])
            at += k
    out = [b[i] for i in range(max(map(len, blocks))) for b in blocks if i < len(b)]
    ecs = [_correction(b, ec) for b in blocks]
    return ver, out + [e[i] for i in range(ec) for e in ecs]


def _penalty(m: list[list[int]]) -> int:
    n, p = len(m), 0
    for lines in (m, [list(c) for c in zip(*m)]):
        for ln in lines:
            s = "".join(map(str, ln))
            run = 1
            for a, b in zip(s, s[1:] + "x"):
                if a == b:
                    run += 1
                else:
                    p += run - 2 if run >= 5 else 0
                    run = 1
            p += 40 * sum(s.startswith(x, i) for x in ("10111010000", "00001011101") for i in range(n - 10))
    p += 3 * sum(m[r][c] == m[r][c + 1] == m[r + 1][c] == m[r + 1][c + 1] for r in range(n - 1) for c in range(n - 1))
    dark = sum(map(sum, m)) * 100 // (n * n)
    return p + 10 * (abs(dark - 50) // 5)


def matrix(text: str) -> list[str]:
    ver, words = _codewords(text.encode())
    n = 17 + 4 * ver
    m: list[list[int | None]] = [[None] * n for _ in range(n)]

    def square(r0: int, c0: int, size: int, inside) -> None:
        for r in range(size):
            for c in range(size):
                if 0 <= r0 + r < n and 0 <= c0 + c < n:
                    m[r0 + r][c0 + c] = int(inside(max(abs(r - size // 2), abs(c - size // 2))))

    for r, c in ((-1, -1), (-1, n - 8), (n - 8, -1)):                # the three large corners, with their white border
        square(r, c, 9, lambda d: d in (0, 1, 3))
    centres = _V[ver][2]
    for r in centres:
        for c in centres:
            if m[r][c] is None:
                square(r - 2, c - 2, 5, lambda d: d != 1)
    for i in range(8, n - 8):
        m[6][i] = m[i][6] = int(i % 2 == 0)
    m[n - 8][8] = 1
    kind = [(8, i) for i in (0, 1, 2, 3, 4, 5, 7, 8)] + [(i, 8) for i in (7, 5, 4, 3, 2, 1, 0)]
    kind2 = [(n - 1 - i, 8) for i in range(7)] + [(8, n - 8 + i) for i in range(8)]
    for r, c in kind + kind2:
        m[r][c] = 0
    if ver >= 7:
        info = _bch(ver, 0x1F25, 12)
        for i in range(18):
            m[i // 3][n - 11 + i % 3] = m[n - 11 + i % 3][i // 3] = info >> i & 1

    bits = "".join(format(w, "08b") for w in words)
    free, at, col, up = [], 0, n - 1, True
    while col > 0:
        col -= col == 6                                             # the dotted line is not used for data
        for r in (range(n - 1, -1, -1) if up else range(n)):
            for c in (col, col - 1):
                if m[r][c] is None:
                    free.append((r, c, int(bits[at]) if at < len(bits) else 0))
                    at += 1
        up, col = not up, col - 2

    best = None
    for k, mask in enumerate(_MASK):
        t = [row[:] for row in m]
        for r, c, b in free:
            t[r][c] = b ^ mask(r, c)
        fmt = _bch(k, 0x537, 10) ^ 0x5412                           # level M is 00
        for i in range(15):
            b = fmt >> (14 - i) & 1
            for r, c in (kind[i], kind2[i]):
                t[r][c] = b
        score = _penalty(t)
        if best is None or score < best[0]:
            best = (score, t)
    return ["".join(map(str, row)) for row in best[1]]
