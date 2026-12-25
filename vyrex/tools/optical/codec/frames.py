"""Frames: file -> self-describing, checksummed packets, and back.

    offset  size  field
    0       2     magic "VX"
    2       1     format version (1)
    3       8     transfer id = SHA-256("VYREX-OPTICAL-1" | SHA-256(file) | file length | symbol size)[:8]
    11      4     file length in bytes, big-endian
    15      2     symbol size T, big-endian, a multiple of 4
    17      4     symbol number, big-endian
    21      T     symbol, whitened with a keystream derived from the symbol number
    21+T    4     CRC-32 of everything before it, big-endian

The coded object is SHA-256(file) followed by the file, so the whole-file hash travels inside the transfer.
Every frame describes itself: a receiver may start in the middle, and nothing needs a "first" frame.
Whitening is not encryption. It only stops a long run of zero bytes from becoming a blank area in the 2D code.
"""
from __future__ import annotations

import hashlib
import struct
import zlib
from collections.abc import Iterator

import numpy as np

from .fountain import M32, Code, mix32, rnd_words, solve

MAGIC = b"VX"
VERSION = 1
HEADER = struct.Struct(">2sB8sIHI")
OVERHEAD = HEADER.size + 4
DIGEST = 32
DEFAULT_SYMBOL = 1248                    # with OVERHEAD this exactly fills a version 25-L QR code (1273 bytes)
MAX_BYTES = 64 * 1024 * 1024
MAX_SYMBOLS = 60_000                     # bounds the work a hostile header can ask of the receiver


class CodecError(ValueError):
    pass


def _check_size(length: int, t: int, max_bytes: int) -> int:
    """Validate the two sizes and return K."""
    if not 1 <= length <= max_bytes:
        raise CodecError(f"file must be 1 to {max_bytes} bytes, got {length}")
    if t % 4 or not 16 <= t <= 65532:
        raise CodecError("symbol size must be a multiple of 4 between 16 and 65532")
    k = (DIGEST + length + t - 1) // t
    if k > MAX_SYMBOLS:
        raise CodecError(f"{length} bytes need {k} symbols of {t} bytes; the limit is {MAX_SYMBOLS}. Use larger symbols")
    return k


def transfer_id(digest: bytes, length: int, t: int) -> bytes:
    return hashlib.sha256(b"VYREX-OPTICAL-1" + digest + struct.pack(">IH", length, t)).digest()[:8]


def _whiten(symbol: np.ndarray, esi: int) -> np.ndarray:
    key = rnd_words(mix32(esi ^ 0x57484954), symbol.shape[0] // 4).astype("<u4").view(np.uint8)
    return symbol ^ key


class Encoder:
    """Makes frame number `esi` of a file, for any esi from 0 to 2^32 - 1."""

    def __init__(self, data: bytes, symbol_size: int = DEFAULT_SYMBOL, max_bytes: int = MAX_BYTES):
        data = bytes(data)
        self.length, self.symbol_size = len(data), symbol_size
        self.k = _check_size(len(data), symbol_size, max_bytes)
        digest = hashlib.sha256(data).digest()
        self.transfer_id = transfer_id(digest, self.length, symbol_size)
        self.code = Code(self.k)
        source = np.zeros(self.k * symbol_size, np.uint8)
        source[:DIGEST + len(data)] = np.frombuffer(digest + data, np.uint8)
        self._c = self.code.intermediate(source.reshape(self.k, symbol_size))

    def frame(self, esi: int) -> bytes:
        esi &= M32
        head = HEADER.pack(MAGIC, VERSION, self.transfer_id, self.length, self.symbol_size, esi)
        body = head + _whiten(self.code.symbol(self._c, esi), esi).tobytes()
        return body + struct.pack(">I", zlib.crc32(body))


def encode(data: bytes, *, symbol_size: int = DEFAULT_SYMBOL, start: int = 0, count: int | None = None,
           forever: bool = False, max_bytes: int = MAX_BYTES) -> Iterator[bytes]:
    """Frames for `data`. Finite by default: 2 * K + 16 frames, so half may be lost. Bad sizes raise here."""
    enc = Encoder(data, symbol_size, max_bytes)
    n = None if forever else (2 * enc.k + 16 if count is None else count)

    def run() -> Iterator[bytes]:
        i = 0
        while n is None or i < n:
            yield enc.frame(start + i)
            i += 1
    return run()


class Decoder:
    """Collects frames of ONE transfer. It locks to `transfer_id`, or to the first valid frame it sees."""

    def __init__(self, transfer_id: bytes | None = None, max_bytes: int = MAX_BYTES):
        self.transfer_id = transfer_id
        self.max_bytes = max_bytes
        self.stats = {"accepted": 0, "duplicate": 0, "corrupt": 0, "foreign": 0, "hash_failures": 0, "attempts": 0}
        self.length = self.symbol_size = self.k = None
        self._pinned = transfer_id is not None
        self._data: bytes | None = None
        self._clear()

    def _clear(self) -> None:
        self._symbols: dict[int, bytes] = {}
        self._next_try = 0

    @property
    def done(self) -> bool:
        return self._data is not None

    @property
    def received(self) -> int:
        """Distinct good frames held."""
        return len(self._symbols)

    @property
    def needed(self) -> int | None:
        """K: the fewest frames that could possibly be enough (one to five more are normally used)."""
        return self.k

    @property
    def progress(self) -> float:
        if self.done:
            return 1.0
        return min(len(self._symbols) / self.k, 0.99) if self.k else 0.0

    def result(self) -> bytes:
        if self._data is None:
            raise CodecError(f"transfer incomplete: {len(self._symbols)} of at least {self.k or '?'} frames")
        return self._data

    def _count(self, what: str) -> str:
        self.stats[what] += 1
        return what

    def add(self, frame: bytes) -> str:
        frame = bytes(frame)
        if len(frame) <= OVERHEAD or frame[:2] != MAGIC or frame[2] != VERSION:
            return self._count("corrupt")
        if zlib.crc32(frame[:-4]) != struct.unpack(">I", frame[-4:])[0]:
            return self._count("corrupt")
        _, _, tid, length, t, esi = HEADER.unpack_from(frame)
        if len(frame) != t + OVERHEAD:
            return self._count("corrupt")
        try:
            k = _check_size(length, t, self.max_bytes)
        except CodecError:
            return self._count("corrupt")
        if self.transfer_id is not None and tid != self.transfer_id:
            return self._count("foreign")
        if self.k is None:
            self.transfer_id, self.length, self.symbol_size, self.k = tid, length, t, k
            self._code = Code(k)
        elif (length, t) != (self.length, self.symbol_size):
            return self._count("foreign")       # same id, different shape: not made by our encoder
        if self.done:
            return "done"
        if esi in self._symbols:
            return self._count("duplicate")
        self._symbols[esi] = frame[HEADER.size:-4]
        self._count("accepted")
        if len(self._symbols) >= max(self.k, self._next_try):
            self._try()
        return "accepted"

    def _try(self) -> None:
        self.stats["attempts"] += 1
        esis = list(self._symbols)
        source = solve(self._code, esis,
                       lambda i: _whiten(np.frombuffer(self._symbols[esis[i]], np.uint8), esis[i]))
        if source is None:
            # A failed attempt is cheap but not free on a large file, so space them out a little there.
            self._next_try = len(esis) + 1 + self.k // 2000
            return
        blob = source.tobytes()
        digest, data = blob[:DIGEST], blob[DIGEST:DIGEST + self.length]
        if hashlib.sha256(data).digest() == digest and transfer_id(digest, self.length, self.symbol_size) == self.transfer_id:
            self._data = data
            self._symbols = {}
        else:
            # Some frame had a valid CRC but false content. We cannot tell which one, so start again.
            self.stats["hash_failures"] += 1
            self._clear()
            if not self._pinned:
                self.transfer_id = self.length = self.symbol_size = self.k = None
