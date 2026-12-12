"""Bounds-checked reading of untrusted binary data.

All container parsers read through :class:`ByteReader` (or the span helpers
below), so truncated or malformed input surfaces as
:class:`~.errors.ParseError` and never as ``IndexError`` or ``struct.error``.
"""

from __future__ import annotations

import struct
from typing import Optional, Tuple, Union

from .errors import ParseError
from .limits import check_cancelled

__all__ = ["ByteReader", "BytesLike", "as_bytes", "check_span", "take", "unpack_at", "find", "rfind", "FIND_WINDOW"]

BytesLike = Union[bytes, bytearray, memoryview]

#: Start positions covered by one C-level search in :func:`find` / :func:`rfind` (keeps each GIL hold short).
FIND_WINDOW = 1 << 20


def _bounds(total: int, start: int, end: Optional[int]) -> Tuple[int, int]:
    """*start* and *end* normalised the way slicing (and ``bytes.find``) does."""
    if end is None or end > total:
        end = total
    elif end < 0:
        end = max(0, end + total)
    if start < 0:
        start = max(0, start + total)
    return start, end


def find(data: bytes, needle: bytes, start: int = 0, end: Optional[int] = None) -> int:
    """``data.find(needle, start, end)``, searched window by window with cancellation polls in between.

    Each search covers :data:`FIND_WINDOW` start positions and reaches
    ``len(needle) - 1`` bytes past them (the longest match minus one), so the
    result is exactly that of one search over the whole range.
    """
    start, end = _bounds(len(data), start, end)
    if not needle:
        return data.find(needle, start, end)
    reach = len(needle) - 1
    while True:
        stop = min(end, start + FIND_WINDOW)
        hit = data.find(needle, start, min(end, stop + reach))
        if hit >= 0 or stop >= end:
            return hit
        start = stop
        check_cancelled()


def rfind(data: bytes, needle: bytes, start: int = 0, end: Optional[int] = None) -> int:
    """``data.rfind(needle, start, end)``, searched window by window from the end, with cancellation polls."""
    start, end = _bounds(len(data), start, end)
    reach = len(needle) - 1
    top = end - reach  # one past the highest start position a match can have
    if not needle or top <= start:
        return data.rfind(needle, start, end)
    while True:
        low = max(start, top - FIND_WINDOW)
        hit = data.rfind(needle, low, min(end, top + reach))
        if hit >= 0 or low <= start:
            return hit
        top = low
        check_cancelled()


def as_bytes(data: object) -> bytes:
    """Return *data* as immutable ``bytes`` (bytearray and memoryview are copied)."""
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"expected a bytes-like object, got {type(data).__name__}")


def check_span(offset: int, length: int, total: int, what: str = "data") -> None:
    """Raise :class:`ParseError` unless ``[offset, offset + length)`` lies inside ``[0, total)``."""
    if offset < 0 or length < 0 or offset > total or length > total - offset:
        raise ParseError(f"{what}: range {offset:#x}+{length:#x} is outside the {total:#x}-byte input")


def take(data: bytes, offset: int, length: int, what: str = "data") -> bytes:
    """Return ``data[offset:offset + length]`` after checking that the whole range exists."""
    check_span(offset, length, len(data), what)
    return data[offset:offset + length]


def unpack_at(fmt: str, data: bytes, offset: int, what: str = "field") -> Tuple:
    """``struct.unpack_from`` with a bounds check that raises :class:`ParseError`."""
    check_span(offset, struct.calcsize(fmt), len(data), what)
    return struct.unpack_from(fmt, data, offset)


class ByteReader:
    """A cursor over the window ``[offset, offset + size)`` of an immutable buffer.

    Positions passed to and returned by the reader are relative to the start
    of the window; :attr:`base` gives the window's absolute offset.
    """

    __slots__ = ("_data", "_base", "_size", "_pos")

    def __init__(self, data: BytesLike, offset: int = 0, size: Optional[int] = None) -> None:
        buf = as_bytes(data)
        if size is None:
            size = len(buf) - offset if 0 <= offset <= len(buf) else -1
        check_span(offset, size, len(buf), "reader window")
        self._data = buf
        self._base = offset
        self._size = size
        self._pos = 0

    # -- position ---------------------------------------------------------

    @property
    def base(self) -> int:
        """Absolute offset of the window inside the underlying buffer."""
        return self._base

    @property
    def size(self) -> int:
        return self._size

    @property
    def remaining(self) -> int:
        return self._size - self._pos

    def tell(self) -> int:
        return self._pos

    def seek(self, pos: int) -> None:
        if not 0 <= pos <= self._size:
            raise ParseError(f"seek to {pos:#x} outside a {self._size:#x}-byte window")
        self._pos = pos

    def _need(self, count: int) -> int:
        if count < 0 or count > self._size - self._pos:
            raise ParseError(
                f"truncated data: need {count} bytes at offset {self._base + self._pos:#x}, "
                f"{self._size - self._pos} available"
            )
        return self._base + self._pos

    def skip(self, count: int) -> None:
        self._need(count)
        self._pos += count

    def align(self, alignment: int) -> None:
        """Advance to the next multiple of *alignment* (relative to the window start)."""
        if alignment <= 0:
            raise ParseError("alignment must be positive")
        self.skip((-self._pos) % alignment)

    # -- raw bytes --------------------------------------------------------

    def read(self, count: int) -> bytes:
        start = self._need(count)
        self._pos += count
        return self._data[start:start + count]

    def peek(self, count: int) -> bytes:
        start = self._need(count)
        return self._data[start:start + count]

    def read_at(self, pos: int, count: int) -> bytes:
        check_span(pos, count, self._size, "read")
        start = self._base + pos
        return self._data[start:start + count]

    def rest(self) -> bytes:
        """Everything from the current position to the end of the window (consumed)."""
        return self.read(self.remaining)

    def cstring(self, max_len: int) -> bytes:
        """Read a NUL-terminated string of at most *max_len* bytes; the NUL is consumed."""
        start = self._base + self._pos
        window = min(self._size - self._pos, max_len + 1)
        end = self._data.find(b"\x00", start, start + window)
        if end < 0:
            raise ParseError(f"unterminated string at offset {start:#x}")
        self._pos += end - start + 1
        return self._data[start:end]

    def sub(self, pos: int, count: int) -> "ByteReader":
        """A new reader over ``[pos, pos + count)`` of this window."""
        check_span(pos, count, self._size, "sub-window")
        return type(self)(self._data, self._base + pos, count)

    # -- structured values ------------------------------------------------

    def unpack(self, fmt: str) -> Tuple:
        size = struct.calcsize(fmt)
        start = self._need(size)
        self._pos += size
        return struct.unpack_from(fmt, self._data, start)

    def unpack_at(self, pos: int, fmt: str) -> Tuple:
        size = struct.calcsize(fmt)
        check_span(pos, size, self._size, "field")
        return struct.unpack_from(fmt, self._data, self._base + pos)

    def u8(self) -> int:
        start = self._need(1)
        self._pos += 1
        return self._data[start]

    def u16(self) -> int:
        return self.unpack("<H")[0]

    def u32(self) -> int:
        return self.unpack("<I")[0]

    def u64(self) -> int:
        return self.unpack("<Q")[0]

    def i16(self) -> int:
        return self.unpack("<h")[0]

    def i32(self) -> int:
        return self.unpack("<i")[0]

    def u16be(self) -> int:
        return self.unpack(">H")[0]

    def u32be(self) -> int:
        return self.unpack(">I")[0]

    def u64be(self) -> int:
        return self.unpack(">Q")[0]

    def i32be(self) -> int:
        return self.unpack(">i")[0]
