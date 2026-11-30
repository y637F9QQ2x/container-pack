"""Quantum decompression as used by Microsoft Cabinet folders (``typeCompress`` 2).

A port of libmspack's ``qtmd.c`` (Stuart Caie, after Matthew Russotto's
reverse-engineered description of David Stafford's Quantum).  An adaptive
arithmetic coder selects, per step, a literal from one of four 64-symbol
models or a match of length 3, 4 or variable length.  Like libmspack, the
caller appends one ``0xFF`` byte after every ``CFDATA`` block: at the end of
each 32 KiB frame the decoder skips the block's 0-4 padding bytes up to that
marker.  The window is ``2**10`` to ``2**21`` bytes (bits 8-12 of
``typeCompress``).
"""

from __future__ import annotations

from typing import List, Tuple

from .errors import ParseError

__all__ = ["MIN_WINDOW_BITS", "MAX_WINDOW_BITS", "FRAME_SIZE", "decompress"]

MIN_WINDOW_BITS = 10
MAX_WINDOW_BITS = 21
FRAME_SIZE = 32768


def _tables() -> Tuple[Tuple[int, ...], Tuple[int, ...], Tuple[int, ...], Tuple[int, ...]]:
    position_base, extra_bits = [], []
    offset = 0
    for i in range(42):
        position_base.append(offset)
        extra_bits.append((0 if i < 2 else i - 2) >> 1)
        offset += 1 << extra_bits[-1]
    length_base, length_extra = [], []
    offset = 0
    for i in range(26):
        length_base.append(offset)
        length_extra.append((0 if i < 2 else i - 2) >> 2)
        offset += 1 << length_extra[-1]
    length_base.append(254)
    length_extra.append(0)
    return tuple(position_base), tuple(extra_bits), tuple(length_base), tuple(length_extra)


_POSITION_BASE, _EXTRA_BITS, _LENGTH_BASE, _LENGTH_EXTRA = _tables()


class _Model:
    """An adaptive frequency model: ``syms`` and ``cum`` have ``entries + 1`` slots (the last is a sentinel)."""

    __slots__ = ("entries", "syms", "cum", "shifts_left")

    def __init__(self, start: int, length: int) -> None:
        self.entries = length
        self.syms: List[int] = [start + i for i in range(length + 1)]
        self.cum: List[int] = [length - i for i in range(length + 1)]
        self.shifts_left = 4

    def update(self) -> None:
        cum = self.cum
        entries = self.entries
        self.shifts_left -= 1
        if self.shifts_left:
            for i in range(entries - 1, -1, -1):
                cum[i] >>= 1
                if cum[i] <= cum[i + 1]:
                    cum[i] = cum[i + 1] + 1
            return
        self.shifts_left = 50
        for i in range(entries):
            cum[i] = (cum[i] - cum[i + 1] + 1) >> 1
        syms = self.syms
        for i in range(entries - 1):  # selection sort with the C code's exact swap order
            for j in range(i + 1, entries):
                if cum[i] < cum[j]:
                    cum[i], cum[j] = cum[j], cum[i]
                    syms[i], syms[j] = syms[j], syms[i]
        for i in range(entries - 1, -1, -1):
            cum[i] += cum[i + 1]


class _Decoder:
    __slots__ = ("data", "pos", "buf", "left", "padded", "high", "low", "code")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.buf = 0
        self.left = 0
        self.padded = 0
        self.high = self.low = self.code = 0

    def _byte(self) -> int:
        if self.pos < len(self.data):
            value = self.data[self.pos]
            self.pos += 1
            return value
        self.padded += 1
        if self.padded > 2:
            raise ParseError("Quantum data is truncated")
        return 0

    def bits(self, count: int) -> int:
        while self.left < count:
            self.buf = (self.buf << 8) | self._byte()
            self.left += 8
        self.left -= count
        value = self.buf >> self.left
        self.buf &= (1 << self.left) - 1
        return value

    def align(self) -> None:
        self.bits(self.left & 7)

    def start(self) -> None:
        self.high = 0xFFFF
        self.low = 0
        self.code = self.bits(16)

    def symbol(self, model: _Model) -> int:
        high, low, code = self.high, self.low, self.code
        cum = model.cum
        span = ((high - low) & 0xFFFF) + 1
        numerator = (code - low + 1) * cum[0] - 1
        target = ((numerator & 0xFFFFFFFF) // span) & 0xFFFF
        i = 1
        while i < model.entries:
            if cum[i] <= target:
                break
            i += 1
        symbol = model.syms[i - 1]
        span = high - low + 1
        total = cum[0]
        high = (low + (cum[i - 1] * span) // total - 1) & 0xFFFF
        low = (low + (cum[i] * span) // total) & 0xFFFF
        for k in range(i):
            cum[k] += 8
        if cum[0] > 3800:
            model.update()
        while True:
            if (low & 0x8000) != (high & 0x8000):
                if (low & 0x4000) and not (high & 0x4000):
                    code ^= 0x4000
                    low &= 0x3FFF
                    high |= 0x4000
                else:
                    break
            low = (low << 1) & 0xFFFF
            high = ((high << 1) | 1) & 0xFFFF
            code = ((code << 1) | self.bits(1)) & 0xFFFF
        self.high, self.low, self.code = high, low, code
        return symbol


def decompress(data: bytes, window_bits: int, out_size: int, what: str = "Quantum stream") -> bytes:
    """Decode *out_size* bytes; *data* is the folder's blocks, each followed by one ``0xFF`` byte."""
    if not MIN_WINDOW_BITS <= window_bits <= MAX_WINDOW_BITS:
        raise ParseError(f"{what}: invalid Quantum window size 2^{window_bits}")
    try:
        return _decompress(data, window_bits, out_size)
    except ParseError as exc:
        raise ParseError(f"{what}: {exc}") from None
    except (IndexError, ValueError, ZeroDivisionError) as exc:  # pragma: no cover - defensive
        raise ParseError(f"{what}: corrupt Quantum data ({type(exc).__name__})") from None


def _decompress(data: bytes, window_bits: int, out_size: int) -> bytes:
    window_size = 1 << window_bits
    twice = window_bits * 2
    literals = [_Model(0, 64), _Model(64, 64), _Model(128, 64), _Model(192, 64)]
    model4 = _Model(0, min(twice, 24))
    model5 = _Model(0, min(twice, 36))
    model6 = _Model(0, twice)
    model6len = _Model(0, 27)
    model7 = _Model(0, 7)
    decoder = _Decoder(data)
    out = bytearray()
    frame_todo = FRAME_SIZE
    header_read = False
    while len(out) < out_size:
        if not header_read:
            decoder.start()
            header_read = True
        selector = decoder.symbol(model7)
        if selector < 4:
            out.append(decoder.symbol(literals[selector]))
            frame_todo -= 1
        else:
            if selector == 4:
                slot = decoder.symbol(model4)
                match_offset = _POSITION_BASE[slot] + decoder.bits(_EXTRA_BITS[slot]) + 1
                match_length = 3
            elif selector == 5:
                slot = decoder.symbol(model5)
                match_offset = _POSITION_BASE[slot] + decoder.bits(_EXTRA_BITS[slot]) + 1
                match_length = 4
            else:
                slot = decoder.symbol(model6len)
                match_length = _LENGTH_BASE[slot] + decoder.bits(_LENGTH_EXTRA[slot]) + 5
                slot = decoder.symbol(model6)
                match_offset = _POSITION_BASE[slot] + decoder.bits(_EXTRA_BITS[slot]) + 1
            if match_offset > len(out) or match_offset > window_size:
                raise ParseError("match offset reaches before the start of the stream")
            start = len(out) - match_offset
            if match_length <= match_offset:
                out += out[start:start + match_length]
            else:
                chunk = out[start:]
                repeat, rest = divmod(match_length, match_offset)
                out += chunk * repeat + chunk[:rest]
            frame_todo -= match_length
        if frame_todo < 0:
            raise ParseError("match runs past the end of a frame")
        if frame_todo == 0:
            decoder.align()
            while decoder.bits(8) != 0xFF:
                pass
            header_read = False
            frame_todo = FRAME_SIZE
    return bytes(out[:out_size])  # like libmspack, bytes a final match decodes past the end are dropped
