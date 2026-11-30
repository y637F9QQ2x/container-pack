"""A small Quantum compressor for tests (no reference encoder is available).

Quantum's decoder reads the arithmetic coder's bits and the raw "extra" bits
of match offsets and lengths from one bit stream, with the arithmetic code
register running 16 bits ahead.  The encoder therefore records the raw bits
together with the number of coder shifts done so far and interleaves them at
the position the decoder will read them.  Every 32 KiB frame is flushed (the
coder restarts per frame, the models carry on), padded to a byte and returned
as one CFDATA payload.

The encoder reuses the decoder's model class, so a round trip alone would
not catch a shared mistake.  Its output was therefore checked against two
independent decoders, Windows ``expand.exe`` (Microsoft's cabinet.dll) and
cabextract (libmspack); the resulting files are the known-answer vectors
``cab_quantum16.cab`` and ``cab_quantum21.cab`` (see ``vectors/SOURCES.txt``).
"""

from __future__ import annotations

from typing import Dict, List, Tuple

from container_pack.core.quantum import FRAME_SIZE, _EXTRA_BITS, _LENGTH_BASE, _LENGTH_EXTRA, _Model, _POSITION_BASE

MIN_MATCH = 3


class _Coder:
    def __init__(self) -> None:
        self.low, self.high = 0, 0xFFFF
        self.pending = 0
        self.shifts = 0
        self.bits: List[int] = []
        self.raw: List[Tuple[int, int, int]] = []  # (shifts when read, value, width)

    def _out(self, bit: int) -> None:
        self.bits.append(bit)
        self.bits.extend([bit ^ 1] * self.pending)
        self.pending = 0

    def symbol(self, model: _Model, symbol: int) -> None:
        k = model.syms.index(symbol, 0, model.entries)
        cum = model.cum
        span = self.high - self.low + 1
        total = cum[0]
        high = (self.low + (cum[k] * span) // total - 1) & 0xFFFF
        low = (self.low + (cum[k + 1] * span) // total) & 0xFFFF
        for i in range(k + 1):
            cum[i] += 8
        if cum[0] > 3800:
            model.update()
        while True:
            if (low & 0x8000) == (high & 0x8000):
                self._out(high >> 15)
            elif (low & 0x4000) and not (high & 0x4000):
                self.pending += 1
                low &= 0x3FFF
                high |= 0x4000
            else:
                break
            low = (low << 1) & 0xFFFF
            high = ((high << 1) | 1) & 0xFFFF
            self.shifts += 1
        self.low, self.high = low, high

    def raw_bits(self, value: int, width: int) -> None:
        if width:
            self.raw.append((self.shifts, value, width))

    def finish(self) -> bytes:
        self.pending += 1
        self._out(0 if self.low < 0x4000 else 1)
        wanted = 16 + self.shifts
        assert len(self.bits) <= wanted, "flush longer than the code register"
        self.bits.extend([0] * (wanted - len(self.bits)))
        inserts: Dict[int, List[Tuple[int, int]]] = {}
        for shifts, value, width in self.raw:
            inserts.setdefault(16 + shifts, []).append((value, width))
        stream: List[int] = []
        for index, bit in enumerate(self.bits):
            stream.append(bit)
            for value, width in inserts.get(index + 1, ()):
                stream.extend((value >> (width - 1 - j)) & 1 for j in range(width))
        stream.extend([0] * (-len(stream) % 8))
        return bytes(int("".join(map(str, stream[i:i + 8])), 2) for i in range(0, len(stream), 8))


def _slot(base: Tuple[int, ...], extra: Tuple[int, ...], value: int, entries: int) -> int:
    for slot in range(entries):
        if base[slot] <= value < base[slot] + (1 << extra[slot]):
            return slot
    raise ValueError(f"value {value} has no slot")


class QuantumEncoder:
    """Encode a stream frame by frame; ``frames(data)`` returns one payload per 32 KiB frame."""

    def __init__(self, window_bits: int, matches: bool = True) -> None:
        twice = window_bits * 2
        self.window = 1 << window_bits
        self.literals = [_Model(0, 64), _Model(64, 64), _Model(128, 64), _Model(192, 64)]
        self.model4 = _Model(0, min(twice, 24))
        self.model5 = _Model(0, min(twice, 36))
        self.model6 = _Model(0, twice)
        self.model6len = _Model(0, 27)
        self.model7 = _Model(0, 7)
        self.matches = matches

    def _limit(self, model: _Model) -> int:
        slot = model.entries - 1
        return _POSITION_BASE[slot] + (1 << _EXTRA_BITS[slot])

    def _find(self, data: bytes, pos: int, end: int, table: Dict[bytes, int]) -> Tuple[int, int]:
        if not self.matches or pos + MIN_MATCH > end:
            return 0, 0
        candidate = table.get(data[pos:pos + MIN_MATCH])
        if candidate is None:
            return 0, 0
        offset = pos - candidate
        if offset > self.window or offset > self._limit(self.model6):
            return 0, 0
        length = 0
        longest = min(end - pos, _LENGTH_BASE[26] + 5)
        while length < longest and data[candidate + length] == data[pos + length]:
            length += 1
        if length == 3 and offset > self._limit(self.model4):
            return 0, 0
        if length == 4 and offset > self._limit(self.model5):
            length = 3 if offset <= self._limit(self.model4) else 0
        return (length, offset) if length >= MIN_MATCH else (0, 0)

    def frames(self, data: bytes) -> List[Tuple[bytes, int]]:
        out = []
        table: Dict[bytes, int] = {}
        for start in range(0, len(data), FRAME_SIZE):
            end = min(start + FRAME_SIZE, len(data))
            coder = _Coder()
            pos = start
            while pos < end:
                length, offset = self._find(data, pos, end, table)
                if length:
                    if length == 3:
                        coder.symbol(self.model7, 4)
                        self._position(coder, self.model4, offset)
                    elif length == 4:
                        coder.symbol(self.model7, 5)
                        self._position(coder, self.model5, offset)
                    else:
                        coder.symbol(self.model7, 6)
                        value = length - 5
                        slot = _slot(_LENGTH_BASE, _LENGTH_EXTRA, value, 27)
                        coder.symbol(self.model6len, slot)
                        coder.raw_bits(value - _LENGTH_BASE[slot], _LENGTH_EXTRA[slot])
                        self._position(coder, self.model6, offset)
                else:
                    length = 1
                    byte = data[pos]
                    coder.symbol(self.model7, byte >> 6)
                    coder.symbol(self.literals[byte >> 6], byte)
                for i in range(pos, pos + length):
                    table[data[i:i + MIN_MATCH]] = i
                pos += length
            out.append((coder.finish(), end - start))
        return out

    def _position(self, coder: _Coder, model: _Model, offset: int) -> None:
        value = offset - 1
        slot = _slot(_POSITION_BASE, _EXTRA_BITS, value, model.entries)
        coder.symbol(model, slot)
        coder.raw_bits(value - _POSITION_BASE[slot], _EXTRA_BITS[slot])
