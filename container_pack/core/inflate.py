"""A pure-Python inflater for Deflate64 ("enhanced deflate", 7z method ``04 01 09``).

Deflate64 is RFC 1951 deflate with a 64 KiB window, length code 285 carrying
16 extra bits (base 3) instead of meaning 258, and distance codes 30 and 31
(bases 32769 and 49153, 14 extra bits), as zlib's ``contrib/infback9``
notes describe it.  The decoder itself follows RFC 1951.
The same decoder handles plain deflate when ``deflate64`` is false (used by
the tests to cross-check it against :mod:`zlib`).

Output is capped: producing more than *max_out* bytes stops decoding.
"""

from __future__ import annotations

from typing import List, Sequence, Tuple

from .errors import OutputOverflow, ParseError
from .limits import check_cancelled

__all__ = ["inflate"]

_LEN_BASE = (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
             131, 163, 195, 227)
_LEN_EXTRA = (0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5)
_DIST_BASE = (1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
              2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153)
_DIST_EXTRA = (0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
               13, 13, 14, 14)
_CL_ORDER = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)


def _table(lengths: Sequence[int], what: str) -> Tuple[Tuple[int, ...], int]:
    """A direct lookup table indexed by the next *bits* input bits: ``symbol << 4 | length``."""
    max_len = max(lengths) if lengths else 0
    if max_len == 0:
        return (), 0
    counts = [0] * 16
    for length in lengths:
        counts[length] += 1
    counts[0] = 0
    code = 0
    next_code = [0] * 16
    for bits in range(1, 16):
        code = (code + counts[bits - 1]) << 1
        next_code[bits] = code
    if next_code[max_len] + counts[max_len] > (1 << max_len):
        raise ParseError(f"{what}: over-subscribed Huffman code")
    size = 1 << max_len
    table = [0] * size  # 0 = invalid code (length field 0)
    for symbol, length in enumerate(lengths):
        if not length:
            continue
        code = next_code[length]
        next_code[length] += 1
        reverse = int(f"{code:0{length}b}"[::-1], 2)
        entry = (symbol << 4) | length
        for index in range(reverse, size, 1 << length):
            table[index] = entry
    return tuple(table), max_len


class _Bits:
    """LSB-first bit reader; up to 8 zero bytes are read past the end and must stay unused."""

    __slots__ = ("data", "pos", "buf", "count", "pad")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.buf = 0
        self.count = 0
        self.pad = 0

    def need(self, bits: int) -> None:
        data = self.data
        while self.count < bits:
            if self.pos < len(data):
                self.buf |= data[self.pos] << self.count
                self.pos += 1
            else:
                self.pad += 1
                if self.pad > 8:
                    raise ParseError("deflate stream is truncated")
            self.count += 8

    def take(self, bits: int) -> int:
        if bits == 0:
            return 0
        self.need(bits)
        value = self.buf & ((1 << bits) - 1)
        self.buf >>= bits
        self.count -= bits
        return value

    def symbol(self, table: Sequence[int], bits: int) -> int:
        self.need(bits)
        entry = table[self.buf & ((1 << bits) - 1)]
        length = entry & 15
        if length == 0:
            raise ParseError("invalid Huffman code in deflate stream")
        self.buf >>= length
        self.count -= length
        return entry >> 4

    def align(self) -> None:
        drop = self.count % 8
        self.buf >>= drop
        self.count -= drop

    def check_end(self) -> None:
        if self.count < 8 * self.pad:
            raise ParseError("deflate stream is truncated")


_FIXED_LIT = _table([8] * 144 + [9] * 112 + [7] * 24 + [8] * 8, "fixed literal code")
_FIXED_DIST = _table([5] * 32, "fixed distance code")


def inflate(data: bytes, max_out: int, deflate64: bool = True) -> Tuple[bytes, bool]:
    """``(output, complete)`` for one raw (header-less) Deflate64 / deflate stream."""
    bits = _Bits(data)
    out = bytearray()
    window = 65536 if deflate64 else 32768
    final = False
    while not final:
        check_cancelled()  # once per block, and every 64 KiB inside a Huffman block (below)
        poll = len(out) + 0x10000
        final = bool(bits.take(1))
        kind = bits.take(2)
        if kind == 0:
            bits.align()
            length = bits.take(16)
            if length ^ 0xFFFF != bits.take(16):
                raise ParseError("stored deflate block has a bad length")
            if len(out) + length > max_out:
                raise OutputOverflow(f"deflate stream decompresses to more than {max_out} bytes")
            while length and bits.count >= 8:
                out.append(bits.take(8))
                length -= 1
            if length:
                if bits.pos + length > len(data):
                    raise ParseError("deflate stream is truncated")
                out += data[bits.pos:bits.pos + length]
                bits.pos += length
            bits.check_end()
            continue
        if kind == 1:
            (lit_table, lit_bits), (dist_table, dist_bits) = _FIXED_LIT, _FIXED_DIST
        elif kind == 2:
            hlit = bits.take(5) + 257
            hdist = bits.take(5) + 1
            hclen = bits.take(4) + 4
            cl_lengths = [0] * 19
            for index in range(hclen):
                cl_lengths[_CL_ORDER[index]] = bits.take(3)
            cl_table, cl_bits = _table(cl_lengths, "code-length code")
            if not cl_bits:
                raise ParseError("empty code-length code in deflate stream")
            lengths: List[int] = []
            while len(lengths) < hlit + hdist:
                symbol = bits.symbol(cl_table, cl_bits)
                if symbol < 16:
                    lengths.append(symbol)
                elif symbol == 16:
                    if not lengths:
                        raise ParseError("deflate code lengths repeat nothing")
                    lengths.extend([lengths[-1]] * (3 + bits.take(2)))
                elif symbol == 17:
                    lengths.extend([0] * (3 + bits.take(3)))
                else:
                    lengths.extend([0] * (11 + bits.take(7)))
            if len(lengths) > hlit + hdist:
                raise ParseError("deflate code lengths overflow")
            if lengths[256] == 0:
                raise ParseError("deflate block has no end-of-block code")
            lit_table, lit_bits = _table(lengths[:hlit], "literal/length code")
            dist_table, dist_bits = _table(lengths[hlit:], "distance code")
        else:
            raise ParseError("invalid deflate block type 3")
        while True:
            if len(out) >= poll:
                check_cancelled()
                poll = len(out) + 0x10000
            symbol = bits.symbol(lit_table, lit_bits)
            if symbol < 256:
                out.append(symbol)
                if len(out) > max_out:
                    raise OutputOverflow(f"deflate stream decompresses to more than {max_out} bytes")
                continue
            if symbol == 256:
                break
            index = symbol - 257
            if index >= 29:
                raise ParseError(f"invalid length code {symbol}")
            if index == 28:
                length = 3 + bits.take(16) if deflate64 else 258
            else:
                length = _LEN_BASE[index] + bits.take(_LEN_EXTRA[index])
            if not dist_bits:
                raise ParseError("deflate block uses an empty distance code")
            code = bits.symbol(dist_table, dist_bits)
            if code >= (32 if deflate64 else 30):
                raise ParseError(f"invalid distance code {code}")
            distance = _DIST_BASE[code] + bits.take(_DIST_EXTRA[code])
            if distance > len(out) or distance > window:
                raise ParseError("deflate distance reaches before the start of the output")
            if len(out) + length > max_out:
                raise OutputOverflow(f"deflate stream decompresses to more than {max_out} bytes")
            start = len(out) - distance
            if length <= distance:
                out += out[start:start + length]
            else:
                chunk = out[start:]
                repeat, rest = divmod(length, distance)
                out += chunk * repeat + chunk[:rest]
    bits.check_end()
    return bytes(out), True
