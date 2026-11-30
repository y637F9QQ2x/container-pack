"""A pure-Python Zstandard decoder (RFC 8878), for Pythons without ``compression.zstd``.

Follows the format specification and the reference "educational decoder"
(``zstd/doc/educational_decoder``): frames (and skippable frames), raw, RLE
and compressed blocks, raw / RLE / Huffman-coded literals with 1 or 4
streams and repeated tables, FSE-coded sequences in predefined, RLE,
compressed and repeat modes, and the three repeat offsets.  Dictionaries are
not supported (SquashFS never uses them).  When a frame carries a content
checksum, the XXH64 of the output is verified.

Output is capped: producing more than *max_out* bytes is an error.
"""

from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

from .errors import OutputOverflow, ParseError

__all__ = ["MAGIC", "decompress", "xxh64"]

MAGIC = 0xFD2FB528
_SKIPPABLE = 0x184D2A50
_MAX_BLOCK = 128 * 1024
_MAX_WINDOW = 1 << 31

_LL_DEFAULT = (4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
               -1, -1, -1, -1)
_OF_DEFAULT = (1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1)
_ML_DEFAULT = (1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
               1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1)
_LL_BASE = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128,
            256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536)
_LL_BITS = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12,
            13, 14, 15, 16)
_ML_BASE = (3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
            30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195,
            16387, 32771, 65539)
_ML_BITS = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
            1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
_MAX_CODES = (35, 31, 52)

_P1, _P2, _P3, _P4, _P5 = (0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F, 0x165667B19E3779F9, 0x85EBCA77C2B2AE63,
                           0x27D4EB2F165667C5)
_M64 = (1 << 64) - 1


def _rotl(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (64 - bits))) & _M64


def _round(acc: int, lane: int) -> int:
    return (_rotl((acc + lane * _P2) & _M64, 31) * _P1) & _M64


def xxh64(data: bytes, seed: int = 0) -> int:
    """XXH64 (the content checksum Zstandard stores, low 32 bits)."""
    length = len(data)
    pos = 0
    if length >= 32:
        v1 = (seed + _P1 + _P2) & _M64
        v2 = (seed + _P2) & _M64
        v3 = seed
        v4 = (seed - _P1) & _M64
        frombytes = int.from_bytes
        limit = length - 32
        while pos <= limit:
            v1 = _round(v1, frombytes(data[pos:pos + 8], "little"))
            v2 = _round(v2, frombytes(data[pos + 8:pos + 16], "little"))
            v3 = _round(v3, frombytes(data[pos + 16:pos + 24], "little"))
            v4 = _round(v4, frombytes(data[pos + 24:pos + 32], "little"))
            pos += 32
        acc = (_rotl(v1, 1) + _rotl(v2, 7) + _rotl(v3, 12) + _rotl(v4, 18)) & _M64
        for lane in (v1, v2, v3, v4):
            acc = ((acc ^ _round(0, lane)) * _P1 + _P4) & _M64
    else:
        acc = (seed + _P5) & _M64
    acc = (acc + length) & _M64
    while pos + 8 <= length:
        acc ^= _round(0, int.from_bytes(data[pos:pos + 8], "little"))
        acc = (_rotl(acc, 27) * _P1 + _P4) & _M64
        pos += 8
    if pos + 4 <= length:
        acc ^= (int.from_bytes(data[pos:pos + 4], "little") * _P1) & _M64
        acc = (_rotl(acc, 23) * _P2 + _P3) & _M64
        pos += 4
    while pos < length:
        acc ^= (data[pos] * _P5) & _M64
        acc = (_rotl(acc, 11) * _P1) & _M64
        pos += 1
    acc ^= acc >> 33
    acc = (acc * _P2) & _M64
    acc ^= acc >> 29
    acc = (acc * _P3) & _M64
    acc ^= acc >> 32
    return acc


# -- bit streams --------------------------------------------------------------------------


class _Forward:
    """Little-endian forward bit reader over ``data[pos:end]`` (headers and FSE descriptions)."""

    __slots__ = ("data", "bit", "end")

    def __init__(self, data: bytes, pos: int, end: int) -> None:
        self.data = data
        self.bit = pos * 8
        self.end = end

    def read(self, count: int) -> int:
        if count == 0:
            return 0
        start = self.bit
        if start + count > self.end * 8:
            raise ParseError("zstd: truncated bit stream")
        first = start >> 3
        last = (start + count + 7) >> 3
        value = int.from_bytes(self.data[first:last], "little") >> (start & 7)
        self.bit = start + count
        return value & ((1 << count) - 1)

    def rewind(self, count: int) -> None:
        self.bit -= count

    def align(self) -> int:
        """Skip to the next byte boundary and return the byte position."""
        self.bit = (self.bit + 7) & ~7
        return self.bit >> 3


class _Backward:
    """The reversed bit streams of Huffman literals and FSE sequences (read from the end)."""

    __slots__ = ("src", "off", "base", "top", "window")

    def __init__(self, src: bytes) -> None:
        if not src or src[-1] == 0:
            raise ParseError("zstd: bit stream lacks its end marker")
        self.src = src
        self.off = len(src) * 8 - (9 - src[-1].bit_length())
        self.base = 0
        self.top = -1
        self.window = 0

    def read(self, count: int) -> int:
        available = self.off
        self.off = available - count
        if count == 0 or available <= 0:
            return 0
        if available < count:
            return self._get(0, available) << (count - available)
        return self._get(self.off, count)

    def _get(self, off: int, count: int) -> int:
        if off < self.base or off + count > self.top:
            high = min(len(self.src), (off + count + 7) >> 3)
            low = max(0, high - 64)
            self.window = int.from_bytes(self.src[low:high], "little")
            self.base = low * 8
            self.top = high * 8
        return (self.window >> (off - self.base)) & ((1 << count) - 1)


# -- FSE and Huffman tables --------------------------------------------------------------


class _FSE:
    __slots__ = ("log", "symbols", "bits", "base")

    def __init__(self, log: int, symbols: Sequence[int], bits: Sequence[int], base: Sequence[int]) -> None:
        self.log = log
        self.symbols = symbols
        self.bits = bits
        self.base = base

    @classmethod
    def build(cls, freqs: Sequence[int], log: int) -> "_FSE":
        size = 1 << log
        symbols = [0] * size
        state = [0] * len(freqs)
        high = size
        for symbol, freq in enumerate(freqs):
            if freq == -1:
                high -= 1
                symbols[high] = symbol
                state[symbol] = 1
        step = (size >> 1) + (size >> 3) + 3
        mask = size - 1
        pos = 0
        for symbol, freq in enumerate(freqs):
            if freq <= 0:
                continue
            state[symbol] = freq
            for _ in range(freq):
                symbols[pos] = symbol
                pos = (pos + step) & mask
                while pos >= high:
                    pos = (pos + step) & mask
        if pos != 0:
            raise ParseError("zstd: corrupt FSE distribution")
        bits = [0] * size
        base = [0] * size
        for index in range(size):
            symbol = symbols[index]
            descriptor = state[symbol]
            state[symbol] += 1
            nbits = log - (descriptor.bit_length() - 1)
            bits[index] = nbits
            base[index] = (descriptor << nbits) - size
        return cls(log, symbols, bits, base)

    @classmethod
    def rle(cls, symbol: int) -> "_FSE":
        return cls(0, (symbol,), (0,), (0,))


def _fse_header(reader: _Forward, max_log: int) -> _FSE:
    log = 5 + reader.read(4)
    if log > max_log:
        raise ParseError("zstd: FSE accuracy is too large")
    remaining = 1 << log
    freqs: List[int] = []
    while remaining > 0 and len(freqs) < 256:
        bits = (remaining + 1).bit_length()
        value = reader.read(bits)
        lower_mask = (1 << (bits - 1)) - 1
        threshold = (1 << bits) - 1 - (remaining + 1)
        if (value & lower_mask) < threshold:
            reader.rewind(1)
            value &= lower_mask
        elif value > lower_mask:
            value -= threshold
        proba = value - 1
        remaining -= -proba if proba < 0 else proba
        freqs.append(proba)
        if proba == 0:
            while True:
                repeat = reader.read(2)
                freqs.extend([0] * repeat)
                if repeat != 3:
                    break
    if remaining != 0 or len(freqs) >= 256:
        raise ParseError("zstd: corrupt FSE distribution")
    reader.align()
    return _FSE.build(freqs, log)


class _Huffman:
    __slots__ = ("max_bits", "symbols", "bits")

    def __init__(self, lengths: Sequence[int]) -> None:
        max_bits = max(lengths)
        if max_bits > 11:
            raise ParseError("zstd: Huffman code is too deep")
        size = 1 << max_bits
        counts = [0] * (max_bits + 1)
        for length in lengths:
            counts[length] += 1
        rank = [0] * (max_bits + 1)
        bits = [0] * size
        position = 0
        for length in range(max_bits, 0, -1):
            rank[length] = position
            span = counts[length] << (max_bits - length)
            bits[position:position + span] = [length] * span
            position += span
        if position != size:
            raise ParseError("zstd: corrupt Huffman code")
        symbols = [0] * size
        for symbol, length in enumerate(lengths):
            if length:
                span = 1 << (max_bits - length)
                start = rank[length]
                symbols[start:start + span] = [symbol] * span
                rank[length] += span
        self.max_bits = max_bits
        self.symbols = symbols
        self.bits = bits

    @classmethod
    def from_weights(cls, weights: Sequence[int]) -> "_Huffman":
        if len(weights) + 1 > 256:
            raise ParseError("zstd: too many Huffman symbols")
        total = 0
        for weight in weights:
            if weight > 11:
                raise ParseError("zstd: corrupt Huffman weights")
            if weight:
                total += 1 << (weight - 1)
        if total == 0:
            raise ParseError("zstd: corrupt Huffman weights")
        max_bits = total.bit_length()
        left = (1 << max_bits) - total
        if left & (left - 1):
            raise ParseError("zstd: corrupt Huffman weights")
        last = left.bit_length()
        lengths = [max_bits + 1 - w if w else 0 for w in weights] + [max_bits + 1 - last]
        return cls(lengths)

    def decode(self, src: bytes, out: bytearray) -> None:
        stream = _Backward(src)
        max_bits = self.max_bits
        mask = (1 << max_bits) - 1
        symbols = self.symbols
        bits = self.bits
        state = stream.read(max_bits)
        read = stream.read
        append = out.append
        while stream.off > -max_bits:
            nbits = bits[state]
            append(symbols[state])
            state = ((state << nbits) + read(nbits)) & mask
        if stream.off != -max_bits:
            raise ParseError("zstd: corrupt Huffman stream")


def _huffman_table(data: bytes, pos: int, end: int) -> Tuple[_Huffman, int]:
    if pos >= end:
        raise ParseError("zstd: truncated Huffman table")
    header = data[pos]
    pos += 1
    if header >= 128:
        count = header - 127
        size = (count + 1) // 2
        if pos + size > end:
            raise ParseError("zstd: truncated Huffman table")
        weights = []
        for index in range(count):
            byte = data[pos + index // 2]
            weights.append(byte >> 4 if index % 2 == 0 else byte & 15)
        return _Huffman.from_weights(weights), pos + size
    if pos + header > end:
        raise ParseError("zstd: truncated Huffman table")
    reader = _Forward(data, pos, pos + header)
    table = _fse_header(reader, 6)
    stream = _Backward(data[reader.bit >> 3:pos + header])
    weights: List[int] = []
    state1 = stream.read(table.log)
    state2 = stream.read(table.log)
    while True:
        if len(weights) > 255:
            raise ParseError("zstd: corrupt Huffman weights")
        weights.append(table.symbols[state1])
        state1 = table.base[state1] + stream.read(table.bits[state1])
        if stream.off < 0:
            weights.append(table.symbols[state2])
            break
        weights.append(table.symbols[state2])
        state2 = table.base[state2] + stream.read(table.bits[state2])
        if stream.off < 0:
            weights.append(table.symbols[state1])
            break
    return _Huffman.from_weights(weights), pos + header


# -- frames ------------------------------------------------------------------------------


class _Frame:
    __slots__ = ("huffman", "tables", "offsets")

    def __init__(self) -> None:
        self.huffman: Optional[_Huffman] = None
        self.tables: List[Optional[_FSE]] = [None, None, None]
        self.offsets = [1, 4, 8]


_DEFAULTS = ((_LL_DEFAULT, 6), (_OF_DEFAULT, 5), (_ML_DEFAULT, 6))
_MAX_LOGS = (9, 8, 9)


def _literals(frame: _Frame, data: bytes, pos: int, end: int) -> Tuple[bytes, int]:
    if pos >= end:
        raise ParseError("zstd: truncated literals section")
    first = data[pos]
    kind = first & 3
    size_format = (first >> 2) & 3
    if kind <= 1:
        if size_format in (0, 2):
            size = first >> 3
            pos += 1
        elif size_format == 1:
            if pos + 2 > end:
                raise ParseError("zstd: truncated literals header")
            size = (first >> 4) | (data[pos + 1] << 4)
            pos += 2
        else:
            if pos + 3 > end:
                raise ParseError("zstd: truncated literals header")
            size = (first >> 4) | (data[pos + 1] << 4) | (data[pos + 2] << 12)
            pos += 3
        if size > _MAX_BLOCK:
            raise ParseError("zstd: literals section is too large")
        if kind == 0:
            if pos + size > end:
                raise ParseError("zstd: truncated raw literals")
            return data[pos:pos + size], pos + size
        if pos >= end:
            raise ParseError("zstd: truncated RLE literals")
        return bytes([data[pos]]) * size, pos + 1
    header_size = {0: 3, 1: 3, 2: 4, 3: 5}[size_format]
    if pos + header_size > end:
        raise ParseError("zstd: truncated literals header")
    value = int.from_bytes(data[pos:pos + header_size], "little") >> 4
    if size_format <= 1:
        regenerated, compressed = value & 0x3FF, value >> 10
    elif size_format == 2:
        regenerated, compressed = value & 0x3FFF, value >> 14
    else:
        regenerated, compressed = value & 0x3FFFF, value >> 18
    pos += header_size
    if regenerated > _MAX_BLOCK:
        raise ParseError("zstd: literals section is too large")
    stop = pos + compressed
    if stop > end:
        raise ParseError("zstd: truncated compressed literals")
    if kind == 2:
        frame.huffman, pos = _huffman_table(data, pos, stop)
    elif frame.huffman is None:
        raise ParseError("zstd: repeated Huffman table without a previous one")
    huffman = frame.huffman
    out = bytearray()
    if size_format == 0:
        huffman.decode(data[pos:stop], out)
    else:
        if pos + 6 > stop:
            raise ParseError("zstd: truncated jump table")
        sizes = [int.from_bytes(data[pos + 2 * i:pos + 2 * i + 2], "little") for i in range(3)]
        pos += 6
        for size in sizes:
            if pos + size > stop:
                raise ParseError("zstd: corrupt jump table")
            huffman.decode(data[pos:pos + size], out)
            pos += size
        huffman.decode(data[pos:stop], out)
    if len(out) != regenerated:
        raise ParseError("zstd: literals decode to the wrong size")
    return bytes(out), stop


def _block(frame: _Frame, data: bytes, pos: int, end: int, out: bytearray, start: int, window: int,
           max_out: int) -> None:
    frame_start = start
    literals, pos = _literals(frame, data, pos, end)
    if pos >= end:
        raise ParseError("zstd: truncated sequences section")
    count = data[pos]
    pos += 1
    if count >= 128:
        if count < 255:
            if pos >= end:
                raise ParseError("zstd: truncated sequences header")
            count = ((count - 128) << 8) + data[pos]
            pos += 1
        else:
            if pos + 2 > end:
                raise ParseError("zstd: truncated sequences header")
            count = data[pos] + (data[pos + 1] << 8) + 0x7F00
            pos += 2
    if count == 0:
        if len(out) + len(literals) > max_out:
            raise OutputOverflow(f"zstd: data decompresses to more than {max_out} bytes")
        out += literals
        return
    if pos >= end:
        raise ParseError("zstd: truncated sequences header")
    modes = data[pos]
    pos += 1
    if modes & 3:
        raise ParseError("zstd: reserved bits set in the sequence modes")
    for index, shift in enumerate((6, 4, 2)):
        mode = (modes >> shift) & 3
        if mode == 0:
            freqs, log = _DEFAULTS[index]
            frame.tables[index] = _FSE.build(freqs, log)
        elif mode == 1:
            if pos >= end:
                raise ParseError("zstd: truncated RLE sequence table")
            frame.tables[index] = _FSE.rle(data[pos])
            pos += 1
        elif mode == 2:
            reader = _Forward(data, pos, end)
            frame.tables[index] = _fse_header(reader, _MAX_LOGS[index])
            pos = reader.bit >> 3
        elif frame.tables[index] is None:
            raise ParseError("zstd: repeated sequence table without a previous one")
    ll_table, of_table, ml_table = frame.tables
    assert ll_table is not None and of_table is not None and ml_table is not None
    stream = _Backward(data[pos:end])
    read = stream.read
    ll_state = read(ll_table.log)
    of_state = read(of_table.log)
    ml_state = read(ml_table.log)
    offsets = frame.offsets
    lit_pos = 0
    for number in range(count):
        of_code = of_table.symbols[of_state]
        ll_code = ll_table.symbols[ll_state]
        ml_code = ml_table.symbols[ml_state]
        if ll_code > _MAX_CODES[0] or of_code > _MAX_CODES[1] or ml_code > _MAX_CODES[2]:
            raise ParseError("zstd: corrupt sequence codes")
        offset_value = (1 << of_code) + read(of_code)
        match_length = _ML_BASE[ml_code] + read(_ML_BITS[ml_code])
        literal_length = _LL_BASE[ll_code] + read(_LL_BITS[ll_code])
        if number != count - 1:
            ll_state = ll_table.base[ll_state] + read(ll_table.bits[ll_state])
            ml_state = ml_table.base[ml_state] + read(ml_table.bits[ml_state])
            of_state = of_table.base[of_state] + read(of_table.bits[of_state])
        if lit_pos + literal_length > len(literals):
            raise ParseError("zstd: sequence uses more literals than the block holds")
        if len(out) + literal_length + match_length > max_out:
            raise OutputOverflow(f"zstd: data decompresses to more than {max_out} bytes")
        out += literals[lit_pos:lit_pos + literal_length]
        lit_pos += literal_length
        if offset_value > 3:
            offset = offset_value - 3
            offsets[2] = offsets[1]
            offsets[1] = offsets[0]
            offsets[0] = offset
        else:
            index = offset_value - 1 + (1 if literal_length == 0 else 0)
            if index == 0:
                offset = offsets[0]
            else:
                if index == 3:
                    if offsets[0] == 1:
                        raise ParseError("zstd: corrupt repeat offset")
                    offset = offsets[0] - 1
                else:
                    offset = offsets[index]
                if index > 1:
                    offsets[2] = offsets[1]
                offsets[1] = offsets[0]
                offsets[0] = offset
        if offset > len(out) - frame_start or offset > window:
            raise ParseError("zstd: match offset reaches before the start of the data")
        start = len(out) - offset
        if match_length <= offset:
            out += out[start:start + match_length]
        else:
            chunk = out[start:]
            repeat, rest = divmod(match_length, offset)
            out += chunk * repeat + chunk[:rest]
    if stream.off != 0:
        raise ParseError("zstd: corrupt sequence bit stream")
    rest_literals = literals[lit_pos:]
    if len(out) + len(rest_literals) > max_out:
        raise OutputOverflow(f"zstd: data decompresses to more than {max_out} bytes")
    out += rest_literals


def _frame(data: bytes, pos: int, out: bytearray, max_out: int) -> int:
    end = len(data)
    if pos >= end:
        raise ParseError("zstd: truncated frame header")
    descriptor = data[pos]
    pos += 1
    fcs_flag = descriptor >> 6
    single = (descriptor >> 5) & 1
    if descriptor & 0x08:
        raise ParseError("zstd: reserved frame header bit is set")
    checksum = (descriptor >> 2) & 1
    dict_flag = descriptor & 3
    window = 0
    if not single:
        if pos >= end:
            raise ParseError("zstd: truncated frame header")
        exponent = data[pos] >> 3
        mantissa = data[pos] & 7
        pos += 1
        base = 1 << (10 + exponent)
        window = base + (base // 8) * mantissa
    dict_bytes = (0, 1, 2, 4)[dict_flag]
    if pos + dict_bytes > end:
        raise ParseError("zstd: truncated frame header")
    if dict_bytes and int.from_bytes(data[pos:pos + dict_bytes], "little"):
        raise ParseError("zstd: frames that need a dictionary are not supported")
    pos += dict_bytes
    content_size: Optional[int] = None
    if single or fcs_flag:
        size_bytes = (1, 2, 4, 8)[fcs_flag]
        if pos + size_bytes > end:
            raise ParseError("zstd: truncated frame header")
        content_size = int.from_bytes(data[pos:pos + size_bytes], "little") + (256 if size_bytes == 2 else 0)
        pos += size_bytes
        if single:
            window = content_size
    if content_size is not None and content_size > max_out - len(out):
        raise OutputOverflow(f"zstd: frame declares {content_size} bytes, more than the expected {max_out}")
    window = min(window, _MAX_WINDOW)
    frame = _Frame()
    start = len(out)
    block_max = min(window, _MAX_BLOCK) if window else _MAX_BLOCK
    while True:
        if pos + 3 > end:
            raise ParseError("zstd: truncated block header")
        header = int.from_bytes(data[pos:pos + 3], "little")
        pos += 3
        last = header & 1
        kind = (header >> 1) & 3
        size = header >> 3
        if kind == 0:
            if pos + size > end:
                raise ParseError("zstd: truncated raw block")
            if len(out) + size > max_out:
                raise OutputOverflow(f"zstd: data decompresses to more than {max_out} bytes")
            out += data[pos:pos + size]
            pos += size
        elif kind == 1:
            if pos >= end:
                raise ParseError("zstd: truncated RLE block")
            if size > block_max or len(out) + size > max_out:
                raise OutputOverflow(f"zstd: data decompresses to more than {max_out} bytes")
            out += bytes([data[pos]]) * size
            pos += 1
        elif kind == 2:
            if size > block_max or pos + size > end:
                raise ParseError("zstd: invalid compressed block size")
            _block(frame, data, pos, pos + size, out, start, window, max_out)
            pos += size
        else:
            raise ParseError("zstd: reserved block type")
        if last:
            break
    produced = len(out) - start
    if content_size is not None and produced != content_size:
        raise ParseError(f"zstd: frame holds {produced} bytes, header says {content_size}")
    if checksum:
        if pos + 4 > end:
            raise ParseError("zstd: truncated content checksum")
        stored = int.from_bytes(data[pos:pos + 4], "little")
        if xxh64(bytes(out[start:])) & 0xFFFFFFFF != stored:
            raise ParseError("zstd: content checksum mismatch")
        pos += 4
    return pos


def decompress(data: bytes, max_out: int) -> Tuple[bytes, bool]:
    """``(output, complete)`` for one or more concatenated Zstandard frames."""
    out = bytearray()
    pos = 0
    frames = 0
    try:
        while pos < len(data):
            if pos + 4 > len(data):
                if frames:
                    break  # a few bytes of padding after the last frame
                raise ParseError("zstd: truncated frame")
            magic = int.from_bytes(data[pos:pos + 4], "little")
            pos += 4
            if magic & 0xFFFFFFF0 == _SKIPPABLE:
                if pos + 4 > len(data):
                    raise ParseError("zstd: truncated skippable frame")
                pos += 4 + int.from_bytes(data[pos:pos + 4], "little")
                continue
            if magic != MAGIC:
                if frames:
                    break  # trailing padding after the last frame
                raise ParseError("zstd: bad frame magic")
            pos = _frame(data, pos, out, max_out)
            frames += 1
    except (IndexError, ValueError) as exc:
        if isinstance(exc, ParseError):
            raise
        raise ParseError(f"zstd: corrupt data ({type(exc).__name__})") from None
    if not frames:
        raise ParseError("zstd: no frame found")
    return bytes(out), True
