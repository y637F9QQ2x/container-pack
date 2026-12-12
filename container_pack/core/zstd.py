"""A pure-Python Zstandard decoder, for Pythons without ``compression.zstd`` (3.10 to 3.13).

Written from RFC 8878 ("Zstandard Compression and the 'application/zstd'
Media Type"): frames and skippable frames; raw, RLE and compressed blocks;
raw, RLE, Huffman-coded and treeless literals in one or four streams;
sequences whose literal-length, offset and match-length codes are FSE-coded
with predefined, RLE, compressed or repeated tables; the three repeat
offsets; and the XXH64 content checksum (XXH64 as specified by the xxHash
project).  Dictionaries are not supported (SquashFS never uses them).

Output is capped: producing more than *max_out* bytes raises
:class:`~.errors.OutputOverflow`; anything malformed raises
:class:`~.errors.ParseError`.
"""

from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

from .errors import OutputOverflow, ParseError
from .limits import check_cancelled

__all__ = ["MAGIC", "decompress", "xxh64"]

MAGIC = 0xFD2FB528
_SKIPPABLE = 0x184D2A50
_SKIPPABLE_MASK = 0xFFFFFFF0
#: Block_Maximum_Size is at most 128 KiB.
_BLOCK_LIMIT = 128 * 1024

# -- XXH64 ----------------------------------------------------------------------------------

_PRIME1 = 0x9E3779B185EBCA87
_PRIME2 = 0xC2B2AE3D27D4EB4F
_PRIME3 = 0x165667B19E3779F9
_PRIME4 = 0x85EBCA77C2B2AE63
_PRIME5 = 0x27D4EB2F165667C5
_U64 = (1 << 64) - 1


def _rotate(value: int, count: int) -> int:
    return ((value << count) | (value >> (64 - count))) & _U64


def _accumulate(lane: int, value: int) -> int:
    return (_rotate((lane + value * _PRIME2) & _U64, 31) * _PRIME1) & _U64


def xxh64(data: bytes, seed: int = 0) -> int:
    """XXH64 of *data* (Zstandard stores its low 32 bits as the content checksum)."""
    size = len(data)
    offset = 0
    if size >= 32:
        lanes = [(seed + _PRIME1 + _PRIME2) & _U64, (seed + _PRIME2) & _U64, seed & _U64, (seed - _PRIME1) & _U64]
        while offset + 32 <= size:
            for index in range(4):
                start = offset + 8 * index
                lanes[index] = _accumulate(lanes[index], int.from_bytes(data[start:start + 8], "little"))
            offset += 32
        digest = (_rotate(lanes[0], 1) + _rotate(lanes[1], 7) + _rotate(lanes[2], 12) + _rotate(lanes[3], 18)) & _U64
        for lane in lanes:
            digest = ((digest ^ _accumulate(0, lane)) * _PRIME1 + _PRIME4) & _U64
    else:
        digest = (seed + _PRIME5) & _U64
    digest = (digest + size) & _U64
    while offset + 8 <= size:
        digest ^= _accumulate(0, int.from_bytes(data[offset:offset + 8], "little"))
        digest = (_rotate(digest, 27) * _PRIME1 + _PRIME4) & _U64
        offset += 8
    if offset + 4 <= size:
        digest ^= (int.from_bytes(data[offset:offset + 4], "little") * _PRIME1) & _U64
        digest = (_rotate(digest, 23) * _PRIME2 + _PRIME3) & _U64
        offset += 4
    for byte in data[offset:]:
        digest ^= (byte * _PRIME5) & _U64
        digest = (_rotate(digest, 11) * _PRIME1) & _U64
    digest ^= digest >> 33
    digest = (digest * _PRIME2) & _U64
    digest ^= digest >> 29
    digest = (digest * _PRIME3) & _U64
    return digest ^ (digest >> 32)


# -- code tables of RFC 8878 section 3.1.1.3.2.1.1 and the predefined distributions ----------------

_LL_BASELINE = tuple(range(16)) + (16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096,
                                   8192, 16384, 32768, 65536)
_LL_EXTRA = (0,) * 16 + (1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
_ML_BASELINE = tuple(range(3, 35)) + (35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099,
                                      8195, 16387, 32771, 65539)
_ML_EXTRA = (0,) * 32 + (1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
_LL_DEFAULT = (4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
               -1, -1, -1, -1)
_ML_DEFAULT = (1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
               1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1)
_OF_DEFAULT = (1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1)
#: (predefined distribution, its accuracy log, largest accuracy log, largest code) per sequence field.
_LITERAL_LENGTHS = (_LL_DEFAULT, 6, 9, 35)
_OFFSETS = (_OF_DEFAULT, 5, 8, 31)
_MATCH_LENGTHS = (_ML_DEFAULT, 6, 9, 52)


# -- bit streams --------------------------------------------------------------------------------


class _ForwardBits:
    """Little-endian bits read upwards from ``data[start]`` (FSE table descriptions)."""

    __slots__ = ("data", "position", "limit")

    def __init__(self, data: bytes, start: int, end: int) -> None:
        self.data = data
        self.position = start * 8
        self.limit = end * 8

    def read(self, count: int) -> int:
        position = self.position
        if position + count > self.limit:
            raise ParseError("zstd: truncated table description")
        self.position = position + count
        first = position >> 3
        value = int.from_bytes(self.data[first:(position + count + 7) >> 3], "little")
        return (value >> (position & 7)) & ((1 << count) - 1)

    def byte_end(self) -> int:
        """Index of the first byte after the bits read so far."""
        return (self.position + 7) >> 3


class _BackwardBits:
    """A zstd backward bit stream: read from just below the final marker bit towards the first byte.

    ``left`` counts the bits not read yet; once it goes negative the reads
    have run past the start of the stream (those bits read as zeros).
    """

    __slots__ = ("data", "left")

    def __init__(self, data: bytes) -> None:
        if not data or data[-1] == 0:
            raise ParseError("zstd: bit stream lacks its final marker bit")
        self.data = data
        self.left = (len(data) - 1) * 8 + data[-1].bit_length() - 1

    def read(self, count: int) -> int:
        if count == 0:
            return 0
        low = self.left - count
        self.left = low
        if low >= 0:
            value = int.from_bytes(self.data[low >> 3:(low + count + 7) >> 3], "little")
            return (value >> (low & 7)) & ((1 << count) - 1)
        available = low + count
        if available <= 0:
            return 0
        value = int.from_bytes(self.data[:(available + 7) >> 3], "little") & ((1 << available) - 1)
        return value << -low


# -- FSE ------------------------------------------------------------------------------------------


class _FseTable:
    """An FSE decoding table: per state, the symbol, the bits to read and the baseline of the next state."""

    __slots__ = ("log", "symbol", "bits", "baseline")

    def __init__(self, log: int, symbol: Sequence[int], bits: Sequence[int], baseline: Sequence[int]) -> None:
        self.log = log
        self.symbol = symbol
        self.bits = bits
        self.baseline = baseline

    @classmethod
    def from_distribution(cls, distribution: Sequence[int], log: int) -> "_FseTable":
        """Spread the symbols over ``2**log`` states as RFC 8878 section 4.1.1 describes."""
        size = 1 << log
        symbol = [0] * size
        next_count = [0] * len(distribution)
        top = size  # "less than 1" symbols take the last states, one each
        for value, probability in enumerate(distribution):
            if probability == -1:
                top -= 1
                symbol[top] = value
                next_count[value] = 1
        step = (size >> 1) + (size >> 3) + 3
        mask = size - 1
        state = 0
        for value, probability in enumerate(distribution):
            if probability <= 0:
                continue
            next_count[value] = probability
            for _ in range(probability):
                symbol[state] = value
                state = (state + step) & mask
                while state >= top:
                    state = (state + step) & mask
        if state != 0:
            raise ParseError("zstd: FSE distribution does not fill its table")
        bits = [0] * size
        baseline = [0] * size
        for state in range(size):
            count = next_count[symbol[state]]
            next_count[symbol[state]] = count + 1
            width = log - (count.bit_length() - 1)
            bits[state] = width
            baseline[state] = (count << width) - size
        return cls(log, symbol, bits, baseline)

    @classmethod
    def single(cls, value: int) -> "_FseTable":
        """The table of RLE mode: one state, always the same symbol, no bits."""
        return cls(0, (value,), (0,), (0,))


def _read_distribution(data: bytes, start: int, end: int, max_log: int, max_symbol: int) -> Tuple[_FseTable, int]:
    """An FSE table description (RFC 8878 section 4.1.1) at ``data[start:end]``; returns the table and its end."""
    bits = _ForwardBits(data, start, end)
    log = bits.read(4) + 5
    if log > max_log:
        raise ParseError(f"zstd: FSE accuracy log {log} is above the limit of {max_log}")
    remaining = 1 << log
    distribution: List[int] = []
    while remaining > 0:
        if len(distribution) > max_symbol:
            raise ParseError("zstd: FSE distribution has too many symbols")
        largest = remaining + 1  # values 0 .. remaining + 1 (probability + 1)
        width = largest.bit_length()
        short = (1 << width) - 1 - largest  # this many small values fit in width - 1 bits
        value = bits.read(width - 1)
        if value >= short:
            top = bits.read(1)
            value += top << (width - 1)
            if top:
                value -= short
        probability = value - 1
        distribution.append(probability)
        remaining -= 1 if probability == -1 else probability
        if probability == 0:
            while True:
                repeat = bits.read(2)
                distribution.extend([0] * repeat)
                if repeat < 3:
                    break
    if remaining != 0 or len(distribution) > max_symbol + 1:
        raise ParseError("zstd: corrupt FSE distribution")
    return _FseTable.from_distribution(distribution, log), bits.byte_end()


# -- Huffman literals ------------------------------------------------------------------------------


class _HuffmanTable:
    """A lookup table indexed by the next ``max_bits`` bits: the symbol and its code length."""

    __slots__ = ("max_bits", "symbol", "length")

    def __init__(self, weights: Sequence[int]) -> None:
        total = sum(1 << (weight - 1) for weight in weights if weight)
        if total == 0:
            raise ParseError("zstd: Huffman weights are all zero")
        max_bits = total.bit_length()  # the next power of two above the weights given
        missing = (1 << max_bits) - total
        if missing & (missing - 1):
            raise ParseError("zstd: Huffman weights do not complete a prefix code")
        weights = list(weights) + [missing.bit_length()]  # the last symbol's weight is implied
        if max_bits > 11 or len(weights) > 256:
            raise ParseError("zstd: Huffman code is too large")
        size = 1 << max_bits
        symbol = [0] * size
        length = [0] * size
        position = 0
        for weight in range(1, max_bits + 1):  # longest codes (smallest weights) take the lowest values
            span = 1 << (weight - 1)
            for value, own in enumerate(weights):
                if own == weight:
                    symbol[position:position + span] = [value] * span
                    length[position:position + span] = [max_bits + 1 - weight] * span
                    position += span
        if position != size:
            raise ParseError("zstd: corrupt Huffman weights")
        self.max_bits = max_bits
        self.symbol = symbol
        self.length = length

    def decode(self, stream: bytes, count: int, out: bytearray) -> None:
        """Append *count* symbols decoded from one backward stream, which they must use up exactly."""
        bits = _BackwardBits(stream)
        max_bits = self.max_bits
        symbol, length = self.symbol, self.length
        read = bits.read
        append = out.append
        for _ in range(count):
            value = read(max_bits)
            append(symbol[value])
            bits.left += max_bits - length[value]
        if bits.left != 0:
            raise ParseError("zstd: Huffman stream does not end where its literals do")


def _huffman_description(data: bytes, start: int, end: int) -> Tuple[_HuffmanTable, int]:
    """Huffman_Tree_Description (RFC 8878 section 4.2.1); returns the table and the next position."""
    if start >= end:
        raise ParseError("zstd: truncated Huffman tree description")
    header = data[start]
    start += 1
    if header >= 128:  # direct representation: 4-bit weights, two per byte
        count = header - 127
        size = (count + 1) // 2
        if start + size > end:
            raise ParseError("zstd: truncated Huffman weights")
        weights = [(data[start + index // 2] >> (0 if index & 1 else 4)) & 15 for index in range(count)]
        return _HuffmanTable(weights), start + size
    if start + header > end:
        raise ParseError("zstd: truncated Huffman weights")
    table, stream_start = _read_distribution(data, start, start + header, 6, 11)
    bits = _BackwardBits(data[stream_start:start + header])
    states = [bits.read(table.log), bits.read(table.log)]
    weights: List[int] = []
    turn = 0
    while True:  # two interleaved states until the stream runs out, then the other state's last symbol
        if len(weights) >= 255:
            raise ParseError("zstd: too many Huffman weights")
        state = states[turn]
        weights.append(table.symbol[state])
        states[turn] = table.baseline[state] + bits.read(table.bits[state])
        if bits.left < 0:
            weights.append(table.symbol[states[1 - turn]])
            break
        turn = 1 - turn
    return _HuffmanTable(weights), start + header


# -- blocks -----------------------------------------------------------------------------------------


class _FrameState:
    """What carries over from block to block within a frame."""

    __slots__ = ("huffman", "tables", "repeats")

    def __init__(self) -> None:
        self.huffman: Optional[_HuffmanTable] = None
        self.tables: List[Optional[_FseTable]] = [None, None, None]
        self.repeats = [1, 4, 8]


def _literals(state: _FrameState, data: bytes, start: int, end: int) -> Tuple[bytes, int]:
    """The Literals_Section of a compressed block; returns the literals and where the sequences start."""
    if start >= end:
        raise ParseError("zstd: truncated literals section")
    first = data[start]
    kind = first & 3
    size_format = (first >> 2) & 3
    if kind < 2:  # raw or RLE
        if size_format in (0, 2):
            regenerated, header = first >> 3, 1
        elif size_format == 1:
            if start + 2 > end:
                raise ParseError("zstd: truncated literals header")
            regenerated, header = (first >> 4) | (data[start + 1] << 4), 2
        else:
            if start + 3 > end:
                raise ParseError("zstd: truncated literals header")
            regenerated, header = (first >> 4) | (data[start + 1] << 4) | (data[start + 2] << 12), 3
        start += header
        if regenerated > _BLOCK_LIMIT:
            raise ParseError("zstd: literals section is larger than a block")
        if kind == 0:
            if start + regenerated > end:
                raise ParseError("zstd: truncated raw literals")
            return data[start:start + regenerated], start + regenerated
        if start >= end:
            raise ParseError("zstd: truncated RLE literals")
        return bytes([data[start]]) * regenerated, start + 1
    header = 3 + max(0, size_format - 1)
    if start + header > end:
        raise ParseError("zstd: truncated literals header")
    fields = int.from_bytes(data[start:start + header], "little") >> 4
    width = (10, 10, 14, 18)[size_format]
    regenerated = fields & ((1 << width) - 1)
    compressed = fields >> width
    streams = 1 if size_format == 0 else 4
    start += header
    if start + compressed > end:
        raise ParseError("zstd: truncated compressed literals")
    if regenerated > _BLOCK_LIMIT:
        raise ParseError("zstd: literals section is larger than a block")
    stop = start + compressed
    if kind == 2:
        state.huffman, start = _huffman_description(data, start, stop)
    elif state.huffman is None:
        raise ParseError("zstd: treeless literals without an earlier Huffman table")
    table = state.huffman
    out = bytearray()
    if streams == 1:
        table.decode(data[start:stop], regenerated, out)
    else:
        if start + 6 > stop:
            raise ParseError("zstd: truncated jump table")
        sizes = [int.from_bytes(data[start + 2 * index:start + 2 * index + 2], "little") for index in range(3)]
        start += 6
        sizes.append(stop - start - sum(sizes))
        if sizes[3] < 0:
            raise ParseError("zstd: jump table points past the literals")
        share = (regenerated + 3) // 4
        if 3 * share > regenerated:
            raise ParseError("zstd: too few literals for four streams")
        for index, size in enumerate(sizes):
            table.decode(data[start:start + size], share if index < 3 else regenerated - 3 * share, out)
            start += size
    return bytes(out), stop


def _sequence_tables(state: _FrameState, data: bytes, start: int, end: int) -> int:
    """Read the three compression modes and tables; returns where the sequence bit stream starts."""
    if start >= end:
        raise ParseError("zstd: truncated sequences header")
    modes = data[start]
    start += 1
    if modes & 3:
        raise ParseError("zstd: reserved bits of the compression modes are set")
    for index, (default, default_log, max_log, max_code) in enumerate((_LITERAL_LENGTHS, _OFFSETS, _MATCH_LENGTHS)):
        mode = (modes >> (6 - 2 * index)) & 3
        if mode == 0:
            state.tables[index] = _FseTable.from_distribution(default, default_log)
        elif mode == 1:
            if start >= end:
                raise ParseError("zstd: truncated RLE sequence code")
            if data[start] > max_code:
                raise ParseError(f"zstd: sequence code {data[start]} is out of range")
            state.tables[index] = _FseTable.single(data[start])
            start += 1
        elif mode == 2:
            state.tables[index], start = _read_distribution(data, start, end, max_log, max_code)
        elif state.tables[index] is None:
            raise ParseError("zstd: repeated sequence table without an earlier one")
    return start


def _block(state: _FrameState, data: bytes, start: int, end: int, out: bytearray, frame_start: int,
           max_out: int, block_limit: int) -> None:
    """Decode one compressed block (``data[start:end]``) onto *out*."""
    literals, start = _literals(state, data, start, end)
    if start >= end:
        raise ParseError("zstd: truncated sequences section")
    count = data[start]
    if count < 128:
        start += 1
    elif count < 255:
        if start + 2 > end:
            raise ParseError("zstd: truncated sequences header")
        count = ((count - 128) << 8) + data[start + 1]
        start += 2
    else:
        if start + 3 > end:
            raise ParseError("zstd: truncated sequences header")
        count = data[start + 1] + (data[start + 2] << 8) + 0x7F00
        start += 3
    block_start = len(out)
    used = 0
    if count:
        start = _sequence_tables(state, data, start, end)
        literal_table, offset_table, match_table = state.tables
        if literal_table is None or offset_table is None or match_table is None:  # pragma: no cover - set above
            raise ParseError("zstd: missing sequence table")
        bits = _BackwardBits(data[start:end])
        read = bits.read
        literal_state = read(literal_table.log)
        offset_state = read(offset_table.log)
        match_state = read(match_table.log)
        repeats = state.repeats
        for number in range(count):
            offset_code = offset_table.symbol[offset_state]
            match_code = match_table.symbol[match_state]
            literal_code = literal_table.symbol[literal_state]
            if offset_code > 31 or match_code > 52 or literal_code > 35:
                raise ParseError("zstd: sequence code out of range")
            offset_value = (1 << offset_code) + read(offset_code)
            match_length = _ML_BASELINE[match_code] + read(_ML_EXTRA[match_code])
            literal_length = _LL_BASELINE[literal_code] + read(_LL_EXTRA[literal_code])
            if offset_value > 3:
                offset = offset_value - 3
                repeats[:] = [offset, repeats[0], repeats[1]]
            else:
                index = offset_value - 1 if literal_length else offset_value
                if index == 0:
                    offset = repeats[0]
                elif index == 1:
                    offset = repeats[1]
                    repeats[0], repeats[1] = offset, repeats[0]
                elif index == 2:
                    offset = repeats[2]
                    repeats[:] = [offset, repeats[0], repeats[1]]
                else:  # literal length 0 and offset value 3: the most recent offset minus one
                    offset = repeats[0] - 1
                    repeats[:] = [offset, repeats[0], repeats[1]]
            if number + 1 < count:
                literal_state = literal_table.baseline[literal_state] + read(literal_table.bits[literal_state])
                match_state = match_table.baseline[match_state] + read(match_table.bits[match_state])
                offset_state = offset_table.baseline[offset_state] + read(offset_table.bits[offset_state])
            if bits.left < 0:
                raise ParseError("zstd: sequence bit stream is too short")
            if used + literal_length > len(literals):
                raise ParseError("zstd: sequence needs more literals than the block holds")
            if len(out) + literal_length + match_length > max_out:
                raise OutputOverflow(f"zstd: data decompresses to more than {max_out} bytes")
            out += literals[used:used + literal_length]
            used += literal_length
            have = len(out) - frame_start
            if offset <= 0 or offset > have:
                raise ParseError(f"zstd: match offset {offset} reaches before the start of the frame")
            begin = len(out) - offset
            if match_length <= offset:
                out += out[begin:begin + match_length]
            else:
                pattern = out[begin:]
                whole, rest = divmod(match_length, offset)
                out += pattern * whole + pattern[:rest]
        if bits.left != 0:
            raise ParseError("zstd: sequence bit stream does not end with its last sequence")
    elif start != end:
        raise ParseError("zstd: data after a block without sequences")
    rest_literals = literals[used:]
    if len(out) + len(rest_literals) > max_out:
        raise OutputOverflow(f"zstd: data decompresses to more than {max_out} bytes")
    out += rest_literals
    if len(out) - block_start > block_limit:
        raise ParseError("zstd: block decompresses to more than its maximum size")


# -- frames -----------------------------------------------------------------------------------------


def _frame(data: bytes, start: int, out: bytearray, max_out: int) -> int:
    """Decode the frame whose header starts at ``data[start]`` (after the magic); returns its end."""
    end = len(data)
    if start >= end:
        raise ParseError("zstd: truncated frame header")
    descriptor = data[start]
    start += 1
    size_flag = descriptor >> 6
    single_segment = (descriptor >> 5) & 1
    if descriptor & 0x08:
        raise ParseError("zstd: reserved bit of the frame header is set")
    has_checksum = (descriptor >> 2) & 1
    dictionary_bytes = (0, 1, 2, 4)[descriptor & 3]
    window: Optional[int] = None
    if not single_segment:
        if start >= end:
            raise ParseError("zstd: truncated frame header")
        exponent, mantissa = data[start] >> 3, data[start] & 7
        start += 1
        base = 1 << (10 + exponent)
        window = base + (base >> 3) * mantissa
    if start + dictionary_bytes > end:
        raise ParseError("zstd: truncated frame header")
    if int.from_bytes(data[start:start + dictionary_bytes], "little"):
        raise ParseError("zstd: frames that need a dictionary are not supported")
    start += dictionary_bytes
    content_size: Optional[int] = None
    size_bytes = (1 if single_segment else 0, 2, 4, 8)[size_flag]
    if size_bytes:
        if start + size_bytes > end:
            raise ParseError("zstd: truncated frame header")
        content_size = int.from_bytes(data[start:start + size_bytes], "little") + (256 if size_bytes == 2 else 0)
        start += size_bytes
    if single_segment:
        window = content_size
    if content_size is not None and content_size > max_out - len(out):
        raise OutputOverflow(f"zstd: frame declares {content_size} bytes, more than the expected {max_out}")
    block_limit = min(window if window is not None else _BLOCK_LIMIT, _BLOCK_LIMIT)
    state = _FrameState()
    frame_start = len(out)
    while True:
        check_cancelled()  # once per block (at most 128 KiB of output)
        if start + 3 > end:
            raise ParseError("zstd: truncated block header")
        header = int.from_bytes(data[start:start + 3], "little")
        start += 3
        last, kind, size = header & 1, (header >> 1) & 3, header >> 3
        if kind == 3:
            raise ParseError("zstd: reserved block type")
        if size > block_limit:
            raise ParseError(f"zstd: block of {size} bytes is larger than the maximum of {block_limit}")
        if kind == 0:
            if start + size > end:
                raise ParseError("zstd: truncated raw block")
            if len(out) + size > max_out:
                raise OutputOverflow(f"zstd: data decompresses to more than {max_out} bytes")
            out += data[start:start + size]
            start += size
        elif kind == 1:
            if start >= end:
                raise ParseError("zstd: truncated RLE block")
            if len(out) + size > max_out:
                raise OutputOverflow(f"zstd: data decompresses to more than {max_out} bytes")
            out += bytes([data[start]]) * size
            start += 1
        else:
            if start + size > end:
                raise ParseError("zstd: truncated compressed block")
            _block(state, data, start, start + size, out, frame_start, max_out, block_limit)
            start += size
        if last:
            break
    produced = len(out) - frame_start
    if content_size is not None and produced != content_size:
        raise ParseError(f"zstd: frame holds {produced} bytes, its header says {content_size}")
    if has_checksum:
        if start + 4 > end:
            raise ParseError("zstd: truncated content checksum")
        if xxh64(bytes(out[frame_start:])) & 0xFFFFFFFF != int.from_bytes(data[start:start + 4], "little"):
            raise ParseError("zstd: content checksum mismatch")
        start += 4
    return start


def decompress(data: bytes, max_out: int) -> Tuple[bytes, bool]:
    """``(output, True)`` for one or more Zstandard frames (skippable frames and trailing padding are ignored)."""
    data = bytes(data)
    out = bytearray()
    position = 0
    frames = 0
    try:
        while position < len(data):
            if position + 4 > len(data):
                if frames:
                    break  # a few bytes of padding after the last frame
                raise ParseError("zstd: truncated frame")
            magic = int.from_bytes(data[position:position + 4], "little")
            if magic & _SKIPPABLE_MASK == _SKIPPABLE:
                if position + 8 > len(data):
                    raise ParseError("zstd: truncated skippable frame")
                position += 8 + int.from_bytes(data[position + 4:position + 8], "little")
                continue
            if magic != MAGIC:
                if frames:
                    break  # padding after the last frame
                raise ParseError("zstd: bad frame magic")
            position = _frame(data, position + 4, out, max_out)
            frames += 1
    except (IndexError, ValueError) as exc:
        if isinstance(exc, ParseError):
            raise
        raise ParseError(f"zstd: corrupt data ({type(exc).__name__})") from None
    if not frames:
        raise ParseError("zstd: no frame found")
    return bytes(out), True
