"""LZX decompression as used by Microsoft Cabinet folders (``typeCompress`` 3).

A port of libmspack's ``lzxd.c`` (Stuart Caie, LGPL; the algorithm is
documented in [MS-PATCH] "LZX DELTA Compression and Decompression").  One
folder is one LZX stream whose 32 KiB frames are the folder's ``CFDATA``
blocks: the Huffman trees, the repeated offsets ``R0``-``R2`` and the window
carry over from block to block, and the input is re-aligned to 16 bits after
every frame.  Verbatim, aligned-offset and uncompressed blocks are supported,
as is the Intel ``E8`` call translation (applied per frame to a copy, so the
window keeps the untranslated bytes).  The window size is ``2**15`` to
``2**21`` bytes, from bits 8-12 of ``typeCompress``.

The bit reader mirrors libmspack's exactly (16-bit little-endian words,
consumed most-significant bit first, fetched one word at a time only when
fewer bits than requested are buffered), because uncompressed blocks discard
whatever partial word is buffered.
"""

from __future__ import annotations

from typing import List, Sequence, Tuple

from .errors import ParseError

__all__ = ["MIN_WINDOW_BITS", "MAX_WINDOW_BITS", "FRAME_SIZE", "decompress"]

MIN_WINDOW_BITS = 15
MAX_WINDOW_BITS = 21
FRAME_SIZE = 32768

_MIN_MATCH = 2
_NUM_CHARS = 256
_PRIMARY_LENGTHS = 7
_SECONDARY_LENGTHS = 249
_MAIN_MAX = _NUM_CHARS + 290 * 8
_LENGTH_MAX = _SECONDARY_LENGTHS + 1
_SAFETY = 64
_VERBATIM, _ALIGNED, _UNCOMPRESSED = 1, 2, 3
_POSITION_SLOTS = (30, 32, 34, 36, 38, 42, 50, 66, 98, 162, 290)


def _position_tables() -> Tuple[Tuple[int, ...], Tuple[int, ...]]:
    extra = []
    base = []
    position = 0
    for slot in range(290):
        bits = 0 if slot < 4 else (17 if slot >= 36 else slot // 2 - 1)
        extra.append(bits)
        base.append(position)
        position += 1 << bits
    return tuple(extra), tuple(base)


_EXTRA_BITS, _POSITION_BASE = _position_tables()


class _Input:
    """libmspack's MSB-first bit buffer over 16-bit little-endian words."""

    __slots__ = ("data", "pos", "buf", "left", "padded")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.buf = 0
        self.left = 0
        self.padded = 0

    def byte(self) -> int:
        """Next raw input byte; two zero bytes may be read past the end, as libmspack allows."""
        if self.pos < len(self.data):
            value = self.data[self.pos]
            self.pos += 1
            return value
        self.padded += 1
        if self.padded > 2:
            raise ParseError("LZX data is truncated")
        return 0

    def ensure(self, bits: int) -> None:
        while self.left < bits:
            low = self.byte()
            high = self.byte()
            self.buf = (self.buf << 16) | (high << 8) | low
            self.left += 16

    def peek(self, bits: int) -> int:
        return (self.buf >> (self.left - bits)) & ((1 << bits) - 1)

    def remove(self, bits: int) -> None:
        self.left -= bits
        self.buf &= (1 << self.left) - 1

    def read(self, bits: int) -> int:
        if bits == 0:
            return 0
        self.ensure(bits)
        value = self.peek(bits)
        self.remove(bits)
        return value

    def huff(self, table: "_Huffman") -> int:
        self.ensure(16)
        entry = table.lookup[self.peek(table.bits)]
        if entry < 0:
            raise ParseError("invalid Huffman code in LZX data")
        self.remove(table.lengths[entry])
        return entry


class _Huffman:
    __slots__ = ("lookup", "bits", "lengths", "empty")

    def __init__(self, lengths: Sequence[int], what: str, maybe_empty: bool = False) -> None:
        self.lengths = tuple(lengths)
        self.empty = False
        max_len = max(self.lengths) if self.lengths else 0
        if max_len == 0:
            if maybe_empty:
                self.empty = True
                self.lookup: Tuple[int, ...] = ()
                self.bits = 0
                return
            raise ParseError(f"LZX {what} tree is empty")
        if max_len > 16:
            raise ParseError(f"LZX {what} tree has a code longer than 16 bits")
        total = sum(1 << (max_len - length) for length in self.lengths if length)
        if total != 1 << max_len:
            raise ParseError(f"LZX {what} tree is not a complete prefix code")
        lookup = [-1] * (1 << max_len)
        code = 0
        for length in range(1, max_len + 1):
            for symbol, symbol_length in enumerate(self.lengths):
                if symbol_length != length:
                    continue
                span = 1 << (max_len - length)
                start = code * span
                lookup[start:start + span] = [symbol] * span
                code += 1
            code <<= 1
        self.lookup = tuple(lookup)
        self.bits = max_len


def _read_lengths(bits: _Input, lens: List[int], first: int, last: int) -> None:
    pretree = _Huffman([bits.read(4) for _ in range(20)], "pretree")
    x = first
    limit = len(lens)
    while x < last:
        z = bits.huff(pretree)
        if z == 17:
            run = bits.read(4) + 4
            value = None
        elif z == 18:
            run = bits.read(5) + 20
            value = None
        elif z == 19:
            run = bits.read(1) + 4
            z = bits.huff(pretree)
            if x >= limit:
                raise ParseError("LZX code lengths overflow")
            value = (lens[x] - z) % 17
        else:
            run = 1
            value = (lens[x] - z) % 17
        if x + run > limit:
            raise ParseError("LZX code lengths overflow")
        for _ in range(run):
            lens[x] = 0 if value is None else value
            x += 1


def decompress(data: bytes, window_bits: int, out_size: int, what: str = "LZX stream") -> bytes:
    """Decode an LZX stream of *out_size* bytes (a CAB folder's concatenated ``CFDATA`` payloads)."""
    if not MIN_WINDOW_BITS <= window_bits <= MAX_WINDOW_BITS:
        raise ParseError(f"{what}: invalid LZX window size 2^{window_bits}")
    try:
        return _decompress(data, window_bits, out_size)
    except ParseError as exc:
        raise ParseError(f"{what}: {exc}") from None
    except (IndexError, ValueError) as exc:  # pragma: no cover - defensive: corrupt data
        raise ParseError(f"{what}: corrupt LZX data ({type(exc).__name__})") from None


def _decompress(data: bytes, window_bits: int, out_size: int) -> bytes:  # noqa: C901 - mirrors lzxd_decompress
    window_size = 1 << window_bits
    num_offsets = _POSITION_SLOTS[window_bits - 15] << 3
    bits = _Input(data)
    main_lens = [0] * (_MAIN_MAX + _SAFETY)
    length_lens = [0] * (_LENGTH_MAX + _SAFETY)
    r0 = r1 = r2 = 1
    raw = bytearray()  # untranslated output (the window)
    out = bytearray()  # output with E8 translation applied
    block_type = 0
    block_length = 0
    block_remaining = 0
    intel_started = False
    main_tree = length_tree = aligned_tree = None
    # header: one bit, then optionally the 32-bit Intel file size
    intel_size = 0
    if bits.read(1):
        high = bits.read(16)
        low = bits.read(16)
        intel_size = (high << 16) | low
    if intel_size >= 1 << 31:
        intel_size -= 1 << 32
    offset = 0
    while offset < out_size:
        frame_size = min(FRAME_SIZE, out_size - offset)
        frame_start = len(raw)
        todo = frame_size
        while todo > 0:
            if block_remaining == 0:
                if block_type == _UNCOMPRESSED and block_length & 1:
                    bits.byte()  # realign after an odd-sized uncompressed block
                block_type = bits.read(3)
                high = bits.read(16)
                low = bits.read(8)
                block_remaining = block_length = (high << 8) | low
                if block_type in (_VERBATIM, _ALIGNED):
                    if block_type == _ALIGNED:
                        aligned_tree = _Huffman([bits.read(3) for _ in range(8)], "aligned offset")
                    _read_lengths(bits, main_lens, 0, 256)
                    _read_lengths(bits, main_lens, 256, _NUM_CHARS + num_offsets)
                    main_tree = _Huffman(main_lens[:_MAIN_MAX], "main")
                    if main_lens[0xE8]:
                        intel_started = True
                    _read_lengths(bits, length_lens, 0, _SECONDARY_LENGTHS)
                    length_tree = _Huffman(length_lens[:_LENGTH_MAX], "length", maybe_empty=True)
                elif block_type == _UNCOMPRESSED:
                    intel_started = True
                    if bits.left == 0:
                        bits.ensure(16)
                    bits.left = 0
                    bits.buf = 0
                    header = bytes(bits.byte() for _ in range(12))
                    r0 = int.from_bytes(header[0:4], "little")
                    r1 = int.from_bytes(header[4:8], "little")
                    r2 = int.from_bytes(header[8:12], "little")
                    if r0 >= window_size or r1 >= window_size or r2 >= window_size:
                        raise ParseError("overlong repeated offset in an uncompressed block")
                else:
                    raise ParseError(f"invalid LZX block type {block_type}")
            run = min(block_remaining, todo)
            todo -= run
            block_remaining -= run
            if block_type == _UNCOMPRESSED:
                chunk = data[bits.pos:bits.pos + run]
                if len(chunk) < run:
                    raise ParseError("LZX data is truncated")
                bits.pos += run
                raw += chunk
                continue
            assert main_tree is not None and length_tree is not None
            while run > 0:
                element = bits.huff(main_tree)
                if element < _NUM_CHARS:
                    raw.append(element)
                    run -= 1
                    continue
                element -= _NUM_CHARS
                match_length = element & _PRIMARY_LENGTHS
                if match_length == _PRIMARY_LENGTHS:
                    if length_tree.empty:
                        raise ParseError("LENGTH symbol needed but the length tree is empty")
                    match_length += bits.huff(length_tree)
                match_length += _MIN_MATCH
                slot = element >> 3
                if slot == 0:
                    match_offset = r0
                elif slot == 1:
                    match_offset = r1
                    r1 = r0
                    r0 = match_offset
                elif slot == 2:
                    match_offset = r2
                    r2 = r0
                    r0 = match_offset
                else:
                    extra = _EXTRA_BITS[slot]
                    match_offset = _POSITION_BASE[slot] - 2
                    if extra >= 3 and block_type == _ALIGNED:
                        assert aligned_tree is not None
                        if extra > 3:
                            match_offset += bits.read(extra - 3) << 3
                        match_offset += bits.huff(aligned_tree)
                    elif extra:
                        match_offset += bits.read(extra)
                    r2 = r1
                    r1 = r0
                    r0 = match_offset
                position = len(raw) % window_size
                if position + match_length > window_size:
                    raise ParseError("match runs over the window edge")
                if match_offset == 0 or match_offset > len(raw) or match_offset > window_size:
                    raise ParseError("match offset reaches before the start of the stream")
                start = len(raw) - match_offset
                if match_length <= match_offset:
                    raw += raw[start:start + match_length]
                else:
                    chunk = raw[start:]
                    repeat, rest = divmod(match_length, match_offset)
                    raw += chunk * repeat + chunk[:rest]
                run -= match_length
            if run < 0:
                if -run > block_remaining:
                    raise ParseError("match runs past the end of its block")
                block_remaining += run
        if len(raw) - frame_start != frame_size:
            raise ParseError("decoded data crosses a frame boundary")
        # re-align the input to 16 bits
        if bits.left > 0:
            bits.ensure(16)
        if bits.left & 15:
            bits.remove(bits.left & 15)
        frame = raw[frame_start:]
        if intel_started and intel_size and offset // FRAME_SIZE < 32768 and frame_size > 10:
            frame = _translate(frame, offset, intel_size)
        out += frame
        offset += frame_size
        if len(raw) >= 3 * window_size:  # keep only the window later matches can reach
            del raw[:(len(raw) // window_size - 1) * window_size]
    return bytes(out)


def _translate(frame: bytearray, position: int, file_size: int) -> bytearray:
    """Undo the Intel E8 call translation inside one frame (``position`` = its output offset)."""
    data = bytearray(frame)
    end = len(data) - 10
    index = 0
    current = position
    while index < end:
        if data[index] != 0xE8:
            index += 1
            current += 1
            continue
        absolute = int.from_bytes(data[index + 1:index + 5], "little", signed=True)
        if -current <= absolute < file_size:
            relative = absolute - current if absolute >= 0 else absolute + file_size
            data[index + 1:index + 5] = (relative & 0xFFFFFFFF).to_bytes(4, "little")
        index += 5
        current += 5
    return data
