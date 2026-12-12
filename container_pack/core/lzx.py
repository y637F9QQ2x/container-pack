"""LZX decompression for Microsoft Cabinet folders (``typeCompress`` 3).

Written from Microsoft's public description of the format: the LZX data
compression format document of the Microsoft Cabinet SDK and [MS-PATCH]
"LZX DELTA Compression and Decompression" (the LZX bitstream it extends).

The input is a sequence of 16-bit little-endian words whose bits are read
most significant first.  A cabinet folder is one stream: a one-bit flag
(plus a 32-bit size) for the Intel ``E8`` call translation, then blocks.
Each block starts with a 3-bit type and a 24-bit size:

* verbatim (1) and aligned-offset (2) blocks carry Huffman trees -- the main
  tree (literals and match headers) and the length tree, sent as length
  deltas against the previous block's trees through a 20-symbol pretree;
  aligned-offset blocks first send an 8-symbol tree for the low three bits
  of long match offsets;
* uncompressed (3) blocks are padded to the next 16-bit boundary (1 to 16
  bits), give the three repeated offsets as 32-bit values and then hold the
  bytes themselves (plus a padding byte when the size is odd).

Output is produced in 32 KiB frames (one per ``CFDATA`` block); after each
frame the input is re-aligned to 16 bits.  A match may not run past the end
of its block or frame.  The ``E8`` translation is applied to a copy of each
frame (the first 32768 frames, never to a frame's last 10 bytes), so later
matches still see the untranslated bytes.  The window holds ``2**15`` to
``2**21`` bytes (bits 8-12 of ``typeCompress``).
"""

from __future__ import annotations

import struct
from typing import List, Optional, Sequence, Tuple

from .errors import Cancelled, ParseError
from .limits import check_cancelled

__all__ = ["MIN_WINDOW_BITS", "MAX_WINDOW_BITS", "FRAME_SIZE", "decompress"]

MIN_WINDOW_BITS = 15
MAX_WINDOW_BITS = 21
FRAME_SIZE = 32768

#: Position slots for window sizes 2**15 ... 2**21.
_SLOT_COUNTS = (30, 32, 34, 36, 38, 42, 50)
_LITERALS = 256
_LENGTH_SYMBOLS = 249
_PRETREE_SYMBOLS = 20
_ALIGNED_SYMBOLS = 8
_MIN_MATCH = 2
#: The ``E8`` translation covers the first 32768 frames (1 GiB) of a stream.
_E8_FRAMES = 32768
_E8_TAIL = 10
_VERBATIM, _ALIGNED, _UNCOMPRESSED = 1, 2, 3


def _slot_tables() -> Tuple[Tuple[int, ...], Tuple[int, ...]]:
    """Extra-bit counts and base values of the position slots."""
    extra: List[int] = []
    base: List[int] = []
    position = 0
    for slot in range(_SLOT_COUNTS[-1]):
        count = 0 if slot < 4 else min((slot - 2) // 2, 17)
        extra.append(count)
        base.append(position)
        position += 1 << count
    return tuple(extra), tuple(base)


_EXTRA_BITS, _POSITION_BASE = _slot_tables()


class _Bits:
    """The input as a bit string: 16-bit little-endian words, most significant bit first.

    ``swapped`` holds every word byte-swapped, so the stream reads as one
    big-endian bit string; ``raw`` keeps the original byte order for the
    bytes of uncompressed blocks.  ``pos`` counts the bits consumed.
    """

    __slots__ = ("raw", "swapped", "pos", "limit")

    def __init__(self, data: bytes) -> None:
        raw = data + b"\x00" if len(data) & 1 else data
        swapped = bytearray(len(raw) + 8)
        swapped[0:len(raw):2] = raw[1::2]
        swapped[1:len(raw):2] = raw[0::2]
        self.raw = raw
        self.swapped = bytes(swapped)
        self.pos = 0
        self.limit = len(raw) * 8

    def read(self, count: int) -> int:
        """The next *count* (at most 24) bits."""
        pos = self.pos
        end = pos + count
        if end > self.limit:
            raise ParseError("LZX data ends early")
        byte = pos >> 3
        self.pos = end
        return (int.from_bytes(self.swapped[byte:byte + 4], "big") >> (32 - (pos & 7) - count)) & ((1 << count) - 1)


class _Tree:
    """A canonical Huffman code as a lookup table indexed by the next ``bits`` input bits.

    Each entry is ``symbol << 5 | code length``.  A tree must be a complete
    prefix code, or empty (all lengths zero: every lookup then hits ``-1``,
    which is only an error if the tree is actually used).
    """

    __slots__ = ("table", "bits", "mask")

    def __init__(self, lengths: Sequence[int], what: str) -> None:
        longest = max(lengths, default=0)
        if longest == 0:
            self.table: List[int] = [-1, -1]
            self.bits = 1
            self.mask = 1
            return
        counts = [0] * (longest + 1)  # lengths are at most 16: deltas are taken modulo 17
        for length in lengths:
            counts[length] += 1
        counts[0] = 0
        if sum(counts[length] << (longest - length) for length in range(1, longest + 1)) != 1 << longest:
            raise ParseError(f"LZX {what} is not a complete prefix code")
        first = [0] * (longest + 1)
        code = 0
        for length in range(1, longest + 1):
            code = (code + counts[length - 1]) << 1
            first[length] = code
        table = [-1] * (1 << longest)
        for symbol, length in enumerate(lengths):
            if length:
                span = 1 << (longest - length)
                start = first[length] * span
                first[length] += 1
                table[start:start + span] = [(symbol << 5) | length] * span
        self.table = table
        self.bits = longest
        self.mask = (1 << longest) - 1

    def decode(self, bits: _Bits, what: str) -> int:
        pos = bits.pos
        byte = pos >> 3
        window = int.from_bytes(bits.swapped[byte:byte + 4], "big")
        entry = self.table[(window >> (32 - (pos & 7) - self.bits)) & self.mask]
        if entry < 0:
            raise ParseError(f"LZX data holds a code its {what} does not define")
        bits.pos = pos + (entry & 31)
        if bits.pos > bits.limit:
            raise ParseError("LZX data ends early")
        return entry >> 5


def _read_lengths(bits: _Bits, lengths: List[int], first: int, last: int, what: str) -> None:
    """Update ``lengths[first:last]`` from a pretree-coded list of length deltas."""
    pretree = _Tree([bits.read(4) for _ in range(_PRETREE_SYMBOLS)], "pretree")
    index = first
    while index < last:
        code = pretree.decode(bits, "pretree")
        if code <= 16:
            lengths[index] = (lengths[index] - code) % 17
            index += 1
            continue
        if code == 17:
            run, value = 4 + bits.read(4), 0
        elif code == 18:
            run, value = 20 + bits.read(5), 0
        else:  # 19: a short run of one (delta-coded) length
            run = 4 + bits.read(1)
            delta = pretree.decode(bits, "pretree")
            if delta > 16:
                raise ParseError(f"LZX {what}: invalid pretree code {delta} inside a run")
            value = (lengths[index] - delta) % 17
        if index + run > last:
            raise ParseError(f"LZX {what}: a run of code lengths overruns the tree")
        lengths[index:index + run] = [value] * run
        index += run


def _decode_symbols(bits: _Bits, out: bytearray, stop: int, main: _Tree, length: _Tree, aligned: Optional[_Tree],
                    repeats: List[int], window: int) -> None:
    """Decode literals and matches until *out* holds *stop* bytes (the end of the block or the frame)."""
    swapped = bits.swapped
    limit = bits.limit
    pos = bits.pos
    frombytes = int.from_bytes
    main_table, main_shift, main_mask = main.table, 32 - main.bits, main.mask
    length_table, length_shift, length_mask = length.table, 32 - length.bits, length.mask
    extra_bits, position_base = _EXTRA_BITS, _POSITION_BASE
    r0, r1, r2 = repeats
    while len(out) < stop:
        byte = pos >> 3
        entry = main_table[(frombytes(swapped[byte:byte + 4], "big") >> (main_shift - (pos & 7))) & main_mask]
        if entry < 0:
            raise ParseError("LZX data holds a code its main tree does not define")
        pos += entry & 31
        symbol = entry >> 5
        if symbol < _LITERALS:
            if pos > limit:
                raise ParseError("LZX data ends early")
            out.append(symbol)
            continue
        symbol -= _LITERALS
        match_length = symbol & 7
        slot = symbol >> 3
        if match_length == 7:
            byte = pos >> 3
            entry = length_table[(frombytes(swapped[byte:byte + 4], "big") >> (length_shift - (pos & 7)))
                                 & length_mask]
            if entry < 0:
                raise ParseError("LZX data holds a code its length tree does not define")
            pos += entry & 31
            match_length += entry >> 5
        match_length += _MIN_MATCH
        if slot == 0:
            offset = r0
        elif slot == 1:
            offset = r1
            r1 = r0
            r0 = offset
        elif slot == 2:
            offset = r2
            r2 = r0
            r0 = offset
        else:
            extra = extra_bits[slot]
            if aligned is not None and extra >= 3:
                value = 0
                if extra > 3:
                    count = extra - 3
                    byte = pos >> 3
                    value = ((frombytes(swapped[byte:byte + 4], "big") >> (32 - (pos & 7) - count))
                             & ((1 << count) - 1)) << 3
                    pos += count
                byte = pos >> 3
                entry = aligned.table[(frombytes(swapped[byte:byte + 4], "big") >> (32 - aligned.bits - (pos & 7)))
                                      & aligned.mask]
                if entry < 0:
                    raise ParseError("LZX data holds a code its aligned offset tree does not define")
                pos += entry & 31
                value += entry >> 5
            elif extra:
                byte = pos >> 3
                value = (frombytes(swapped[byte:byte + 4], "big") >> (32 - (pos & 7) - extra)) & ((1 << extra) - 1)
                pos += extra
            else:
                value = 0
            offset = position_base[slot] + value - 2
            r2 = r1
            r1 = r0
            r0 = offset
        if pos > limit:
            raise ParseError("LZX data ends early")
        have = len(out)
        if offset <= 0 or offset > have or offset > window:
            raise ParseError(f"LZX match at {have:#x} refers {offset} bytes back, outside the data decoded so far")
        if have + match_length > stop:
            raise ParseError(f"LZX match at {have:#x} runs past the end of its block or frame")
        start = have - offset
        if match_length <= offset:
            out += out[start:start + match_length]
        else:
            pattern = out[start:]
            whole, rest = divmod(match_length, offset)
            out += pattern * whole + pattern[:rest]
    bits.pos = pos
    repeats[:] = (r0, r1, r2)


def _decompress(data: bytes, window_bits: int, out_size: int) -> Tuple[bytearray, int]:
    """``(untranslated output, E8 translation size)`` of one LZX stream."""
    window = 1 << window_bits
    main_lengths = [0] * (_LITERALS + 8 * _SLOT_COUNTS[window_bits - MIN_WINDOW_BITS])
    length_lengths = [0] * _LENGTH_SYMBOLS
    bits = _Bits(data)
    out = bytearray()
    if out_size <= 0:
        return out, 0
    translation = 0
    if bits.read(1):
        translation = bits.read(16) << 16
        translation |= bits.read(16)
    repeats = [1, 1, 1]
    block_type = block_size = remaining = 0
    main = length = _Tree((), "main tree")
    aligned: Optional[_Tree] = None
    while len(out) < out_size:
        check_cancelled()  # once per 32 KiB frame
        frame_end = min(len(out) + FRAME_SIZE, out_size)
        while len(out) < frame_end:
            if remaining == 0:
                block_type = bits.read(3)
                block_size = remaining = bits.read(24)
                if block_type == _ALIGNED:
                    aligned = _Tree([bits.read(3) for _ in range(_ALIGNED_SYMBOLS)], "aligned offset tree")
                elif block_type == _VERBATIM:
                    aligned = None
                if block_type in (_VERBATIM, _ALIGNED):
                    _read_lengths(bits, main_lengths, 0, _LITERALS, "main tree")
                    _read_lengths(bits, main_lengths, _LITERALS, len(main_lengths), "main tree")
                    main = _Tree(main_lengths, "main tree")
                    _read_lengths(bits, length_lengths, 0, _LENGTH_SYMBOLS, "length tree")
                    length = _Tree(length_lengths, "length tree")
                elif block_type == _UNCOMPRESSED:
                    bits.pos = (bits.pos + 16) & ~15  # 1 to 16 bits of padding up to a word boundary
                    start = bits.pos >> 3
                    if start + 12 > len(bits.raw):
                        raise ParseError("LZX uncompressed block header is truncated")
                    repeats[:] = struct.unpack_from("<3I", bits.raw, start)
                    bits.pos += 96
                else:
                    raise ParseError(f"invalid LZX block type {block_type}")
                continue
            stop = min(frame_end, len(out) + remaining)
            before = len(out)
            if block_type == _UNCOMPRESSED:
                start = bits.pos >> 3
                if start + (stop - before) > len(bits.raw):
                    raise ParseError("LZX uncompressed block is truncated")
                out += bits.raw[start:start + stop - before]
                bits.pos += (stop - before) * 8
                remaining -= stop - before
                if remaining == 0 and block_size & 1:
                    bits.pos += 8  # the padding byte after an odd-sized block
                continue
            _decode_symbols(bits, out, stop, main, length, aligned if block_type == _ALIGNED else None, repeats,
                            window)
            remaining -= len(out) - before
        if not (block_type == _UNCOMPRESSED and remaining):
            bits.pos = (bits.pos + 15) & ~15  # every frame ends on a word boundary
    return out, translation


def _translate(out: bytearray, translation: int) -> bytearray:
    """Undo the ``E8`` call translation frame by frame (operands that held absolute addresses become relative)."""
    result = bytearray(out)
    frames = min(-(-len(result) // FRAME_SIZE), _E8_FRAMES)
    for frame in range(frames):
        start = frame * FRAME_SIZE
        end = min(start + FRAME_SIZE, len(result))
        last = end - _E8_TAIL
        position = result.find(0xE8, start, last) if last > start else -1
        while position >= 0:
            value = int.from_bytes(result[position + 1:position + 5], "little", signed=True)
            if -position <= value < translation:
                value = value - position if value >= 0 else value + translation
                result[position + 1:position + 5] = (value & 0xFFFFFFFF).to_bytes(4, "little")
            position = result.find(0xE8, position + 5, last)
    return result


def decompress(data: bytes, window_bits: int, out_size: int) -> bytes:
    """Decode one LZX folder stream (*window_bits* from ``typeCompress``) to exactly *out_size* bytes."""
    if not MIN_WINDOW_BITS <= window_bits <= MAX_WINDOW_BITS:
        raise ParseError(f"invalid LZX window size 2^{window_bits}")
    try:
        out, translation = _decompress(bytes(data), window_bits, out_size)
    except (Cancelled, ParseError):
        raise
    except (IndexError, ValueError, struct.error) as exc:  # defensive: every read above is bounds-checked
        raise ParseError(f"corrupt LZX data ({type(exc).__name__})") from None
    return bytes(_translate(out, translation) if translation else out)
