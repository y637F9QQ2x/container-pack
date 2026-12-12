"""Pure-Python LZO1X and LZ4 block decompressors (SquashFS compressor ids 3 and 5).

* :func:`lzo1x` decodes the LZO1X stream format as documented in the Linux
  kernel's ``Documentation/staging/lzo.rst`` ("LZO stream format as
  understood by Linux's LZO decompressor"): instruction bytes whose meaning
  depends on how many literals the previous instruction copied, matches at
  distances up to 48 KiB, and the ``0x11 0x00 0x00`` end marker.  This is
  what every LZO1X compressor writes (``lzo1x_1``, and ``lzo1x_999``, which
  squashfs-tools uses by default).  Streams of the later bitstream version 1
  (LZO-RLE, used for zram, never by SquashFS) are refused.
* :func:`lz4_block` decodes one raw LZ4 block as specified in the LZ4 Block
  Format description (``lz4_Block_format.md``): sequences of a token,
  literals, a 2-byte offset and a match, the last sequence holding literals
  only.

Both stop with :class:`~.errors.ParseError` on malformed input and with
:class:`~.errors.OutputOverflow` when the output would exceed *max_out* bytes.
"""

from __future__ import annotations

from typing import Tuple

from .errors import OutputOverflow, ParseError
from .limits import check_cancelled

__all__ = ["lzo1x", "lz4_block"]

#: Instructions (or sequences) decoded between two cancellation polls.
_POLL_EVERY = 4096


def _append_match(out: bytearray, distance: int, length: int, max_out: int, what: str) -> None:
    """Copy *length* bytes from *distance* back (the copy may overlap what it produces)."""
    have = len(out)
    if distance <= 0 or distance > have:
        raise ParseError(f"{what} match at {have:#x} refers to data before the start of the output")
    if have + length > max_out:
        raise OutputOverflow(f"{what} data decompresses to more than {max_out} bytes")
    start = have - distance
    if length <= distance:
        out += out[start:start + length]
    else:
        pattern = out[start:]
        whole, rest = divmod(length, distance)
        out += pattern * whole + pattern[:rest]


def _append_literals(out: bytearray, data: bytes, pos: int, count: int, max_out: int, what: str) -> int:
    if pos + count > len(data):
        raise ParseError(f"{what} data is truncated")
    if len(out) + count > max_out:
        raise OutputOverflow(f"{what} data decompresses to more than {max_out} bytes")
    out += data[pos:pos + count]
    return pos + count


def _lzo_length(data: bytes, pos: int, base: int) -> Tuple[int, int]:
    """An extended LZO length: one ``255`` per zero byte, then *base* plus the first non-zero byte."""
    end = len(data)
    zeros = 0
    while pos < end and data[pos] == 0:
        zeros += 1
        pos += 1
    if pos >= end:
        raise ParseError("LZO data is truncated")
    return base + 255 * zeros + data[pos], pos + 1


def lzo1x(data: bytes, max_out: int) -> bytes:  # noqa: C901 - one branch per instruction class
    """Decompress one LZO1X stream that must expand to at most *max_out* bytes."""
    data = bytes(data)
    end = len(data)
    if end < 3:
        raise ParseError("LZO data is truncated")
    check_cancelled()
    if data[0] == 17 and end >= 5:
        raise ParseError(f"LZO bitstream version {data[1]} (LZO-RLE) is not supported")
    out = bytearray()
    pos = 0
    state = 0  # literals copied by the previous instruction: 0, 1-3, or 4 for "4 or more"
    if data[0] > 17:  # a first byte of 18-255 copies byte - 17 literals
        count = data[0] - 17
        pos = _append_literals(out, data, 1, count, max_out, "LZO")
        state = min(count, 4)
    steps = 0
    while True:
        steps += 1
        if steps % _POLL_EVERY == 0:
            check_cancelled()
        if pos >= end:
            raise ParseError("LZO data is truncated (no end marker)")
        instruction = data[pos]
        pos += 1
        if instruction < 16:
            if state == 0:  # a run of 4 or more literals
                length = instruction
                if length == 0:
                    length, pos = _lzo_length(data, pos, 15)
                pos = _append_literals(out, data, pos, length + 3, max_out, "LZO")
                state = 4
                continue
            if pos >= end:
                raise ParseError("LZO data is truncated")
            distance = (data[pos] << 2) + ((instruction >> 2) & 3) + 1
            pos += 1
            if state == 4:  # after 4 or more literals: 3 bytes from 2049-3072 bytes back
                distance += 2048
                length = 3
            else:  # after 1-3 literals: 2 bytes from at most 1 KiB back
                length = 2
            follow = instruction & 3
        elif instruction < 64:
            if instruction < 32:  # 16-31: up to 48 KiB back (or the end marker)
                length = instruction & 7
                if length == 0:
                    length, pos = _lzo_length(data, pos, 7)
            else:  # 32-63: up to 16 KiB back
                length = instruction & 31
                if length == 0:
                    length, pos = _lzo_length(data, pos, 31)
            length += 2
            if pos + 2 > end:
                raise ParseError("LZO data is truncated")
            word = data[pos] | (data[pos + 1] << 8)
            pos += 2
            follow = word & 3
            if instruction < 32:
                distance = 16384 + ((instruction & 8) << 11) + (word >> 2)
                if distance == 16384:
                    if pos != end:
                        raise ParseError(f"LZO data continues for {end - pos} bytes after the end marker")
                    return bytes(out)
            else:
                distance = (word >> 2) + 1
        else:  # 64-255: 3-8 bytes from at most 2 KiB back
            if pos >= end:
                raise ParseError("LZO data is truncated")
            distance = (data[pos] << 3) + ((instruction >> 2) & 7) + 1
            pos += 1
            length = 3 + ((instruction >> 5) & 1) if instruction < 128 else 5 + ((instruction >> 5) & 3)
            follow = instruction & 3
        _append_match(out, distance, length, max_out, "LZO")
        if follow:
            pos = _append_literals(out, data, pos, follow, max_out, "LZO")
        state = follow


def _lz4_length(data: bytes, pos: int, base: int) -> Tuple[int, int]:
    """An LZ4 length field of 15 continued by bytes up to (and including) the first one below 255."""
    end = len(data)
    total = base
    while True:
        if pos >= end:
            raise ParseError("LZ4 block is truncated (inside a length)")
        byte = data[pos]
        pos += 1
        total += byte
        if byte != 255:
            return total, pos


def lz4_block(data: bytes, max_out: int) -> bytes:
    """Decompress one raw LZ4 block that must expand to at most *max_out* bytes."""
    data = bytes(data)
    end = len(data)
    if end == 0:
        raise ParseError("LZ4 block is empty")
    check_cancelled()
    out = bytearray()
    pos = 0
    steps = 0
    while True:
        steps += 1
        if steps % _POLL_EVERY == 0:
            check_cancelled()
        token = data[pos]
        pos += 1
        count = token >> 4
        if count == 15:
            count, pos = _lz4_length(data, pos, 15)
        if pos + count > end:
            raise ParseError("LZ4 literals run past the end of the block")
        pos = _append_literals(out, data, pos, count, max_out, "LZ4")
        if pos == end:
            return bytes(out)  # the last sequence holds literals only
        if pos + 2 > end:
            raise ParseError("LZ4 block is truncated (inside a match offset)")
        offset = data[pos] | (data[pos + 1] << 8)
        pos += 2
        length = token & 15
        if length == 15:
            length, pos = _lz4_length(data, pos, 15)
        _append_match(out, offset, length + 4, max_out, "LZ4")
        if pos >= end:
            raise ParseError("LZ4 block ends with a match instead of literals")
