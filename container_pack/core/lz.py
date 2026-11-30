"""Pure-Python LZO1X and LZ4 block decompressors (SquashFS compressor ids 3 and 5).

* :func:`lzo1x` follows the Linux kernel's ``lzo1x_decompress_safe`` (which
  also accepts the LZO-RLE variant marked by a leading ``0x11`` version
  byte); it decodes the output of every LZO1X compressor, including
  ``lzo1x_999`` which squashfs-tools uses by default.
* :func:`lz4_block` decodes one raw LZ4 block (the format of a SquashFS LZ4
  block, whether written by the normal or the high-compression encoder).

Both stop with :class:`~.errors.ParseError` on malformed input or when the
output would exceed *max_out* bytes.
"""

from __future__ import annotations

from typing import Tuple

from .errors import OutputOverflow, ParseError

__all__ = ["lzo1x", "lz4_block"]

_M2_MAX_OFFSET = 0x0800


def _copy_match(out: bytearray, distance: int, length: int) -> None:
    start = len(out) - distance
    if length <= distance:
        out += out[start:start + length]
    else:
        chunk = out[start:]
        repeat, rest = divmod(length, distance)
        out += chunk * repeat + chunk[:rest]


def lzo1x(data: bytes, max_out: int) -> bytes:  # noqa: C901 - mirrors lzo1x_decompress_safe
    """Decompress one LZO1X stream that must expand to at most *max_out* bytes."""
    end = len(data)
    if end < 3:
        raise ParseError("LZO data is truncated")
    out = bytearray()
    ip = 0
    version = 0
    if end >= 5 and data[0] == 17:
        version = data[1]
        ip = 2

    def need_ip(count: int) -> None:
        if ip + count > end:
            raise ParseError("LZO data is truncated")

    def need_op(count: int) -> None:
        if len(out) + count > max_out:
            raise OutputOverflow(f"LZO data decompresses to more than {max_out} bytes")

    def zero_run(position: int) -> Tuple[int, int]:
        start = position
        while True:
            if position >= end:
                raise ParseError("LZO data is truncated")
            if data[position]:
                break
            position += 1
        return position - start, position

    state = 0
    nxt = 0
    t = 0
    mode = "loop"
    if data[ip] > 17:
        t = data[ip] - 17
        ip += 1
        if t < 4:
            nxt = t
            mode = "match_next"
        else:
            mode = "literal"
    while True:
        if mode == "literal":
            need_op(t)
            need_ip(t + 3)
            out += data[ip:ip + t]
            ip += t
            state = 4
            mode = "loop"
            continue
        if mode == "match_next":
            state = nxt
            t = nxt
            need_ip(t + 3)
            need_op(t)
            out += data[ip:ip + t]
            ip += t
            mode = "loop"
            continue
        need_ip(1)
        t = data[ip]
        ip += 1
        if t < 16:
            if state == 0:
                if t == 0:
                    zeros, ip = zero_run(ip)
                    t += zeros * 255 + 15 + data[ip]
                    ip += 1
                t += 3
                mode = "literal"
                continue
            need_ip(1)
            nxt = t & 3
            if state != 4:
                m_pos = len(out) - 1 - (t >> 2) - (data[ip] << 2)
                ip += 1
                if m_pos < 0:
                    raise ParseError("LZO match reaches before the start of the output")
                need_op(2)
                # distance may be 1 (m_pos is the last byte): the copy overlaps itself, as in the reference
                _copy_match(out, len(out) - m_pos, 2)
                mode = "match_next"
                continue
            m_pos = len(out) - (1 + _M2_MAX_OFFSET) - (t >> 2) - (data[ip] << 2)
            ip += 1
            t = 3
        elif t >= 64:
            need_ip(1)
            nxt = t & 3
            m_pos = len(out) - 1 - ((t >> 2) & 7) - (data[ip] << 3)
            ip += 1
            t = (t >> 5) - 1 + 2
        elif t >= 32:
            t = (t & 31) + 2
            if t == 2:
                zeros, ip = zero_run(ip)
                t += zeros * 255 + 31 + data[ip]
                ip += 1
            need_ip(2)
            nxt = data[ip] | (data[ip + 1] << 8)
            ip += 2
            m_pos = len(out) - 1 - (nxt >> 2)
            nxt &= 3
        else:
            need_ip(2)
            nxt = data[ip] | (data[ip + 1] << 8)
            if (nxt & 0xFFFC) == 0xFFFC and (t & 0xF8) == 0x18 and version:
                need_ip(3)
                t = ((t & 7) | (data[ip + 2] << 3)) + 4
                need_op(t)
                out += bytes(t)
                nxt &= 3
                ip += 3
                mode = "match_next"
                continue
            m_pos = len(out) - ((t & 8) << 11)
            t = (t & 7) + 2
            if t == 2:
                zeros, ip = zero_run(ip)
                t += zeros * 255 + 7 + data[ip]
                ip += 1
                need_ip(2)
                nxt = data[ip] | (data[ip + 1] << 8)
            ip += 2
            m_pos -= nxt >> 2
            nxt &= 3
            if m_pos == len(out):
                if t != 3:
                    raise ParseError("LZO end-of-stream marker is malformed")
                if ip != end:
                    raise ParseError("LZO stream ends before its input")
                return bytes(out)
            m_pos -= 0x4000
        if m_pos < 0:
            raise ParseError("LZO match reaches before the start of the output")
        need_op(t)
        _copy_match(out, len(out) - m_pos, t)
        mode = "match_next"


def lz4_block(data: bytes, max_out: int) -> bytes:
    """Decompress one raw LZ4 block that must expand to at most *max_out* bytes."""
    out = bytearray()
    ip = 0
    end = len(data)
    if end == 0:
        raise ParseError("LZ4 block is empty")
    while True:
        if ip >= end:
            raise ParseError("LZ4 block is truncated")
        token = data[ip]
        ip += 1
        literal = token >> 4
        if literal == 15:
            while True:
                if ip >= end:
                    raise ParseError("LZ4 block is truncated")
                extra = data[ip]
                ip += 1
                literal += extra
                if extra != 255:
                    break
        if ip + literal > end:
            raise ParseError("LZ4 literals run past the end of the block")
        if len(out) + literal > max_out:
            raise OutputOverflow(f"LZ4 block decompresses to more than {max_out} bytes")
        out += data[ip:ip + literal]
        ip += literal
        if ip == end:
            return bytes(out)
        if ip + 2 > end:
            raise ParseError("LZ4 block is truncated")
        distance = data[ip] | (data[ip + 1] << 8)
        ip += 2
        if distance == 0 or distance > len(out):
            raise ParseError("LZ4 match offset is invalid")
        length = token & 15
        if length == 15:
            while True:
                if ip >= end:
                    raise ParseError("LZ4 block is truncated")
                extra = data[ip]
                ip += 1
                length += extra
                if extra != 255:
                    break
        length += 4
        if len(out) + length > max_out:
            raise OutputOverflow(f"LZ4 block decompresses to more than {max_out} bytes")
        _copy_match(out, distance, length)
