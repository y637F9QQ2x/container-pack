"""Size-preserving branch-converter and byte-reordering filters, and the BCJ2 decoder.

These are the *decoding* halves of the filters 7-Zip (and xz) apply before
compression to make machine code more compressible.  None of them makes data
larger, so they are never charged to a :class:`~.limits.Budget`.

* x86 (BCJ), PowerPC, IA-64, ARM, ARM-Thumb, SPARC and Delta are run by
  liblzma (the standard-library :mod:`lzma` module) over the already
  decompressed data, wrapped in an LZMA2 stream of stored chunks.
* ARM64 and RISC-V (which :mod:`lzma` does not expose) and the SWAP2/SWAP4
  byte-order filters are implemented here, following xz's
  ``src/liblzma/simple/arm64.c`` and ``riscv.c`` (the formats 7-Zip uses for
  method ids ``0A`` and ``0B``).
* :func:`bcj2_decode` is the four-stream x86 converter (7-Zip ``Bcj2.c``).

Every function raises :class:`~.errors.ParseError` on bad input.
"""

from __future__ import annotations

import lzma
import re
import struct
import sys
from array import array
from types import MappingProxyType
from typing import Any, Dict

from . import decompress
from .errors import ParseError
from .limits import Budget

__all__ = [
    "LZMA_FILTERS",
    "lzma_filter",
    "delta",
    "arm64",
    "riscv",
    "swap",
    "bcj2_decode",
]

#: Branch converters liblzma decodes, by name.
LZMA_FILTERS = MappingProxyType({
    "x86": lzma.FILTER_X86,
    "powerpc": lzma.FILTER_POWERPC,
    "ia64": lzma.FILTER_IA64,
    "arm": lzma.FILTER_ARM,
    "armthumb": lzma.FILTER_ARMTHUMB,
    "sparc": lzma.FILTER_SPARC,
})

_MASK = 0xFFFFFFFF


def _run_lzma(data: bytes, options: Dict[str, Any], what: str) -> bytes:
    """Apply one liblzma filter (decoder side) to *data*, keeping its size."""
    if not data:
        return b""
    # The filter's output is exactly as long as its input, so it gets a private
    # budget: the bytes were already charged when they were decompressed.
    budget = Budget(len(data), standalone=True)
    chain = [options, decompress.lzma2_options(0, 4096)]
    out, _complete = decompress.lzma_raw(decompress.lzma2_stored(data), len(data), budget, chain, what)
    if len(out) != len(data):
        raise ParseError(f"{what}: filter produced {len(out)} of {len(data)} bytes")
    return out


def lzma_filter(name: str, data: bytes, start: int = 0, what: str = "filter") -> bytes:
    """Decode one of the :data:`LZMA_FILTERS` branch converters (``start`` = initial program counter)."""
    filter_id = LZMA_FILTERS.get(name)
    if filter_id is None:
        raise ParseError(f"{what}: unknown branch converter {name!r}")
    options: Dict[str, Any] = {"id": filter_id}
    if start:
        options["start_offset"] = start & _MASK
    return _run_lzma(data, options, what)


def delta(data: bytes, distance: int, what: str = "Delta filter") -> bytes:
    """Undo the Delta filter (each byte was stored as the difference to the byte *distance* back)."""
    if not 1 <= distance <= 256:
        raise ParseError(f"{what}: invalid distance {distance}")
    return _run_lzma(data, {"id": lzma.FILTER_DELTA, "dist": distance}, what)


def arm64(data: bytes, start: int = 0) -> bytes:
    """Decode the ARM64 branch converter (``BL`` and ``ADRP`` immediates)."""
    size = len(data) & ~3
    if size == 0:
        return bytes(data)
    words = array("I" if array("I").itemsize == 4 else "L")
    words.frombytes(data[:size])
    if sys.byteorder == "big":  # pragma: no cover - little-endian hosts only in CI
        words.byteswap()
    pc = start & _MASK
    for index, instr in enumerate(words):
        top = instr >> 26
        if top == 0x25:  # BL
            words[index] = 0x94000000 | ((instr - ((pc + 4 * index) >> 2)) & 0x03FFFFFF)
        elif (instr & 0x9F000000) == 0x90000000:  # ADRP
            src = ((instr >> 29) & 3) | ((instr >> 3) & 0x001FFFFC)
            if (src + 0x00020000) & 0x001C0000:
                continue
            dest = (src - (((pc + 4 * index) & _MASK) >> 12)) & _MASK
            value = instr & 0x9000001F
            value |= (dest & 3) << 29
            value |= (dest & 0x0003FFFC) << 3
            value |= (-(dest & 0x00020000)) & 0x00E00000
            words[index] = value & _MASK
    if sys.byteorder == "big":  # pragma: no cover
        words.byteswap()
    return words.tobytes() + bytes(data[size:])


def riscv(data: bytes, start: int = 0) -> bytes:
    """Decode the RISC-V branch converter (``JAL`` and ``AUIPC`` pairs), as xz and 7-Zip write it."""
    buf = bytearray(data)
    size = len(buf)
    if size < 8:
        return bytes(buf)
    now = start & ~1 & _MASK
    last = size - 8
    i = 0
    unpack, pack = struct.unpack_from, struct.pack_into
    while i <= last:
        inst = buf[i]
        if inst == 0xEF:  # JAL with rd = x1 or x5
            b1 = buf[i + 1]
            if b1 & 0x0D:
                i += 2
                continue
            b2 = buf[i + 2]
            b3 = buf[i + 3]
            addr = ((((b1 & 0xF0) << 13) | (b2 << 9) | (b3 << 1)) - (now + i)) & _MASK
            buf[i + 1] = (b1 & 0x0F) | ((addr >> 8) & 0xF0)
            buf[i + 2] = ((addr >> 16) & 0x0F) | ((addr >> 7) & 0x10) | ((addr << 4) & 0xE0)
            buf[i + 3] = ((addr >> 4) & 0x7F) | ((addr >> 13) & 0x80)
            i += 4
            continue
        if (inst & 0x7F) != 0x17:  # not AUIPC
            i += 2
            continue
        inst = unpack("<I", buf, i)[0]
        if inst & 0xE80:  # rd is neither x0 nor x2: maybe a "fake" pair left unconverted
            inst2 = unpack("<I", buf, i + 4)[0]
            if ((inst << 8) ^ ((inst2 - 3) & _MASK)) & 0xF8003:
                i += 6
                continue
            addr = ((inst & 0xFFFFF000) + (inst2 >> 20)) & _MASK
            inst = (0x17 | (2 << 7) | (inst2 << 12)) & _MASK
            inst2 = addr
        else:
            rs1 = inst >> 27
            if (((inst - 0x3117) << 18) & _MASK) >= (rs1 & 0x1D):
                i += 4
                continue
            addr = (unpack(">I", buf, i + 4)[0] - (now + i)) & _MASK
            inst2 = ((inst >> 12) | (addr << 20)) & _MASK
            inst = (0x17 | (rs1 << 7) | ((addr + 0x800) & 0xFFFFF000)) & _MASK
        pack("<II", buf, i, inst, inst2)
        i += 8
    return bytes(buf)


def swap(data: bytes, width: int) -> bytes:
    """Undo SWAP2 / SWAP4: reverse the byte order of every complete 2- or 4-byte word."""
    if width not in (2, 4):
        raise ParseError(f"invalid byte-swap width {width}")
    size = len(data) - len(data) % width
    words = array("H" if width == 2 else ("I" if array("I").itemsize == 4 else "L"))
    words.frombytes(data[:size])
    words.byteswap()
    return words.tobytes() + bytes(data[size:])


# -- BCJ2 ---------------------------------------------------------------------------

_TOP = 1 << 24
_BITS = 11
_MOVE = 5
_HALF = (1 << _BITS) >> 1
#: An E8/E9 opcode, or the second byte of a 0F 80..8F (Jcc) pair.
_BCJ2_CANDIDATE = re.compile(rb"[\xe8\xe9]|\x0f[\x80-\x8f]")


def bcj2_decode(main: bytes, call: bytes, jump: bytes, rc: bytes, out_size: int,
                what: str = "BCJ2 stream") -> bytes:
    """Rebuild x86 code from BCJ2's main, CALL, JUMP and range-coder streams.

    The main stream holds the code with the 32-bit operands of converted
    ``E8`` (CALL), ``E9`` (JMP) and ``0F 8x`` (Jcc) instructions removed; for
    every such opcode the range coder says whether its operand was moved to
    the CALL stream (``E8``) or the JUMP stream (the others), where it is
    stored big-endian as an absolute address.
    """
    if len(rc) < 5 or rc[0] != 0:
        raise ParseError(f"{what}: invalid range coder header")
    code = int.from_bytes(rc[1:5], "big")
    if code == 0xFFFFFFFF:
        raise ParseError(f"{what}: invalid range coder header")
    rc_pos = 5
    rc_len = len(rc)
    rng = 0xFFFFFFFF
    probs = [_HALF] * 258  # 0-255: E8 by previous byte, 256: E9, 257: Jcc
    out = bytearray()
    main_pos = call_pos = jump_pos = 0
    main_len = len(main)
    prev = 0
    search = _BCJ2_CANDIDATE.search
    while len(out) < out_size:
        limit = min(main_len, main_pos + out_size - len(out))
        if main_pos >= limit:
            raise ParseError(f"{what}: main stream ends after {len(out)} of {out_size} bytes")
        if prev == 0x0F and 0x80 <= main[main_pos] <= 0x8F:
            found = main_pos
        else:
            match = search(main, main_pos, limit)
            if match is None:
                out += main[main_pos:limit]
                prev = main[limit - 1]
                main_pos = limit
                continue
            found = match.end() - 1
        out += main[main_pos:found + 1]
        opcode = main[found]
        before = main[found - 1] if found > main_pos else prev
        main_pos = found + 1
        if len(out) >= out_size:
            break
        index = before if opcode == 0xE8 else (256 if opcode == 0xE9 else 257)
        if rng < _TOP:
            if rc_pos >= rc_len:
                raise ParseError(f"{what}: range coder stream ends early")
            rng = (rng << 8) & 0xFFFFFFFF
            code = ((code << 8) | rc[rc_pos]) & 0xFFFFFFFF
            rc_pos += 1
        prob = probs[index]
        bound = (rng >> _BITS) * prob
        if code < bound:
            rng = bound
            probs[index] = prob + (((1 << _BITS) - prob) >> _MOVE)
            prev = opcode
            continue
        rng -= bound
        code -= bound
        probs[index] = prob - (prob >> _MOVE)
        if opcode == 0xE8:
            if call_pos + 4 > len(call):
                raise ParseError(f"{what}: CALL stream ends early")
            target = int.from_bytes(call[call_pos:call_pos + 4], "big")
            call_pos += 4
        else:
            if jump_pos + 4 > len(jump):
                raise ParseError(f"{what}: JUMP stream ends early")
            target = int.from_bytes(jump[jump_pos:jump_pos + 4], "big")
            jump_pos += 4
        operand = ((target - (len(out) + 4)) & 0xFFFFFFFF).to_bytes(4, "little")
        out += operand[:out_size - len(out)]
        prev = operand[3]
    return bytes(out)
