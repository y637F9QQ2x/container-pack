"""Size-preserving branch-converter and byte-reordering filters, and the BCJ2 decoder.

These are the *decoding* halves of the filters 7-Zip (and xz) apply before
compression to make machine code more compressible.  None of them makes data
larger, so they are never charged to a :class:`~.limits.Budget`.

* x86 (BCJ), PowerPC, IA-64, ARM, ARM-Thumb, SPARC and Delta are run by
  liblzma (the standard-library :mod:`lzma` module) over the already
  decompressed data, wrapped in an LZMA2 stream of stored chunks.
* The SWAP2/SWAP4 byte-order filters simply reverse every 2- or 4-byte word.
* :func:`bcj2_decode` rebuilds x86 code from BCJ2's four streams (the main
  stream, the CALL and JUMP operand streams and a binary range coder that
  says which ``E8``/``E9``/``0F 8x`` opcodes were converted), the stream
  layout of the BCJ2 coder (7z method ``0303011B``) of the public-domain
  LZMA SDK.  This is an independent implementation; no 7-Zip code is used.

The ARM64 and RISC-V filters of newer 7-Zip and xz releases are not
supported: their only definition is the reference source code, which this
plugin does not copy.

Every function raises :class:`~.errors.ParseError` on bad input.
"""

from __future__ import annotations

import lzma
import re
from array import array
from types import MappingProxyType
from typing import Any, Dict

from . import decompress, reader
from .errors import ParseError
from .limits import Budget, check_cancelled

__all__ = [
    "LZMA_FILTERS",
    "lzma_filter",
    "delta",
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
    poll = 0
    search = _BCJ2_CANDIDATE.search
    while len(out) < out_size:
        if len(out) >= poll:  # every 64 KiB of output
            check_cancelled()
            poll = len(out) + 0x10000
        # Each search covers at most FIND_WINDOW bytes (a short GIL hold); a 0F 8x pair split by the
        # window edge is caught by the prev == 0x0F test below, as it is at the out_size edge.
        limit = min(main_len, main_pos + out_size - len(out), main_pos + reader.FIND_WINDOW)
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
                check_cancelled()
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
