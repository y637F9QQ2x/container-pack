"""Size-capped wrappers around the standard-library decompressors.

Each helper decompresses one complete stream, never produces more than
``min(max_out, budget.inflate_room)`` bytes (the decompressor is driven with
an output cap, so a bomb is stopped before it is expanded) and charges what
it produced to the :class:`~.limits.Budget`.  Producing more than *max_out*
bytes is reported as corrupt data (:class:`ParseError`); exceeding the budget
raises :class:`LimitError`.  Decoder failures of any kind become
:class:`ParseError`.

Every helper returns ``(output, complete)`` where *complete* tells whether
the decoder saw the end of its stream.
"""

from __future__ import annotations

import lzma
import zlib
from typing import Any, Dict, Optional, Sequence, Tuple

from . import inflate as _inflate64
from . import lz as _lz
from . import zstd as _pure_zstd
from .errors import Cancelled, LimitError, OutputOverflow, ParseError
from .limits import Budget, size_text

try:  # pragma: no cover - bz2 is present in every supported CPython build
    import bz2
except ImportError:  # pragma: no cover
    bz2 = None  # type: ignore[assignment]

try:  # Python 3.14+ ships Zstandard in the standard library
    from compression import zstd as _zstd  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python 3.10 to 3.13
    _zstd = None

__all__ = [
    "LZMA_MEMLIMIT",
    "inflate",
    "lzma_raw",
    "lzma_container",
    "lzma_alone",
    "bzip2",
    "zstd_frame",
    "lzo",
    "lz4",
    "deflate64",
    "bz2_available",
    "zstd_available",
    "lzma1_options",
    "lzma2_options",
    "lzma2_stored",
]

#: Memory ceiling handed to liblzma for ``.xz`` / ``.lzma`` streams.
LZMA_MEMLIMIT = 256 * 1024 * 1024


def bz2_available() -> bool:
    return bz2 is not None


def zstd_available() -> bool:
    """True on Python 3.14+, whose standard library includes ``compression.zstd``.

    Zstandard data is decoded either way; without the standard-library module a
    (slower) pure-Python decoder is used.
    """
    return _zstd is not None


def _cap(max_out: int, budget: Budget) -> int:
    if max_out < 0:
        raise ParseError("negative expected size")
    return min(max_out, budget.inflate_room)


def _overflow(what: str, max_out: int, budget: Budget) -> None:
    if max_out <= budget.inflate_room:
        raise ParseError(f"{what}: decompresses to more than the expected {max_out} bytes")
    # raises the LimitError of whichever budget (this one or a shared parent) is short of room
    budget.charge_inflate(max_out, what)
    raise LimitError(  # pragma: no cover - charge_inflate cannot succeed when the room is too small
        f"{what}: decompressed data would exceed the limit of {size_text(budget.limit)}", budget.inflated + max_out)


def _finish(out: bytes, cap: int, what: str, max_out: int, budget: Budget) -> bytes:
    if len(out) > cap:
        _overflow(what, max_out, budget)
    budget.charge_inflate(len(out), what)
    return out


def inflate(
    blob: bytes,
    max_out: int,
    budget: Budget,
    what: str = "deflate stream",
    wbits: int = -15,
    zdict: Optional[bytes] = None,
) -> Tuple[bytes, bool]:
    """Decompress a raw deflate (``wbits=-15``), zlib (15) or auto-detected (47) stream."""
    cap = _cap(max_out, budget)
    try:
        if zdict:
            decoder = zlib.decompressobj(wbits, zdict=zdict)
        else:
            decoder = zlib.decompressobj(wbits)
        out = decoder.decompress(blob, cap + 1)
    except zlib.error as exc:
        raise ParseError(f"{what}: {exc}") from None
    except MemoryError:  # pragma: no cover - defensive
        raise LimitError(f"{what}: out of memory while decompressing") from None
    return _finish(out, cap, what, max_out, budget), decoder.eof


def lzma_raw(
    blob: bytes,
    max_out: int,
    budget: Budget,
    filters: Sequence[Dict[str, Any]],
    what: str = "LZMA stream",
    truncate: bool = False,
) -> Tuple[bytes, bool]:
    """Decompress a raw (header-less) LZMA1/LZMA2 stream with an explicit filter chain.

    With *truncate*, decoding simply stops after *max_out* bytes.  That is
    how an LZMA1 stream without an end marker (7-Zip's default) must be
    read: its length is known only from the container, and liblzma would
    otherwise keep decoding the padding after the real end.
    """
    cap = _cap(max_out, budget)
    limit = cap if truncate and cap == max_out else cap + 1
    try:
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=list(filters))
        out = decoder.decompress(blob, max_length=limit)
    except (lzma.LZMAError, ValueError, TypeError, OverflowError, KeyError) as exc:
        raise ParseError(f"{what}: {exc}") from None
    except MemoryError:  # pragma: no cover - defensive
        raise LimitError(f"{what}: out of memory while decompressing") from None
    return _finish(out, cap, what, max_out, budget), decoder.eof


def lzma_container(
    blob: bytes,
    max_out: int,
    budget: Budget,
    fmt: int = lzma.FORMAT_XZ,
    what: str = "xz stream",
) -> Tuple[bytes, bool]:
    """Decompress an ``.xz`` (``FORMAT_XZ``) or legacy ``.lzma`` (``FORMAT_ALONE``) stream."""
    cap = _cap(max_out, budget)
    try:
        decoder = lzma.LZMADecompressor(format=fmt, memlimit=LZMA_MEMLIMIT)
        out = decoder.decompress(blob, max_length=cap + 1)
    except (lzma.LZMAError, ValueError, TypeError, OverflowError) as exc:
        raise ParseError(f"{what}: {exc}") from None
    except MemoryError:  # pragma: no cover - defensive
        raise LimitError(f"{what}: out of memory while decompressing") from None
    return _finish(out, cap, what, max_out, budget), decoder.eof


def lzma_alone(blob: bytes, max_out: int, budget: Budget, what: str = "LZMA stream") -> Tuple[bytes, bool]:
    """Decompress a legacy ``.lzma`` ("LZMA_Alone") stream.

    The 13-byte header holds the LZMA properties and the uncompressed size
    (all ones when unknown).  squashfs-tools writes the real size *and* an
    end marker, which older liblzma releases reject in ``FORMAT_ALONE`` mode,
    so the payload is decoded as raw LZMA1 here: up to the declared size when
    one is given, otherwise up to the end marker.
    """
    if len(blob) < 13:
        raise ParseError(f"{what}: truncated LZMA header")
    declared = int.from_bytes(blob[5:13], "little")
    options = lzma1_options(blob[:5], max_out)
    if declared == 0xFFFFFFFFFFFFFFFF:
        out, complete = lzma_raw(blob[13:], max_out, budget, [options], what)
        return out, complete
    if declared > max_out:
        _overflow(what, max_out, budget)
    out, _complete = lzma_raw(blob[13:], declared, budget, [options], what, truncate=True)
    return out, len(out) == declared


def bzip2(blob: bytes, max_out: int, budget: Budget, what: str = "bzip2 stream") -> Tuple[bytes, bool]:
    """Decompress one bzip2 stream."""
    if bz2 is None:  # pragma: no cover - see import above
        raise ParseError(f"{what}: bzip2 support is not available in this Python")
    cap = _cap(max_out, budget)
    try:
        decoder = bz2.BZ2Decompressor()
        out = decoder.decompress(blob, max_length=cap + 1)
    except (OSError, ValueError, EOFError) as exc:
        raise ParseError(f"{what}: {exc}") from None
    except MemoryError:  # pragma: no cover - defensive
        raise LimitError(f"{what}: out of memory while decompressing") from None
    return _finish(out, cap, what, max_out, budget), decoder.eof


def zstd_frame(blob: bytes, max_out: int, budget: Budget, what: str = "zstd frame",
               pure: bool = False) -> Tuple[bytes, bool]:
    """Decompress Zstandard data (``compression.zstd`` on Python 3.14+, else a pure-Python decoder)."""
    if _zstd is None or pure:
        return _pure(_pure_zstd.decompress, blob, max_out, budget, what)
    cap = _cap(max_out, budget)
    try:
        decoder = _zstd.ZstdDecompressor()
        out = decoder.decompress(blob, max_length=cap + 1)
    except (_zstd.ZstdError, ValueError, TypeError, EOFError) as exc:
        raise ParseError(f"{what}: {exc}") from None
    except MemoryError:  # pragma: no cover - defensive
        raise LimitError(f"{what}: out of memory while decompressing") from None
    return _finish(out, cap, what, max_out, budget), decoder.eof


def _pure(decoder: Any, blob: bytes, max_out: int, budget: Budget, what: str) -> Tuple[bytes, bool]:
    """Run a pure-Python decoder that raises :class:`OutputOverflow` past its output cap."""
    cap = _cap(max_out, budget)
    try:
        result = decoder(blob, cap)
    except Cancelled:
        raise
    except OutputOverflow:
        _overflow(what, max_out, budget)
        raise  # pragma: no cover - _overflow always raises
    except ParseError as exc:
        raise ParseError(f"{what}: {exc}") from None
    out, complete = result if isinstance(result, tuple) else (result, True)
    return _finish(out, cap, what, max_out, budget), complete


def lzo(blob: bytes, max_out: int, budget: Budget, what: str = "LZO block") -> Tuple[bytes, bool]:
    """Decompress one LZO1X stream (pure Python)."""
    return _pure(_lz.lzo1x, blob, max_out, budget, what)


def lz4(blob: bytes, max_out: int, budget: Budget, what: str = "LZ4 block") -> Tuple[bytes, bool]:
    """Decompress one raw LZ4 block (pure Python)."""
    return _pure(_lz.lz4_block, blob, max_out, budget, what)


def deflate64(blob: bytes, max_out: int, budget: Budget, what: str = "Deflate64 stream") -> Tuple[bytes, bool]:
    """Decompress one raw Deflate64 stream (pure Python)."""
    return _pure(_inflate64.inflate, blob, max_out, budget, what)


def lzma1_options(props: bytes, dict_cap: int) -> Dict[str, Any]:
    """liblzma options for 5-byte LZMA properties (``lc/lp/pb`` byte + dictionary size).

    The dictionary is clamped to ``max(4096, dict_cap)``: a decoder never
    needs a window larger than the data it produces, and this keeps a forged
    header from making liblzma allocate gigabytes.
    """
    if len(props) < 5:
        raise ParseError("LZMA properties are shorter than 5 bytes")
    value = props[0]
    if value >= 9 * 5 * 5:
        raise ParseError(f"invalid LZMA properties byte {value:#x}")
    lc = value % 9
    value //= 9
    lp = value % 5
    pb = value // 5
    dict_size = int.from_bytes(props[1:5], "little")
    return {
        "id": lzma.FILTER_LZMA1,
        "lc": lc,
        "lp": lp,
        "pb": pb,
        "dict_size": _clamp_dict(dict_size, dict_cap),
    }


def lzma2_options(prop: int, dict_cap: int) -> Dict[str, Any]:
    """liblzma options for the one-byte LZMA2 dictionary-size property."""
    if prop > 40:
        raise ParseError(f"invalid LZMA2 dictionary property {prop}")
    dict_size = 0xFFFFFFFF if prop == 40 else (2 | (prop & 1)) << (prop // 2 + 11)
    return {"id": lzma.FILTER_LZMA2, "dict_size": _clamp_dict(dict_size, dict_cap)}


def lzma2_stored(payload: bytes) -> bytes:
    """Wrap *payload* in an LZMA2 stream made of uncompressed chunks.

    Feeding this through a raw ``[filter..., LZMA2]`` decoder applies the
    filters (BCJ, Delta) to data that was already decompressed, with a proper
    end of stream so liblzma flushes the filter's look-ahead bytes.
    """
    out = bytearray()
    for start in range(0, len(payload), 65536):
        chunk = payload[start:start + 65536]
        out.append(0x01 if start == 0 else 0x02)  # uncompressed chunk (first one resets the dictionary)
        out += (len(chunk) - 1).to_bytes(2, "big")
        out += chunk
    out.append(0x00)
    return bytes(out)


def _clamp_dict(dict_size: int, dict_cap: int) -> int:
    ceiling = max(4096, min(dict_cap, 1 << 30))
    return max(4096, min(dict_size, ceiling))
