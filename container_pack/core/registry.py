"""The table of supported container formats and format-independent entry points.

* :func:`detect` -- every format whose detector accepts the data;
* :func:`analyze` -- detect, describe (header rows) and extract; with
  ``tolerant=True`` a container whose entries cannot be produced still
  yields an :class:`Analysis` holding the header rows and the reason;
* :func:`scan` -- containers embedded anywhere in the data (firmware blobs,
  self-extracting archives), found by their magic numbers and validated by
  the format's own detector;
* :func:`nested` -- which extracted entries are containers themselves.
"""

from __future__ import annotations

import dataclasses
import inspect
import struct
import zlib
from dataclasses import dataclass
from types import MappingProxyType, ModuleType
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from . import (android_boot, android_sparse, android_vendor_boot, asar, cab, cfb, iso9660, pyinstaller, sevenzip,
               squashfs, uf2)
from .errors import Cancelled, LimitError, ParseError, PasswordRequired
from .limits import DEFAULT_MAX_DECOMP, Budget, check_cancelled, shared_budget
from .model import Entry
from .reader import BytesLike, as_bytes, find

__all__ = ["Format", "Analysis", "Hit", "FORMATS", "names", "get", "detect", "analyze", "scan", "nested",
           "no_format_message", "SCAN_WINDOW", "MAX_SCAN_HITS", "ScanHits"]


@dataclass(frozen=True)
class Format:
    """One supported container format (``detect``/``extract``/``info`` of its module)."""

    name: str
    title: str
    detect: Callable[[bytes], bool]
    extract: Callable[..., List[Entry]]
    info: Callable[..., List[Tuple[str, str]]]
    accepts_password: bool = False
    #: ``info`` takes ``max_decomp`` (it decodes data, e.g. a compressed 7z header).
    info_accepts_limit: bool = False


def _format(module: ModuleType) -> Format:
    accepts = "password" in inspect.signature(module.extract).parameters
    info_limit = "max_decomp" in inspect.signature(module.info).parameters
    return Format(module.NAME, module.TITLE, module.detect, module.extract, module.info, accepts, info_limit)


#: Detection order: formats identified by a magic number at offset 0 first,
#: then ISO 9660 / UDF (sector 16) and PyInstaller (cookie searched from the end).
FORMATS: Tuple[Format, ...] = tuple(_format(module) for module in (
    uf2, android_sparse, android_boot, android_vendor_boot, sevenzip, cab, cfb, asar, squashfs, iso9660,
    pyinstaller,
))


@dataclass(frozen=True)
class Analysis:
    format: Format
    entries: Tuple[Entry, ...]
    info: Tuple[Tuple[str, str], ...]
    directories: Tuple[Tuple[str, Optional[float]], ...] = ()
    #: Why the entries could not be listed (``tolerant`` analysis only); empty when they were.
    problem: str = ""
    #: The problem is a resource limit; ``needed`` is the byte count it called for, when known.
    limit_hit: bool = False
    needed: Optional[int] = None
    #: The container is encrypted and needs a (different) password.
    password_required: bool = False
    #: Titles of the other enabled formats whose detectors also accepted the data.
    also: Tuple[str, ...] = ()
    #: Offset of the container inside the analysed file (embedded containers).
    base: int = 0
    #: Bytes the extraction decompressed and returned (charged against the limit), for shared accounting.
    inflated: int = 0
    extracted: int = 0

    @property
    def total_size(self) -> int:
        return sum(entry.size for entry in self.entries)

    @property
    def errors(self) -> int:
        return sum(1 for entry in self.entries if entry.error)

    @property
    def needs_password(self) -> bool:
        return self.password_required or any(entry.needs_password for entry in self.entries)


@dataclass(frozen=True)
class Hit:
    """A container found by :func:`scan` at *offset* of the data."""

    offset: int
    format: Format


class ScanHits(List[Hit]):
    """The list :func:`scan` returns; ``truncated`` is True when a cap stopped the search early.

    The search stops after ``limit`` hits, or after ``4 * limit`` rejected
    candidates of one magic number: then more containers may lie further on,
    and the count is a lower bound ("at least N").
    """

    def __init__(self, hits: Iterable[Hit] = (), truncated: bool = False) -> None:
        super().__init__(hits)
        self.truncated = truncated


def names() -> Tuple[str, ...]:
    return tuple(fmt.name for fmt in FORMATS)


def get(name: str) -> Format:
    for fmt in FORMATS:
        if fmt.name == name:
            return fmt
    raise KeyError(f"unknown container format {name!r}")


def detect(data: bytes, enabled: Optional[Iterable[str]] = None) -> List[Format]:
    """Every format whose detector accepts *data*, in :data:`FORMATS` order."""
    allowed = None if enabled is None else set(enabled)
    found: List[Format] = []
    for fmt in FORMATS:
        if allowed is not None and fmt.name not in allowed:
            continue
        try:
            matched = fmt.detect(data)
        except Cancelled:
            raise
        except Exception:  # pragma: no cover - detectors are total; last line of defence
            matched = False
        if matched:
            found.append(fmt)
    return found


def no_format_message(enabled: Optional[Iterable[str]]) -> str:
    """Why nothing was detected: the formats tried, and a pointer to the setting when some are disabled."""
    allowed = names() if enabled is None else tuple(n for n in names() if n in set(enabled))
    if not allowed:
        return "no supported container format detected (no formats are enabled)"
    titles = ", ".join(get(name).title for name in allowed)
    message = f"no supported container format detected (tried: {titles})"
    if len(allowed) < len(FORMATS):
        message += "; some formats are disabled in the Container Pack > Formats setting"
    return message


def _shift(entries: Iterable[Entry], base: int) -> List[Entry]:
    if not base:
        return list(entries)
    return [dataclasses.replace(e, offset=e.offset + base) if e.offset is not None else e for e in entries]


def analyze(
    data: bytes,
    fmt: Optional[Format] = None,
    max_decomp: int = DEFAULT_MAX_DECOMP,
    enabled: Optional[Iterable[str]] = None,
    *,
    password: Optional[str] = None,
    tolerant: bool = False,
    base: int = 0,
) -> Analysis:
    """Detect (unless *fmt* is given), describe and extract a container.

    The header rows are read first, so even when the entries cannot be
    produced the format and its header are known: with *tolerant* such a
    failure is returned as :attr:`Analysis.problem` (``limit_hit`` and
    ``needed`` for resource limits, ``password_required`` for encrypted
    containers); otherwise :class:`ParseError` / :class:`LimitError` /
    :class:`PasswordRequired` is raised.  *base* is the offset of *data*
    inside the file it came from (entry offsets are shifted by it).

    The bytes the extraction decompresses and returns are reported as
    :attr:`Analysis.inflated` / :attr:`Analysis.extracted`; inside
    :func:`~.limits.shared_budget` they are also charged to the shared
    budget, so one limit can cover a container and those nested inside it.
    """
    also: Tuple[str, ...] = ()
    if fmt is None:
        found = detect(data, enabled)
        if not found:
            raise ParseError(no_format_message(enabled))
        fmt = found[0]
        also = tuple(other.title for other in found[1:])
    options: Dict[str, object] = {"password": password} if fmt.accepts_password and password is not None else {}
    info_options: Dict[str, object] = dict(options, max_decomp=max_decomp) if fmt.info_accepts_limit else options
    try:
        with shared_budget(None):  # describing the header is not part of the extraction's work
            info = tuple(fmt.info(data, **info_options))
    except ParseError:  # includes LimitError; the entries are what matter
        info = ()
    meter = Budget(max_decomp)  # charges the enclosing shared budget, if any
    try:
        with shared_budget(meter):
            entries = fmt.extract(data, max_decomp, **options)
    except Cancelled:
        raise
    except PasswordRequired as exc:
        if not tolerant:
            raise
        return Analysis(fmt, (), info, problem=str(exc), password_required=True, also=also, base=base)
    except LimitError as exc:
        if not tolerant:
            raise
        return Analysis(fmt, (), info, problem=str(exc), limit_hit=True, needed=exc.needed, also=also, base=base)
    except ParseError as exc:
        if not tolerant:
            raise
        return Analysis(fmt, (), info, problem=str(exc), also=also, base=base)
    directories = tuple(getattr(entries, "directories", ()))
    return Analysis(fmt, tuple(_shift(entries, base)), info, directories, also=also, base=base,
                    inflated=meter.inflated, extracted=meter.extracted)


# -- embedded containers ------------------------------------------------------------------

#: Bytes handed to a detector when validating a scan hit (enough for every header-based detector).
SCAN_WINDOW = 2 << 20
#: Scanning stops after this many validated hits.
MAX_SCAN_HITS = 64
#: magic -> (format name, offset of the magic inside the container)
_MAGICS = MappingProxyType({
    sevenzip.SIGNATURE: ("7z", 0),
    b"MSCF\x00\x00\x00\x00": ("cab", 0),
    b"hsqs": ("squashfs", 0),
    b"sqsh": ("squashfs", 0),
    cfb.SIGNATURE: ("cfb", 0),
    android_boot.MAGIC: ("android-boot", 0),
    android_vendor_boot.MAGIC: ("android-vendor-boot", 0),
    android_sparse.MAGIC.to_bytes(4, "little"): ("android-sparse", 0),
    b"UF2\n\x57\x51\x5d\x9e": ("uf2", 0),
    b"\x01CD001\x01": ("iso9660", 0x8000),
    b"\x00BEA01\x01": ("iso9660", 0x8000),
    b'{"files":': ("asar", 16),
})


def _extent(name: str, window: BytesLike) -> int:
    """Bytes a validated container covers, from its header (0 when it cannot be told cheaply)."""
    try:
        if name == "uf2":  # *window* is a memoryview of the rest of the data (no copy)
            count = 0
            while (count + 1) * uf2.BLOCK_SIZE <= len(window) and uf2._valid_block(window, count * uf2.BLOCK_SIZE):
                count += 1
                if not count & 0xFFF:
                    check_cancelled()
            return count * uf2.BLOCK_SIZE
        if name == "iso9660":
            primary = iso9660._session(window, iso9660.FIRST_DESCRIPTOR).primary
            return primary.space_size * primary.block_size if primary is not None else 0
        if name == "squashfs":
            return squashfs.parse_superblock(window).bytes_used
        if name == "cab":
            return cab.parse(window).cabinet_size
        if name == "7z":
            _start_crc, offset, size = struct.unpack_from("<IQQ", window, 8)  # scan() checked the CRC
            return sevenzip.SIGNATURE_HEADER_SIZE + offset + size
    except Cancelled:
        raise
    except (ParseError, struct.error, IndexError):
        return 0
    return 0


def scan(data: bytes, enabled: Optional[Iterable[str]] = None, limit: int = MAX_SCAN_HITS) -> ScanHits:
    """Containers embedded anywhere in *data*, in offset order (a container at offset 0 included).

    Every magic-number hit is validated with the format's detector on a
    window of the data starting at the candidate offset.  A hit that lies
    inside an earlier container of the same format (the next block of a UF2
    file, a later session of a disc) is not reported again; containers of
    other formats nested inside are.  PyInstaller archives are located by
    their cookie (searched from the end).  The result's ``truncated`` flag
    says whether the hit or candidate cap stopped the search before the end.
    """
    data = as_bytes(data)
    allowed = set(names() if enabled is None else enabled)
    hits: Dict[int, Format] = {}
    truncated = False
    covered: Dict[str, List[Tuple[int, int]]] = {}
    for magic, (name, delta) in _MAGICS.items():
        if name not in allowed:
            continue
        fmt = get(name)
        spans = covered.setdefault(name, [])
        position = find(data, magic)
        checked = 0
        while position >= 0 and len(hits) < limit and checked < 4 * limit:
            base = position - delta
            ends = [end for start, end in spans if start < base < end]
            if ends:
                # every base up to the farthest end of the spans holding this one is inside a span too
                position = find(data, magic, max(ends) + delta)
                continue
            if base >= 0 and base not in hits:
                checked += 1
                window = data[base:base + SCAN_WINDOW]
                try:
                    accepted = fmt.detect(window)
                except Cancelled:
                    raise
                except Exception:  # pragma: no cover - detectors are total
                    accepted = False
                if accepted and name == "7z":
                    # the 7z signature is also a constant in every LZMA SDK build: only a signature header whose
                    # CRC matches is an archive
                    start_crc = struct.unpack_from("<I", window, 8)[0]
                    accepted = zlib.crc32(window[12:sevenzip.SIGNATURE_HEADER_SIZE]) == start_crc
                if accepted:
                    hits[base] = fmt
                    extent = _extent(name, window if name != "uf2" else memoryview(data)[base:])
                    spans.append((base, base + min(extent, len(data) - base)))
            position = find(data, magic, position + 1)
        if position >= 0:  # a cap stopped this magic's search with candidates left
            truncated = True
    if "pyinstaller" in allowed and len(hits) >= limit:
        truncated = True  # the cookie search was skipped
    if "pyinstaller" in allowed and len(hits) < limit:
        try:
            archive = pyinstaller.find_archive(data)
        except Cancelled:
            raise
        except ParseError:
            pass
        else:
            hits.setdefault(archive.package_offset, get("pyinstaller"))
    return ScanHits([Hit(offset, fmt) for offset, fmt in sorted(hits.items())][:limit], truncated)


def nested(entries: Iterable[Entry], enabled: Optional[Iterable[str]] = None) -> List[Tuple[Entry, Format]]:
    """Extracted entries that are containers themselves (by a header-based detector; PyInstaller excluded)."""
    allowed = [n for n in (names() if enabled is None else enabled) if n != "pyinstaller"]
    result = []
    for entry in entries:
        if not entry.ok or len(entry.data) < 16:
            continue
        found = detect(entry.data, allowed)
        if found:
            result.append((entry, found[0]))
    return result
