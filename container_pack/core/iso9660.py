"""ISO 9660 (ECMA-119) and UDF optical-disc images, with Joliet, Rock Ridge and El Torito.

The volume descriptor set starts at sector 16 (``CD001``).  The ISO 9660
directory hierarchy used is, in order of preference:

1. the primary volume with Rock Ridge names (SUSP ``SP`` entry in the root's
   ``.`` record; ``NM`` names, ``SL`` links, ``CL``/``RE`` relocation, ``PX``
   modes),
2. the Joliet supplementary volume (escape sequence ``%/@``, ``%/C`` or
   ``%/E``; UCS-2 big-endian names),
3. an ISO 9660:1999 enhanced volume (supplementary descriptor version 2
   without escape sequences; long byte names),
4. the primary volume with plain ISO 9660 names (``;1`` versions removed).

When several descriptors of a kind are present the last one is used, and on
multi-session discs the last session's descriptor set (found by scanning
for later ``CD001`` sets whose volume covers them) wins, as an operating
system would mount it.  Directories are walked iteratively with a visited
set and a depth limit; if the root directory is unreadable the L-type path
table is used instead.  Multi-extent and interleaved files are reassembled,
and extended attribute records in front of the data are skipped.

A UDF file system (:mod:`.udf`) is read too -- on its own (UDF-only images)
or next to ISO 9660 ("bridge" discs).  The UDF tree is used when it holds
more files than the ISO 9660 tree; Windows and most DVD/Blu-ray images keep
only a stub ``README.TXT`` in the latter, which the report points out.

El Torito boot images (boot record ``EL TORITO SPECIFICATION`` and its boot
catalog) become ``[BOOT]/<n>-<platform>-<emulation>.img`` entries.

Raw CD images with 2352-byte sectors (Mode 1 and Mode 2 Form 1, with sync
pattern and header) and 2336-byte Mode 2 sectors are converted to a
2048-byte sector view first; entry offsets map back to the raw file only for
data that lies inside one sector.
"""

from __future__ import annotations

import datetime
import struct
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from . import udf
from .errors import LimitError, ParseError
from .limits import DEFAULT_MAX_DECOMP, MAX_DEPTH, Budget, Collector, check_cancelled, entry_cap, size_text
from .model import Entry, EntryList
from .names import join
from .reader import as_bytes, find

__all__ = ["NAME", "TITLE", "detect", "extract", "info", "Volume", "read_volumes", "parse_path_table",
           "RAW_LAYOUTS", "boot_entries"]

NAME = "iso9660"
TITLE = "ISO 9660 / UDF disc image"

SECTOR = 2048
FIRST_DESCRIPTOR = 16
MAX_DESCRIPTORS = 256
MAX_SESSIONS = 99
VD_BOOT = 0
VD_PRIMARY = 1
VD_SUPPLEMENTARY = 2
VD_TERMINATOR = 255
STANDARD_ID = b"CD001"
JOLIET_ESCAPES = (b"%/@", b"%/C", b"%/E")
BLOCK_SIZES = (512, 1024, 2048)
EL_TORITO_ID = b"EL TORITO SPECIFICATION"

FLAG_DIRECTORY = 0x02
FLAG_ASSOCIATED = 0x04
FLAG_MULTI_EXTENT = 0x80

MIN_RECORD = 34
#: Characters of path strings :func:`parse_path_table` builds (a disc with 100,000 directories needs ~6 M).
MAX_PATH_TABLE_TEXT = 64 << 20
MAX_CE_HOPS = 16
MAX_CE_LENGTH = 4 * SECTOR
MAX_BOOT_ENTRIES = 64

#: Raw sector layouts: (bytes per sector, offset of the 2048 user-data bytes, description).
RAW_LAYOUTS = ((2352, 16, "raw 2352-byte sectors, Mode 1"), (2352, 24, "raw 2352-byte sectors, Mode 2 Form 1"),
               (2336, 8, "raw 2336-byte sectors, Mode 2"))
_SYNC = b"\x00" + b"\xff" * 10 + b"\x00"

_U32 = struct.Struct("<I")
_U16 = struct.Struct("<H")

_PLATFORMS = MappingProxyType({0x00: "BIOS", 0x01: "PPC", 0x02: "Mac", 0xEF: "UEFI"})
_EMULATIONS = MappingProxyType({0: "NoEmul", 1: "Floppy1.2M", 2: "Floppy1.44M", 3: "Floppy2.88M", 4: "HardDisk"})
_FLOPPY_SIZES = MappingProxyType({1: 1228800, 2: 1474560, 3: 2949120})


@dataclass(frozen=True)
class Volume:
    joliet: bool
    block_size: int
    space_size: int
    root_extent: int
    root_size: int
    path_table_size: int
    path_table_lba: int
    volume_id: str
    system_id: str
    enhanced: bool = False  # ISO 9660:1999 volume (byte-string names)


@dataclass(frozen=True)
class _Record:
    offset: int
    extent: int
    size: int
    flags: int
    unit_size: int
    gap: int
    name: bytes
    system_use: bytes
    xar: int = 0
    recorded: Optional[float] = None


@dataclass(frozen=True)
class _RockRidge:
    name: Optional[str] = None
    symlink: Optional[str] = None
    child_link: Optional[int] = None
    relocated: bool = False
    mode: Optional[int] = None


@dataclass
class _Session:
    """One volume descriptor set."""

    sector: int
    primary: Optional[Volume] = None
    joliet: Optional[Volume] = None
    enhanced: Optional[Volume] = None
    boot_catalog: Optional[int] = None
    problems: List[str] = field(default_factory=list)
    descriptors: int = 0  # descriptors examined (the terminator included)


S_IFMT = 0o170000
_SPECIAL_MODES = MappingProxyType({
    0o010000: "FIFO", 0o020000: "character device", 0o060000: "block device", 0o140000: "socket",
})


def _u32(data: bytes, offset: int) -> int:
    return _U32.unpack_from(data, offset)[0]


def _record_time(raw: bytes) -> Optional[float]:
    """The 7-byte recording date of a directory record as POSIX seconds."""
    if len(raw) < 7 or not any(raw[:6]):
        return None
    zone = raw[6] - 256 if raw[6] > 127 else raw[6]
    try:
        stamp = datetime.datetime(1900 + raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    return stamp.timestamp() - zone * 15 * 60


def _volume(descriptor: bytes, joliet: bool, enhanced: bool = False) -> Volume:
    block_size = _U16.unpack_from(descriptor, 128)[0]
    if block_size not in BLOCK_SIZES:
        raise ParseError(f"invalid logical block size {block_size}")

    def text(raw: bytes) -> str:
        decoded = raw.decode("utf-16-be", errors="replace") if joliet else raw.decode("latin-1")
        return decoded.replace("\x00", "").strip()

    return Volume(
        joliet=joliet,
        block_size=block_size,
        space_size=_u32(descriptor, 80),
        root_extent=_u32(descriptor, 156 + 2),
        root_size=_u32(descriptor, 156 + 10),
        path_table_size=_u32(descriptor, 132),
        path_table_lba=_u32(descriptor, 140),
        volume_id=text(descriptor[40:72]),
        system_id=text(descriptor[8:40]),
        enhanced=enhanced,
    )


def _session(data: bytes, first: int) -> _Session:
    """The descriptor set starting at sector *first* (the last descriptor of each kind wins)."""
    session = _Session(first)
    for index in range(MAX_DESCRIPTORS):
        offset = (first + index) * SECTOR
        if offset + SECTOR > len(data) or data[offset + 1:offset + 6] != STANDARD_ID:
            break
        session.descriptors += 1
        kind = data[offset]
        if kind == VD_TERMINATOR:
            break
        descriptor = data[offset:offset + SECTOR]
        if kind == VD_PRIMARY:
            session.primary = _volume(descriptor, False)
        elif kind == VD_SUPPLEMENTARY:
            escapes = descriptor[88:120].rstrip(b"\x00")
            try:
                if escapes[:3] in JOLIET_ESCAPES:
                    session.joliet = _volume(descriptor, True)
                elif descriptor[6] == 2 and not escapes:
                    session.enhanced = _volume(descriptor, False, enhanced=True)
            except ParseError as exc:
                session.problems.append(f"supplementary volume descriptor ignored: {exc}")
        elif kind == VD_BOOT and descriptor[7:7 + len(EL_TORITO_ID)] == EL_TORITO_ID:
            session.boot_catalog = _u32(descriptor, 0x47)
    return session


def _sessions(data: bytes) -> List[_Session]:
    """Every descriptor set: the one at sector 16, then later sessions of a multi-session disc."""
    first = _session(data, FIRST_DESCRIPTOR)
    if first.primary is None:
        raise ParseError("no primary volume descriptor")
    sessions = [first]
    position = (FIRST_DESCRIPTOR + 1) * SECTOR
    marker = bytes([VD_PRIMARY]) + STANDARD_ID + b"\x01"
    # descriptors all rejected candidates may examine: an image of nothing but primary descriptors would
    # otherwise cost (sectors x MAX_DESCRIPTORS)
    rejected_room = 4 * MAX_DESCRIPTORS * MAX_SESSIONS
    while True:
        if len(sessions) >= MAX_SESSIONS or rejected_room <= 0:
            if find(data, marker, position) >= 0:  # a candidate is left unexamined: say so, never silently
                if len(sessions) >= MAX_SESSIONS:
                    stop = f"at least {MAX_SESSIONS} sessions; only the first {MAX_SESSIONS} were read"
                else:
                    stop = "the search for later sessions stopped at its limit on rejected candidates"
                sessions[-1].problems.append(stop + f"; the session at sector {sessions[-1].sector} is shown")
            break
        hit = find(data, marker, position)  # windowed: no single search over the whole image
        if hit < 0:
            break
        check_cancelled()
        if hit % SECTOR:  # descriptors are sector-aligned: nothing before the next sector can be one
            position = (hit // SECTOR + 1) * SECTOR
            continue
        position = hit + 1
        sector = hit // SECTOR
        if sector <= sessions[-1].sector + MAX_DESCRIPTORS // 16:
            continue
        try:
            candidate = _session(data, sector)
        except ParseError:
            rejected_room -= MAX_DESCRIPTORS  # how many were read before the failure is unknown
            continue
        rejected_room -= candidate.descriptors
        primary = candidate.primary
        # A later session addresses the whole disc: its root directory lies after its own descriptors and
        # starts with a "." record pointing at itself.  A nested ISO image stored as a file uses addresses
        # relative to its own start and fails this test.
        if primary is None or primary.root_extent <= sector:
            continue
        root = primary.root_extent * primary.block_size
        if root + MIN_RECORD > len(data) or data[root] < MIN_RECORD or _u32(data, root + 2) != primary.root_extent:
            continue
        sessions.append(candidate)
        rejected_room += candidate.descriptors  # accepted, not rejected
        position = (sector + 1) * SECTOR
    return sessions


def read_volumes(data: bytes) -> Tuple[Volume, Optional[Volume]]:
    """The primary volume and the Joliet volume (``None`` when absent) of the last session."""
    data = _cooked(as_bytes(data))[0]
    session = _sessions(data)[-1]
    assert session.primary is not None
    return session.primary, session.joliet


def _raw_layout(data: bytes) -> Optional[Tuple[int, int, str]]:
    """The raw sector layout whose user data at sector 16 holds a volume descriptor (``None`` for cooked images)."""
    if data[FIRST_DESCRIPTOR * SECTOR + 1:FIRST_DESCRIPTOR * SECTOR + 6] == STANDARD_ID:
        return None
    for size, user, label in RAW_LAYOUTS:
        start = FIRST_DESCRIPTOR * size + user
        ident = data[start + 1:start + 6]
        if ident not in (STANDARD_ID, b"BEA01") or data[start + 6:start + 7] != b"\x01":
            continue
        if ident == STANDARD_ID and data[start] not in (VD_BOOT, VD_PRIMARY, VD_SUPPLEMENTARY):
            continue
        header = FIRST_DESCRIPTOR * size
        if size == 2352:
            if data[header:header + 12] != _SYNC or data[header + 15] != (1 if user == 16 else 2):
                continue
        elif data[header:header + 4] != data[header + 4:header + 8]:  # Mode 2: the subheader is stored twice
            continue
        return size, user, label
    return None


def _cooked(data: bytes) -> Tuple[bytes, Optional[Tuple[int, int, str]]]:
    """A 2048-byte-sector view of *data* and the raw layout it came from (``None`` when already cooked)."""
    layout = _raw_layout(data)
    if layout is None:
        return data, None
    size, user, _label = layout
    count = len(data) // size
    return b"".join(data[i * size + user:i * size + user + SECTOR] for i in range(count)), layout


def detect(data: bytes) -> bool:
    try:
        data = as_bytes(data)
    except TypeError:
        return False
    offset = FIRST_DESCRIPTOR * SECTOR
    if len(data) >= offset + SECTOR and data[offset + 1:offset + 6] == STANDARD_ID:
        return True
    try:
        if _raw_layout(data) is not None:
            return True
        return udf.detect(data)
    except (IndexError, struct.error):  # pragma: no cover - defensive: short inputs
        return False


def _directory_records(data: bytes, volume: Volume, extent: int, size: int, problems: List[str],
                       build: bool = True) -> Iterator[_Record]:
    """The records of a directory extent, one at a time (an extent may cover the whole image).

    A problem with the extent is appended to *problems* once the records
    run out.  With *build* false nothing is yielded: only the problem is found.
    """
    start = extent * volume.block_size
    if start >= len(data):
        problems.append("directory extent lies outside the image")
        return
    end = start + size
    problem = ""
    if end > len(data):
        problem = "directory runs past the end of the image"
        end = len(data)
    pos = start
    seen = 0
    while pos < end:
        seen += 1
        if not seen & 0xFFF:
            check_cancelled()
        length = data[pos]
        if length == 0:  # records never cross a sector; the rest of this one is padding
            pos = (pos // SECTOR + 1) * SECTOR
            continue
        if length < MIN_RECORD or length > end - pos:
            problem = problem or f"malformed directory record at {pos:#x}"
            break
        name_len = data[pos + 32]
        if 33 + name_len > length:
            problem = problem or f"directory record at {pos:#x} has an oversized name"
            break
        su_start = 33 + name_len + (0 if name_len % 2 else 1)
        if not build:
            pos += length
            continue
        yield _Record(
            offset=pos,
            extent=_u32(data, pos + 2),
            size=_u32(data, pos + 10),
            flags=data[pos + 25],
            unit_size=data[pos + 26],
            gap=data[pos + 27],
            name=data[pos + 33:pos + 33 + name_len],
            system_use=data[pos + su_start:pos + length] if su_start < length else b"",
            xar=data[pos + 1],
            recorded=_record_time(data[pos + 18:pos + 25]),
        )
        pos += length
    if problem:
        problems.append(problem)


def _directory_problem(data: bytes, volume: Volume, extent: int, size: int) -> str:
    """The problem of a directory extent ("" for none), found without building its records."""
    problems: List[str] = []
    for _record in _directory_records(data, volume, extent, size, problems, build=False):
        pass  # pragma: no cover - nothing is yielded without build
    return problems[0] if problems else ""


def _read_directory(data: bytes, volume: Volume, extent: int, size: int) -> Tuple[List[_Record], str]:
    """Every record of a directory extent and its problem ("" for none)."""
    problems: List[str] = []
    records = list(_directory_records(data, volume, extent, size, problems))
    return records, problems[0] if problems else ""


def _dot_size(data: bytes, volume: Volume, extent: int) -> Optional[int]:
    """Data length recorded in the ``.`` record at the start of a directory extent."""
    start = extent * volume.block_size
    if start + MIN_RECORD > len(data) or data[start] < MIN_RECORD:
        return None
    return _u32(data, start + 10)


def _rock_ridge_root(data: bytes, volume: Volume) -> Tuple[bool, int]:
    """(Rock Ridge present, SUSP skip length) from the root directory's ``.`` record."""
    records, _ = _read_directory(data, volume, volume.root_extent, min(volume.root_size, SECTOR))
    if not records or records[0].name != b"\x00":
        return False, 0
    su = records[0].system_use
    if len(su) >= 7 and su[0:2] == b"SP" and su[4:6] == b"\xbe\xef":
        return True, su[6]
    return False, 0


def _symlink_target(chunks: List[bytes]) -> str:
    components: List[bytes] = []
    pending = b""
    absolute = False
    for chunk in chunks:
        pos = 0
        while pos + 2 <= len(chunk):
            flags, length = chunk[pos], chunk[pos + 1]
            content = chunk[pos + 2:pos + 2 + length]
            pos += 2 + length
            if flags & 0x08:
                absolute = True
                continue
            if flags & 0x02:
                content = b"."
            elif flags & 0x04:
                content = b".."
            pending += content
            if flags & 0x01:
                continue
            components.append(pending)
            pending = b""
    if pending:
        components.append(pending)
    target = "/".join(part.decode("utf-8", errors="replace") for part in components)
    return "/" + target if absolute else target


def _rock_ridge(data: bytes, volume: Volume, area: bytes,
                charge: Optional[Callable[[int], bool]] = None) -> _RockRidge:
    """Rock Ridge fields of one record; a continuation area is followed only while *charge* accepts its size."""
    name_parts: List[bytes] = []
    link_parts: List[bytes] = []
    have_name = have_link = relocated = False
    child: Optional[int] = None
    mode: Optional[int] = None
    areas = [area]
    hops = 0
    while areas:
        current = areas.pop()
        pos = 0
        while pos + 4 <= len(current):
            signature = current[pos:pos + 2]
            length = current[pos + 2]
            if length < 4 or length > len(current) - pos:
                break
            body = current[pos + 4:pos + length]
            pos += length
            if signature == b"ST":
                break
            if signature == b"CE" and len(body) >= 24:
                start = _u32(body, 0) * volume.block_size + _u32(body, 8)
                size = min(_u32(body, 16), MAX_CE_LENGTH)
                if hops < MAX_CE_HOPS and (charge is None or charge(size)):
                    hops += 1
                    if start < len(data):
                        areas.append(data[start:start + size])
            elif signature == b"NM" and body:
                if not body[0] & 0x06:  # CURRENT / PARENT names are not real names
                    name_parts.append(body[1:])
                    have_name = True
            elif signature == b"SL" and body:
                link_parts.append(body[1:])
                have_link = True
            elif signature == b"CL" and len(body) >= 4:
                child = _u32(body, 0)
            elif signature == b"RE":
                relocated = True
            elif signature == b"PX" and len(body) >= 8:
                mode = _u32(body, 0)
    name = b"".join(name_parts).decode("utf-8", errors="replace") if have_name else None
    link = _symlink_target(link_parts) if have_link else None
    return _RockRidge(name or None, link, child, relocated, mode)


def _iso_name(raw: bytes, joliet: bool, enhanced: bool = False) -> str:
    if enhanced:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1")
    text = raw.decode("utf-16-be", errors="replace") if joliet else raw.decode("latin-1")
    semi = text.rfind(";")
    if semi >= 0 and text[semi + 1:].isdigit():
        text = text[:semi]
    if not joliet and text.endswith("."):
        text = text[:-1]
    return text


class _Walker:
    """Turns directory records into entries for one volume (or just counts the files, when *dry*)."""

    def __init__(self, data: bytes, volume: Volume, rock_ridge: bool, skip: int, sink: Collector,
                 dry: bool = False) -> None:
        self.data = data
        self.volume = volume
        self.rock_ridge = rock_ridge
        self.skip = skip
        self.sink = sink
        self.dry = dry
        self.files = 0  # files, links and special files seen
        self.extents: Dict[int, int] = {}  # extent -> size of every file seen (for El Torito sizes)
        # Directory and continuation-area bytes parsed so far.  A valid image's directory extents and CE
        # areas are disjoint, so a walk parses at most about twice the image; overlapping ones are cut off.
        self.work = 0
        self.work_limit = 4 * len(data) + (1 << 20)

    def _charge(self, count: int) -> bool:
        """Count *count* more parsed bytes; false once the walk has parsed more than the image can justify."""
        self.work += count
        return self.work <= self.work_limit

    def _shape(self, part: _Record) -> Tuple[int, int, int, int]:
        """``(start, unit, stride, runs)`` of one extent (extended attribute record skipped).

        A plain extent is one run of ``part.size`` bytes (``unit`` 0); an
        interleaved one is ``runs`` units of ``unit`` bytes, ``stride`` bytes
        apart, the last one holding what is left.
        """
        block = self.volume.block_size
        start = (part.extent + part.xar) * block
        if not part.unit_size and not part.gap:
            return start, 0, 0, 1
        if not part.unit_size:
            raise ParseError("interleaved file with a zero file unit size")
        unit = part.unit_size * block
        count = -(-part.size // unit)
        if count > (1 << 20):
            raise ParseError("interleaved file has too many units")
        return start, unit, (part.unit_size + part.gap) * block, count

    @staticmethod
    def _run(part: _Record, shape: Tuple[int, int, int, int], index: int) -> Tuple[int, int]:
        """``(offset, length)`` of run *index* of an extent."""
        start, unit, stride, count = shape
        if not unit:
            return start, part.size
        return start + index * stride, unit if index < count - 1 else part.size - (count - 1) * unit

    def _first_bad_run(self, part: _Record, shape: Tuple[int, int, int, int]) -> Optional[Tuple[int, int]]:
        """The first run of an extent that ends past the image, found without listing the runs."""
        start, unit, stride, count = shape
        total = len(self.data)
        if count == 0:
            return None
        if unit and count > 1:
            # runs before the last are unit bytes long and start stride bytes apart: the first one that
            # ends past the image is found arithmetically
            first = 0 if start + unit > total else (total - start - unit) // stride + 1
            if first < count - 1:
                return self._run(part, shape, first)
        offset, length = self._run(part, shape, count - 1)
        return (offset, length) if offset + length > total else None

    def _file(self, name: str, parts: List[_Record], mode: Optional[int] = None) -> None:
        if self.dry:
            self.files += 1
            # El Torito sizes only: _add_boot_images bounds-checks the size before reading anything
            self.extents.setdefault(parts[0].extent, sum(part.size for part in parts))
            return
        try:
            shapes = [self._shape(part) for part in parts]
        except ParseError as exc:
            self.sink.fail(name, str(exc))
            return
        for part, shape in zip(parts, shapes):  # validate every run before trusting the sizes
            bad = self._first_bad_run(part, shape)
            if bad is not None:
                start, length = bad
                self.sink.fail(name, f"file data at {start:#x} (+{length:#x}) runs past the end of the image")
                return
        self.sink.budget.require_output(sum(part.size for part in parts), name)
        runs = [self._run(part, shape, index) for part, shape in zip(parts, shapes) for index in range(shape[3])]
        blob = b"".join(self.data[start:start + length] for start, length in runs)
        offset = runs[0][0] if len(runs) == 1 else None
        notes = []
        if len(parts) > 1:
            notes.append(f"multi-extent file ({len(parts)} extents)")
        if any(part.unit_size or part.gap for part in parts):
            notes.append("interleaved")
        self.files += 1
        self.extents.setdefault(parts[0].extent, sum(part.size for part in parts))
        self.sink.add(name, blob, offset, ", ".join(notes), mtime=parts[-1].recorded,
                      mode=mode & 0o7777 if mode is not None else None)

    def entries(self, path: str, records: Iterable[_Record], with_dirs: bool) -> List[Tuple[int, int, str]]:
        """Emit the files among *records*; return the subdirectories as (extent, size, path)."""
        subdirs: List[Tuple[int, int, str]] = []
        pending_name = ""
        pending: List[_Record] = []
        for index, record in enumerate(records):
            if not index & 0xFFF:
                check_cancelled()
            if record.name in (b"\x00", b"\x01") or record.flags & FLAG_ASSOCIATED:
                continue
            rr = (_rock_ridge(self.data, self.volume, record.system_use[self.skip:], self._charge)
                  if self.rock_ridge else _RockRidge())
            if rr.relocated:
                continue  # reachable through its CL placeholder
            name = rr.name or _iso_name(record.name, self.volume.joliet, self.volume.enhanced) or "_"
            full = join(path, name)
            if pending and (full != pending_name or record.flags & FLAG_DIRECTORY):
                self._incomplete(pending_name)
                pending = []
            is_dir = bool(record.flags & FLAG_DIRECTORY) or rr.child_link is not None
            if is_dir:
                if with_dirs:
                    extent, size = record.extent + record.xar, record.size
                    if rr.child_link is not None:
                        extent = rr.child_link
                        size = _dot_size(self.data, self.volume, extent) or 0
                    subdirs.append((extent, size, full))
                    if not self.dry:
                        self.sink.directory(full, record.recorded)
                continue
            if rr.symlink is not None:
                self.files += 1
                if not self.dry:
                    self.sink.fail(full, f"symbolic link to {rr.symlink}", mtime=record.recorded)
                continue
            special = _SPECIAL_MODES.get(rr.mode & S_IFMT) if rr.mode is not None else None
            if special:
                self.files += 1
                if not self.dry:
                    self.sink.fail(full, special, mtime=record.recorded)
                continue
            if record.flags & FLAG_MULTI_EXTENT:
                pending_name = full
                pending.append(record)
                continue
            if pending:
                parts = pending + [record]
                pending = []
                self._file(full, parts, rr.mode)
            else:
                self._file(full, [record], rr.mode)
        if pending:
            self._incomplete(pending_name)
        return subdirs

    def _incomplete(self, name: str) -> None:
        if not self.dry:
            self.sink.fail(name, "multi-extent file is incomplete")

    def _problem(self, path: str, problem: str) -> None:
        if not self.dry:
            self.sink.fail((path or "") + "/", problem)

    def _directory_charged(self, path: str, extent: int, size: int) -> bool:
        """Poll for cancellation and count a directory's bytes; false (with a problem noted) to stop the walk."""
        check_cancelled()
        if self._charge(max(0, min(size, len(self.data) - extent * self.volume.block_size))):
            return True
        self._problem(path, "directories overlap: more directory data than the image holds; the walk stopped")
        return False

    def walk_tree(self) -> None:
        volume = self.volume
        visited: Set[int] = {volume.root_extent}
        stack: List[Tuple[int, int, str, int]] = [(volume.root_extent, volume.root_size, "", 0)]
        while stack:
            extent, size, path, depth = stack.pop()
            if not self._directory_charged(path, extent, size):
                break
            # the problem first (as a listing reports it), then the records one at a time: a directory
            # extent may cover the whole image and is never held as a list
            problem = _directory_problem(self.data, volume, extent, size)
            if problem:
                self._problem(path, problem)
            records = _directory_records(self.data, volume, extent, size, [])
            children = []
            for child_extent, child_size, child_path in self.entries(path, records, True):
                if child_extent in visited:
                    continue
                if depth + 1 > MAX_DEPTH:
                    self._problem(child_path, f"directory nesting deeper than {MAX_DEPTH} levels")
                    continue
                visited.add(child_extent)
                children.append((child_extent, child_size, child_path, depth + 1))
            stack.extend(reversed(children))

    def walk_path_table(self, directories: List[Tuple[str, int]]) -> None:
        seen: Set[int] = set()
        for path, extent in directories:
            if extent in seen:
                continue
            seen.add(extent)
            size = _dot_size(self.data, self.volume, extent)
            if size is None:
                self._problem(path, "directory extent lies outside the image")
                continue
            if not self._directory_charged(path, extent, size):
                break
            problem = _directory_problem(self.data, self.volume, extent, size)
            if problem:
                self._problem(path, problem)
            self.entries(path, _directory_records(self.data, self.volume, extent, size, []), False)


def _path_table_records(data: bytes, volume: Volume,
                        stop: Optional[List[str]] = None) -> Iterator[Tuple[int, str, int]]:
    """``(parent number, name, extent)`` of each directory of the L-type path table, root first.

    No path strings are built: the nesting depth of each directory (the ``/`` count of its path) is
    tracked as a number, so counting the directories costs a few bytes per entry.  When the table
    stops before its end, the reason is appended to *stop* (if given).
    """
    data = as_bytes(data)
    start = volume.path_table_lba * volume.block_size
    if start >= len(data) or volume.path_table_size == 0:
        return
    end = min(len(data), start + volume.path_table_size)  # read in place: the size field is not trusted
    cap = entry_cap(end - start, 10)
    slashes: List[int] = []  # per directory: the "/" count of its path ("" for the root)
    pos = start
    reason = ""
    while pos + 8 <= end:
        if len(slashes) >= cap:
            reason = f"more than {cap} directories"
            break
        name_len = data[pos]
        extent = _u32(data, pos + 2)
        parent = _U16.unpack_from(data, pos + 6)[0]
        if name_len == 0 or pos + 8 + name_len > end:
            if name_len or any(data[pos:end]):  # zero bytes after the last record are padding
                reason = "malformed record"
            break
        raw = data[pos + 8:pos + 8 + name_len]
        pos += 8 + name_len + (name_len & 1)
        if not slashes:
            name, depth = "", 0  # directory number 1 is the root
        elif 1 <= parent <= len(slashes):
            name = _iso_name(raw, volume.joliet, volume.enhanced) or "_"
            # only the root's path is empty, so join() inserts a "/" under any other parent
            depth = name.count("/") + (0 if parent == 1 else slashes[parent - 1] + 1)
        else:
            reason = f"directory {len(slashes) + 1} names parent {parent}, which is not listed before it"
            break  # parents always precede their children
        if depth >= MAX_DEPTH:
            reason = f"directory nesting deeper than {MAX_DEPTH} levels"
            break
        slashes.append(depth)
        if not len(slashes) & 0xFFF:
            check_cancelled()
        yield parent, name, extent
    if reason and stop is not None:
        stop.append(reason)


def parse_path_table(data: bytes, volume: Volume, stop: Optional[List[str]] = None) -> List[Tuple[str, int]]:
    """Directories listed by the L-type path table as ``(path, extent)``, root first.

    The list stops early once its paths would hold more than :data:`MAX_PATH_TABLE_TEXT` characters.
    The reason of any early stop is appended to *stop* (if given).
    """
    paths: List[str] = []
    result: List[Tuple[str, int]] = []
    text = 0
    for parent, name, extent in _path_table_records(data, volume, stop):
        path = join(paths[parent - 1], name) if paths else ""
        text += len(path)
        if text > MAX_PATH_TABLE_TEXT:
            if stop is not None:
                stop.append(f"paths longer than {MAX_PATH_TABLE_TEXT} characters in all")
            break
        paths.append(path)
        result.append((path, extent))
    return result


def _choose(data: bytes, session: _Session) -> Tuple[Volume, bool, int, str]:
    primary = session.primary
    assert primary is not None
    rock_ridge, skip = _rock_ridge_root(data, primary)
    if rock_ridge:
        return primary, True, skip, "primary (Rock Ridge)"
    if session.joliet is not None:
        return session.joliet, False, 0, "Joliet"
    if session.enhanced is not None:
        return session.enhanced, False, 0, "ISO 9660:1999 enhanced volume"
    return primary, False, 0, "primary (ISO 9660 names)"


def _walk(data: bytes, volume: Volume, rock_ridge: bool, skip: int, sink: Collector, dry: bool = False) -> _Walker:
    walker = _Walker(data, volume, rock_ridge, skip, sink, dry)
    root_ok = volume.root_extent * volume.block_size < len(data) and volume.root_size > 0
    if root_ok:
        walker.walk_tree()
    else:
        stop: List[str] = []
        directories = parse_path_table(data, volume, stop)
        if not directories:
            raise ParseError("root directory and path table are both unusable")
        if stop:
            sink.fail("/", f"path table stopped after {len(directories)} directories: {stop[0]}; "
                      f"at least {len(directories)} directories listed")
        walker.walk_path_table(directories)
    return walker


# -- El Torito ------------------------------------------------------------------------


def boot_entries(data: bytes, catalog: int) -> List[Tuple[int, int, int, int, int, bool]]:
    """``(platform, media type, load RBA, sector count, system type, bootable)`` of every catalog entry."""
    return _boot_catalog(data, catalog)[0]


def _boot_catalog(data: bytes, catalog: int) -> Tuple[List[Tuple[int, int, int, int, int, bool]], bool]:
    """``(entries, cut)``: the catalog entries read, and whether the catalog declares more than were read.

    Reading stops at :data:`MAX_BOOT_ENTRIES` entries and at the end of the
    catalog sector; *cut* is true when either stop left declared entries (or
    a section announced to follow) unread.
    """
    start = catalog * SECTOR
    raw = data[start:start + SECTOR]
    if len(raw) < 64:
        raise ParseError("El Torito boot catalog lies outside the image")
    validation = raw[:32]
    if validation[0] != 1 or validation[30:32] != b"\x55\xaa":
        raise ParseError("El Torito boot catalog has no valid validation entry")
    if sum(struct.unpack("<16H", validation)) & 0xFFFF:
        raise ParseError("El Torito validation entry checksum mismatch")
    platform = validation[1]
    entries = []

    def entry_at(pos: int, platform_id: int) -> None:
        indicator, media, _segment, system, _unused, count, rba = struct.unpack_from("<BBHBBHI", raw, pos)
        if indicator in (0x88, 0x00) and (rba or count):
            entries.append((platform_id, media & 0x0F, rba, count, system, indicator == 0x88))

    entry_at(32, platform)
    pos = 64
    cut = False
    announced = False  # a 0x90 section header said that another section follows
    while True:
        if pos + 32 > len(raw):
            cut = announced  # the sector ended where an announced section header should be
            break
        header = raw[pos]
        if header not in (0x90, 0x91):
            break
        if len(entries) >= MAX_BOOT_ENTRIES:
            cut = True
            break
        section_platform = raw[pos + 1]
        count = _U16.unpack_from(raw, pos + 2)[0]
        pos += 32
        for _ in range(count):
            if pos + 32 > len(raw) or len(entries) >= MAX_BOOT_ENTRIES:
                cut = True
                break
            entry_at(pos, section_platform)
            pos += 32
            while pos + 32 <= len(raw) and raw[pos] == 0x44:  # section entry extensions
                pos += 32
        if cut or header == 0x91:
            break
        announced = True
    return entries, cut


def _boot_size(data: bytes, media: int, rba: int, count: int, extents: Dict[int, int]) -> Tuple[int, str]:
    if media in _FLOPPY_SIZES:
        return _FLOPPY_SIZES[media], ""
    if media == 4:  # hard-disk emulation: the image ends with its (single) partition
        mbr = data[rba * SECTOR:rba * SECTOR + 512]
        if len(mbr) == 512 and mbr[510:512] == b"\x55\xaa":
            ends = [struct.unpack_from("<II", mbr, 446 + 16 * i + 8) for i in range(4)]
            end = max((first + sectors for first, sectors in ends if sectors), default=0)
            if end:
                return end * 512, ""
        return count * 512, "hard-disk image without a usable partition table"
    size = count * 512
    if count in (0, 1, 4) and rba in extents and extents[rba] > size:
        return extents[rba], f"size taken from the file at sector {rba} (the catalog says {count} sectors)"
    return size, ""


def _add_boot_images(data: bytes, session: _Session, sink: Collector, extents: Dict[int, int],
                     problems: List[str]) -> int:
    if session.boot_catalog is None:
        return 0
    try:
        catalog = boot_entries(data, session.boot_catalog)
    except ParseError as exc:
        problems.append(str(exc))
        return 0
    for number, (platform, media, rba, count, _system, bootable) in enumerate(catalog, 1):
        label = _PLATFORMS.get(platform, f"Platform{platform:02X}")
        emulation = _EMULATIONS.get(media, f"Media{media}")
        name = f"[BOOT]/{number}-{label}-{emulation}.img"
        size, note = _boot_size(data, media, rba, count, extents)
        start = rba * SECTOR
        notes = [note] if note else []
        if not bootable:
            notes.append("not marked bootable")
        if start > len(data) or size > len(data) - start:
            sink.fail(name, f"boot image at {start:#x} (+{size:#x}) runs past the end of the image",
                      ", ".join(notes), declared_size=size)
            continue
        sink.budget.require_output(size, name)
        sink.add(name, data[start:start + size], start, ", ".join(notes))
    return len(catalog)


# -- extraction ---------------------------------------------------------------------------


@dataclass
class _Layout:
    raw: Optional[Tuple[int, int, str]]
    sessions: List[_Session]
    hierarchy: str
    udf: Optional[udf.Volume]
    iso_files: int
    udf_files: int
    problems: List[str]


def _remap(entries: EntryList, layout: Tuple[int, int, str]) -> EntryList:
    """Translate offsets in the 2048-byte view back to the raw file (single-sector data only)."""
    size, user, _label = layout
    out = EntryList()
    out.directories = list(entries.directories)
    for entry in entries:
        offset = entry.offset
        if offset is not None:
            sector, within = divmod(offset, SECTOR)
            offset = sector * size + user + within if within + entry.size <= SECTOR else None
        out.append(Entry(entry.name, entry.data, offset, entry.note, entry.error, entry.declared_size,
                         entry.mtime, entry.mode, entry.needs_password))
    return out


def _analyze(data: bytes, budget: Budget, sink: Optional[Collector]) -> _Layout:
    """Pick the hierarchy (and fill *sink* with its entries when given)."""
    view, raw = _cooked(data)
    problems: List[str] = []
    has_iso = view[FIRST_DESCRIPTOR * SECTOR + 1:FIRST_DESCRIPTOR * SECTOR + 6] == STANDARD_ID
    sessions = _sessions(view) if has_iso else []
    udf_volume: Optional[udf.Volume] = None
    if udf.detect(view):
        try:
            udf_volume = udf.parse(view)
        except ParseError as exc:
            if not has_iso:
                raise
            problems.append(f"UDF file system ignored: {exc}")
    if not has_iso and udf_volume is None:
        raise ParseError("not an ISO 9660 or UDF image (no CD001 descriptor at sector 16)")
    iso_files = udf_files = 0
    hierarchy = ""
    choice = None
    if has_iso:
        session = sessions[-1]
        problems.extend(session.problems)
        choice = _choose(view, session)
        hierarchy = choice[3]
        counter = Collector(Budget(budget.limit, standalone=True))  # a dry run: counts files only
        iso_files = _walk(view, choice[0], choice[1], choice[2], counter, dry=True).files
    if udf_volume is not None:
        try:
            udf_files = udf.count_files(view, udf_volume)
        except ParseError as exc:
            if choice is None:
                raise
            problems.append(f"UDF file system ignored: {exc}")
            udf_volume = None
    use_udf = udf_volume is not None and (choice is None or udf_files > iso_files)
    if use_udf:
        hierarchy = f"UDF {udf_volume.revision}" if udf_volume is not None else hierarchy
    layout = _Layout(raw, sessions, hierarchy, udf_volume, iso_files, udf_files, problems)
    if sink is None:
        return layout
    extents: Dict[int, int] = {}
    if use_udf:
        assert udf_volume is not None
        udf.extract_into(view, udf_volume, sink)
    else:
        assert choice is not None
        extents = _walk(view, choice[0], choice[1], choice[2], sink).extents
    if sessions:
        if use_udf:  # boot images may be stored as ISO 9660 files: learn their sizes without reading them
            assert choice is not None
            extents = _walk(view, choice[0], choice[1], choice[2], Collector(Budget(budget.limit, standalone=True)),
                            dry=True).extents
        _add_boot_images(view, sessions[-1], sink, extents, problems)
    return layout


def extract(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP) -> List[Entry]:
    """Every file of the preferred hierarchy (UDF, Rock Ridge, Joliet, ISO 9660:1999 or plain) plus boot images."""
    data = as_bytes(data)
    budget = Budget(max_decomp)
    if not detect(data):
        raise ParseError("not an ISO 9660 or UDF image (no CD001 descriptor at sector 16)")
    sink = Collector(budget, entry_cap(len(data), MIN_RECORD))
    layout = _analyze(data, budget, sink)
    if layout.raw is not None:
        return _remap(sink.entries, layout.raw)
    return sink.entries


def info(data: bytes) -> List[Tuple[str, str]]:
    data = as_bytes(data)
    if not detect(data):
        raise ParseError("not an ISO 9660 or UDF image")
    layout = _analyze(data, Budget(DEFAULT_MAX_DECOMP, standalone=True), None)
    view = _cooked(data)[0] if layout.raw is not None else data
    rows: List[Tuple[str, str]] = []
    if layout.raw is not None:
        rows.append(("Sector layout", layout.raw[2]))
    if layout.sessions:
        session = layout.sessions[-1]
        primary = session.primary
        assert primary is not None
        volume, _rr, _skip, label = _choose(view, session)
        rows += [
            ("Volume identifier", primary.volume_id),
            ("System identifier", primary.system_id),
            ("Logical block size", size_text(primary.block_size)),
            ("Volume size (blocks)", str(primary.space_size)),
            ("Joliet", "yes" if session.joliet is not None else "no"),
            ("ISO 9660 hierarchy", label),
            ("Path table directories", str(sum(1 for _record in _path_table_records(view, volume)))),
        ]
        if len(layout.sessions) > 1:
            rows.append(("Sessions", f"{len(layout.sessions)} (the last, at sector {session.sector}, is shown)"))
        if session.boot_catalog is not None:
            try:
                catalog, cut = _boot_catalog(view, session.boot_catalog)
                count = len(catalog)
                rows.append(("El Torito boot images", str(count) if not cut else
                             f"at least {count} (the boot catalog declares more entries than it holds or than "
                             f"the limit of {MAX_BOOT_ENTRIES}; only the first {count} were read)"))
            except ParseError as exc:
                rows.append(("El Torito", f"unreadable boot catalog: {exc}"))
    if layout.udf is not None:
        rows.append(("UDF", f"revision {layout.udf.revision}, {layout.udf.block_size}-byte blocks, "
                            f"volume {layout.udf.logical_volume_id or layout.udf.volume_id!r}, "
                            f"{layout.udf_files} files"))
    rows.append(("Hierarchy used", layout.hierarchy))
    if layout.udf is not None and layout.sessions and layout.hierarchy.startswith("UDF"):
        rows.append(("Note", f"the ISO 9660 tree holds only {layout.iso_files} of the {layout.udf_files} "
                             "entries of the UDF tree, which is shown instead"))
    for problem in layout.problems:
        rows.append(("Warning", problem))
    return rows
