"""OLE2 / Compound File Binary (MS-CFB) files: MSI, legacy Office, Outlook .msg, ...

Reference: [MS-CFB] "Compound File Binary File Format".  The header's DIFAT
(plus the DIFAT sector chain) lists the FAT sectors; the directory is a
sector chain of 128-byte entries forming red-black sibling trees; streams
smaller than the mini-stream cutoff live in the mini stream (64-byte mini
sectors chained through the MiniFAT).  Every chain walk is cycle-checked and
bounded by the number of sectors in the file.

Each stream becomes an entry named by its storage path (``Storage/Stream``),
exactly as the directory records it.  (Windows Installer packs most of its
stream names into code points of the CJK range; no public specification
documents that packing, so those names are shown as stored, not decoded.)

Beyond the streams themselves:

* the ``\x05SummaryInformation`` and ``\x05DocumentSummaryInformation``
  property sets ([MS-OLEPS]) are decoded into report rows (title, author,
  dates, application, ...);
* the root CLSID and modification time are reported;
* an OLE 1.0 ``\x01Ole10Native`` stream (an embedded "Package" object) is
  unwrapped into an extra entry holding the embedded file under its name;
* stream entries of the directory that the tree does not reach (orphaned or
  left behind by deletion) are listed under ``[orphaned]/``.
"""

from __future__ import annotations

import datetime
import struct
import sys
from array import array
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .errors import ParseError
from .limits import DEFAULT_MAX_DECOMP, MAX_DEPTH, Budget, Collector, entry_cap, size_text
from .model import Entry
from .names import join, utf16le
from .reader import as_bytes

__all__ = ["NAME", "TITLE", "detect", "extract", "info", "SIGNATURE", "CompoundFile",
           "property_set", "ole10native", "format_guid"]

NAME = "cfb"
TITLE = "OLE2 compound file"

SIGNATURE = bytes.fromhex("D0CF11E0A1B11AE1")
MAXREGSECT = 0xFFFFFFFA
DIFSECT = 0xFFFFFFFC
FATSECT = 0xFFFFFFFD
ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
NOSTREAM = 0xFFFFFFFF

TYPE_EMPTY = 0
TYPE_STORAGE = 1
TYPE_STREAM = 2
TYPE_ROOT = 5

HEADER_SIZE = 512
DIR_ENTRY_SIZE = 128
HEADER_DIFAT_COUNT = 109

_WORD = "I" if array("I").itemsize == 4 else "L"
SUMMARY = "\x05SummaryInformation"
DOC_SUMMARY = "\x05DocumentSummaryInformation"
OLE10_NATIVE = "\x01Ole10Native"
_FILETIME_EPOCH = 11644473600
#: 1970-01-01 UTC: FILETIMEs are converted from it, which works for any year on every OS.
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_SUMMARY_NAMES = MappingProxyType({
    2: "Title", 3: "Subject", 4: "Author", 5: "Keywords", 6: "Comments", 7: "Template", 8: "Last saved by",
    9: "Revision number", 11: "Last printed", 12: "Created", 13: "Last saved", 14: "Page count", 15: "Word count",
    16: "Character count", 18: "Application", 19: "Security",
})
_DOC_SUMMARY_NAMES = MappingProxyType({2: "Category", 14: "Manager", 15: "Company"})
_VT_I2, _VT_I4, _VT_BSTR, _VT_BOOL, _VT_UI4, _VT_LPSTR, _VT_LPWSTR, _VT_FILETIME = 2, 3, 8, 11, 19, 30, 31, 64
#: Properties decoded per property set section (a summary information set holds about 20).
MAX_PROPERTIES = 256
#: Characters (bytes of a code-page string) decoded per string property value.
MAX_PROPERTY_TEXT = 4096
#: Bytes of a property-set stream read for :func:`info` (MAX_PROPERTIES strings of MAX_PROPERTY_TEXT
#: UTF-16 characters fit; the stream itself may claim the whole file).
MAX_PROPERTY_STREAM = 4 << 20


@dataclass(frozen=True)
class DirEntry:
    index: int
    name: str
    kind: int
    left: int
    right: int
    child: int
    start: int
    size: int
    clsid: bytes = bytes(16)
    modified: int = 0  # FILETIME


def format_guid(raw: bytes) -> str:
    """A 16-byte GUID in registry format (``{XXXXXXXX-XXXX-...}``)."""
    first, second, third = struct.unpack_from("<IHH", raw)
    return "{%08X-%04X-%04X-%s-%s}" % (first, second, third, raw[8:10].hex().upper(), raw[10:16].hex().upper())


def _filetime(value: int) -> Optional[str]:
    if not value:
        return None
    seconds = value / 10_000_000 - _FILETIME_EPOCH
    try:
        stamp = _EPOCH + datetime.timedelta(seconds=seconds)
    except (OverflowError, ValueError):  # beyond year 9999
        return None
    return (f"{stamp.year:04d}-{stamp.month:02d}-{stamp.day:02d} "
            f"{stamp.hour:02d}:{stamp.minute:02d}:{stamp.second:02d} UTC")


def _string_value(section: bytes, body: int, kind: int, codepage: int) -> str:
    """A code-page (``VT_LPSTR``/``VT_BSTR``) or ``VT_LPWSTR`` string at *body*, cut to :data:`MAX_PROPERTY_TEXT`."""
    length = min(struct.unpack_from("<I", section, body)[0], MAX_PROPERTY_TEXT)
    if kind == _VT_LPWSTR:  # the length counts UTF-16 code units
        return utf16le(section[body + 4:body + 4 + 2 * length]).split("\x00", 1)[0]
    raw = section[body + 4:body + 4 + length]
    if codepage == 1200:  # CP_WINUNICODE: the code-page string holds UTF-16LE
        return utf16le(raw[:len(raw) & ~1]).split(chr(0), 1)[0]
    codec = "utf-8" if codepage == 65001 else f"cp{codepage}"
    try:
        return raw.split(b"\x00", 1)[0].decode(codec, errors="replace")
    except LookupError:
        return raw.split(b"\x00", 1)[0].decode("latin-1")


def property_set(data: bytes) -> List[Tuple[int, object]]:
    """``(property id, value)`` pairs of the first section of an [MS-OLEPS] property set stream.

    Strings, integers, booleans and FILETIMEs are decoded; other types are skipped.  At most
    :data:`MAX_PROPERTIES` properties are decoded and each string is cut to :data:`MAX_PROPERTY_TEXT`.
    Raises :class:`ParseError` when *data* is not a property set.
    """
    if len(data) < 48 or struct.unpack_from("<H", data)[0] != 0xFFFE:
        raise ParseError("not a property set stream")
    count = struct.unpack_from("<I", data, 24)[0]
    if count < 1:
        raise ParseError("property set without sections")
    start = struct.unpack_from("<I", data, 44)[0]
    if start + 8 > len(data):
        raise ParseError("property set section lies outside the stream")
    size, properties = struct.unpack_from("<II", data, start)
    section = data[start:start + min(size, len(data) - start)]
    if 8 + 8 * properties > len(section):
        raise ParseError("property set section is truncated")
    entries = [struct.unpack_from("<II", section, 8 + 8 * i) for i in range(min(properties, MAX_PROPERTIES))]
    codepage = 1252
    values: List[Tuple[int, object]] = []
    # Entries may all point at one long string: each distinct value is decoded once and shared.
    strings: Dict[Tuple[int, int, int], str] = {}
    for pid, offset in entries:
        if offset + 4 > len(section):
            continue
        kind = struct.unpack_from("<H", section, offset)[0]
        body = offset + 4
        value: object = None
        if kind == _VT_I2 and body + 2 <= len(section):
            value = struct.unpack_from("<h", section, body)[0]
            if pid == 1:
                codepage = value & 0xFFFF
                continue
        elif kind in (_VT_I4, _VT_UI4) and body + 4 <= len(section):
            value = struct.unpack_from("<i" if kind == _VT_I4 else "<I", section, body)[0]
        elif kind == _VT_BOOL and body + 2 <= len(section):
            value = struct.unpack_from("<h", section, body)[0] != 0
        elif kind in (_VT_LPSTR, _VT_BSTR, _VT_LPWSTR) and body + 4 <= len(section):
            key = (offset, kind, codepage)
            value = strings.get(key)
            if value is None:
                value = strings[key] = _string_value(section, body, kind, codepage)
        elif kind == _VT_FILETIME and body + 8 <= len(section):
            value = struct.unpack_from("<Q", section, body)[0]
        if value is not None:
            values.append((pid, value))
    return values


def _property_rows(data: bytes, names: "MappingProxyType[int, str]") -> List[Tuple[str, str]]:
    rows = []
    for pid, value in property_set(data):
        name = names.get(pid)
        if name is None:
            continue
        if pid == 10 and isinstance(value, int) and names is _SUMMARY_NAMES:
            continue
        if names is _SUMMARY_NAMES and pid in (11, 12, 13) and isinstance(value, int):
            text = _filetime(value)
            if text is None:
                continue
            value = text
        rows.append((name, str(value)))
    return rows


def ole10native(data: bytes) -> Tuple[str, bytes]:
    """``(file name, content)`` of an OLE 1.0 ``\x01Ole10Native`` (Package) stream."""
    def cstring(pos: int) -> Tuple[bytes, int]:
        end = data.find(b"\x00", pos, pos + 4096)
        if end < 0:
            raise ParseError("Ole10Native: unterminated string")
        return data[pos:end], end + 1

    if len(data) < 10:
        raise ParseError("Ole10Native: stream is too short")
    pos = 6  # total size (4), flags (2)
    label, pos = cstring(pos)
    _path, pos = cstring(pos)
    if pos + 8 > len(data):
        raise ParseError("Ole10Native: truncated header")
    command_length = struct.unpack_from("<I", data, pos + 4)[0]
    pos += 8 + command_length
    if pos + 4 > len(data):
        raise ParseError("Ole10Native: truncated header")
    size = struct.unpack_from("<I", data, pos)[0]
    pos += 4
    if size > len(data) - pos:
        raise ParseError("Ole10Native: embedded data runs past the stream")
    name = label.decode("latin-1") or "embedded.bin"
    return name, data[pos:pos + size]


def detect(data: bytes) -> bool:
    try:
        data = as_bytes(data)
    except TypeError:
        return False
    return len(data) >= HEADER_SIZE and data[:8] == SIGNATURE


class CompoundFile:
    """Parsed FAT, MiniFAT and directory of a compound file."""

    def __init__(self, data: bytes) -> None:
        data = as_bytes(data)
        if not detect(data):
            raise ParseError("not a compound file (bad signature)")
        (minor, major, byte_order, sector_shift, mini_shift) = struct.unpack_from("<HHHHH", data, 24)
        if byte_order != 0xFFFE:
            raise ParseError(f"invalid byte-order mark {byte_order:#06x}")
        if sector_shift not in (9, 12):
            raise ParseError(f"unsupported sector shift {sector_shift}")
        if mini_shift != 6:
            raise ParseError(f"unsupported mini sector shift {mini_shift}")
        (self.num_dir_sectors, self.num_fat, self.first_dir, _txn, self.mini_cutoff,
         self.first_minifat, self.num_minifat, self.first_difat, self.num_difat) = struct.unpack_from("<9I", data, 40)
        self.data = data
        self.major = major
        self.minor = minor
        self.sector_size = 1 << sector_shift
        self.mini_size = 1 << mini_shift
        # sector N lives at (N + 1) * sector_size; a partial last sector is still addressable
        self.num_sectors = max(0, (len(data) - self.sector_size + self.sector_size - 1) // self.sector_size)
        # Bytes of sector chains followed so far (mini sectors count 64 bytes).  A valid file's chains are
        # disjoint and walked a few times; chains that many entries share are cut off past this.
        self._chain_work = 0
        self._chain_limit = (8 * (self.num_sectors + 1) + 4096) * self.sector_size
        self.fat = self._load_fat()
        self.entries = self._load_directory()
        if not self.entries or self.entries[0].kind != TYPE_ROOT:
            raise ParseError("directory has no root entry")
        self._mini_stream: Optional[bytes] = None
        self._minifat: Optional["array[int]"] = None

    # -- sectors and chains -------------------------------------------------

    def sector(self, index: int) -> bytes:
        if index >= self.num_sectors:
            raise ParseError(f"sector {index} lies outside the file")
        start = (index + 1) * self.sector_size
        chunk = self.data[start:start + self.sector_size]
        if len(chunk) < self.sector_size:
            chunk += bytes(self.sector_size - len(chunk))
        return chunk

    def _sector_words(self, index: int) -> "array[int]":
        words = array(_WORD)
        words.frombytes(self.sector(index))
        if sys.byteorder == "big":  # pragma: no cover - little-endian hosts only in CI
            words.byteswap()
        return words

    def _load_fat(self) -> "array[int]":
        if self.num_fat > self.num_sectors:
            raise ParseError(f"header lists {self.num_fat} FAT sectors but the file has {self.num_sectors}")
        fat_sectors = [s for s in struct.unpack_from(f"<{HEADER_DIFAT_COUNT}I", self.data, 76) if s <= MAXREGSECT]
        fat_sectors = fat_sectors[:self.num_fat]
        per_difat = self.sector_size // 4 - 1
        current = self.first_difat
        seen: Set[int] = set()
        while len(fat_sectors) < self.num_fat and current <= MAXREGSECT:
            if current in seen or len(seen) >= self.num_sectors:
                raise ParseError("DIFAT chain loops")
            seen.add(current)
            words = self._sector_words(current)
            fat_sectors.extend(s for s in words[:per_difat] if s <= MAXREGSECT)
            current = words[per_difat]
        fat_sectors = fat_sectors[:self.num_fat]
        fat = array(_WORD)
        for index in fat_sectors:
            fat.extend(self._sector_words(index))
        return fat

    def chain(self, start: int, table: Sequence[int], max_len: int, what: str,
              unit: Optional[int] = None) -> List[int]:
        """Follow *table* from *start*, returning at most *max_len* sector numbers.

        *unit* is the size of the sectors *table* chains (default: a regular
        sector); every step is counted against the file's chain budget.
        """
        step = self.sector_size if unit is None else unit
        result: List[int] = []
        seen: Set[int] = set()
        current = start
        while current != ENDOFCHAIN and len(result) < max_len:
            if current > MAXREGSECT or current >= len(table):
                raise ParseError(f"{what}: broken sector chain at {current:#x}")
            if current in seen:
                raise ParseError(f"{what}: sector chain loops")
            self._chain_work += step
            if self._chain_work > self._chain_limit:
                raise ParseError(f"{what}: sector chains overlap more than a valid file allows")
            seen.add(current)
            result.append(current)
            current = table[current]
        return result

    def _load_directory(self) -> List[DirEntry]:
        per_sector = self.sector_size // DIR_ENTRY_SIZE
        entries: List[DirEntry] = []
        for sector in self.chain(self.first_dir, self.fat, self.num_sectors, "directory"):
            raw = self.sector(sector)
            for slot in range(per_sector):
                entries.append(self._dir_entry(len(entries), raw[slot * DIR_ENTRY_SIZE:(slot + 1) * DIR_ENTRY_SIZE]))
        return entries

    def _dir_entry(self, index: int, raw: bytes) -> DirEntry:
        name_len = struct.unpack_from("<H", raw, 64)[0]
        name_len = min(name_len, 64)
        name = utf16le(raw[:max(0, name_len - 2)]) if name_len >= 2 else ""
        kind = raw[66]
        left, right, child = struct.unpack_from("<III", raw, 68)
        start = struct.unpack_from("<I", raw, 116)[0]
        size = struct.unpack_from("<Q", raw, 120)[0]
        if self.sector_size == 512:
            size &= 0xFFFFFFFF  # [MS-CFB] 2.6.3: ignore the high half in version 3 files
        modified = struct.unpack_from("<Q", raw, 108)[0]
        return DirEntry(index, name.split("\x00", 1)[0], kind, left, right, child, start, size, raw[80:96],
                        modified)

    # -- streams --------------------------------------------------------------

    def _mini(self) -> Tuple[bytes, "array[int]"]:
        if self._mini_stream is None or self._minifat is None:
            root = self.entries[0]
            limit = self.num_sectors * self.sector_size
            size = min(root.size, limit)
            needed = (size + self.sector_size - 1) // self.sector_size
            sectors = self.chain(root.start, self.fat, needed, "mini stream")
            self._mini_stream = b"".join(self.sector(s) for s in sectors)[:size]
            minifat_sectors = self.chain(self.first_minifat, self.fat, self.num_sectors, "MiniFAT")
            words = array(_WORD)
            for sector in minifat_sectors:
                words.extend(self._sector_words(sector))
            self._minifat = words
        return self._mini_stream, self._minifat

    def read_stream(self, entry: DirEntry, limit: Optional[int] = None) -> bytes:
        """The stream's bytes (only its first *limit* bytes with one).

        :class:`ParseError` if its chain is broken or too short.
        """
        if entry.size == 0:
            return b""
        want = entry.size if limit is None else min(entry.size, limit)
        if entry.size < self.mini_cutoff:
            mini_stream, minifat = self._mini()
            max_possible = len(mini_stream)
            if entry.size > max_possible:
                raise ParseError(f"stream claims {entry.size} bytes but the mini stream holds {max_possible}")
            needed = (want + self.mini_size - 1) // self.mini_size
            sectors = self.chain(entry.start, minifat, needed, "mini stream chain", self.mini_size)
            pieces = []
            for index in sectors:
                start = index * self.mini_size
                piece = mini_stream[start:start + self.mini_size]
                if len(piece) < self.mini_size and index != sectors[-1]:
                    raise ParseError("mini sector lies outside the mini stream")
                pieces.append(piece)
            out = b"".join(pieces)[:want]
        else:
            max_possible = self.num_sectors * self.sector_size
            if entry.size > max_possible:
                raise ParseError(f"stream claims {entry.size} bytes but the file holds {max_possible}")
            needed = (want + self.sector_size - 1) // self.sector_size
            sectors = self.chain(entry.start, self.fat, needed, "stream chain")
            out = b"".join(self.sector(s) for s in sectors)[:want]
        if len(out) < want:
            raise ParseError(f"sector chain ends after {len(out)} of {want} bytes")
        return out

    def stream_offset(self, entry: DirEntry) -> Optional[int]:
        """File offset of a regular-FAT stream whose sectors are consecutive, else ``None``."""
        if entry.size < self.mini_cutoff or entry.size == 0:
            return None
        needed = (entry.size + self.sector_size - 1) // self.sector_size
        try:
            sectors = self.chain(entry.start, self.fat, needed, "stream chain")
        except ParseError:
            return None
        if sectors and all(b == a + 1 for a, b in zip(sectors, sectors[1:])):
            start = (sectors[0] + 1) * self.sector_size
            if start + entry.size <= len(self.data):
                return start
        return None

    # -- directory tree -------------------------------------------------------

    def _siblings(self, start: int, visited: Set[int]) -> List[int]:
        """In-order walk of one sibling tree (cycle-safe)."""
        order: List[int] = []
        stack: List[int] = []
        node = start
        while True:
            while node != NOSTREAM and node < len(self.entries) and node not in visited:
                visited.add(node)
                stack.append(node)
                node = self.entries[node].left
            if not stack:
                return order
            node = stack.pop()
            order.append(node)
            node = self.entries[node].right

    def reachable(self) -> Set[int]:
        """Indices of every directory entry linked from the root (at any depth)."""
        seen: Set[int] = {0}
        pending = [self.entries[0].child]
        while pending:
            node = pending.pop()
            if node == NOSTREAM or node >= len(self.entries) or node in seen:
                continue
            seen.add(node)
            entry = self.entries[node]
            pending.extend((entry.left, entry.right, entry.child))
        return seen

    def walk(self) -> List[Tuple[str, Optional[DirEntry], str]]:
        """``(path, entry, problem)`` for every stream (``entry`` is None when *problem* is set)."""
        result: List[Tuple[str, Optional[DirEntry], str]] = []
        visited: Set[int] = {0}
        pending: List[Tuple[int, str, int]] = [(self.entries[0].child, "", 1)]
        while pending:
            child, prefix, depth = pending.pop()
            storages: List[Tuple[int, str, int]] = []
            for index in self._siblings(child, visited):
                entry = self.entries[index]
                path = join(prefix, entry.name or f"entry_{index}")
                if entry.kind == TYPE_STREAM:
                    result.append((path, entry, ""))
                elif entry.kind == TYPE_STORAGE:
                    if depth >= MAX_DEPTH:
                        result.append((path + "/", None, f"storage nesting deeper than {MAX_DEPTH} levels"))
                    else:
                        storages.append((entry.child, path, depth + 1))
            pending.extend(reversed(storages))
        return result


def _add_stream(cfb: CompoundFile, sink: Collector, path: str, entry: DirEntry, note: str = "") -> None:
    sink.budget.require_output(min(entry.size, len(cfb.data)), path)
    try:
        stream = cfb.read_stream(entry)
    except ParseError as exc:
        sink.fail(path, str(exc), note, declared_size=entry.size)
        return
    sink.add(path, stream, cfb.stream_offset(entry), note)
    if entry.name == OLE10_NATIVE:
        try:
            embedded_name, content = ole10native(stream)
        except ParseError as exc:
            sink.fail(path + ".embedded", str(exc))
            return
        sink.add(f"{path}.embedded/{embedded_name}", content, None, "file embedded in an OLE 1.0 Package object")


def extract(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP) -> List[Entry]:
    """Every stream of the compound file, named by its storage path (plus embedded and orphaned data)."""
    data = as_bytes(data)
    budget = Budget(max_decomp)
    cfb = CompoundFile(data)
    sink = Collector(budget, entry_cap(len(data), DIR_ENTRY_SIZE) + 8)
    for path, entry, problem in cfb.walk():
        if entry is None:
            sink.fail(path, problem)
            continue
        _add_stream(cfb, sink, path, entry)
    reached = cfb.reachable()
    for entry in cfb.entries:
        if entry.kind == TYPE_STREAM and entry.index not in reached and entry.size:
            name = entry.name or f"entry_{entry.index}"
            _add_stream(cfb, sink, f"[orphaned]/{entry.index}-{name}", entry,
                        "not linked from the directory tree (orphaned or deleted)")
    return sink.entries


def info(data: bytes) -> List[Tuple[str, str]]:
    cfb = CompoundFile(data)
    streams = sum(1 for e in cfb.entries if e.kind == TYPE_STREAM)
    storages = sum(1 for e in cfb.entries if e.kind == TYPE_STORAGE)
    rows = [
        ("Version", f"{cfb.major} (minor {cfb.minor:#06x})"),
        ("Sector size", size_text(cfb.sector_size)),
        ("FAT sectors", str(cfb.num_fat)),
        ("Directory entries", str(len(cfb.entries))),
        ("Streams", str(streams)),
        ("Storages", str(storages)),
        ("Mini stream cutoff", size_text(cfb.mini_cutoff)),
    ]
    root = cfb.entries[0]
    if any(root.clsid):
        rows.append(("Root CLSID", format_guid(root.clsid)))
    modified = _filetime(root.modified)
    if modified:
        rows.append(("Root modified", modified))
    with_class = sum(1 for e in cfb.entries[1:] if e.kind == TYPE_STORAGE and any(e.clsid))
    if with_class:
        rows.append(("Storages with a CLSID", str(with_class)))
    reached = cfb.reachable()
    orphans = sum(1 for e in cfb.entries if e.kind == TYPE_STREAM and e.index not in reached)
    if orphans:
        rows.append(("Orphaned streams", str(orphans)))
    decoded: Set[str] = set()  # each property set once, however many directory entries repeat its name
    for path, entry, _problem in cfb.walk():
        if entry is None or entry.name not in (SUMMARY, DOC_SUMMARY) or "/" in path or entry.name in decoded:
            continue
        decoded.add(entry.name)
        try:
            rows.extend(_property_rows(cfb.read_stream(entry, MAX_PROPERTY_STREAM),
                                       _SUMMARY_NAMES if entry.name == SUMMARY else _DOC_SUMMARY_NAMES))
        except ParseError:
            continue
    return rows
