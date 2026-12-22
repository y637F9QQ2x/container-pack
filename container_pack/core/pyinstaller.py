"""PyInstaller CArchive ("PKG") packages, usually appended to a bootloader executable.

The CArchive and ZlibArchive (PYZ) formats are described in the "Advanced
Topics" chapter of the PyInstaller manual; the byte layout below is the one
of the archives PyInstaller writes.  No PyInstaller code is used.  The
archive ends with a cookie:

* PyInstaller >= 2.1: ``!8sIIii64s`` -- magic ``MEI\\014\\013\\012\\013\\016``,
  package length, TOC offset, TOC length, Python version, Python library name;
* PyInstaller 2.0: ``!8sIIii`` (no library name).

The package starts ``package length`` bytes before the end of the cookie.
Each TOC entry is ``!IIIIBc`` (entry length, data offset, stored length,
uncompressed length, compression flag, type code) followed by the
NUL-padded name.  Compressed entries are zlib streams.  The magic is
searched from the end of the file; a candidate whose TOC does not fit is
skipped.

What the entries become (the same output layout pyinstxtractor uses, so
existing decompiler workflows apply):

* scripts (``s``) and modules (``m``/``M``), stored as bare marshalled code
  objects since PyInstaller 5.3, get a ``.pyc`` header and suffix so
  decompilers accept them;
* a PYZ archive (``z``) is listed as is *and* unpacked: its marshalled TOC
  is read by a restricted marshal reader (lists, tuples, dicts, strings,
  integers -- nothing that executes), and every module becomes
  ``<archive>_extracted/<dotted/name>.pyc``.  PYZ entries encrypted with
  ``--key`` (PyInstaller 4.0-5.x, AES-128-CTR) are decrypted with the key
  found in the ``pyimod00_crypto_key`` module;
* symbolic links (``n``, PyInstaller 6) and runtime options / dependency
  references (``o``, ``d``) are listed but not extracted.
"""

from __future__ import annotations

import re
import struct
import zlib
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, List, Optional, Set, Tuple

from . import aes
from .decompress import inflate
from .errors import Cancelled, LimitError, ParseError
from .limits import DEFAULT_MAX_DECOMP, Budget, Collector, check_cancelled, entry_cap, size_text
from .model import Entry
from .names import printable
from .reader import as_bytes, rfind

__all__ = ["NAME", "TITLE", "detect", "extract", "info", "find_archive", "Archive", "TocEntry", "MAGIC",
           "read_pyz", "PyzEntry", "pyc_header", "unmarshal"]

NAME = "pyinstaller"
TITLE = "PyInstaller archive"

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE_V20 = struct.Struct("!8sIIii")
COOKIE_V21 = struct.Struct("!8sIIii64s")
TOC_ENTRY = struct.Struct("!IIIIBc")
MAX_CANDIDATES = 32
PYZ_MAGIC = b"PYZ\x00"
PYZ_MODULE, PYZ_PACKAGE, PYZ_DATA, PYZ_NAMESPACE = 0, 1, 2, 3
CRYPTO_KEY_MODULE = "pyimod00_crypto_key"
MAX_MARSHAL_DEPTH = 32
#: Distinct ``--key`` candidates tried (a real crypto-key module holds one key).
MAX_KEY_CANDIDATES = 64
#: Encrypted PYZ entries for which no candidate worked before the key search is given up.
MAX_KEY_SEARCHES = 8
#: Encrypted bytes (16-byte counter block included) decrypted to test a key candidate.
KEY_TEST_BYTES = 16 + 1024
#: ``pyc`` magic numbers (little-endian 16-bit value before ``\r\n``) by Python version.
PYC_MAGIC = MappingProxyType({
    (3, 6): 3379, (3, 7): 3394, (3, 8): 3413, (3, 9): 3425, (3, 10): 3439, (3, 11): 3495, (3, 12): 3531,
    (3, 13): 3571, (3, 14): 3627,
})
_KEY_CANDIDATE = re.compile(rb"[\x5a\x7a\xda\xfa]\x10([\x20-\x7e]{16})|[\x41\x61\x74\x75\xc1\xe1\xf4\xf5]"
                            rb"\x10\x00\x00\x00([\x20-\x7e]{16})")

TYPE_CODES = MappingProxyType({
    "b": "binary",
    "d": "dependency",
    "z": "PYZ archive",
    "Z": "zip archive",
    "M": "Python package",
    "m": "Python module",
    "s": "Python script",
    "x": "data",
    "o": "runtime option",
    "l": "splash resources",
    "n": "symbolic link",
})


@dataclass(frozen=True)
class TocEntry:
    name: str
    offset: int  # absolute
    stored_size: int
    size: int
    compressed: int
    type_code: str


@dataclass(frozen=True)
class Archive:
    cookie_offset: int
    cookie_size: int
    package_offset: int
    package_length: int
    python_version: int
    python_library: str
    entries: Tuple[TocEntry, ...]

    @property
    def python_text(self) -> str:
        version = self.python_version
        major, minor = (version // 100, version % 100) if version >= 100 else (version // 10, version % 10)
        return f"{major}.{minor}"


def _toc(data: bytes, start: int, length: int, package: int) -> Tuple[TocEntry, ...]:
    entries: List[TocEntry] = []
    pos = start
    end = start + length
    cap = entry_cap(length, TOC_ENTRY.size)
    while pos < end:
        if not (len(entries) + 1) & 0xFFF:
            check_cancelled()
        if end - pos < TOC_ENTRY.size or len(entries) >= cap:
            raise ParseError("truncated TOC entry")
        entry_len, offset, stored, size, flag, code = TOC_ENTRY.unpack_from(data, pos)
        if entry_len < TOC_ENTRY.size or entry_len > end - pos:
            raise ParseError(f"invalid TOC entry length {entry_len}")
        raw = data[pos + TOC_ENTRY.size:pos + entry_len]
        nul = raw.find(b"\x00")
        name = (raw if nul < 0 else raw[:nul]).decode("utf-8", errors="replace")
        entries.append(TocEntry(name, package + offset, stored, size, flag, code.decode("latin-1")))
        pos += entry_len
    return tuple(entries)


def _candidate(data: bytes, pos: int, tried: Set[Tuple[int, int, int]], work: List[int]) -> Optional[Archive]:
    """The archive whose cookie is at *pos*, or ``None``.

    *tried* holds the ``(toc_start, toc_len, package)`` triples that already
    failed (many cookies may point at one TOC) and ``work[0]`` the TOC bytes
    every candidate together may still parse.
    """
    for layout, cookie in ((21, COOKIE_V21), (20, COOKIE_V20)):
        if pos + cookie.size > len(data):
            continue
        fields = cookie.unpack_from(data, pos)
        _magic, package_len, toc_offset, toc_len, pyvers = fields[:5]
        library = b""
        if layout == 21:
            library = fields[5].split(b"\x00", 1)[0]
            if b"python" not in library.lower():
                continue
        package = pos + cookie.size - package_len
        if package < 0 or toc_len < 0:
            continue
        toc_start = package + toc_offset
        if toc_start < package or toc_start + toc_len > pos:
            continue
        key = (toc_start, toc_len, package)
        if key in tried:
            continue
        if toc_len > work[0]:
            raise ParseError("PyInstaller cookies reference more TOC data than the file holds")
        work[0] -= toc_len
        try:
            entries = _toc(data, toc_start, toc_len, package)
        except ParseError:
            tried.add(key)
            continue
        return Archive(pos, cookie.size, package, package_len, pyvers,
                       library.decode("latin-1"), entries)
    return None


def find_archive(data: bytes) -> Archive:
    """Locate the last valid cookie (searching backwards) and parse its TOC."""
    data = as_bytes(data)
    end = len(data)
    tried: Set[Tuple[int, int, int]] = set()
    work = [2 * len(data) + (1 << 20)]  # TOC bytes all candidates may parse together
    for _ in range(MAX_CANDIDATES):
        pos = rfind(data, MAGIC, 0, end)  # windowed: no single search over the whole file
        if pos < 0:
            break
        archive = _candidate(data, pos, tried, work)
        if archive is not None:
            return archive
        end = pos + len(MAGIC) - 1
    raise ParseError("no PyInstaller archive cookie found")


def detect(data: bytes) -> bool:
    try:
        find_archive(data)
    except Cancelled:
        raise
    except (ParseError, TypeError):
        return False
    return True


# -- restricted marshal reader -------------------------------------------------------


class _Unmarshal:
    """Reads the subset of the marshal format a PYZ table of contents uses; anything else is refused."""

    def __init__(self, data: bytes, pos: int) -> None:
        self.data = data
        self.pos = pos
        self.refs: List[object] = []
        self.budget = max(16, len(data) - pos)
        # characters/bytes (strings) or items (scalars) that back-references repeat, charged against the budget
        self.shared = 0

    def _take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise ParseError("truncated marshal data in the PYZ table of contents")
        chunk = self.data[self.pos:self.pos + count]
        self.pos += count
        return chunk

    def _u32(self) -> int:
        return struct.unpack("<I", self._take(4))[0]

    def _count(self) -> int:
        count = self._u32()
        if count > self.budget:
            raise ParseError("marshal container larger than its data")
        return count

    def load(self, depth: int = 0) -> object:
        if depth > MAX_MARSHAL_DEPTH:
            raise ParseError("marshal data nests too deeply")
        code = self._take(1)[0]
        flag = code & 0x80
        kind = chr(code & 0x7F)
        slot = -1
        if flag:
            slot = len(self.refs)
            self.refs.append(None)
        value: object
        if kind == "N":
            value = None
        elif kind in "TF":
            value = kind == "T"
        elif kind == "i":
            value = struct.unpack("<i", self._take(4))[0]
        elif kind == "l":
            size = struct.unpack("<i", self._take(4))[0]
            if abs(size) > 64:
                raise ParseError("marshal integer is too large")
            digits = struct.unpack(f"<{abs(size)}H", self._take(2 * abs(size)))
            magnitude = 0
            for digit in reversed(digits):
                magnitude = (magnitude << 15) | digit
            value = -magnitude if size < 0 else magnitude
        elif kind in "uta":
            raw = self._take(self._count())
            value = raw.decode("utf-8", errors="replace") if kind in "ut" else raw.decode("latin-1")
        elif kind == "A":
            value = self._take(self._count()).decode("latin-1")
        elif kind in "zZ":
            value = self._take(self._take(1)[0]).decode("latin-1")
        elif kind == "s":
            value = self._take(self._count())
        elif kind in "()[":
            count = self._take(1)[0] if kind == ")" else self._count()
            items = [self.load(depth + 1) for _ in range(count)]
            value = items if kind == "[" else tuple(items)
        elif kind == "{":
            mapping = {}
            while True:
                if self.pos < len(self.data) and self.data[self.pos] == 0x30:  # TYPE_NULL ends the dict
                    self.pos += 1
                    break
                key = self.load(depth + 1)
                if isinstance(key, (list, dict)):
                    raise ParseError("unhashable marshal dict key")
                mapping[key] = self.load(depth + 1)
                if len(mapping) > self.budget:
                    raise ParseError("marshal dict larger than its data")
            value = mapping
        elif kind == "r":
            index = self._u32()
            if index >= len(self.refs) or self.refs[index] is None:
                raise ParseError("invalid marshal back-reference")
            value = self.refs[index]
            # A shared container would let a few bytes per level build arbitrarily deep chains and exponential
            # DAGs (hash() and str() recurse through them in C); a real PYZ table only shares scalars.
            if isinstance(value, (tuple, list, dict)):
                raise ParseError("marshal back-reference to a container in the PYZ table of contents")
            self.shared += len(value) if isinstance(value, (str, bytes)) else 1
            if self.shared > self.budget:
                raise ParseError("marshal back-references repeat more data than the PYZ table of contents holds")
        else:
            raise ParseError(f"unsupported marshal type {kind!r} in the PYZ table of contents")
        if slot >= 0:
            self.refs[slot] = value
        return value


def unmarshal(data: bytes, pos: int = 0) -> object:
    """Decode one marshal value made of ``None``/bools/ints/strings/bytes/tuples/lists/dicts."""
    return _Unmarshal(as_bytes(data), pos).load()


# -- PYZ archives -------------------------------------------------------------------------


@dataclass(frozen=True)
class PyzEntry:
    name: str
    typecode: int
    offset: int  # relative to the PYZ start
    length: int


def read_pyz(blob: bytes) -> Tuple[bytes, bool, Tuple[PyzEntry, ...]]:
    """``(pyc magic, encrypted flag, entries)`` of a PYZ archive."""
    blob = as_bytes(blob)
    if len(blob) < 12 or blob[:4] != PYZ_MAGIC:
        raise ParseError("not a PYZ archive")
    magic = blob[4:8]
    toc_offset = struct.unpack_from("!i", blob, 8)[0]
    encrypted = len(blob) > 12 and blob[12] == 1
    if not 12 <= toc_offset < len(blob):
        raise ParseError("PYZ table of contents lies outside the archive")
    toc = unmarshal(blob, toc_offset)
    items = list(toc.items()) if isinstance(toc, dict) else toc
    if not isinstance(items, list):
        raise ParseError("PYZ table of contents is not a list")
    entries = []
    for item in items:
        if not (isinstance(item, (tuple, list)) and len(item) == 2 and isinstance(item[1], (tuple, list))
                and len(item[1]) == 3 and all(isinstance(v, int) for v in item[1])):
            raise ParseError("malformed PYZ table of contents entry")
        name, (typecode, offset, length) = item
        if isinstance(name, bytes):
            name = name.decode("utf-8", errors="replace")
        if not isinstance(name, str):
            raise ParseError("PYZ table of contents entry name is not a string")
        entries.append(PyzEntry(name, typecode, offset, length))
    return magic, encrypted, tuple(entries)


def pyc_header(magic: bytes, python_version: Tuple[int, int]) -> bytes:
    """The ``.pyc`` header for *magic* (16 bytes from Python 3.7, 12 for 3.3-3.6, 8 before)."""
    if python_version >= (3, 7):
        return magic + bytes(12)
    if python_version >= (3, 3):
        return magic + bytes(8)
    return magic + bytes(4)


def _version(archive: Archive) -> Tuple[int, int]:
    version = archive.python_version
    return (version // 100, version % 100) if version >= 100 else (version // 10, version % 10)


def _magic_for(version: Tuple[int, int]) -> Optional[bytes]:
    number = PYC_MAGIC.get(version)
    return number.to_bytes(2, "little") + b"\r\n" if number is not None else None


def _key_candidates(module: bytes) -> List[bytes]:
    """Distinct 16-character string constants of a crypto-key module (at most :data:`MAX_KEY_CANDIDATES`)."""
    found: Dict[bytes, None] = {}
    for match in _KEY_CANDIDATE.finditer(module):
        found.setdefault(match.group(1) or match.group(2), None)
        if len(found) >= MAX_KEY_CANDIDATES:
            break
    return list(found)


def _decrypt(blob: bytes, key: bytes) -> bytes:
    return aes.ctr_xcrypt(key, blob[:16], blob[16:])


def _pyz_entries(sink: Collector, budget: Budget, label: str, blob: bytes, version: Tuple[int, int],
                 keys: List[bytes]) -> Tuple[Optional[bytes], int]:
    """Unpack one PYZ archive into *sink*; returns (its pyc magic, entries added)."""
    try:
        magic, encrypted, entries = read_pyz(blob)
    except ParseError as exc:
        sink.fail(label + "_extracted/", f"PYZ archive not unpacked: {exc}")
        return None, 0
    header = pyc_header(magic, version)
    key: Optional[bytes] = None
    failed_searches = 0  # encrypted entries no candidate decrypted
    added = 0
    consumed = 0  # bytes of the archive the entries processed so far cover (a real PYZ stores each once)
    for item in entries:
        if item.typecode in (PYZ_PACKAGE, PYZ_NAMESPACE):
            path = item.name.replace(".", "/") + "/__init__.pyc"
        elif item.typecode == PYZ_DATA:
            path = item.name.replace("\\", "/")
        else:
            path = item.name.replace(".", "/") + ".pyc"
        name = f"{label}_extracted/{path}"
        added += 1
        if item.offset < 0 or item.length < 0 or item.offset + item.length > len(blob):
            sink.fail(name, "data lies outside the PYZ archive", declared_size=item.length)
            continue
        if item.length > len(blob) - consumed:
            sink.fail(name, "data overlaps other entries (the table references more bytes than the archive holds)",
                      declared_size=item.length)
            continue
        consumed += item.length
        stored = blob[item.offset:item.offset + item.length]
        note = "encrypted with --key; decrypted" if encrypted else ""
        if encrypted:
            if key is None and failed_searches < MAX_KEY_SEARCHES:
                key = next((k for k in keys if _decrypts(stored, k)), None)
                if key is None:
                    failed_searches += 1
            if key is None:
                sink.fail(name, "encrypted (PyInstaller --key) and no working key was found in "
                          f"{CRYPTO_KEY_MODULE}", declared_size=item.length)
                continue
            if len(stored) < 16:
                sink.fail(name, "encrypted entry shorter than its 16-byte IV", declared_size=item.length)
                continue
            stored = _decrypt(stored, key)
        try:
            # one byte above the room: output past it is a limit hit (LimitError), not corrupt data
            raw, complete = inflate(stored, budget.inflate_room + 1, budget, name, wbits=15)
        except LimitError:
            raise
        except ParseError as exc:
            sink.fail(name, str(exc), declared_size=item.length)
            continue
        if not complete:
            sink.fail(name, "truncated zlib data", declared_size=item.length)
            continue
        sink.add(name, raw if item.typecode == PYZ_DATA else header + raw, None, note)
    return magic, added


def _decrypts(stored: bytes, key: bytes) -> bool:
    if len(stored) < 18:
        return False
    try:
        # CTR: a prefix decrypts to the same leading plaintext, and 1 KiB is ample for 64 bytes of zlib output
        zlib.decompressobj().decompress(_decrypt(stored[:KEY_TEST_BYTES], key), 64)
    except zlib.error:
        return False
    return True


def extract(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP) -> List[Entry]:
    """Every TOC entry's data (decompressed), ``.pyc`` files for code, and the unpacked PYZ archives."""
    data = as_bytes(data)
    budget = Budget(max_decomp)
    archive = find_archive(data)
    version = _version(archive)
    sink = Collector(budget, entry_cap(len(data), 8))
    blobs: List[Tuple[TocEntry, str, bytes]] = []
    referenced = 0  # bytes of the package the entries cover: a real CArchive stores each entry's data once
    held = 0  # bytes of stored entries copied into blobs (checked against the limit before each copy)
    for item in archive.entries:
        name = item.name or "unnamed"
        kind = TYPE_CODES.get(item.type_code, f"type {item.type_code!r}")
        if item.offset < archive.package_offset or item.stored_size > archive.cookie_offset - item.offset:
            sink.fail(name, f"data at {item.offset:#x} (+{item.stored_size:#x}) lies outside the package", kind,
                      declared_size=item.size)
            continue
        if item.stored_size > archive.package_length - referenced:
            sink.fail(name, "data overlaps other entries (the TOC references more bytes than the package holds)",
                      kind, declared_size=item.size)
            continue
        referenced += item.stored_size
        if item.compressed == 0:
            budget.require_output(held + item.stored_size, name)
            held += item.stored_size
            blobs.append((item, name, data[item.offset:item.offset + item.stored_size]))
            continue
        stored = data[item.offset:item.offset + item.stored_size]
        if item.compressed != 1:
            sink.fail(name, f"unknown compression flag {item.compressed}", kind, declared_size=item.size)
            continue
        try:
            blob, complete = inflate(stored, item.size, budget, name, wbits=15)
        except LimitError:
            raise
        except ParseError as exc:
            sink.fail(name, str(exc), kind, declared_size=item.size)
            continue
        if len(blob) != item.size or not complete:
            sink.fail(name, f"zlib data decompressed to {len(blob)} of {item.size} bytes", kind,
                      declared_size=item.size)
            continue
        blobs.append((item, name, blob))
    # the pyc magic: from a PYZ archive, else from a module that kept its header, else from the version
    magic: Optional[bytes] = None
    for item, _name, blob in blobs:
        if item.type_code in "zZ" and blob[:4] == PYZ_MAGIC and blob[6:8] == b"\r\n":
            magic = blob[4:8]
            break
        if item.type_code in "mM" and blob[2:4] == b"\r\n":
            magic = blob[:4]
    magic = magic or _magic_for(version)
    keys: List[bytes] = []
    seen: Set[bytes] = set()
    for item, _name, blob in blobs:
        if item.name != CRYPTO_KEY_MODULE or len(keys) >= MAX_KEY_CANDIDATES:
            continue
        for key in _key_candidates(blob):
            if key not in seen and len(keys) < MAX_KEY_CANDIDATES:
                seen.add(key)
                keys.append(key)
    for item, name, blob in blobs:
        kind = TYPE_CODES.get(item.type_code, f"type {item.type_code!r}")
        offset = item.offset if item.compressed == 0 else None
        code = item.type_code
        if code == "n":
            target = blob.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            sink.fail(name, f"symbolic link to {printable(target)}", kind)
        elif code in ("o", "d"):
            sink.fail(name, "runtime option (not a file)" if code == "o" else "dependency reference (not a file)",
                      kind)
        elif code in ("s", "m", "M"):
            if blob[2:4] == b"\r\n":  # a module that kept its pyc header (PyInstaller < 5.3)
                sink.add(name + ".pyc", blob, offset, kind)
            elif magic is None:
                sink.add(name, blob, offset, kind + "; bare code object (Python version unknown, no pyc header added)")
            else:
                sink.add(name + ".pyc", pyc_header(magic, version) + blob, None, kind + "; pyc header added")
        else:
            sink.add(name, blob, offset, kind)
            if code in ("z", "Z") and blob[:4] == PYZ_MAGIC:
                _pyz_entries(sink, budget, name, blob, version, keys)
    return sink.entries


def info(data: bytes) -> List[Tuple[str, str]]:
    archive = find_archive(data)
    rows = [
        ("Cookie", "PyInstaller 2.1+" if archive.cookie_size == COOKIE_V21.size else "PyInstaller 2.0"),
        ("Package offset", f"{archive.package_offset:#x}"),
        ("Package length", size_text(archive.package_length)),
        ("Python version", archive.python_text),
        ("TOC entries", str(len(archive.entries))),
    ]
    if archive.python_library:
        rows.append(("Python library", archive.python_library))
    if any(entry.name == CRYPTO_KEY_MODULE for entry in archive.entries):
        rows.append(("Bytecode encryption", f"yes (--key; the key is read from {CRYPTO_KEY_MODULE})"))
    return rows
