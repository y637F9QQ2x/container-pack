"""Microsoft Cabinet (MS-CAB) archives.

Reference: [MS-CAB] "Cabinet File Format".  ``CFHEADER`` is followed by
``CFFOLDER`` records, ``CFFILE`` records (at ``coffFiles``) and each folder's
``CFDATA`` blocks.  A folder's blocks are concatenated into one uncompressed
stream that the folder's files slice by ``uoffFolderStart``/``cbFile``.

Supported compression: none, MSZIP and LZX.  An MSZIP block is ``CK``
followed by a raw deflate stream that may refer back into the previous
32 KiB of output, so each block is inflated with that history as preset
dictionary.  An LZX folder is one continuous stream across its blocks
(:mod:`.lzx`).  Quantum folders are listed but not decoded: Quantum has no
public specification.  Data-block checksums (``CSUMCompute`` of [MS-CAB])
are verified and mismatches noted.  File dates, times and attributes are
reported in the notes.  Files continued from or into another cabinet of a
spanning set are reported as errors.
"""

from __future__ import annotations

import bisect
import dataclasses
import datetime
import struct
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, List, Optional, Tuple

from . import lzx
from .decompress import inflate
from .errors import LimitError, ParseError
from .limits import DEFAULT_MAX_DECOMP, Budget, Collector, check_cancelled, entry_cap
from .model import Entry
from .names import normalize
from .reader import ByteReader, as_bytes

__all__ = ["NAME", "TITLE", "detect", "extract", "info", "checksum", "parse", "Cabinet"]

NAME = "cab"
TITLE = "Microsoft Cabinet archive"

SIGNATURE = b"MSCF"
FLAG_PREV_CABINET = 0x0001
FLAG_NEXT_CABINET = 0x0002
FLAG_RESERVE_PRESENT = 0x0004
ATTR_READONLY = 0x01
ATTR_HIDDEN = 0x02
ATTR_SYSTEM = 0x04
ATTR_ARCHIVE = 0x20
ATTR_EXEC = 0x40
ATTR_NAME_IS_UTF = 0x80
_ATTRIBUTE_NAMES = ((ATTR_READONLY, "read-only"), (ATTR_HIDDEN, "hidden"), (ATTR_SYSTEM, "system"),
                    (ATTR_EXEC, "executable"))

COMP_NONE = 0
COMP_MSZIP = 1
COMP_QUANTUM = 2
COMP_LZX = 3
COMP_NAMES = MappingProxyType({COMP_NONE: "none", COMP_MSZIP: "MSZIP", COMP_QUANTUM: "Quantum", COMP_LZX: "LZX"})

IFOLD_CONTINUED_FROM_PREV = 0xFFFD
IFOLD_CONTINUED_TO_NEXT = 0xFFFE
IFOLD_CONTINUED_PREV_AND_NEXT = 0xFFFF

MSZIP_FRAME = 32768
HEADER_SIZE = 36
MAX_STRING = 255


def checksum(data: bytes, seed: int = 0) -> int:
    """``CSUMCompute`` of [MS-CAB]: *seed* XORed with every little-endian 32-bit word of *data*.

    The 1-3 bytes left after the last whole word are combined first byte
    highest (``b0 << 16 | b1 << 8 | b2`` for three bytes) and XORed in too.
    A ``CFDATA`` checksum is this over the data with seed 0, then over the
    ``cbData`` and ``cbUncomp`` fields with that result as the seed.
    """
    whole = len(data) - len(data) % 4
    result = seed
    for (word,) in struct.iter_unpack("<I", data[:whole]):
        result ^= word
    result ^= int.from_bytes(data[whole:], "big")
    return result & 0xFFFFFFFF


@dataclass(frozen=True)
class Folder:
    data_offset: int
    num_blocks: int
    compression: int

    @property
    def method(self) -> int:
        return self.compression & 0x000F


@dataclass(frozen=True)
class CabFile:
    name: str
    size: int
    folder_offset: int
    folder: int
    attributes: int
    date: int = 0
    time: int = 0


@dataclass(frozen=True)
class _Block:
    number: int
    body: int  # absolute offset of the payload
    payload: bytes
    start: int  # uncompressed offset of the block inside the folder
    unpacked: int


@dataclass(frozen=True)
class Cabinet:
    version: Tuple[int, int]
    flags: int
    set_id: int
    index: int
    cabinet_size: int
    data_reserve: int
    folders: Tuple[Folder, ...]
    files: Tuple[CabFile, ...]
    prev_cabinet: str
    next_cabinet: str


def detect(data: bytes) -> bool:
    try:
        data = as_bytes(data)
    except TypeError:
        return False
    return len(data) >= HEADER_SIZE and data[:4] == SIGNATURE and data[25] == 1


def _string(reader: ByteReader) -> str:
    return reader.cstring(MAX_STRING).decode("latin-1")


def parse(data: bytes) -> Cabinet:
    """Parse the header, folder and file tables (no data is decompressed)."""
    data = as_bytes(data)
    if not detect(data):
        raise ParseError("not a cabinet (bad MSCF signature or version)")
    reader = ByteReader(data)
    (_sig, _r1, cabinet_size, _r2, files_offset, _r3, minor, major, num_folders, num_files,
     flags, set_id, index) = reader.unpack("<4sIIIIIBBHHHHH")
    header_reserve = folder_reserve = data_reserve = 0
    if flags & FLAG_RESERVE_PRESENT:
        header_reserve, folder_reserve, data_reserve = reader.unpack("<HBB")
        reader.skip(header_reserve)
    prev_cabinet = next_cabinet = ""
    if flags & FLAG_PREV_CABINET:
        prev_cabinet = _string(reader)
        _string(reader)
    if flags & FLAG_NEXT_CABINET:
        next_cabinet = _string(reader)
        _string(reader)
    folders = []
    for _ in range(num_folders):
        offset, blocks, compression = reader.unpack("<IHH")
        reader.skip(folder_reserve)
        folders.append(Folder(offset, blocks, compression))
    if files_offset > reader.size:
        raise ParseError(f"file table offset {files_offset:#x} lies outside the cabinet")
    reader.seek(files_offset)
    files = []
    for _ in range(num_files):
        size, folder_offset, folder, date, time_, attributes = reader.unpack("<IIHHHH")
        raw = reader.cstring(MAX_STRING + 1)
        name = raw.decode("utf-8", errors="replace") if attributes & ATTR_NAME_IS_UTF else raw.decode("latin-1")
        files.append(CabFile(normalize(name, backslash=True), size, folder_offset, folder, attributes, date, time_))
    return Cabinet((major, minor), flags, set_id, index, cabinet_size, data_reserve,
                   tuple(folders), tuple(files), prev_cabinet, next_cabinet)


def _read_blocks(data: bytes, cab: Cabinet, folder: Folder, needed: Optional[int],
                 walked: Optional[List[int]] = None) -> Tuple[List[_Block], List[str]]:
    """The folder's CFDATA blocks (all of them, or until *needed* uncompressed bytes are covered).

    *walked* (``[bytes]``) counts the CFDATA bytes read across the folders of one cabinet: the folders of a
    real cabinet never share data blocks, so more than the cabinet holds means folders overlap.
    """
    notes: List[str] = []
    blocks: List[_Block] = []
    pos = folder.data_offset
    produced = 0
    for number in range(folder.num_blocks):
        check_cancelled()
        if needed is not None and produced >= needed:
            break
        if pos < 0 or pos + 8 + cab.data_reserve > len(data):
            notes.append(f"data block {number} lies outside the file")
            break
        header = pos
        stored_sum, packed, unpacked = struct.unpack_from("<IHH", data, header)
        body = header + 8 + cab.data_reserve
        if packed > len(data) - body:
            notes.append(f"data block {number} is truncated")
            break
        if walked is not None:
            walked[0] += body + packed - header
            if walked[0] > len(data):
                raise ParseError(f"data block {number} overlaps the data of another folder")
        block = data[body:body + packed]
        pos = body + packed
        if stored_sum and checksum(data[header + 4:header + 8], checksum(block)) != stored_sum:
            notes.append(f"checksum mismatch in data block {number}")
        if unpacked == 0:
            notes.append(f"data block {number} continues in the next cabinet")
            break
        blocks.append(_Block(number, body, block, produced, unpacked))
        produced += unpacked
    return blocks, notes


def _folder_stream(data: bytes, cab: Cabinet, folder: Folder, needed: int, budget: Budget,
                   walked: Optional[List[int]] = None) -> Tuple[bytes, List[str], List[_Block]]:
    """Decode a folder until *needed* bytes are available (LZX: the whole folder).

    Stored blocks count against the budget like decompressed ones: the folder stream is a copy.
    """
    method = folder.method
    window = (folder.compression >> 8) & 0x1F
    if method == COMP_LZX:
        blocks, notes = _read_blocks(data, cab, folder, None, walked)
        total = sum(block.unpacked for block in blocks)
        budget.charge_inflate(total, "LZX folder")
        stream = lzx.decompress(b"".join(block.payload for block in blocks), window, total)
        return stream, notes, blocks
    blocks, notes = _read_blocks(data, cab, folder, needed, walked)
    out = bytearray()
    for block in blocks:
        if method == COMP_NONE:
            chunk = block.payload
        else:
            if block.payload[:2] != b"CK":
                raise ParseError(f"MSZIP block {block.number} lacks the CK signature")
            history = bytes(out[-MSZIP_FRAME:])
            chunk, _complete = inflate(block.payload[2:], MSZIP_FRAME, budget, f"MSZIP block {block.number}",
                                       wbits=-15, zdict=history or None)
        if len(chunk) != block.unpacked:
            raise ParseError(f"data block {block.number} produced {len(chunk)} bytes, header says {block.unpacked}")
        if method == COMP_NONE:
            budget.charge_inflate(len(chunk), f"stored data block {block.number}")
        out += chunk
    return bytes(out), notes, blocks


def _dos_time(date: int, time_: int) -> Optional[datetime.datetime]:
    try:
        return datetime.datetime(1980 + (date >> 9), (date >> 5) & 15, date & 31,
                                 time_ >> 11, (time_ >> 5) & 63, (time_ & 31) * 2)
    except ValueError:
        return None


def _file_metadata(item: CabFile) -> Tuple[List[str], Optional[float], Optional[int]]:
    """Notes, modification time and permission bits of one CFFILE record.

    The DOS date and time carry no time zone; like other extractors this
    reads them as local time.
    """
    notes: List[str] = []
    stamp = _dos_time(item.date, item.time)
    mtime: Optional[float] = None
    if stamp is not None:
        try:
            mtime = stamp.timestamp()
        except (OverflowError, OSError, ValueError):  # pragma: no cover - platform limits
            mtime = None
    flags = [name for bit, name in _ATTRIBUTE_NAMES if item.attributes & bit]
    if flags:
        notes.append("attributes: " + ", ".join(flags))
    mode = 0o755 if item.attributes & ATTR_EXEC else (0o444 if item.attributes & ATTR_READONLY else None)
    return notes, mtime, mode


def extract(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP) -> List[Entry]:
    """Every file in the cabinet (stored, MSZIP and LZX folders; Quantum files are listed as not readable)."""
    data = as_bytes(data)
    budget = Budget(max_decomp)
    cab = parse(data)
    sink = Collector(budget, entry_cap(len(data), 17))
    needed: Dict[int, int] = {}
    for item in cab.files:
        if item.folder < len(cab.folders):
            needed[item.folder] = max(needed.get(item.folder, 0), item.folder_offset + item.size)
    streams: Dict[int, Tuple[Optional[bytes], List[str], str, List[_Block]]] = {}
    walked = [0]  # CFDATA bytes read across all folders (see _read_blocks)
    for item in cab.files:
        meta_notes, mtime, mode = _file_metadata(item)
        if item.folder in (IFOLD_CONTINUED_FROM_PREV, IFOLD_CONTINUED_TO_NEXT, IFOLD_CONTINUED_PREV_AND_NEXT):
            sink.fail(item.name, "file is continued in another cabinet of the set", declared_size=item.size,
                      mtime=mtime)
            continue
        if item.folder >= len(cab.folders):
            sink.fail(item.name, f"file refers to missing folder {item.folder}", declared_size=item.size, mtime=mtime)
            continue
        folder = cab.folders[item.folder]
        if item.folder not in streams:
            if folder.method == COMP_QUANTUM:
                streams[item.folder] = (None, [], "Quantum compression is not supported", [])
            elif folder.method not in COMP_NAMES:
                streams[item.folder] = (None, [], f"type {folder.method} compression is not supported", [])
            else:
                try:
                    stream, notes, blocks = _folder_stream(data, cab, folder, needed[item.folder], budget, walked)
                    # only the positions of stored blocks are used later: keep no payload copies
                    kept = [dataclasses.replace(block, payload=b"") for block in blocks] \
                        if folder.method == COMP_NONE else []
                    streams[item.folder] = (stream, notes, "", kept)
                except LimitError:
                    raise
                except ParseError as exc:
                    streams[item.folder] = (None, [], f"folder {item.folder}: {exc}", [])
        stream, notes, problem, blocks = streams[item.folder]
        if stream is None:
            sink.fail(item.name, problem, declared_size=item.size, mtime=mtime)
            continue
        end = item.folder_offset + item.size
        if end > len(stream):
            sink.fail(item.name, f"folder {item.folder} holds {len(stream)} bytes, file needs {end}",
                      "; ".join(notes), declared_size=item.size, mtime=mtime)
            continue
        offset = None
        if folder.method == COMP_NONE and blocks:
            # block starts are cumulative: only the last block starting at or before the file can hold it
            index = bisect.bisect_right(blocks, item.folder_offset, key=lambda block: block.start) - 1
            if index >= 0:
                block = blocks[index]
                if end <= block.start + block.unpacked:
                    offset = block.body + item.folder_offset - block.start
        sink.add(item.name, stream[item.folder_offset:end], offset, "; ".join(notes + meta_notes), mtime=mtime,
                 mode=mode)
    return sink.entries


def info(data: bytes) -> List[Tuple[str, str]]:
    cab = parse(data)
    methods = sorted({COMP_NAMES.get(f.method, f"type {f.method}") for f in cab.folders})
    rows = [
        ("Version", f"{cab.version[0]}.{cab.version[1]}"),
        ("Folders", str(len(cab.folders))),
        ("Files", str(len(cab.files))),
        ("Compression", ", ".join(methods) or "none"),
        ("Set ID / index", f"{cab.set_id} / {cab.index}"),
    ]
    if cab.prev_cabinet:
        rows.append(("Previous cabinet", cab.prev_cabinet))
    if cab.next_cabinet:
        rows.append(("Next cabinet", cab.next_cabinet))
    return rows
