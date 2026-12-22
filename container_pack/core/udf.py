"""UDF (ECMA-167 / OSTA UDF 1.02-2.60) file systems, as found on DVD, Blu-ray and Windows installation media.

Reference: ECMA-167 3rd edition and the OSTA UDF specification 2.60.  The
volume recognition sequence (``BEA01``, ``NSR02``/``NSR03``, ``TEA01``)
starts at byte 32768; the anchor volume descriptor pointer (tag 2) sits at
logical sector 256 (or at the last sector).  The volume descriptor sequence
it points to holds the partition descriptors (tag 5) and the logical volume
descriptor (tag 6) whose partition maps translate a logical block address
``(block, partition reference)`` into a sector.  Type 1 maps address a
physical partition directly; the type 2 *metadata partition* of UDF 2.50+
is the content of a metadata file whose own extents live in the physical
partition; virtual partitions (write-once media) are mapped through the
UDF 2.00+ virtual allocation table found at the end of the image.
Sparable partitions are read like type 1 (packet remapping is not
applied).

The file set descriptor names the root directory's ICB.  File entries (tag
261) and extended file entries (tag 266) carry short, long or extended
allocation descriptors or embedded data; allocation extent descriptors
(tag 258) continue long lists.  Directories are sequences of file
identifier descriptors (tag 257) with OSTA CS0 names (8- or 16-bit).
Descriptor tag checksums are verified; extents are bounds-checked and
unrecorded extents become zeros only within the output budget.

Sector sizes of 2048, 512, 1024 and 4096 bytes are recognised.
"""

from __future__ import annotations

import bisect
import datetime
import struct
from dataclasses import dataclass, field
from itertools import accumulate
from types import MappingProxyType
from typing import Dict, List, Optional, Set, Tuple

from .errors import LimitError, ParseError
from .limits import MAX_DEPTH, MAX_ENTRIES, Budget, Collector, check_cancelled
from .names import join, printable

__all__ = ["detect", "parse", "Volume", "extract_into", "count_files", "BLOCK_SIZES"]

BLOCK_SIZES = (2048, 512, 1024, 4096)
VRS_START = 32768
TAG_PVD, TAG_AVDP, TAG_VDP, TAG_PD, TAG_LVD, TAG_TD = 1, 2, 3, 5, 6, 8
TAG_FSD, TAG_FID, TAG_AED, TAG_FE, TAG_EFE = 256, 257, 258, 261, 266
FT_DIRECTORY, FT_FILE, FT_SYMLINK = 4, 5, 12
_SPECIAL = MappingProxyType({6: "block device", 7: "character device", 9: "FIFO", 10: "socket"})
FID_HIDDEN, FID_DIRECTORY, FID_DELETED, FID_PARENT = 1, 2, 4, 8
MAX_VDS = 512
MAX_EXTENTS = 1 << 16
MAX_AED_HOPS = 64


def _tag_ok(raw: bytes) -> bool:
    if len(raw) < 16:
        return False
    return (sum(raw[0:4]) + sum(raw[5:16])) & 0xFF == raw[4]


def _cs0(raw: bytes) -> str:
    """An OSTA CS0 d-string (compression id 8: one byte per character, 16: UTF-16BE)."""
    if not raw:
        return ""
    kind = raw[0]
    if kind in (8, 254):
        return raw[1:].decode("latin-1")
    if kind in (16, 255):
        return raw[1:len(raw) - ((len(raw) - 1) % 2)].decode("utf-16-be", errors="replace")
    return raw[1:].decode("latin-1")


def _dstring(raw: bytes) -> str:
    """A fixed-length dstring field (last byte = used length)."""
    if not raw:
        return ""
    used = raw[-1]
    return _cs0(raw[:min(used, len(raw) - 1)]).rstrip("\x00 ")


def _timestamp(raw: bytes) -> Optional[float]:
    if len(raw) < 12:
        return None
    kind_zone, year, month, day, hour, minute, second, centi, hundred, micro = struct.unpack("<HhBBBBBBBB", raw)
    zone = kind_zone & 0x0FFF
    if zone & 0x800:
        zone -= 0x1000
    offset = 0 if zone == -2047 or not -1440 <= zone <= 1440 else zone
    try:
        stamp = datetime.datetime(year, month, day, hour, minute, second,
                                  min(999999, centi * 10000 + hundred * 100 + micro), datetime.timezone.utc)
        return (stamp - datetime.timedelta(minutes=offset)).timestamp()
    except (ValueError, OverflowError):  # out-of-range fields, or a zone pushing year 1 / 9999 out of range
        return None


def _mode(permissions: int) -> int:
    """POSIX permission bits from UDF permissions (owner bits 10-14, group 5-9, other 0-4)."""
    return (((permissions >> 10) & 7) << 6) | (((permissions >> 5) & 7) << 3) | (permissions & 7)


@dataclass
class _Partition:
    kind: str  # "physical", "metadata", "sparable", "virtual"
    number: int
    metadata_file: int = 0
    table: Optional[bytes] = None  # virtual allocation table (virtual partitions): little-endian 32-bit entries


@dataclass
class _Node:
    """A parsed file entry."""

    file_type: int
    size: int
    extents: List[Tuple[int, int, int]]  # (absolute byte offset or -1 for zeros, length, kind)
    embedded: Optional[bytes]
    mtime: Optional[float]
    mode: int
    location: int  # absolute byte offset of the entry (loop detection)
    embedded_at: Optional[int] = None  # absolute offset of embedded data


@dataclass
class Volume:
    block_size: int
    revision: str
    volume_id: str
    logical_volume_id: str
    partitions: Dict[int, int]  # partition number -> starting sector
    maps: List[_Partition]
    root: Tuple[int, int]  # lb_addr of the root directory ICB
    notes: List[str] = field(default_factory=list)


def _vrs(data: bytes) -> Optional[str]:
    """``NSR02``/``NSR03`` when a UDF volume recognition sequence is present."""
    found = None
    beginning = False
    for step in (2048, 4096):
        for index in range(32):
            pos = VRS_START + index * step
            ident = data[pos + 1:pos + 6]
            if len(ident) < 5:
                break
            if ident == b"BEA01":
                beginning = True
            elif ident in (b"NSR02", b"NSR03") and beginning:
                found = ident.decode("ascii")
            elif ident == b"TEA01":
                break
            elif ident not in (b"CD001", b"CDW02", b"BOOT2"):
                break
        if found:
            return found
    return None


def _anchor(data: bytes) -> Optional[Tuple[int, bytes]]:
    for block_size in BLOCK_SIZES:
        total = len(data) // block_size
        for sector in (256, total - 1, total - 257):
            if sector < 256:
                continue
            pos = sector * block_size
            raw = data[pos:pos + 512]
            if len(raw) >= 32 and struct.unpack_from("<H", raw)[0] == TAG_AVDP and _tag_ok(raw) \
                    and struct.unpack_from("<I", raw, 12)[0] == sector:
                return block_size, raw
    return None


def detect(data: bytes) -> bool:
    """True when *data* holds a UDF volume recognition sequence and an anchor."""
    try:
        return _vrs(data) is not None and _anchor(data) is not None
    except (TypeError, struct.error):
        return False


class _Reader:
    def __init__(self, data: bytes, volume: Volume, budget: Budget) -> None:
        self.data = data
        self.volume = volume
        self.budget = budget
        self.bs = volume.block_size
        # per metadata partition: the metadata file's extents, and (those extents, the position each starts at)
        self._meta_extents: Dict[int, List[Tuple[int, int, int]]] = {}
        self._meta_starts: Dict[int, Tuple[List[Tuple[int, int, int]], List[int]]] = {}

    # -- addressing ---------------------------------------------------------

    def physical(self, partition_ref: int, block: int) -> int:
        """Absolute byte offset of logical block *block* of partition map *partition_ref*."""
        maps = self.volume.maps
        if not 0 <= partition_ref < len(maps):
            raise ParseError(f"UDF: partition reference {partition_ref} has no partition map")
        part = maps[partition_ref]
        if part.kind == "virtual":
            if part.table is None:
                raise ParseError("UDF: virtual partition without a virtual allocation table")
            if 4 * block + 4 > len(part.table):
                raise ParseError(f"UDF: virtual block {block} is not mapped")
            mapped = struct.unpack_from("<I", part.table, 4 * block)[0]
            if mapped == 0xFFFFFFFF:
                raise ParseError(f"UDF: virtual block {block} is not mapped")
            block = mapped
        if part.kind == "metadata":
            return self._metadata_offset(partition_ref, part, block)
        start = self.volume.partitions.get(part.number)
        if start is None:
            raise ParseError(f"UDF: partition {part.number} has no partition descriptor")
        return (start + block) * self.bs

    def _metadata_offset(self, ref: int, part: _Partition, block: int) -> int:
        extents = self._meta_extents.get(ref)
        if extents is None:
            physical = next((i for i, p in enumerate(self.volume.maps)
                             if p.kind in ("physical", "sparable") and p.number == part.number), None)
            if physical is None:
                raise ParseError("UDF: metadata partition without a physical partition")
            node = self.node(physical, part.metadata_file)
            extents = node.extents
            self._meta_extents[ref] = extents
        cached = self._meta_starts.get(ref)
        if cached is None or cached[0] is not extents:
            cached = (extents, list(accumulate((length for _offset, length, _kind in extents), initial=0))[:-1])
            self._meta_starts[ref] = cached
        starts = cached[1]
        wanted = block * self.bs
        # extent lengths are never 0, so the starts increase strictly: a binary search finds the extent
        index = bisect.bisect_right(starts, wanted) - 1
        if index >= 0:
            offset, length, _kind = extents[index]
            position = starts[index]
            if wanted < position + length:
                if offset < 0:
                    raise ParseError("UDF: metadata block lies in an unrecorded extent")
                return offset + wanted - position
        raise ParseError(f"UDF: metadata block {block} lies outside the metadata file")

    def tagged(self, offset: int, length: int, what: str) -> bytes:
        raw = self.data[offset:offset + length]
        if len(raw) < 16 or offset < 0:
            raise ParseError(f"UDF: {what} at {offset:#x} lies outside the image")
        if not _tag_ok(raw):
            raise ParseError(f"UDF: {what} at {offset:#x} has a bad descriptor tag")
        return raw

    # -- file entries ---------------------------------------------------------

    def node(self, partition_ref: int, block: int) -> _Node:
        offset = self.physical(partition_ref, block)
        raw = self.tagged(offset, self.bs, "file entry")
        tag = struct.unpack_from("<H", raw)[0]
        if tag == TAG_FE:
            base, size_off, mtime_off = 176, 56, 84
        elif tag == TAG_EFE:
            base, size_off, mtime_off = 216, 56, 92
        else:
            raise ParseError(f"UDF: expected a file entry at {offset:#x}, found tag {tag}")
        if len(raw) < base:
            raise ParseError("UDF: truncated file entry")
        file_type = raw[27]
        flags = struct.unpack_from("<H", raw, 34)[0]
        permissions = struct.unpack_from("<I", raw, 44)[0]
        size = struct.unpack_from("<Q", raw, size_off)[0]
        ea_len, ad_len = struct.unpack_from("<II", raw, base - 8)
        start = base + ea_len
        if start > len(raw) or ad_len > len(raw) - start:
            raise ParseError("UDF: allocation descriptors run past the file entry")
        area = raw[start:start + ad_len]
        node = _Node(file_type, size, [], None, _timestamp(raw[mtime_off:mtime_off + 12]), _mode(permissions), offset)
        kind = flags & 7
        if kind == 3:
            node.embedded = area[:size]
            node.embedded_at = offset + start
            return node
        node.extents = self._extents(area, kind, partition_ref)
        return node

    def _extents(self, area: bytes, kind: int, partition_ref: int) -> List[Tuple[int, int, int]]:
        extents: List[Tuple[int, int, int]] = []
        hops = 0
        while True:
            size = {0: 8, 1: 16, 2: 20}.get(kind)
            if size is None:
                raise ParseError(f"UDF: unknown allocation descriptor type {kind}")
            next_area = None
            for pos in range(0, len(area) - size + 1, size):
                raw_length = struct.unpack_from("<I", area, pos)[0]
                length = raw_length & 0x3FFFFFFF
                extent_type = raw_length >> 30
                if length == 0:
                    break
                if kind == 0:
                    block, ref = struct.unpack_from("<I", area, pos + 4)[0], partition_ref
                elif kind == 1:
                    block, ref = struct.unpack_from("<IH", area, pos + 4)
                else:
                    block, ref = struct.unpack_from("<IH", area, pos + 12)
                if extent_type == 3:  # continuation: the next allocation extent descriptor
                    next_area = (ref, block, length)
                    break
                if extent_type == 0:
                    offset = self.physical(ref, block)
                    if offset > len(self.data) or length > len(self.data) - offset:
                        raise ParseError(f"UDF: extent at {offset:#x} (+{length:#x}) lies outside the image")
                    extents.append((offset, length, 0))
                else:
                    extents.append((-1, length, extent_type))
                if len(extents) > MAX_EXTENTS:
                    raise ParseError("UDF: too many extents")
            if next_area is None:
                return extents
            hops += 1
            if hops > MAX_AED_HOPS:
                raise ParseError("UDF: allocation extent chain is too long")
            ref, block, length = next_area
            offset = self.physical(ref, block)
            raw = self.tagged(offset, max(24, min(length, self.bs)), "allocation extent descriptor")
            if struct.unpack_from("<H", raw)[0] != TAG_AED:
                raise ParseError("UDF: broken allocation extent chain")
            if len(raw) < 24:
                raise ParseError("UDF: truncated allocation extent descriptor")
            used = struct.unpack_from("<I", raw, 20)[0]
            area = raw[24:24 + used]
            partition_ref = ref

    def content(self, node: _Node, limit: Optional[int] = None) -> bytes:
        size = node.size if limit is None else min(node.size, limit)
        if node.embedded is not None:
            return node.embedded[:size]
        self.budget.require_output(size, "UDF file")
        parts: List[bytes] = []
        produced = 0
        for offset, length, _kind in node.extents:
            if produced >= size:
                break
            take = min(length, size - produced)
            parts.append(bytes(take) if offset < 0 else self.data[offset:offset + take])
            produced += take
        if produced < size:
            parts.append(bytes(size - produced))
        return b"".join(parts)

    def uncovered(self, node: _Node) -> int:
        """Bytes at the end of a file that its allocation extents do not cover (``content`` zero-fills them)."""
        if node.embedded is not None:
            return 0
        return max(0, node.size - sum(length for _offset, length, _kind in node.extents))

    def contiguous_offset(self, node: _Node) -> Optional[int]:
        """File offset of a file whose recorded extents are consecutive in the image, else ``None``."""
        if node.embedded is not None:
            return node.embedded_at if node.size and len(node.embedded) == node.size else None
        if not node.extents or node.size == 0:
            return None
        start = node.extents[0][0]
        if start < 0:
            return None
        expected = start
        covered = 0
        for offset, length, _kind in node.extents:
            if offset != expected:
                return None
            expected += length
            covered += length
            if covered >= node.size:
                return start
        return None

    def listing(self, node: _Node) -> List[Tuple[str, int, int, int]]:
        """``(name, characteristics, partition ref, block)`` for every live FID of a directory."""
        result, problem = self.partial_listing(node)
        if problem:
            raise ParseError(problem)
        return result

    def partial_listing(self, node: _Node) -> Tuple[List[Tuple[str, int, int, int]], str]:
        """Like :meth:`listing`, but the FIDs before a damaged one are returned with the problem ("" if none)."""
        if node.size > len(self.data):
            raise ParseError("UDF: directory is larger than the image")
        raw = self.content(node)
        result = []
        pos = 0
        seen = 0
        while pos + 38 <= len(raw):
            seen += 1
            if not seen & 0xFFF:
                check_cancelled()
            if struct.unpack_from("<H", raw, pos)[0] != TAG_FID or not _tag_ok(raw[pos:pos + 16]):
                return result, f"UDF: bad file identifier descriptor in directory at {node.location:#x}"
            characteristics = raw[pos + 18]
            name_len = raw[pos + 19]
            block, ref = struct.unpack_from("<IH", raw, pos + 24)
            iu_len = struct.unpack_from("<H", raw, pos + 36)[0]
            start = pos + 38 + iu_len
            if start + name_len > len(raw):
                return result, "UDF: file identifier runs past the directory"
            name = _cs0(raw[start:start + name_len])
            length = 38 + iu_len + name_len
            pos += (length + 3) & ~3
            if characteristics & (FID_PARENT | FID_DELETED):
                continue
            result.append((name, characteristics, ref, block))
        return result, ""


def _symlink_target(raw: bytes) -> str:
    """The target of a UDF symbolic link (a sequence of path components)."""
    parts: List[str] = []
    absolute = False
    pos = 0
    while pos + 4 <= len(raw):
        kind, length = raw[pos], raw[pos + 1]
        ident = raw[pos + 4:pos + 4 + length]
        pos += 4 + length
        if kind in (1, 2):
            absolute = True
            parts = []
        elif kind == 3:
            parts.append("..")
        elif kind == 4:
            parts.append(".")
        elif kind == 5:
            parts.append(_cs0(ident))
    target = "/".join(parts)
    return "/" + target if absolute else target


def _last_used_sector(data: bytes, block_size: int) -> int:
    """The last sector holding a non-zero byte (an image may be padded after the last written sector)."""
    end = len(data)
    chunk = 1 << 20
    while end > 0:
        start = max(0, end - chunk)
        piece = data[start:end]
        stripped = len(piece.rstrip(b"\x00"))
        if stripped:
            return (start + stripped - 1) // block_size
        end = start
    return 0


def _vat(data: bytes, volume: Volume, reader: "_Reader", number: int, last: int) -> bytes:
    """The virtual allocation table: the last recorded file entry of type 248 (UDF 2.00+ VAT).

    *last* is the image's last used sector.  The table is returned as its raw little-endian 32-bit
    entries and charged to the reader's budget.
    """
    physical = next((i for i, p in enumerate(volume.maps) if p.kind == "physical" and p.number == number), None)
    start = volume.partitions.get(number)
    if physical is None or start is None:
        raise ParseError("UDF: virtual partition without a physical partition")
    for sector in range(last, max(start, last - 256) - 1, -1):
        pos = sector * volume.block_size
        raw = data[pos:pos + 32]
        if len(raw) < 28 or struct.unpack_from("<H", raw)[0] not in (TAG_FE, TAG_EFE) or not _tag_ok(raw[:16]):
            continue
        if raw[27] != 248:
            continue
        node = reader.node(physical, sector - start)
        if node.size > len(data):  # a real VAT is recorded in the image
            raise ParseError("UDF: virtual allocation table is larger than the image")
        table = reader.content(node)
        reader.budget.charge_output(len(table), "UDF virtual allocation table")
        if len(table) < 152:
            raise ParseError("UDF: truncated virtual allocation table")
        header = struct.unpack_from("<H", table)[0]
        entries = table[header:]
        return bytes(entries[:len(entries) & ~3])
    raise ParseError("UDF: virtual allocation table not found (only UDF 2.00+ VAT files are supported)")


def parse(data: bytes) -> Volume:
    """Locate the anchor and read the volume descriptor sequence."""
    revision = _vrs(data)
    anchor = _anchor(data)
    if revision is None or anchor is None:
        raise ParseError("no UDF volume (missing recognition sequence or anchor)")
    block_size, raw = anchor
    length, location = struct.unpack_from("<II", raw, 16)
    partitions: Dict[int, int] = {}
    lvd: Optional[bytes] = None
    pvd: Optional[bytes] = None
    seen: Set[int] = set()
    sector, end = location, location + max(1, length // block_size)
    count = 0
    while sector < end and count < MAX_VDS:
        count += 1
        if sector in seen:
            break
        seen.add(sector)
        pos = sector * block_size
        desc = data[pos:pos + block_size]
        if len(desc) < 16 or not _tag_ok(desc):
            break
        tag = struct.unpack_from("<H", desc)[0]
        sector += 1
        if tag == TAG_TD:
            break
        if tag == TAG_VDP and len(desc) >= 28:
            next_length, next_location = struct.unpack_from("<II", desc, 20)
            sector, end = next_location, next_location + max(1, next_length // block_size)
        elif tag == TAG_PVD and pvd is None:
            pvd = desc
        elif tag == TAG_PD and len(desc) >= 196:
            number = struct.unpack_from("<H", desc, 22)[0]
            partitions[number] = struct.unpack_from("<I", desc, 188)[0]
        elif tag == TAG_LVD and len(desc) >= 440:
            lvd = desc
    if lvd is None:
        raise ParseError("UDF: no logical volume descriptor")
    logical_block = struct.unpack_from("<I", lvd, 212)[0]
    if logical_block != block_size:
        raise ParseError(f"UDF: logical block size {logical_block} differs from the sector size {block_size}")
    map_count = struct.unpack_from("<I", lvd, 268)[0]
    maps: List[_Partition] = []
    pos = 440
    notes: List[str] = []
    for _ in range(min(map_count, 64)):
        if pos + 2 > len(lvd):
            break
        kind, size = lvd[pos], lvd[pos + 1]
        if size < 2 or pos + size > len(lvd):
            break
        entry = lvd[pos:pos + size]
        if kind == 1 and size >= 6:
            maps.append(_Partition("physical", struct.unpack_from("<H", entry, 4)[0]))
        elif kind == 2 and size >= 40:
            ident = entry[5:28].rstrip(b"\x00")
            number = struct.unpack_from("<H", entry, 38)[0]
            if ident == b"*UDF Metadata Partition" and size >= 44:
                maps.append(_Partition("metadata", number, struct.unpack_from("<I", entry, 40)[0]))
            elif ident == b"*UDF Sparable Partition":
                maps.append(_Partition("sparable", number))
                notes.append("sparable partition (packet remapping not applied)")
            elif ident == b"*UDF Virtual Partition":
                maps.append(_Partition("virtual", number))
            else:
                raise ParseError(f"UDF: unknown partition map {printable(ident.decode('latin-1'))}")
        pos += size
    fsd_block, fsd_ref = struct.unpack_from("<IH", lvd, 252)
    volume = Volume(block_size, revision, _dstring(pvd[24:56]) if pvd is not None else "",
                    _dstring(lvd[84:212]), partitions, maps, (0, 0), notes)
    reader = _Reader(data, volume, Budget(1 << 26, standalone=True))  # volume metadata only
    tables: Dict[int, bytes] = {}  # one VAT per partition number, however many maps repeat it
    last: Optional[int] = None
    for part in maps:
        if part.kind == "virtual":
            if part.number not in tables:
                if last is None:
                    last = _last_used_sector(data, block_size)
                tables[part.number] = _vat(data, volume, reader, part.number, last)
            part.table = tables[part.number]
    fsd = reader.tagged(reader.physical(fsd_ref, fsd_block), 512, "file set descriptor")
    if struct.unpack_from("<H", fsd)[0] != TAG_FSD:
        raise ParseError("UDF: the logical volume does not point at a file set descriptor")
    if len(fsd) < 410:
        raise ParseError("UDF: truncated file set descriptor")
    root_block, root_ref = struct.unpack_from("<IH", fsd, 404)
    volume.root = (root_ref, root_block)
    revision_field = struct.unpack_from("<H", lvd, 240)[0]  # domain identifier suffix: UDF revision
    if revision_field:
        volume.revision = f"{revision_field >> 8}.{revision_field & 0xFF:02x}"
    return volume


def count_files(data: bytes, volume: Volume) -> int:
    """The number of non-directory entries in the UDF tree (directories are read, file data is not)."""
    return extract_into(data, volume, Collector(Budget(1 << 62, standalone=True)), dry=True)


def extract_into(data: bytes, volume: Volume, sink: Collector, prefix: str = "", dry: bool = False) -> int:
    """Walk the UDF tree, adding every file to *sink*.

    Returns the number of regular files, or with *dry* the number of
    non-directory entries (then nothing is added and no file data is read).
    """
    reader = _Reader(data, volume, sink.budget)
    root_ref, root_block = volume.root
    root = reader.node(root_ref, root_block)
    if root.file_type != FT_DIRECTORY:
        raise ParseError("UDF: the root ICB is not a directory")
    files = 0
    visited = {root.location}
    stack: List[Tuple[_Node, str, int]] = [(root, prefix, 0)]
    processed = 0  # identifiers handled: a valid tree has one per file or directory
    # directory bytes listed: distinct directories of a valid image fit in the image (many may share one extent)
    listed = 0
    list_limit = 4 * len(data) + (1 << 20)
    stopped = False
    while stack and not stopped:
        directory, path, depth = stack.pop()
        if directory.size <= len(data):  # a larger one is rejected by listing() without being read
            listed += directory.size
        if listed > list_limit:
            sink.fail(prefix + "/", "directory listings cover more data than a valid image can; the walk stopped")
            break
        try:
            children, problem = reader.partial_listing(directory)
        except LimitError:
            raise
        except ParseError as exc:
            sink.fail((path or "") + "/", str(exc))
            continue
        if problem:  # the identifiers before the damaged one are still walked
            sink.fail((path or "") + "/", problem)
        subdirs = []
        for name, characteristics, ref, block in children:
            processed += 1
            if not processed & 0xFFF:
                check_cancelled()
            if processed > 4 * MAX_ENTRIES:
                sink.fail(prefix + "/", "directory listings repeat entries more than a valid image can; "
                          "the walk stopped")
                stopped = True
                break
            full = join(path, name or "_")
            try:
                # a directory already walked is skipped before its entry is parsed again (it parses the same)
                if characteristics & FID_DIRECTORY and reader.physical(ref, block) in visited:
                    continue
                node = reader.node(ref, block)
                if node.file_type == FT_DIRECTORY or characteristics & FID_DIRECTORY:
                    if node.location in visited:
                        continue
                    if depth + 1 > MAX_DEPTH:
                        sink.fail(full + "/", f"directory nesting deeper than {MAX_DEPTH} levels")
                        continue
                    visited.add(node.location)
                    if not dry:
                        sink.directory(full, node.mtime)
                    subdirs.append((node, full, depth + 1))
                elif node.file_type in (FT_FILE, 0):
                    files += 1
                    if dry:
                        continue
                    blob = reader.content(node)
                    notes = ["hidden"] if characteristics & FID_HIDDEN else []
                    missing = reader.uncovered(node)
                    if missing:
                        notes.append(f"allocation extents cover only {node.size - missing} of {node.size} bytes; "
                                     "tail zero-filled")
                    note = ", ".join(notes)
                    sink.add(full, blob, reader.contiguous_offset(node), note, mtime=node.mtime, mode=node.mode)
                elif dry:
                    files += 1
                    continue
                elif node.file_type == FT_SYMLINK:
                    sink.fail(full, f"symbolic link to {_symlink_target(reader.content(node, 4096))}",
                              mtime=node.mtime)
                elif node.file_type in _SPECIAL:
                    sink.fail(full, _SPECIAL[node.file_type], mtime=node.mtime)
                else:
                    sink.fail(full, f"UDF file type {node.file_type} is not a regular file")
            except LimitError:
                raise
            except ParseError as exc:
                sink.fail(full, str(exc))
        stack.extend(reversed(subdirs))
    return files
