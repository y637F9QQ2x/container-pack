"""In-test writers for every supported container format.

They build small, valid containers from Python values so tests can
round-trip content, corrupt individual fields and seed the fuzzers.  They
are written from the format specifications and import nothing from the
plugin, so a misunderstanding in a parser is not mirrored here.
"""

from __future__ import annotations

import bz2
import hashlib
import json
import lzma
import struct
import zlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# UF2  (https://github.com/microsoft/uf2)
# ---------------------------------------------------------------------------

UF2_MAGIC0 = 0x0A324655
UF2_MAGIC1 = 0x9E5D5157
UF2_END = 0x0AB16F30


def uf2_block(address: int, payload: bytes, flags: int = 0, block_no: int = 0, num_blocks: int = 1,
              extra: int = 0, tail: bytes = b"", magic_end: int = UF2_END) -> bytes:
    area = payload + tail
    assert len(area) <= 476
    return (struct.pack("<8I", UF2_MAGIC0, UF2_MAGIC1, flags, address, len(payload), block_no, num_blocks, extra)
            + area + bytes(476 - len(area)) + struct.pack("<I", magic_end))


def uf2_image(data: bytes, base: int, family: Optional[int] = None, payload: int = 256) -> bytes:
    """What ``uf2conv.py`` writes for a flat binary: consecutive 256-byte payloads."""
    chunks = [data[i:i + payload] for i in range(0, len(data), payload)]
    flags = 0x2000 if family is not None else 0
    return b"".join(
        uf2_block(base + i * payload, chunk, flags, i, len(chunks), family or 0) for i, chunk in enumerate(chunks)
    )


def uf2_file(name: str, content: bytes, payload: int = 256) -> bytes:
    """A UF2 "file container" (flag 0x1000) carrying *content* under *name*."""
    chunks = [content[i:i + payload] for i in range(0, len(content), payload)] or [b""]
    tail = name.encode("utf-8") + b"\x00"
    return b"".join(
        uf2_block(i * payload, chunk, 0x1000, i, len(chunks), len(content), tail) for i, chunk in enumerate(chunks)
    )


# ---------------------------------------------------------------------------
# Android sparse image  (AOSP libsparse/sparse_format.h)
# ---------------------------------------------------------------------------

SPARSE_MAGIC = 0xED26FF3A


def sparse_image(chunks: Sequence[Tuple[Any, ...]], blk_sz: int = 4096, total_blks: Optional[int] = None,
                 file_hdr_extra: int = 0, chunk_hdr_extra: int = 0) -> Tuple[bytes, bytes]:
    """``(sparse file, expanded image)``.

    Chunks: ``("raw", data)``, ``("fill", pattern4, blocks)``, ``("skip", blocks)``,
    ``("crc",)`` (CRC of the output so far) or ``("crc", value)``.
    """
    chunk_hdr = 12 + chunk_hdr_extra
    pad = bytes(chunk_hdr_extra)
    out: List[bytes] = []
    expanded = bytearray()
    for chunk in chunks:
        kind = chunk[0]
        if kind == "raw":
            payload = chunk[1]
            assert len(payload) % blk_sz == 0
            out.append(struct.pack("<HHII", 0xCAC1, 0, len(payload) // blk_sz, chunk_hdr + len(payload)) + pad + payload)
            expanded += payload
        elif kind == "fill":
            pattern, blocks = chunk[1], chunk[2]
            out.append(struct.pack("<HHII", 0xCAC2, 0, blocks, chunk_hdr + 4) + pad + pattern)
            expanded += pattern * (blocks * blk_sz // 4)
        elif kind == "skip":
            out.append(struct.pack("<HHII", 0xCAC3, 0, chunk[1], chunk_hdr) + pad)
            expanded += bytes(chunk[1] * blk_sz)
        elif kind == "crc":
            value = chunk[1] if len(chunk) > 1 else zlib.crc32(expanded)
            out.append(struct.pack("<HHII", 0xCAC4, 0, 0, chunk_hdr + 4) + pad + struct.pack("<I", value))
        else:  # pragma: no cover - builder misuse
            raise ValueError(kind)
    blocks = len(expanded) // blk_sz
    total = blocks if total_blks is None else total_blks
    header = struct.pack("<IHHHHIIII", SPARSE_MAGIC, 1, 0, 28 + file_hdr_extra, chunk_hdr, blk_sz, total,
                         len(chunks), 0) + bytes(file_hdr_extra)
    if total > blocks:
        expanded += bytes((total - blocks) * blk_sz)
    return header + b"".join(out), bytes(expanded)


# ---------------------------------------------------------------------------
# Android boot image  (AOSP mkbootimg/include/bootimg/bootimg.h)
# ---------------------------------------------------------------------------


def _pad_to(data: bytes, page: int) -> bytes:
    return data + bytes((-len(data)) % page)


def boot_image(version: int = 0, kernel: bytes = b"", ramdisk: bytes = b"", second: bytes = b"",
               recovery_dtbo: bytes = b"", dtb: bytes = b"", signature: bytes = b"", page_size: int = 2048,
               cmdline: bytes = b"", extra_cmdline: bytes = b"", name: bytes = b"", os_version: int = 0,
               header_version: Optional[int] = None, dtb_addr: int = 0x11F00000) -> bytes:
    """A boot image laid out the way ``mkbootimg.py`` lays it out."""
    stored_version = version if header_version is None else header_version
    if version in (3, 4):
        page = 4096
        header = bytearray(page)
        struct.pack_into("<8sIIII", header, 0, b"ANDROID!", len(kernel), len(ramdisk), os_version,
                         1580 if version == 3 else 1584)
        struct.pack_into("<I", header, 40, stored_version)
        header[44:44 + len(cmdline)] = cmdline
        body = _pad_to(kernel, page) + _pad_to(ramdisk, page)
        if version == 4:
            struct.pack_into("<I", header, 1580, len(signature))
            body += _pad_to(signature, page)
        return bytes(header) + body
    page = page_size
    header = bytearray(page)
    struct.pack_into("<8s10I", header, 0, b"ANDROID!", len(kernel), 0x10008000, len(ramdisk), 0x11000000,
                     len(second), 0x10F00000, 0x10000100, page, stored_version, os_version)
    header[48:48 + len(name)] = name
    header[64:64 + len(cmdline)] = cmdline
    header[608:608 + len(extra_cmdline)] = extra_cmdline
    body = _pad_to(kernel, page) + _pad_to(ramdisk, page) + _pad_to(second, page)
    if version >= 1:
        recovery_offset = page + len(body) if recovery_dtbo else 0
        struct.pack_into("<IQI", header, 1632, len(recovery_dtbo), recovery_offset, 1648 if version == 1 else 1660)
        body += _pad_to(recovery_dtbo, page)
    if version >= 2:
        struct.pack_into("<IQ", header, 1648, len(dtb), dtb_addr)
        body += _pad_to(dtb, page)
    return bytes(header) + body


# ---------------------------------------------------------------------------
# ISO 9660 / Joliet / Rock Ridge  (ECMA-119, Joliet spec, SUSP/RRIP 1.12)
# ---------------------------------------------------------------------------

ISO_SECTOR = 2048


def _both16(value: int) -> bytes:
    return struct.pack("<H", value) + struct.pack(">H", value)


def _both32(value: int) -> bytes:
    return struct.pack("<I", value) + struct.pack(">I", value)


def iso_record(extent: int, size: int, flags: int, ident: bytes, su: bytes = b"") -> bytes:
    pad = b"\x00" if len(ident) % 2 == 0 else b""
    body = (_both32(extent) + _both32(size) + bytes(7) + bytes([flags, 0, 0]) + _both16(1)
            + bytes([len(ident)]) + ident + pad + su)
    if len(body) % 2:
        body += b"\x00"
    assert len(body) + 2 <= 255
    return bytes([len(body) + 2, 0]) + body


def _susp(sig: bytes, body: bytes) -> bytes:
    return sig + bytes([4 + len(body), 1]) + body


class _IsoNode:
    def __init__(self, name: str, is_dir: bool) -> None:
        self.name = name
        self.is_dir = is_dir
        self.children: Dict[str, "_IsoNode"] = {}
        self.data = b""
        self.link: Optional[str] = None
        self.mode: Optional[int] = None
        self.relocated = False
        self.child_link: Optional["_IsoNode"] = None
        self.extent = 0
        self.size = 0
        self.parts: List[Tuple[int, int]] = []


def _iso_ident(name: str, is_dir: bool, joliet: bool) -> bytes:
    if joliet:
        return (name if is_dir else name + ";1").encode("utf-16-be")
    return (name.upper() if is_dir else name.upper() + ";1").encode("latin-1", errors="replace")


def iso_image(files: Dict[str, bytes], joliet: bool = False, rock_ridge: bool = False,
              symlinks: Optional[Dict[str, str]] = None, modes: Optional[Dict[str, int]] = None,
              dirs: Sequence[str] = (), multi_extent: Optional[Dict[str, int]] = None,
              relocate: Sequence[str] = (), continuation: bool = False, volume_id: str = "CPTEST") -> bytes:
    """A small ISO image.

    *multi_extent* maps a file path to the size of each of its extents,
    *relocate* lists directories moved to ``rr_moved`` (Rock Ridge CL/RE),
    *continuation* stores Rock Ridge file names in a CE continuation area.
    """
    root = _IsoNode("", True)

    def node_for(path: str, is_dir: bool) -> _IsoNode:
        parts = [p for p in path.split("/") if p]
        current = root
        for index, part in enumerate(parts):
            if part not in current.children:
                current.children[part] = _IsoNode(part, is_dir if index == len(parts) - 1 else True)
            current = current.children[part]
        return current

    for path, data in files.items():
        node_for(path, False).data = data
    for path in dirs:
        node_for(path, True)
    for path, target in (symlinks or {}).items():
        node_for(path, False).link = target
    for path, mode in (modes or {}).items():
        node_for(path, False).mode = mode
    for path in relocate:
        parts = path.strip("/").split("/")
        parent = node_for("/".join(parts[:-1]), True) if len(parts) > 1 else root
        target = parent.children.pop(parts[-1])
        target.relocated = True
        node_for("rr_moved", True).children[target.name] = target
        placeholder = _IsoNode(target.name, False)
        placeholder.child_link = target
        parent.children[target.name] = placeholder

    def files_of(node: _IsoNode) -> List[_IsoNode]:
        out = []
        for name in sorted(node.children):
            child = node.children[name]
            out.extend(files_of(child) if child.is_dir else [child])
        return out

    chunks_of: Dict[int, List[bytes]] = {}
    for path, chunk in (multi_extent or {}).items():
        node = node_for(path, False)
        chunks_of[id(node)] = [node.data[i:i + chunk] for i in range(0, len(node.data), chunk)]
    for node in files_of(root):
        pieces = chunks_of.get(id(node), [node.data])
        node.parts = [(0, len(piece)) for piece in pieces]

    order: List[_IsoNode] = []
    queue = [root]
    while queue:
        current = queue.pop(0)
        order.append(current)
        queue.extend(current.children[n] for n in sorted(current.children) if current.children[n].is_dir)
    parents = {id(root): root}
    for directory in order:
        for child in directory.children.values():
            if child.is_dir:
                parents[id(child)] = directory

    ce_area = bytearray()
    ce_refs: Dict[Tuple[int, str], Tuple[int, int]] = {}
    ce_sector_box = [0]

    def rr_entries(node: _IsoNode, owner: _IsoNode, is_root_dot: bool) -> bytes:
        if not rock_ridge:
            return b""
        if is_root_dot:
            return _susp(b"SP", b"\xbe\xef\x00")
        mode = node.mode if node.mode is not None else (0o040755 if node.is_dir else 0o100644)
        if node.link is not None:
            mode = 0o120777
        entries = _susp(b"PX", _both32(mode) + _both32(1) + _both32(0) + _both32(0))
        name_entry = _susp(b"NM", b"\x00" + node.name.encode("utf-8"))
        if continuation and not node.is_dir:
            key = (id(owner), node.name)
            if key not in ce_refs:
                ce_refs[key] = (len(ce_area), len(name_entry) + 4)
                ce_area.extend(name_entry + b"ST\x04\x01")
            offset, length = ce_refs[key]
            entries += _susp(b"CE", _both32(ce_sector_box[0]) + _both32(offset) + _both32(length))
        else:
            entries += name_entry
        if node.link is not None:
            components = b""
            target = node.link
            if target.startswith("/"):
                components += b"\x08\x00"
                target = target[1:]
            for part in [p for p in target.split("/") if p]:
                if part == ".":
                    components += b"\x02\x00"
                elif part == "..":
                    components += b"\x04\x00"
                else:
                    raw = part.encode("utf-8")
                    components += bytes([0, len(raw)]) + raw
            entries += _susp(b"SL", b"\x00" + components)
        if node.child_link is not None:
            entries += _susp(b"CL", _both32(node.child_link.extent))
        if node.relocated:
            entries += _susp(b"RE", b"")
        return entries

    def records_for(directory: _IsoNode, joliet_tree: bool) -> List[bytes]:
        parent = parents[id(directory)]
        records = [
            iso_record(directory.extent, directory.size, 2, b"\x00",
                       b"" if joliet_tree else rr_entries(directory, directory, directory is root)),
            iso_record(parent.extent, parent.size, 2, b"\x01"),
        ]
        for name in sorted(directory.children):
            child = directory.children[name]
            if joliet_tree and child.child_link is not None:
                continue
            su = b"" if joliet_tree else rr_entries(child, directory, False)
            ident = _iso_ident(name, child.is_dir, joliet_tree)
            if child.is_dir:
                records.append(iso_record(child.extent, child.size, 2, ident, su))
                continue
            parts = child.parts or [(0, 0)]
            for index, (extent, size) in enumerate(parts):
                flags = 0x80 if index < len(parts) - 1 else 0
                records.append(iso_record(extent, size, flags, ident, su))
        return records

    def serialize(records: List[bytes]) -> bytes:
        out = bytearray()
        for record in records:
            room = ISO_SECTOR - len(out) % ISO_SECTOR
            if len(record) > room:
                out += bytes(room)
            out += record
        out += bytes((-len(out)) % ISO_SECTOR)
        return bytes(out)

    volumes = [False] + ([True] if joliet else [])
    sizes = {(tree, id(d)): len(serialize(records_for(d, tree))) for tree in volumes for d in order}

    sector = 16
    descriptor_sector = sector
    sector += len(volumes) + 1  # PVD, optional SVD, terminator
    path_tables = {}
    for tree in volumes:
        path_tables[tree] = (sector, sector + 1)
        sector += 2
    extents = {}
    for tree in volumes:
        for directory in order:
            extents[(tree, id(directory))] = sector
            sector += sizes[(tree, id(directory))] // ISO_SECTOR
    if continuation:
        ce_sector_box[0] = sector
        sector += 1
    data_start = sector
    file_data = bytearray()
    for node in files_of(root):
        pieces = chunks_of.get(id(node), [node.data])
        new_parts = []
        for piece in pieces:
            new_parts.append((data_start + len(file_data) // ISO_SECTOR if piece else 0, len(piece)))
            file_data += piece + bytes((-len(piece)) % ISO_SECTOR)
        node.parts = new_parts
    total_sectors = data_start + len(file_data) // ISO_SECTOR

    image = bytearray(total_sectors * ISO_SECTOR)
    for tree in volumes:
        for directory in order:
            directory.extent = extents[(tree, id(directory))]
            directory.size = sizes[(tree, id(directory))]
        for directory in order:
            raw = serialize(records_for(directory, tree))
            image[directory.extent * ISO_SECTOR:directory.extent * ISO_SECTOR + len(raw)] = raw
        numbers = {id(d): i + 1 for i, d in enumerate(order)}
        l_table = bytearray()
        m_table = bytearray()
        for directory in order:
            ident = b"\x00" if directory is root else _iso_ident(directory.name, True, tree)
            parent_no = numbers[id(parents[id(directory)])]
            pad = b"\x00" if len(ident) % 2 else b""
            l_table += bytes([len(ident), 0]) + struct.pack("<IH", directory.extent, parent_no) + ident + pad
            m_table += bytes([len(ident), 0]) + struct.pack(">IH", directory.extent, parent_no) + ident + pad
        l_loc, m_loc = path_tables[tree]
        image[l_loc * ISO_SECTOR:l_loc * ISO_SECTOR + len(l_table)] = l_table
        image[m_loc * ISO_SECTOR:m_loc * ISO_SECTOR + len(m_table)] = m_table
        desc = bytearray(ISO_SECTOR)
        desc[0] = 2 if tree else 1
        desc[1:6] = b"CD001"
        desc[6] = 1
        if tree:
            desc[8:40] = "CPTEST".encode("utf-16-be").ljust(32, b"\x00")
            desc[40:72] = volume_id.encode("utf-16-be")[:32].ljust(32, b"\x00")
            desc[88:91] = b"%/E"
        else:
            desc[8:40] = "CPTEST".ljust(32).encode()
            desc[40:72] = volume_id.ljust(32)[:32].encode()
        desc[80:88] = _both32(total_sectors)
        desc[120:124] = _both16(1)
        desc[124:128] = _both16(1)
        desc[128:132] = _both16(ISO_SECTOR)
        desc[132:140] = _both32(len(l_table))
        desc[140:144] = struct.pack("<I", l_loc)
        desc[148:152] = struct.pack(">I", m_loc)
        desc[156:190] = iso_record(root.extent, root.size, 2, b"\x00")
        desc[881] = 1
        index = descriptor_sector + (1 if tree else 0)
        image[index * ISO_SECTOR:(index + 1) * ISO_SECTOR] = desc
    terminator = descriptor_sector + len(volumes)
    image[terminator * ISO_SECTOR] = 255
    image[terminator * ISO_SECTOR + 1:terminator * ISO_SECTOR + 7] = b"CD001\x01"
    if continuation:
        assert len(ce_area) <= ISO_SECTOR
        image[ce_sector_box[0] * ISO_SECTOR:ce_sector_box[0] * ISO_SECTOR + len(ce_area)] = ce_area
    image[data_start * ISO_SECTOR:data_start * ISO_SECTOR + len(file_data)] = file_data
    return bytes(image)


# ---------------------------------------------------------------------------
# Compound File Binary  ([MS-CFB])
# ---------------------------------------------------------------------------

CFB_SIGNATURE = bytes.fromhex("D0CF11E0A1B11AE1")
FREESECT, ENDOFCHAIN, FATSECT, DIFSECT, NOSTREAM = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC, 0xFFFFFFFF

_MSI_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"


def msi_encode(name: str, table: bool = False) -> str:
    """Windows Installer stream-name encoding (Wine ``encode_streamname``)."""
    out = ["䡀"] if table else []
    index = 0
    while index < len(name):
        first = _MSI_ALPHABET.find(name[index])
        if first < 0:
            out.append(name[index])
            index += 1
            continue
        second = _MSI_ALPHABET.find(name[index + 1]) if index + 1 < len(name) else -1
        if second >= 0:
            out.append(chr(0x3800 + first + (second << 6)))
            index += 2
        else:
            out.append(chr(0x4800 + first))
            index += 1
    return "".join(out)


def _cfb_key(name: str) -> Tuple[int, str]:
    return (len(name), name.upper())


def cfb_image(streams: Dict[str, bytes], version: int = 3, storages: Sequence[str] = (), mini_cutoff: int = 4096,
              extra_fat_sectors: int = 0) -> bytes:
    """A compound file with the given ``Storage/Stream`` paths."""
    sector_size = 512 if version == 3 else 4096
    per = sector_size // 4
    entries: List[Dict[str, Any]] = [{"name": "Root Entry", "type": 5, "children": {}, "data": b""}]

    def ensure(path_parts: Sequence[str]) -> Dict[str, Any]:
        current = entries[0]
        for part in path_parts:
            if part not in current["children"]:
                node = {"name": part, "type": 1, "children": {}, "data": b""}
                current["children"][part] = node
            current = current["children"][part]
        return current

    for path in storages:
        ensure(path.split("/"))
    for path, data in streams.items():
        parts = path.split("/")
        parent = ensure(parts[:-1])
        parent["children"][parts[-1]] = {"name": parts[-1], "type": 2, "children": {}, "data": data}

    ordered: List[Dict[str, Any]] = []
    queue = [entries[0]]
    while queue:
        node = queue.pop(0)
        node["id"] = len(ordered)
        ordered.append(node)
        queue.extend(node["children"][key] for key in sorted(node["children"], key=_cfb_key))

    def balanced(nodes: List[Dict[str, Any]]) -> int:
        if not nodes:
            return NOSTREAM
        middle = len(nodes) // 2
        node = nodes[middle]
        node["left"] = balanced(nodes[:middle])
        node["right"] = balanced(nodes[middle + 1:])
        return node["id"]

    for node in ordered:
        node.setdefault("left", NOSTREAM)
        node.setdefault("right", NOSTREAM)
    for node in ordered:
        children = sorted(node["children"].values(), key=lambda n: _cfb_key(n["name"]))
        node["child"] = balanced(children)

    sectors: List[bytes] = []
    fat: List[int] = []

    def alloc(data: bytes, marker: Optional[int] = None) -> int:
        if not data:
            return ENDOFCHAIN
        start = len(sectors)
        count = (len(data) + sector_size - 1) // sector_size
        for index in range(count):
            sectors.append(data[index * sector_size:(index + 1) * sector_size].ljust(sector_size, b"\x00"))
            fat.append(marker if marker is not None else (start + index + 1 if index < count - 1 else ENDOFCHAIN))
        return start

    mini = bytearray()
    minifat: List[int] = []
    for node in ordered:
        if node["type"] != 2:
            continue
        data = node["data"]
        if len(data) >= mini_cutoff:
            node["start"] = alloc(data)
        elif data:
            start = len(mini) // 64
            count = (len(data) + 63) // 64
            mini += data.ljust(count * 64, b"\x00")
            minifat.extend(start + i + 1 if i < count - 1 else ENDOFCHAIN for i in range(count))
            node["start"] = start
        else:
            node["start"] = ENDOFCHAIN
        node["size"] = len(data)
    root = ordered[0]
    root["start"] = alloc(bytes(mini))
    root["size"] = len(mini)
    minifat_raw = b"".join(struct.pack("<I", v) for v in minifat)
    minifat_raw += struct.pack("<I", FREESECT) * ((-len(minifat)) % per)
    first_minifat = alloc(minifat_raw)
    num_minifat = len(minifat_raw) // sector_size

    directory = bytearray()
    for node in ordered:
        raw_name = node["name"].encode("utf-16-le") + b"\x00\x00"
        assert len(raw_name) <= 64
        directory += raw_name.ljust(64, b"\x00")
        directory += struct.pack("<HBBIII", len(raw_name), node["type"], 1, node["left"], node["right"], node["child"])
        directory += bytes(16) + struct.pack("<I", 0) + bytes(16)
        directory += struct.pack("<IQ", node.get("start", 0) if node["type"] != 1 else 0, node.get("size", 0))
    empty_entry = bytes(64) + struct.pack("<HBBIII", 0, 0, 0, NOSTREAM, NOSTREAM, NOSTREAM) + bytes(48)
    while len(directory) % sector_size:
        directory += empty_entry
    first_dir = alloc(bytes(directory))
    num_dir_sectors = len(directory) // sector_size

    data_sectors = len(sectors)
    num_fat = 1
    num_difat = 0
    while True:
        total = data_sectors + num_fat + extra_fat_sectors + num_difat
        need_fat = (total + per - 1) // per
        need_difat = max(0, (need_fat + extra_fat_sectors - 109 + per - 2) // (per - 1)) if need_fat + extra_fat_sectors > 109 else 0
        if need_fat <= num_fat and need_difat <= num_difat:
            break
        num_fat = max(num_fat, need_fat)
        num_difat = max(num_difat, need_difat)
    total_fat = num_fat + extra_fat_sectors
    fat_ids = list(range(data_sectors, data_sectors + total_fat))
    difat_ids = list(range(data_sectors + total_fat, data_sectors + total_fat + num_difat))
    fat.extend([FATSECT] * total_fat)
    fat.extend([DIFSECT] * num_difat)
    fat.extend([FREESECT] * (total_fat * per - len(fat)))
    for index in range(total_fat):
        sectors.append(b"".join(struct.pack("<I", v) for v in fat[index * per:(index + 1) * per]))
    remaining = fat_ids[109:]
    for number, sector_id in enumerate(difat_ids):
        chunk = remaining[number * (per - 1):(number + 1) * (per - 1)]
        chunk += [FREESECT] * (per - 1 - len(chunk))
        following = difat_ids[number + 1] if number + 1 < len(difat_ids) else ENDOFCHAIN
        sectors.append(b"".join(struct.pack("<I", v) for v in chunk + [following]))

    header = bytearray(512)
    header[0:8] = CFB_SIGNATURE
    struct.pack_into("<HHHHH", header, 24, 0x3E, version, 0xFFFE, 9 if version == 3 else 12, 6)
    struct.pack_into("<9I", header, 40, num_dir_sectors if version == 4 else 0, total_fat, first_dir, 0, mini_cutoff,
                     first_minifat if minifat else ENDOFCHAIN, num_minifat if minifat else 0,
                     difat_ids[0] if difat_ids else ENDOFCHAIN, num_difat)
    header_difat = fat_ids[:109] + [FREESECT] * (109 - min(109, len(fat_ids)))
    struct.pack_into("<109I", header, 76, *header_difat)
    return bytes(header).ljust(sector_size, b"\x00") + b"".join(sectors)


# ---------------------------------------------------------------------------
# Cabinet  ([MS-CAB])
# ---------------------------------------------------------------------------


def cab_checksum(data: bytes, seed: int = 0) -> int:
    """CSUMCompute from [MS-CAB] section 2.4 (written independently of the parser)."""
    value = seed
    full = len(data) - len(data) % 4
    for index in range(0, full, 4):
        value ^= data[index] | data[index + 1] << 8 | data[index + 2] << 16 | data[index + 3] << 24
    rest = data[full:]
    tail = 0
    if len(rest) == 3:
        tail = rest[0] << 16 | rest[1] << 8 | rest[2]
    elif len(rest) == 2:
        tail = rest[0] << 8 | rest[1]
    elif len(rest) == 1:
        tail = rest[0]
    return value ^ tail


def cab_image(folders: Sequence[Tuple[int, Sequence[Tuple[str, bytes]]]], set_id: int = 0x1234,
              reserve: Optional[Tuple[int, int, int]] = None, prev: Optional[Tuple[str, str]] = None,
              next_cab: Optional[Tuple[str, str]] = None, checksums: bool = True, block: int = 32768,
              level: int = 6, folder_ids: Optional[Sequence[int]] = None, utf8: bool = False) -> bytes:
    """Folders are ``(compression, [(name, data), ...])``; compression 0 = none, 1 = MSZIP,
    ``2 | window_bits << 8`` = Quantum (see ``_quantum_encoder``)."""
    flags = 0
    header_extra = b""
    folder_reserve = data_reserve = 0
    if reserve is not None:
        flags |= 0x0004
        header_extra = struct.pack("<HBB", reserve[0], reserve[1], reserve[2]) + bytes(reserve[0])
        folder_reserve, data_reserve = reserve[1], reserve[2]
    strings = b""
    if prev is not None:
        flags |= 0x0001
        strings += prev[0].encode() + b"\x00" + prev[1].encode() + b"\x00"
    if next_cab is not None:
        flags |= 0x0002
        strings += next_cab[0].encode() + b"\x00" + next_cab[1].encode() + b"\x00"
    header_len = 36 + len(header_extra) + len(strings)
    files_offset = header_len + (8 + folder_reserve) * len(folders)
    file_records = []
    folder_blocks: List[List[Tuple[bytes, int]]] = []
    file_index = 0
    for folder_number, (compression, members) in enumerate(folders):
        offset = 0
        stream = b""
        for name, data in members:
            target = folder_ids[file_index] if folder_ids is not None else folder_number
            attrs = 0x80 if utf8 else 0x20
            encoded = name.encode("utf-8") if utf8 else name.encode("latin-1")
            file_records.append(struct.pack("<IIHHHH", len(data), offset, target, 0x5B21, 0x6000, attrs) + encoded + b"\x00")
            offset += len(data)
            stream += data
            file_index += 1
        blocks = []
        history = b""
        if compression & 0x0F == 2:  # Quantum: one CFDATA block per 32 KiB frame
            from _quantum_encoder import QuantumEncoder

            folder_blocks.append(QuantumEncoder((compression >> 8) & 0x1F).frames(stream))
            continue
        for start in range(0, len(stream), block):
            chunk = stream[start:start + block]
            if compression == 1:
                if history:
                    compressor = zlib.compressobj(level, zlib.DEFLATED, -15, zdict=history)
                else:
                    compressor = zlib.compressobj(level, zlib.DEFLATED, -15)
                payload = b"CK" + compressor.compress(chunk) + compressor.flush()
                history = (history + chunk)[-32768:]
            else:
                payload = chunk
            blocks.append((payload, len(chunk)))
        folder_blocks.append(blocks)
    files_len = sum(len(r) for r in file_records)
    position = files_offset + files_len
    folder_records = []
    data_area = bytearray()
    for (compression, _members), blocks in zip(folders, folder_blocks):
        folder_records.append(struct.pack("<IHH", position, len(blocks), compression) + bytes(folder_reserve))
        for payload, unpacked in blocks:
            fields = struct.pack("<HH", len(payload), unpacked)
            csum = cab_checksum(fields, cab_checksum(payload)) if checksums else 0
            data_area += struct.pack("<I", csum) + fields + bytes(data_reserve) + payload
            position += 8 + data_reserve + len(payload)
    total = files_offset + files_len + len(data_area)
    header = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, total, 0, files_offset, 0, 3, 1, len(folders),
                         len(file_records), flags, set_id, 0)
    return header + header_extra + strings + b"".join(folder_records) + b"".join(file_records) + bytes(data_area)


# ---------------------------------------------------------------------------
# Electron ASAR  (electron/asar lib/disk.js + chromium-pickle-js)
# ---------------------------------------------------------------------------


def asar_pack(header: Any, data: bytes) -> bytes:
    raw = header if isinstance(header, bytes) else json.dumps(header, separators=(",", ":")).encode("utf-8")
    padded = raw + bytes((-len(raw)) % 4)
    header_pickle = struct.pack("<Ii", 4 + len(padded), len(raw)) + padded
    return struct.pack("<II", 4, len(header_pickle)) + header_pickle + data


def asar_image(tree: Dict[str, Any], integrity: bool = True) -> bytes:
    """*tree* maps names to bytes (file), dict (directory), ("link", target) or ("unpacked", size)."""
    data = bytearray()

    def node(value: Any) -> Dict[str, Any]:
        if isinstance(value, dict):
            return {"files": {key: node(child) for key, child in value.items()}}
        if isinstance(value, tuple) and value[0] == "link":
            return {"link": value[1]}
        if isinstance(value, tuple) and value[0] == "unpacked":
            return {"size": value[1], "unpacked": True}
        if isinstance(value, tuple) and value[0] == "exec":
            entry = node(value[1])
            entry["executable"] = True
            return entry
        entry: Dict[str, Any] = {"size": len(value), "offset": str(len(data))}
        if integrity:
            entry["integrity"] = {
                "algorithm": "SHA256",
                "hash": hashlib.sha256(value).hexdigest(),
                "blockSize": 4 * 1024 * 1024,
                "blocks": [hashlib.sha256(value[i:i + 4194304]).hexdigest() for i in range(0, max(len(value), 1), 4194304)],
            }
        data.extend(value)
        return entry

    header = {"files": {key: node(value) for key, value in tree.items()}}
    return asar_pack(header, bytes(data))


# ---------------------------------------------------------------------------
# PyInstaller CArchive  (PyInstaller/archive/writers.py CArchiveWriter)
# ---------------------------------------------------------------------------

PYI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"


def pyinstaller_image(entries: Sequence[Tuple[str, bytes, str, bool]], prefix: bytes = b"MZ" + bytes(126),
                      cookie: int = 21, pyvers: int = 311, pylib: bytes = b"python311.dll", trailer: bytes = b"") -> bytes:
    """``prefix`` (the bootloader) + package; entries are ``(name, data, typecode, compress)``."""
    package = bytearray()
    toc = bytearray()
    for name, data, typecode, compress in entries:
        offset = len(package)
        stored = zlib.compress(data, 9) if compress else data
        package += stored
        raw_name = name.encode("utf-8") + b"\x00"
        raw_name += bytes((-(18 + len(raw_name))) % 16)
        toc += struct.pack("!IIIIBc", 18 + len(raw_name), offset, len(stored), len(data), 1 if compress else 0,
                           typecode.encode("ascii")) + raw_name
    toc_offset = len(package)
    package += toc
    if cookie == 21:
        tail = struct.pack("!8sIIii64s", PYI_MAGIC, len(package) + 88, toc_offset, len(toc), pyvers, pylib)
    else:
        tail = struct.pack("!8sIIii", PYI_MAGIC, len(package) + 24, toc_offset, len(toc), pyvers)
    return prefix + bytes(package) + tail + trailer


# ---------------------------------------------------------------------------
# SquashFS 4.0  (Linux fs/squashfs/squashfs_fs.h)
# ---------------------------------------------------------------------------

SQ_MAGIC = 0x73717368
SQ_NOT_SET = 0xFFFFFFFFFFFFFFFF
_SQ_COMP_ID = {"gzip": 1, "lzma": 2, "xz": 4, "zstd": 6, "none": 1}
_SQ_TYPES = {"dir": 1, "file": 2, "symlink": 3, "blkdev": 4, "chrdev": 5, "fifo": 6, "socket": 7}


def _sq_compressor(name: str):
    if name == "gzip":
        return lambda block: zlib.compress(block, 9)
    if name == "xz":
        return lambda block: lzma.compress(block, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)
    if name == "lzma":
        def alone(block: bytes) -> bytes:
            packed = lzma.compress(block, format=lzma.FORMAT_ALONE)
            return packed[:5] + struct.pack("<Q", len(block)) + packed[13:]  # what squashfs-tools writes
        return alone
    if name == "zstd":
        from compression import zstd  # Python 3.14+
        return lambda block: zstd.compress(block)
    if name == "none":
        return lambda block: None
    raise ValueError(name)  # pragma: no cover - builder misuse


class _SqMeta:
    def __init__(self, compress) -> None:
        self.compress = compress
        self.out = bytearray()
        self.current = bytearray()

    def position(self) -> Tuple[int, int]:
        return len(self.out), len(self.current)

    def write(self, data: bytes) -> None:
        index = 0
        while index < len(data):
            take = min(8192 - len(self.current), len(data) - index)
            self.current += data[index:index + take]
            index += take
            if len(self.current) == 8192:
                self.flush()

    def flush(self) -> None:
        if not self.current:
            return
        block = bytes(self.current)
        packed = self.compress(block)
        if packed is None or len(packed) >= len(block):
            self.out += struct.pack("<H", len(block) | 0x8000) + block
        else:
            self.out += struct.pack("<H", len(packed)) + packed
        self.current = bytearray()

    def finish(self) -> bytes:
        self.flush()
        return bytes(self.out)


def squashfs_image(files: Dict[str, Any], comp: str = "gzip", block_size: int = 4096, fragments: bool = True,
                   extended: bool = False, sparse: bool = False, mkfs_time: int = 0) -> bytes:
    """*files* maps paths to bytes or ``("symlink", target)``, ``("fifo",)``, ``("chrdev", rdev)``,
    ``("blkdev", rdev)``, ``("socket",)``, ``("dir",)``."""
    compress = _sq_compressor(comp)
    block_log = block_size.bit_length() - 1
    tree: Dict[str, Any] = {}
    for path, value in files.items():
        parts = [p for p in path.split("/") if p]
        current = tree
        for part in parts[:-1]:
            current = current.setdefault(part, {})
        if value == ("dir",):
            current.setdefault(parts[-1], {})
        else:
            current[parts[-1]] = value

    data = bytearray(96)
    frag_entries: List[Tuple[int, int]] = []
    frag_buffer = bytearray()

    def store(block: bytes) -> int:
        packed = compress(block)
        if packed is not None and len(packed) < len(block):
            data.extend(packed)
            return len(packed)
        data.extend(block)
        return len(block) | 0x01000000

    def flush_fragment() -> None:
        if frag_buffer:
            start = len(data)
            frag_entries.append((start, store(bytes(frag_buffer))))
            frag_buffer.clear()

    layout: Dict[int, Tuple[int, List[int], int, int]] = {}

    def write_data(node: Dict[str, Any]) -> None:
        for name in sorted(node):
            value = node[name]
            if isinstance(value, dict):
                write_data(value)
                continue
            if not isinstance(value, (bytes, bytearray)):
                continue
            content = bytes(value)
            full = len(content) // block_size if fragments else (len(content) + block_size - 1) // block_size
            start = len(data)
            words = []
            for index in range(full):
                block = content[index * block_size:(index + 1) * block_size]
                if sparse and len(block) == block_size and not any(block):
                    words.append(0)
                    continue
                words.append(store(block))
            tail = content[full * block_size:] if fragments else b""
            frag_index, frag_offset = 0xFFFFFFFF, 0
            if tail:
                if len(frag_buffer) + len(tail) > block_size:
                    flush_fragment()
                frag_index, frag_offset = len(frag_entries), len(frag_buffer)
                frag_buffer.extend(tail)
            layout[id(value)] = (start, words, frag_index, frag_offset)

    write_data(tree)
    flush_fragment()

    inodes = _SqMeta(compress)
    directories = _SqMeta(compress)
    counter = [0]

    def header(kind: int, mode: int) -> bytes:
        counter[0] += 1
        return struct.pack("<HHHHII", kind, mode, 0, 0, mkfs_time, counter[0])

    def put(raw: bytes) -> int:
        block, offset = inodes.position()
        inodes.write(raw)
        return (block << 16) | offset

    def leaf(value: Any) -> Tuple[int, int, int]:
        if isinstance(value, (bytes, bytearray)):
            start, words, frag_index, frag_offset = layout[id(value)]
            blocks = struct.pack(f"<{len(words)}I", *words)
            if extended:
                raw = header(9, 0o100644) + struct.pack("<QQQIIII", start, len(value), 0, 1, frag_index, frag_offset,
                                                        0xFFFFFFFF) + blocks
            else:
                raw = header(2, 0o100644) + struct.pack("<IIII", start, frag_index, frag_offset, len(value)) + blocks
            return put(raw), counter[0], 2
        kind = value[0]
        if kind == "symlink":
            target = value[1].encode("utf-8")
            return put(header(3, 0o120777) + struct.pack("<II", 1, len(target)) + target), counter[0], 3
        if kind in ("chrdev", "blkdev"):
            code = _SQ_TYPES[kind]
            return put(header(code, 0o020644) + struct.pack("<II", 1, value[1])), counter[0], code
        code = _SQ_TYPES[kind]
        return put(header(code, 0o010644) + struct.pack("<I", 1)), counter[0], code

    def listing(entries: List[Tuple[str, int, int, int]]) -> bytes:
        out = bytearray()
        index = 0
        while index < len(entries):
            start_block = entries[index][1] >> 16
            base = entries[index][2]
            run = []
            while (index < len(entries) and len(run) < 256 and entries[index][1] >> 16 == start_block
                   and abs(entries[index][2] - base) < 32767):
                run.append(entries[index])
                index += 1
            out += struct.pack("<III", len(run) - 1, start_block, base)
            for name, ref, number, kind in run:
                raw = name.encode("utf-8")
                out += struct.pack("<HhHH", ref & 0xFFFF, number - base, kind, len(raw) - 1) + raw
        return bytes(out)

    def directory(node: Dict[str, Any]) -> Tuple[int, int, int]:
        entries = []
        subdirs = 0
        for name in sorted(node):
            value = node[name]
            if isinstance(value, dict):
                ref, number, kind = directory(value)
                subdirs += 1
            else:
                ref, number, kind = leaf(value)
            entries.append((name, ref, number, kind))
        block, offset = directories.position()
        raw_listing = listing(entries)
        directories.write(raw_listing)
        if extended:
            raw = header(8, 0o040755) + struct.pack("<IIIIHHI", 2 + subdirs, len(raw_listing) + 3, block, 0, 0, offset,
                                                    0xFFFFFFFF)
        else:
            raw = header(1, 0o040755) + struct.pack("<IIHHI", block, 2 + subdirs, len(raw_listing) + 3, offset, 0)
        return put(raw), counter[0], 1

    root_ref, _number, _kind = directory(tree)
    inode_table = len(data)
    data += inodes.finish()
    directory_table = len(data)
    data += directories.finish()
    if frag_entries:
        fragment_meta = _SqMeta(compress)
        for start, word in frag_entries:
            fragment_meta.write(struct.pack("<QII", start, word, 0))
        meta_start = len(data)
        blob = fragment_meta.finish()
        data += blob
        pointers = []
        pos = 0
        while pos < len(blob):
            pointers.append(meta_start + pos)
            pos += 2 + (struct.unpack_from("<H", blob, pos)[0] & 0x7FFF)
        fragment_table = len(data)
        data += b"".join(struct.pack("<Q", p) for p in pointers)
    else:
        fragment_table = len(data)
    id_meta = _SqMeta(compress)
    id_meta.write(struct.pack("<I", 0))
    id_start = len(data)
    data += id_meta.finish()
    id_table = len(data)
    data += struct.pack("<Q", id_start)
    flags = 0x000B if comp == "none" else 0
    struct.pack_into("<IIIIIHHHHHHQQQQQQQQ", data, 0, SQ_MAGIC, counter[0], mkfs_time, block_size, len(frag_entries),
                     _SQ_COMP_ID[comp], block_log, flags, 1, 4, 0, root_ref, len(data), id_table, SQ_NOT_SET,
                     inode_table, directory_table, fragment_table, SQ_NOT_SET)
    return bytes(data)


# ---------------------------------------------------------------------------
# 7z  (7-Zip DOC/7zFormat.txt)
# ---------------------------------------------------------------------------

SEVENZIP_SIGNATURE = b"7z\xbc\xaf\x27\x1c"


def sz_number(value: int) -> bytes:
    """7z variable-length NUMBER encoding."""
    if value < 0x80:
        return bytes([value])
    for extra in range(1, 9):
        if extra == 8:
            return b"\xff" + value.to_bytes(8, "little")
        if value < 1 << (8 * extra + 7 - extra):
            first = (0xFF << (8 - extra)) & 0xFF | (value >> (8 * extra))
            return bytes([first]) + (value & ((1 << (8 * extra)) - 1)).to_bytes(extra, "little")
    raise ValueError(value)  # pragma: no cover


def sz_bits(values: Sequence[bool]) -> bytes:
    out = bytearray((len(values) + 7) // 8)
    for index, value in enumerate(values):
        if value:
            out[index >> 3] |= 0x80 >> (index & 7)
    return bytes(out)


_LZMA1 = {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": 3, "lp": 0, "pb": 2}
_LZMA2 = {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}


def _sz_coder(method: bytes, props: bytes = b"") -> bytes:
    flags = len(method) | (0x20 if props else 0)
    return bytes([flags]) + method + (sz_number(len(props)) + props if props else b"")


def sz_encode(raw: bytes, method: str) -> Tuple[bytes, bytes, List[int]]:
    """``(packed, folder record, unpack sizes)`` for one folder holding *raw*."""
    lzma_props = bytes([(2 * 5 + 0) * 9 + 3]) + struct.pack("<I", 1 << 16)
    if method == "copy":
        return raw, sz_number(1) + _sz_coder(b"\x00"), [len(raw)]
    if method == "lzma":
        packed = lzma.compress(raw, format=lzma.FORMAT_RAW, filters=[_LZMA1])
        return packed, sz_number(1) + _sz_coder(b"\x03\x01\x01", lzma_props), [len(raw)]
    if method == "lzma2":
        packed = lzma.compress(raw, format=lzma.FORMAT_RAW, filters=[_LZMA2])
        return packed, sz_number(1) + _sz_coder(b"\x21", bytes([8])), [len(raw)]
    if method == "deflate":
        compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
        packed = compressor.compress(raw) + compressor.flush()
        return packed, sz_number(1) + _sz_coder(b"\x04\x01\x08"), [len(raw)]
    if method == "bzip2":
        return bz2.compress(raw), sz_number(1) + _sz_coder(b"\x04\x02\x02"), [len(raw)]
    chains = {
        "bcj_lzma2": ([{"id": lzma.FILTER_X86}, _LZMA2], _sz_coder(b"\x03\x03\x01\x03"), _sz_coder(b"\x21", bytes([8]))),
        "bcj_lzma": ([{"id": lzma.FILTER_X86}, _LZMA1], _sz_coder(b"\x03\x03\x01\x03"), _sz_coder(b"\x03\x01\x01", lzma_props)),
        "delta_lzma": ([{"id": lzma.FILTER_DELTA, "dist": 4}, _LZMA1], _sz_coder(b"\x03", bytes([3])),
                       _sz_coder(b"\x03\x01\x01", lzma_props)),
    }
    filters, outer, inner = chains[method]
    packed = lzma.compress(raw, format=lzma.FORMAT_RAW, filters=filters)
    # coder 0 is the filter (folder output), its input is bound to coder 1's output; coder 1 reads the pack stream
    folder = sz_number(2) + outer + inner + sz_number(0) + sz_number(1)
    return packed, folder, [len(raw), len(raw)]


def sevenzip_image(files: Sequence[Tuple[str, Optional[bytes]]], method: str = "lzma2", solid: bool = True,
                   encode_header: bool = False, crcs: bool = True, attributes: bool = True,
                   anti: Sequence[str] = ()) -> bytes:
    """*files* is ``[(name, data or None for a directory), ...]`` in archive order."""
    streams = [(name, data) for name, data in files if data]
    groups = [streams] if solid else [[item] for item in streams]
    groups = [group for group in groups if group]
    packed_parts: List[bytes] = []
    folders: List[bytes] = []
    unpack_sizes: List[List[int]] = []
    folder_crcs: List[int] = []
    for group in groups:
        raw = b"".join(data for _name, data in group)
        packed, folder, sizes = sz_encode(raw, method)
        packed_parts.append(packed)
        folders.append(folder)
        unpack_sizes.append(sizes)
        folder_crcs.append(zlib.crc32(raw))
    header = bytearray(b"\x01")  # kHeader
    if groups:
        header += b"\x04"  # kMainStreamsInfo
        header += b"\x06" + sz_number(0) + sz_number(len(packed_parts))  # kPackInfo
        header += b"\x09" + b"".join(sz_number(len(p)) for p in packed_parts) + b"\x00"
        header += b"\x07\x0b" + sz_number(len(folders)) + b"\x00" + b"".join(folders)  # kUnPackInfo, kFolder
        header += b"\x0c" + b"".join(sz_number(size) for sizes in unpack_sizes for size in sizes)
        if crcs and not solid:
            header += b"\x0a\x01" + b"".join(struct.pack("<I", c) for c in folder_crcs)
        header += b"\x00"
        header += b"\x08"  # kSubStreamsInfo
        if any(len(g) != 1 for g in groups):
            header += b"\x0d" + b"".join(sz_number(len(g)) for g in groups)
            header += b"\x09" + b"".join(sz_number(len(data)) for g in groups for _n, data in g[:-1])
        if crcs and solid:
            header += b"\x0a\x01" + b"".join(struct.pack("<I", zlib.crc32(data)) for g in groups for _n, data in g)
        header += b"\x00"
        header += b"\x00"  # end of streams info
    header += b"\x05" + sz_number(len(files))  # kFilesInfo
    empty_stream = [not data for _name, data in files]
    if any(empty_stream):
        prop = sz_bits(empty_stream)
        header += b"\x0e" + sz_number(len(prop)) + prop
        empties = [(name, data) for name, data in files if not data]
        empty_file = [data is not None for _name, data in empties]
        prop = sz_bits(empty_file)
        header += b"\x0f" + sz_number(len(prop)) + prop
        if anti:
            prop = sz_bits([name in anti for name, _data in empties])
            header += b"\x10" + sz_number(len(prop)) + prop
    names = b"\x00" + b"".join(name.encode("utf-16-le") + b"\x00\x00" for name, _data in files)
    header += b"\x11" + sz_number(len(names)) + names
    if attributes:
        attrs = b"\x01\x00" + b"".join(struct.pack("<I", 0x10 if data is None else 0x20) for _name, data in files)
        header += b"\x15" + sz_number(len(attrs)) + attrs
    header += b"\x19" + sz_number(2) + b"\x00\x00"  # kDummy padding, skipped by readers
    header += b"\x00"  # end of files info
    header += b"\x00"  # end of header
    body = b"".join(packed_parts)
    next_header = bytes(header)
    if encode_header:
        packed_header = lzma.compress(next_header, format=lzma.FORMAT_RAW, filters=[_LZMA1])
        lzma_props = bytes([(2 * 5 + 0) * 9 + 3]) + struct.pack("<I", 1 << 16)
        encoded = bytearray(b"\x17")
        encoded += b"\x06" + sz_number(len(body)) + sz_number(1) + b"\x09" + sz_number(len(packed_header)) + b"\x00"
        encoded += b"\x07\x0b" + sz_number(1) + b"\x00" + sz_number(1) + _sz_coder(b"\x03\x01\x01", lzma_props)
        encoded += b"\x0c" + sz_number(len(next_header))
        encoded += b"\x0a\x01" + struct.pack("<I", zlib.crc32(next_header)) + b"\x00"
        encoded += b"\x00"
        body += packed_header
        next_header = bytes(encoded)
    tail = struct.pack("<QQI", len(body), len(next_header), zlib.crc32(next_header))
    return SEVENZIP_SIGNATURE + b"\x00\x04" + struct.pack("<I", zlib.crc32(tail)) + tail + body + next_header
