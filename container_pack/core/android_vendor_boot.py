"""Android vendor boot images (``vendor_boot.img``), header versions 3 and 4.

The layout is the one the Android Open Source Project documents
(``vendor_boot_img_hdr_v3``/``_v4`` and ``vendor_ramdisk_table_entry_v4`` in
``bootimg.h``, and the "Vendor boot partitions" page of source.android.com);
no AOSP code is used.  The header is
followed, each part page-aligned, by the vendor ramdisk section, the DTB
and (v4) the vendor ramdisk table and the bootconfig section.  In v4 the
vendor ramdisk section is a concatenation of ramdisk fragments described by
the table (size, offset in the section, type, 32-byte name, board id).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from types import MappingProxyType
from typing import List, Tuple

from .android_boot import _add_vbmeta, _avb_rows, _text
from .errors import ParseError
from .limits import DEFAULT_MAX_DECOMP, Budget, Collector, size_text
from .model import Entry
from .reader import as_bytes

__all__ = ["NAME", "TITLE", "detect", "extract", "info", "parse", "VendorBootImage", "MAGIC", "RAMDISK_TYPES"]

NAME = "android-vendor-boot"
TITLE = "Android vendor boot image"

MAGIC = b"VNDRBOOT"
_V3 = struct.Struct("<8sIIIII2048sI16sIIQ")
_V4_EXTRA = struct.Struct("<IIII")
_TABLE_ENTRY = struct.Struct("<III32s16I")
MIN_PAGE_SIZE = 2048
MAX_PAGE_SIZE = 1 << 18
MAX_TABLE_ENTRIES = 4096
RAMDISK_TYPES = MappingProxyType({0: "none", 1: "platform", 2: "recovery", 3: "dlkm"})


@dataclass(frozen=True)
class VendorBootImage:
    header_version: int
    page_size: int
    sections: Tuple[Tuple[str, int, int, str], ...]  # (name, offset, size, note)
    properties: Tuple[Tuple[str, str], ...]


def _pages(size: int, page: int) -> int:
    return (size + page - 1) // page


def parse(data: bytes) -> VendorBootImage:
    data = as_bytes(data)
    if len(data) < 12 or data[:8] != MAGIC:
        raise ParseError("not an Android vendor boot image (missing VNDRBOOT magic)")
    version = struct.unpack_from("<I", data, 8)[0]
    if version not in (3, 4):
        raise ParseError(f"unsupported vendor boot header version {version}")
    need = _V3.size + (_V4_EXTRA.size if version == 4 else 0)
    if len(data) < need:
        raise ParseError(f"truncated vendor boot v{version} header ({len(data)} of {need} bytes)")
    (_magic, _version, page_size, kernel_addr, ramdisk_addr, ramdisk_size, cmdline, tags_addr, name,
     header_size, dtb_size, dtb_addr) = _V3.unpack_from(data)
    if page_size & (page_size - 1) or not MIN_PAGE_SIZE <= page_size <= MAX_PAGE_SIZE:
        raise ParseError(f"invalid vendor boot page size {page_size}")
    header_pages = _pages(header_size, page_size)
    ramdisk_base = page_size * header_pages
    dtb_offset = page_size * (header_pages + _pages(ramdisk_size, page_size))
    sections: List[Tuple[str, int, int, str]] = []
    props: List[Tuple[str, str]] = [
        ("Header version", str(version)),
        ("Page size", size_text(page_size)),
        ("Product name", _text(name)),
        ("Command line", _text(cmdline)),
        ("Kernel load address", f"{kernel_addr:#010x}"),
        ("Ramdisk load address", f"{ramdisk_addr:#010x}"),
        ("Tags address", f"{tags_addr:#010x}"),
        ("DTB load address", f"{dtb_addr:#x}"),
        ("Header size field", size_text(header_size)),
    ]
    if version == 3:
        if ramdisk_size:
            sections.append(("vendor_ramdisk", ramdisk_base, ramdisk_size, ""))
    else:
        table_size, entry_count, entry_size, bootconfig_size = _V4_EXTRA.unpack_from(data, _V3.size)
        table_offset = page_size * (header_pages + _pages(ramdisk_size, page_size) + _pages(dtb_size, page_size))
        bootconfig_offset = table_offset + page_size * _pages(table_size, page_size)
        props.append(("Vendor ramdisk table", f"{entry_count} entries of {entry_size} bytes"))
        if entry_count > MAX_TABLE_ENTRIES or (entry_count and entry_size < _TABLE_ENTRY.size):
            raise ParseError(f"invalid vendor ramdisk table ({entry_count} entries of {entry_size} bytes)")
        if entry_count * entry_size > table_size:
            raise ParseError("vendor ramdisk table entries exceed the table size")
        for index in range(entry_count):
            position = table_offset + index * entry_size
            if position + _TABLE_ENTRY.size > len(data):
                sections.append((f"vendor_ramdisk{index:02d}", 0, 0, "the vendor ramdisk table lies outside the image"))
                continue
            fields = _TABLE_ENTRY.unpack_from(data, position)
            size, offset, kind, raw_name = fields[:4]
            board = [value for value in fields[4:] if value]
            label = _text(raw_name)
            note = f"type {RAMDISK_TYPES.get(kind, kind)}" + (f", name {label!r}" if label else "")
            if board:
                note += ", board id " + " ".join(f"{value:#x}" for value in board)
            if offset > ramdisk_size or size > ramdisk_size - offset:
                note += "; lies outside the vendor ramdisk section"
            sections.append((f"vendor_ramdisk{index:02d}" + (f"_{label}" if label else ""),
                             ramdisk_base + offset, size, note))
        if table_size:
            sections.append(("vendor_ramdisk_table", table_offset, table_size, ""))
        if bootconfig_size:
            sections.append(("bootconfig", bootconfig_offset, bootconfig_size, ""))
            props.append(("Bootconfig size", size_text(bootconfig_size)))
    if dtb_size:
        sections.append(("dtb", dtb_offset, dtb_size, ""))
    return VendorBootImage(version, page_size, tuple(sections), tuple(props))


def detect(data: bytes) -> bool:
    try:
        parse(data)
    except (ParseError, TypeError):
        return False
    return True


def extract(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP) -> List[Entry]:
    """The vendor ramdisk(s), DTB, vendor ramdisk table and bootconfig sections that are present."""
    data = as_bytes(data)
    budget = Budget(max_decomp)
    image = parse(data)
    sink = Collector(budget, len(image.sections) + 2)
    for name, offset, size, note in image.sections:
        if "lies outside" in note:
            sink.fail(name, note.split("; ")[-1], note.split("; ")[0], declared_size=size)
            continue
        if offset > len(data) or size > len(data) - offset:
            sink.fail(name, f"section at {offset:#x} (+{size:#x}) runs past the end of the image", note,
                      declared_size=size)
            continue
        sink.add(name, data[offset:offset + size], offset, note)
    _add_vbmeta(data, sink)
    return sink.entries


def info(data: bytes) -> List[Tuple[str, str]]:
    data = as_bytes(data)
    return list(parse(data).properties) + _avb_rows(data)
