"""Android boot images, header versions 0 to 4.

The header layouts are those documented by the Android Open Source Project
(the "Boot image header" pages of source.android.com and
``system/tools/mkbootimg/include/bootimg/bootimg.h``, Apache-2.0); sections
are laid out the way AOSP's ``unpack_bootimg.py`` documents them.  No AOSP
code is used.

* v0-v2: the header occupies one page (``page_size`` from the header);
  kernel, ramdisk and second-stage images follow, each page-aligned.  v1
  adds ``recovery_dtbo`` (located by its explicit offset), v2 adds ``dtb``.
* v3-v4: fixed 4096-byte pages; kernel and ramdisk follow the header, v4
  adds ``boot_signature``.

A ``header_version`` above 4 (older vendor headers reuse that field) is
treated as version 0 and reported in the entry notes.

Integrity and vendor details: the v0-v2 ``id`` field (SHA-1 over each
section followed by its 32-bit size, as ``mkbootimg.py`` computes it) is
verified; an Android Verified Boot footer (``AVBf`` in the last 64 bytes)
is reported and its ``vbmeta`` blob listed as an entry; MediaTek 512-byte
section headers (magic ``88 16 88 58``) are recognised and the payload
behind them is offered as an extra ``<section>.payload`` entry.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .errors import ParseError
from .limits import DEFAULT_MAX_DECOMP, Budget, Collector, size_text
from .model import Entry
from .reader import as_bytes

__all__ = ["NAME", "TITLE", "detect", "extract", "info", "parse", "BootImage", "decode_os_version", "MAGIC",
           "avb_footer", "mtk_header", "AvbFooter"]

NAME = "android-boot"
TITLE = "Android boot image"

MAGIC = b"ANDROID!"
V3_PAGE_SIZE = 4096
_V0_HEADER = 1632
_V1_HEADER = 1648
_V2_HEADER = 1660
_V3_HEADER = 1580
_V4_HEADER = 1584
MIN_PAGE_SIZE = 2048
MAX_PAGE_SIZE = 1 << 18
AVB_FOOTER = struct.Struct(">4sIIQQQ28x")
AVB_FOOTER_MAGIC = b"AVBf"
AVB_VBMETA_MAGIC = b"AVB0"
MTK_MAGIC = b"\x88\x16\x88\x58"
MTK_HEADER_SIZE = 512


@dataclass(frozen=True)
class AvbFooter:
    version: Tuple[int, int]
    original_size: int
    vbmeta_offset: int
    vbmeta_size: int


def avb_footer(data: bytes) -> Optional[AvbFooter]:
    """The Android Verified Boot footer in the last 64 bytes of a partition image, if any."""
    if len(data) < AVB_FOOTER.size:
        return None
    magic, major, minor, original, offset, size = AVB_FOOTER.unpack_from(data, len(data) - AVB_FOOTER.size)
    if magic != AVB_FOOTER_MAGIC:
        return None
    return AvbFooter((major, minor), original, offset, size)


def mtk_header(blob: bytes) -> Optional[Tuple[str, int]]:
    """``(name, payload size)`` of a MediaTek section header at the start of *blob*, if any."""
    if len(blob) < MTK_HEADER_SIZE or blob[:4] != MTK_MAGIC:
        return None
    size = struct.unpack_from("<I", blob, 4)[0]
    return _text(blob[8:40]), size


@dataclass(frozen=True)
class BootImage:
    header_version: int
    layout_version: int  # version whose layout was applied (0 for unknown versions)
    page_size: int
    sections: Tuple[Tuple[str, int, int], ...]  # (name, offset, size), size > 0
    properties: Tuple[Tuple[str, str], ...]
    image_id: bytes = b""  # the 32-byte v0-v2 id field
    id_sections: Tuple[Tuple[int, int], ...] = ()  # (offset, size) of the sections the id covers, in order


def _pages(size: int, page: int) -> int:
    return (size + page - 1) // page


def _text(raw: bytes) -> str:
    nul = raw.find(b"\x00")
    return (raw if nul < 0 else raw[:nul]).decode("utf-8", errors="replace")


def decode_os_version(value: int) -> Tuple[Optional[str], Optional[str]]:
    """``(os_version, os_patch_level)`` as ``unpack_bootimg.py`` formats them (``None`` when zero)."""
    version = value >> 11
    patch = value & 0x7FF
    os_version = None
    if version:
        os_version = f"{version >> 14}.{(version >> 7) & 0x7F}.{version & 0x7F}"
    os_patch = None
    if patch:
        os_patch = f"{(patch >> 4) + 2000:04d}-{patch & 0xF:02d}"
    return os_version, os_patch


def _os_properties(value: int) -> List[Tuple[str, str]]:
    os_version, os_patch = decode_os_version(value)
    rows = []
    if os_version:
        rows.append(("OS version", os_version))
    if os_patch:
        rows.append(("OS patch level", os_patch))
    return rows


def _parse_v0(data: bytes, version: int) -> BootImage:
    layout = version if version in (0, 1, 2) else 0
    need = {0: _V0_HEADER, 1: _V1_HEADER, 2: _V2_HEADER}[layout]
    if len(data) < need:
        raise ParseError(f"truncated boot image v{layout} header ({len(data)} of {need} bytes)")
    (kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size, second_addr,
     tags_addr, page_size, _version, os_version) = struct.unpack_from("<10I", data, 8)
    if page_size & (page_size - 1) or not MIN_PAGE_SIZE <= page_size <= MAX_PAGE_SIZE:
        raise ParseError(f"invalid boot image page size {page_size}")
    recovery_size = recovery_offset = dtb_size = 0
    dtb_addr = 0
    if layout >= 1:
        recovery_size, recovery_offset, _header_size = struct.unpack_from("<IQI", data, 1632)
    if layout >= 2:
        dtb_size, dtb_addr = struct.unpack_from("<IQ", data, 1648)

    pk = _pages(kernel_size, page_size)
    pr = _pages(ramdisk_size, page_size)
    ps = _pages(second_size, page_size)
    po = _pages(recovery_size, page_size)
    candidates = [
        ("kernel", page_size, kernel_size),
        ("ramdisk", page_size * (1 + pk), ramdisk_size),
        ("second", page_size * (1 + pk + pr), second_size),
        ("recovery_dtbo", recovery_offset, recovery_size),
        ("dtb", page_size * (1 + pk + pr + ps + po), dtb_size),
    ]
    sections = tuple((name, offset, size) for name, offset, size in candidates if size > 0)
    covered = candidates[:3] + candidates[3:3 + min(layout, 2)]
    id_sections = tuple((offset, size) for _name, offset, size in covered)

    props: List[Tuple[str, str]] = [("Header version", str(version))]
    if layout != version:
        props.append(("Layout", f"unknown header version {version}; parsed with the version 0 layout"))
    props.append(("Page size", size_text(page_size)))
    props.extend(_os_properties(os_version))
    props.append(("Board name", _text(data[48:64])))
    props.append(("Command line", _text(data[64:576]) + _text(data[608:1632])))
    props.append(("Kernel load address", f"{kernel_addr:#010x}"))
    props.append(("Ramdisk load address", f"{ramdisk_addr:#010x}"))
    props.append(("Second load address", f"{second_addr:#010x}"))
    props.append(("Tags address", f"{tags_addr:#010x}"))
    if layout >= 2:
        props.append(("DTB load address", f"{dtb_addr:#x}"))
    return BootImage(version, layout, page_size, sections, tuple(props), data[576:608], id_sections)


def _parse_v3(data: bytes, version: int) -> BootImage:
    need = _V3_HEADER if version == 3 else _V4_HEADER
    if len(data) < need:
        raise ParseError(f"truncated boot image v{version} header ({len(data)} of {need} bytes)")
    kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from("<4I", data, 8)
    signature_size = struct.unpack_from("<I", data, _V3_HEADER)[0] if version == 4 else 0
    page = V3_PAGE_SIZE
    pk = _pages(kernel_size, page)
    pr = _pages(ramdisk_size, page)
    candidates = [
        ("kernel", page, kernel_size),
        ("ramdisk", page * (1 + pk), ramdisk_size),
        ("boot_signature", page * (1 + pk + pr), signature_size),
    ]
    sections = tuple((name, offset, size) for name, offset, size in candidates if size > 0)
    props: List[Tuple[str, str]] = [("Header version", str(version)), ("Page size", size_text(page))]
    props.extend(_os_properties(os_version))
    props.append(("Header size field", size_text(header_size)))
    props.append(("Command line", _text(data[44:44 + 1536])))
    return BootImage(version, version, page, sections, tuple(props))


def parse(data: bytes) -> BootImage:
    data = as_bytes(data)
    if len(data) < 44 or data[:8] != MAGIC:
        raise ParseError("not an Android boot image (missing ANDROID! magic)")
    version = struct.unpack_from("<I", data, 40)[0]
    if version in (3, 4):
        return _parse_v3(data, version)
    return _parse_v0(data, version)


def detect(data: bytes) -> bool:
    try:
        parse(data)
    except (ParseError, TypeError):
        return False
    return True


def _image_id(data: bytes, image: BootImage) -> Optional[str]:
    """``"matches"``, ``"mismatch (...)"`` or ``None`` when the image carries no id."""
    if image.layout_version > 2 or not any(image.image_id):
        return None
    digest = hashlib.sha1()
    for offset, size in image.id_sections:
        if size:
            digest.update(data[offset:offset + size])
        digest.update(struct.pack("<I", size))
    computed = digest.digest()
    if image.image_id[:20] == computed:
        return "matches"
    return f"mismatch (computed {computed.hex()})"


def extract(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP) -> List[Entry]:
    """The kernel, ramdisk, second, recovery_dtbo, dtb and boot_signature sections that are present."""
    data = as_bytes(data)
    budget = Budget(max_decomp)
    image = parse(data)
    sink = Collector(budget, 2 * len(image.sections) + 2)
    note = f"header v{image.header_version}" if image.layout_version == image.header_version else (
        f"unknown header v{image.header_version}, parsed as v0")
    for name, offset, size in image.sections:
        if offset > len(data) or size > len(data) - offset:
            sink.fail(name, f"section at {offset:#x} (+{size:#x}) runs past the end of the image", note,
                      declared_size=size)
            continue
        blob = data[offset:offset + size]
        mtk = mtk_header(blob)
        if mtk is None:
            sink.add(name, blob, offset, note)
            continue
        label, payload = mtk
        sink.add(name, blob, offset, f"{note}; MediaTek header {label!r}")
        if payload <= size - MTK_HEADER_SIZE:
            sink.add(f"{name}.payload", blob[MTK_HEADER_SIZE:MTK_HEADER_SIZE + payload], offset + MTK_HEADER_SIZE,
                     f"{name} without its MediaTek header")
    _add_vbmeta(data, sink)
    return sink.entries


def _add_vbmeta(data: bytes, sink: Collector) -> None:
    footer = avb_footer(data)
    if footer is None:
        return
    start, size = footer.vbmeta_offset, footer.vbmeta_size
    if start > len(data) or size > len(data) - start:
        sink.fail("vbmeta", f"AVB vbmeta at {start:#x} (+{size:#x}) lies outside the image", declared_size=size)
    elif data[start:start + 4] != AVB_VBMETA_MAGIC:
        sink.fail("vbmeta", "the AVB footer does not point at a vbmeta blob", declared_size=size)
    else:
        sink.add("vbmeta", data[start:start + size], start, "Android Verified Boot metadata")


def _avb_rows(data: bytes) -> List[Tuple[str, str]]:
    footer = avb_footer(data)
    if footer is None:
        return []
    return [("AVB footer", f"version {footer.version[0]}.{footer.version[1]}, original image size "
                           f"{size_text(footer.original_size)}, vbmeta at {footer.vbmeta_offset:#x} "
                           f"({size_text(footer.vbmeta_size)})")]


def info(data: bytes) -> List[Tuple[str, str]]:
    data = as_bytes(data)
    image = parse(data)
    rows = list(image.properties)
    if image.layout_version <= 2:
        verdict = _image_id(data, image)
        rows.append(("Image ID (SHA-1)", "not set" if verdict is None else f"{image.image_id[:20].hex()}, {verdict}"))
    return rows + _avb_rows(data)
