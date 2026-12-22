"""UF2 (USB Flashing Format) firmware images.

Written from the UF2 specification (the README of Microsoft's UF2 project,
https://github.com/microsoft/uf2, "File format").  A UF2 file is a sequence of 512-byte blocks; each carries up to 476 payload bytes
destined for ``targetAddr``.  Blocks are grouped by family ID (flag
``0x2000``) and reassembled by target address into contiguous images; holes
of up to :data:`MAX_GAP` bytes are zero-filled (as ``uf2conv.py`` does),
larger holes start a new entry.  "File container" blocks (flag ``0x1000``)
are reassembled into the named files they carry.  Blocks flagged "not main
flash" (``0x1``) are skipped, as ``uf2conv.py`` does.

Integrity: blocks with the MD5 flag (``0x4000``, the last 24 bytes of the
data area hold address, length and MD5 of a target range) are checked
against the reassembled image; missing or repeated block numbers (relative
to ``numBlocks``) are noted; extension tags (flag ``0x8000``: firmware
version, description, page size, SHA-2, device type) are decoded.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, List, Optional, Sequence, Tuple

from .errors import ParseError
from .limits import DEFAULT_MAX_DECOMP, Budget, Collector, check_cancelled, entry_cap, size_text
from .model import Entry
from .names import printable
from .reader import as_bytes

__all__ = ["NAME", "TITLE", "detect", "extract", "info", "parse_blocks", "Block", "FAMILIES"]

NAME = "uf2"
TITLE = "UF2 firmware image"

MAGIC_START0 = 0x0A324655  # "UF2\n"
MAGIC_START1 = 0x9E5D5157
MAGIC_END = 0x0AB16F30
BLOCK_SIZE = 512
MAX_PAYLOAD = 476

FLAG_NOT_MAIN_FLASH = 0x00000001
FLAG_FILE_CONTAINER = 0x00001000
FLAG_FAMILY_ID = 0x00002000
FLAG_MD5 = 0x00004000
FLAG_EXTENSION_TAGS = 0x00008000

#: Holes up to this many bytes between blocks of one family are zero-filled.
MAX_GAP = 1 << 20

# The family IDs and names below are the data of utils/uf2families.json of the
# UF2 project (names upper-cased), used to label entries; it is distributed
# under this notice:
#
#   Microsoft UF2
#
#   The MIT License (MIT)
#
#   Copyright (c) Microsoft Corporation
#
#   All rights reserved.
#
#   Permission is hereby granted, free of charge, to any person obtaining a copy
#   of this software and associated documentation files (the "Software"), to deal
#   in the Software without restriction, including without limitation the rights
#   to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
#   copies of the Software, and to permit persons to whom the Software is
#   furnished to do so, subject to the following conditions:
#
#   The above copyright notice and this permission notice shall be included in all
#   copies or substantial portions of the Software.
#
#   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
#   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
#   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
#   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
#   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
#   OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
#   SOFTWARE.

#: Family IDs of the UF2 project's uf2families.json (see the notice above), used to label entries.
FAMILIES = MappingProxyType({
    0x00FF6919: "STM32L4",
    0x04240BDF: "STM32L5",
    0x06D1097B: "STM32F411XC",
    0x11DE784A: "M0SENSE",
    0x16573617: "ATMEGA32",
    0x1851780A: "SAML21",
    0x1B57745F: "NRF52",
    0x1C5F21B0: "ESP32",
    0x1E1F432D: "STM32L1",
    0x202E3A91: "STM32L0",
    0x21460FF0: "STM32WL",
    0x22E0D6FC: "RTL8710B",
    0x2ABC77EC: "LPC55",
    0x2B88D29C: "ESP32C2",
    0x2DC309C5: "STM32F411XE",
    0x300F5633: "STM32G0",
    0x3101F7C1: "ESP32S31",
    0x31D228C6: "GD32F350",
    0x332726F6: "ESP32H2",
    0x3379CFE2: "RTL8720D",
    0x3D308E94: "ESP32P4",
    0x4B684D71: "MAIXPLAY-U4",
    0x4C71240A: "STM32G4",
    0x4E8F1C5D: "STM32H5",
    0x4F6ACE52: "CSK4",
    0x4FB2D5BD: "MIMXRT10XX",
    0x51E903A8: "XR809",
    0x53B80F00: "STM32F7",
    0x540DDF62: "ESP32C6",
    0x55114460: "SAMD51",
    0x57755A57: "STM32F4",
    0x5A18069B: "FX2",
    0x5D1A0A2E: "STM32F2",
    0x5EE21072: "STM32F1",
    0x621E937A: "NRF52833",
    0x647824B6: "STM32F0",
    0x675A40B0: "BK7231U",
    0x68ED2B88: "SAMD21",
    0x699B62EC: "CH32V",
    0x6A82CC42: "BK7251",
    0x6B846188: "STM32F3",
    0x6D0922FA: "STM32F407",
    0x6DB66082: "STM32H7",
    0x6E7348A8: "CSK6",
    0x6F752678: "NRF52832XXAB",
    0x70D16653: "STM32WB",
    0x72721D4E: "NRF52832XXAA",
    0x7410520A: "MAX32690",
    0x77D850C4: "ESP32C61",
    0x7B3EF230: "BK7231N",
    0x7B8C32A7: "CH32V4X7",
    0x7BE8976D: "RA4M1",
    0x7D7A66EF: "PY32F071-UVK5-V3",
    0x7EAB61ED: "ESP8266",
    0x7F83E793: "KL32L2",
    0x820D9A5F: "NRF52820",
    0x8FB060FE: "STM32F407VG",
    0x91D3FD18: "MAX78002",
    0x9517422F: "RZA1LU",
    0x9AF03E33: "GD32VF103",
    0x9E0BAA8A: "ESP32H4",
    0x9FFFD543: "RTL8710A",
    0xA0C97B8E: "AT32F415",
    0xADA52840: "NRF52840",
    0xB6DD00AF: "ESP32H21",
    0xBFDD4EEE: "ESP32S2",
    0xC47E5767: "ESP32S3",
    0xD42BA06C: "ESP32C3",
    0xD63F8632: "MAX32650",
    0xDE1270B7: "BL602",
    0xE08F7564: "RTL8720C",
    0xE48BFF56: "RP2040",
    0xE48BFF57: "RP2XXX_ABSOLUTE",
    0xE48BFF58: "RP2XXX_DATA",
    0xE48BFF59: "RP2350_ARM_S",
    0xE48BFF5A: "RP2350_RISCV",
    0xE48BFF5B: "RP2350_ARM_NS",
    0xF0C30D71: "MAX32666",
    0xF4B47471: "ADABOOT",
    0xF71C0343: "ESP32C5",
})

#: Extension tags (flag 0x8000) defined by the UF2 specification.
TAG_VERSION = 0x9FC7BC
TAG_DESCRIPTION = 0x650D9D
TAG_PAGE_SIZE = 0x0BE9F7
TAG_SHA2 = 0xB46DB0
TAG_DEVICE_ID = 0xC8A729
TAG_NAMES = MappingProxyType({
    TAG_VERSION: "firmware version", TAG_DESCRIPTION: "description", TAG_PAGE_SIZE: "page size",
    TAG_SHA2: "SHA-2 checksum", TAG_DEVICE_ID: "device type",
})
MD5_AREA = 24

_HEADER = struct.Struct("<8I")
_END = struct.Struct("<I")


@dataclass(frozen=True)
class Block:
    """One valid UF2 block."""

    index: int
    flags: int
    address: int
    payload: bytes
    block_no: int
    num_blocks: int
    extra: int  # family ID (flag 0x2000) or file size (flag 0x1000)
    file_name: str = ""
    md5: Optional[Tuple[int, int, bytes]] = None  # (address, length, digest) when flag 0x4000 is set
    tags: Tuple[Tuple[int, bytes], ...] = ()  # extension tags (flag 0x8000)

    @property
    def family(self) -> Optional[int]:
        return self.extra if self.flags & FLAG_FAMILY_ID else None


def _valid_block(data: bytes, base: int) -> bool:
    magic0, magic1 = struct.unpack_from("<II", data, base)
    payload_size = struct.unpack_from("<I", data, base + 16)[0]
    end = _END.unpack_from(data, base + BLOCK_SIZE - 4)[0]
    return magic0 == MAGIC_START0 and magic1 == MAGIC_START1 and end == MAGIC_END and payload_size <= MAX_PAYLOAD


def detect(data: bytes) -> bool:
    """True when *data* starts with a valid UF2 block."""
    try:
        data = as_bytes(data)
    except TypeError:
        return False
    return len(data) >= BLOCK_SIZE and _valid_block(data, 0)


def parse_blocks(data: bytes) -> Tuple[List[Block], int]:
    """All valid blocks in file order, and the number of 512-byte blocks skipped as invalid."""
    data = as_bytes(data)
    blocks: List[Block] = []
    skipped = 0
    for index in range(len(data) // BLOCK_SIZE):
        if not (index + 1) & 0xFFF:
            check_cancelled()
        base = index * BLOCK_SIZE
        if not _valid_block(data, base):
            skipped += 1
            continue
        _m0, _m1, flags, address, size, block_no, num_blocks, extra = _HEADER.unpack_from(data, base)
        area = data[base + 32:base + 32 + MAX_PAYLOAD]
        file_name = ""
        if flags & FLAG_FILE_CONTAINER:
            raw = area[size:]
            nul = raw.find(b"\x00")
            file_name = (raw if nul < 0 else raw[:nul]).decode("utf-8", errors="replace")
        md5 = None
        if flags & FLAG_MD5 and size <= MAX_PAYLOAD - MD5_AREA:
            md5_address, md5_length = struct.unpack_from("<II", area, MAX_PAYLOAD - MD5_AREA)
            md5 = (md5_address, md5_length, area[MAX_PAYLOAD - 16:])
        tags = _tags(area, size) if flags & FLAG_EXTENSION_TAGS else ()
        blocks.append(Block(index, flags, address, area[:size], block_no, num_blocks, extra, file_name, md5, tags))
    return blocks, skipped


def _tags(area: bytes, size: int) -> Tuple[Tuple[int, bytes], ...]:
    """Extension tags after the payload: ``(type, data)`` pairs (a size of 0 ends the list)."""
    found: List[Tuple[int, bytes]] = []
    pos = (size + 3) & ~3
    while pos + 4 <= len(area) and len(found) < 64:
        header = struct.unpack_from("<I", area, pos)[0]
        length = header & 0xFF
        if length == 0:
            break
        if length < 4 or pos + length > len(area):
            break
        found.append((header >> 8, area[pos + 4:pos + length]))
        pos += (length + 3) & ~3
    return tuple(found)


def _tag_text(kind: int, value: bytes) -> str:
    name = TAG_NAMES.get(kind, f"tag {kind:#08x}")
    if kind in (TAG_VERSION, TAG_DESCRIPTION):
        text = value.split(bytes(1), 1)[0].decode("utf-8", errors="replace")
        return f"{name} {printable(text, 80)!r}"
    if kind in (TAG_PAGE_SIZE, TAG_DEVICE_ID) and len(value) in (4, 8):
        return f"{name} {int.from_bytes(value, 'little'):#x}"
    return f"{name} {value.hex()}"


def _tag_notes(group: Sequence[Block]) -> List[str]:
    notes: List[str] = []
    for block in group:
        for kind, value in block.tags:
            text = _tag_text(kind, value)
            if text not in notes:
                notes.append(text)
    return notes[:8]


def _numbering_notes(group: Sequence[Block]) -> List[str]:
    """Missing or repeated block numbers, judged against ``numBlocks``."""
    totals = {block.num_blocks for block in group}
    if len(totals) != 1:
        return ["blocks disagree on the total block count"]
    (total,) = totals
    numbers = [block.block_no for block in group]
    unique = set(numbers)
    notes = []
    bound = min(total, 1 << 20)  # numbers below the bound that no block carries
    missing = bound - sum(1 for number in unique if number < bound)
    if missing:
        notes.append(f"{missing} of {total} numbered blocks missing")
    repeated = len(numbers) - len(unique)
    if repeated:
        notes.append(f"{repeated} blocks repeat a block number")
    beyond = sum(1 for number in unique if number >= total)
    if beyond:
        notes.append(f"{beyond} block numbers beyond numBlocks {total}")
    return notes


def family_label(family: Optional[int]) -> str:
    if family is None:
        return "flash"
    known = FAMILIES.get(family)
    return known.lower() if known else f"family_{family:08x}"


def _family_text(family: Optional[int]) -> str:
    if family is None:
        return "no family ID"
    known = FAMILIES.get(family)
    return f"family {family:#010x}" + (f" ({known})" if known else "")


def _md5_notes(members: Sequence[Block], start: int, image: bytearray) -> List[str]:
    """Check the MD5 ranges that lie inside the image, hashing at most about twice the image.

    A valid file's ranges are each block's own payload or page, so they cover
    the image about once; ranges that would cover it again and again (many
    blocks claiming the whole region) are counted but not hashed.
    """
    checked = bad = hashed = skipped = 0
    cap = 2 * len(image) + (1 << 20)
    ranges = {block.md5 for block in members if block.md5 is not None}
    with memoryview(image) as view:
        for address, length, digest in sorted(ranges):
            offset = address - start
            if offset < 0 or offset + length > len(image):
                continue
            if hashed + length > cap:
                skipped += 1
                continue
            check_cancelled()
            hashed += length
            checked += 1
            if hashlib.md5(view[offset:offset + length]).digest() != digest:
                bad += 1
    notes: List[str] = []
    if checked:
        notes.append(f"MD5 mismatch in {bad} of {checked} ranges" if bad else f"MD5 verified ({checked} ranges)")
    if skipped:
        notes.append(f"MD5 of {skipped} further ranges not checked (they cover the image repeatedly)")
    return notes


def _flash_entries(sink: Collector, family: Optional[int], group: Sequence[Block]) -> None:
    ordered = sorted((b for b in group if b.payload), key=lambda b: (b.address, b.index))
    regions: List[Tuple[int, int, List[Block]]] = []
    for block in ordered:
        end = block.address + len(block.payload)
        if regions and block.address <= regions[-1][1] + MAX_GAP:
            start, old_end, members = regions[-1]
            members.append(block)
            regions[-1] = (start, max(old_end, end), members)
        else:
            regions.append((block.address, end, [block]))
    label = family_label(family)
    numbering = _numbering_notes(group) if group else []
    for start, end, members in regions:
        name = f"{label}_{start:08x}.bin"
        sink.budget.require_output(end - start, name)
        image = bytearray(end - start)
        seen: Dict[int, bytes] = {}
        conflicts = 0
        overlaps = 0  # blocks that start inside earlier ones and disagree with the bytes there
        holes = False
        cursor = start
        for block in members:
            previous = seen.get(block.address)
            if previous is not None:
                if previous != block.payload:
                    conflicts += 1
                continue
            seen[block.address] = block.payload
            if block.address > cursor:
                holes = True
            offset = block.address - start
            if block.address < cursor:  # blocks are sorted by address: [address, cursor) is already written
                shared = min(cursor, block.address + len(block.payload)) - block.address
                if image[offset:offset + shared] != block.payload[:shared]:
                    overlaps += 1
            image[offset:offset + len(block.payload)] = block.payload
            cursor = max(cursor, block.address + len(block.payload))
        notes = [f"{len(seen)} blocks", _family_text(family), f"base address {start:#010x}"]
        if holes:
            notes.append("gaps zero-filled")
        if conflicts:
            notes.append(f"{conflicts} conflicting duplicate blocks ignored")
        if overlaps:
            notes.append(f"{overlaps} blocks overlap earlier blocks with different data (later block kept)")
        notes.extend(_md5_notes(members, start, image))
        notes.extend(_tag_notes(members))
        notes.extend(numbering)
        sink.add(name, bytes(image), None, ", ".join(notes))


def _file_entry(sink: Collector, name: str, group: Sequence[Block]) -> None:
    sizes = {block.extra for block in group}
    declared = group[0].extra
    entry_name = name or "unnamed"
    inside = sorted((b for b in group if b.address + len(b.payload) <= declared), key=lambda b: (b.address, b.index))
    ignored = len(group) - len(inside)
    # the declared size is not trusted: only bytes some block reaches are materialised
    length = max((b.address + len(b.payload) for b in inside), default=0)
    sink.budget.require_output(length, entry_name)
    image = bytearray(length)
    covered = 0
    reach = 0
    for block in inside:
        end = block.address + len(block.payload)
        image[block.address:end] = block.payload
        if end > reach:
            covered += end - max(block.address, reach)
            reach = end
    notes = [f"file container, {len(group)} blocks"]
    if covered < declared:
        holes = " (holes zero-filled)" if covered < length else ""
        notes.append(f"incomplete: {declared - covered} of {declared} bytes missing{holes}")
    if ignored:
        notes.append(f"{ignored} blocks outside the declared file size ignored")
    if len(sizes) > 1:
        notes.append("blocks disagree on the file size")
    notes.extend(_numbering_notes(group))
    sink.add(entry_name, bytes(image), None, ", ".join(notes))


def extract(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP) -> List[Entry]:
    """Reassemble the images (per family and contiguous range) and files carried by a UF2 file."""
    data = as_bytes(data)
    budget = Budget(max_decomp)
    if not detect(data):
        raise ParseError("not a UF2 file (bad magic in the first block)")
    blocks, _skipped = parse_blocks(data)
    sink = Collector(budget, entry_cap(len(data), BLOCK_SIZE))
    flash: Dict[Optional[int], List[Block]] = {}
    files: Dict[str, List[Block]] = {}
    for block in blocks:
        if block.flags & FLAG_FILE_CONTAINER:
            files.setdefault(block.file_name, []).append(block)
        elif not block.flags & FLAG_NOT_MAIN_FLASH:
            flash.setdefault(block.family, []).append(block)
    for family, group in flash.items():
        _flash_entries(sink, family, group)
    for name, group in files.items():
        _file_entry(sink, name, group)
    return sink.entries


def info(data: bytes) -> List[Tuple[str, str]]:
    data = as_bytes(data)
    if not detect(data):
        raise ParseError("not a UF2 file")
    blocks, skipped = parse_blocks(data)
    families = sorted({b.family for b in blocks if b.family is not None})
    rows = [
        ("Blocks", str(len(blocks))),
        ("Invalid blocks skipped", str(skipped)),
        ("Families", ", ".join(_family_text(f) for f in families) or "none"),
        ("Not-main-flash blocks", str(sum(1 for b in blocks if b.flags & FLAG_NOT_MAIN_FLASH))),
        ("File-container blocks", str(sum(1 for b in blocks if b.flags & FLAG_FILE_CONTAINER))),
    ]
    trailing = len(data) % BLOCK_SIZE
    if trailing:
        rows.append(("Trailing bytes", size_text(trailing)))
    md5 = sum(1 for b in blocks if b.md5 is not None)
    if md5:
        rows.append(("Blocks with MD5 checksums", str(md5)))
    tags = _tag_notes(blocks)
    if tags:
        rows.append(("Extension tags", "; ".join(tags)))
    return rows
