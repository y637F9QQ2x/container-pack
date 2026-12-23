"""Signature-only recognition of installer stubs Container Pack does not unpack (NSIS, Inno Setup, WiX Burn)."""

from __future__ import annotations

import struct

import pytest

import _fuzz
from container_pack.core import installers, registry
from container_pack.core.errors import Cancelled
from container_pack.core.limits import cancellation


def pe_image(sections=(b".text", b".rdata"), size=0x400) -> bytes:
    """A minimal PE header with the given section names (nothing else is valid)."""
    data = bytearray(size)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", data, 0x80 + 6, len(sections))
    struct.pack_into("<H", data, 0x80 + 20, 0xF0)
    table = 0x80 + 24 + 0xF0
    for index, name in enumerate(sections):
        data[table + 40 * index:table + 40 * index + 8] = name.ljust(8, b"\x00")
    return bytes(data)


NSIS = pe_image() + bytes(0x200) + struct.pack("<I", 0) + b"\xef\xbe\xad\xdeNullsoftInst" + bytes(64)
INNO_LOADER = pe_image() + b"rDlPtS02\x87eVx" + bytes(64)
INNO_DATA = pe_image() + b"Inno Setup Setup Data (6.2.2)" + bytes(64)
WIX = pe_image((b".text", b".rdata", b".wixburn")) + bytes(0x100)


def test_recognised_installers():
    assert installers.identify(NSIS) == "an NSIS installer"
    assert installers.identify(INNO_LOADER) == "an Inno Setup installer"
    assert installers.identify(INNO_DATA) == "an Inno Setup installer"
    assert installers.identify(WIX) == "a WiX Burn bundle"
    assert installers.identify(memoryview(WIX)) == "a WiX Burn bundle"
    assert set(installers.KINDS) == {"an NSIS installer", "an Inno Setup installer", "a WiX Burn bundle"}
    for data in (NSIS, INNO_LOADER, INNO_DATA, WIX):
        assert registry.detect(data) == []  # recognised only for the message, never a container format


def test_other_data_is_not_named():
    assert installers.identify(pe_image()) is None
    assert installers.identify(b"") is None and installers.identify(b"MZ") is None
    # the markers count only in an executable
    assert installers.identify(b"\x7fELF" + NSIS[2:]) is None
    # NullsoftInst without the 0xDEADBEEF signature in front of it, and a bare section name outside the table
    assert installers.identify(pe_image() + b"NullsoftInst" + b".wixburn") is None
    # a header pointer past the end, a section table cut short, and a missing "PE" signature
    broken = bytearray(WIX)
    struct.pack_into("<I", broken, 0x3C, 0xFFFFFFF0)
    assert installers.identify(bytes(broken)) is None
    assert installers.identify(WIX[:0x188 + 40 * 2 + 20]) is None
    unsigned = bytearray(WIX)
    unsigned[0x80:0x82] = b"NE"
    assert installers.identify(bytes(unsigned)) is None


def test_marker_search_is_bounded(monkeypatch):
    monkeypatch.setattr(installers, "SEARCH_LIMIT", 0x700)
    assert installers.identify(NSIS) == "an NSIS installer"  # the marker lies at 0x604-0x614
    far = pe_image() + bytes(0x1000) + b"\xef\xbe\xad\xdeNullsoftInst"  # past the searched range
    assert installers.identify(far) is None


def test_marker_search_polls_for_cancellation(monkeypatch):
    from container_pack.core import reader

    monkeypatch.setattr(reader, "FIND_WINDOW", 16)
    with cancellation(lambda: True):
        with pytest.raises(Cancelled):
            installers.identify(pe_image() + bytes(256))


def test_fuzz_never_raises():
    count = 0
    for data in _fuzz.inputs([NSIS, INNO_LOADER, INNO_DATA, WIX], _fuzz.ITERATIONS):
        assert installers.identify(data) in installers.KINDS + (None,)
        count += 1
    assert count == _fuzz.ITERATIONS >= 2000


def pe_with_body(marker: bytes, at: int, body=0x400, overlay=b"") -> bytes:
    """A PE image whose .text section holds raw data at 0x400 to 0x400 + *body*, with *marker* *at* bytes into
    the section, followed by *overlay* (the data appended to the image)."""
    data = bytearray(pe_image((b".text",)))
    struct.pack_into("<II", data, 0x188 + 16, body, 0x400)  # SizeOfRawData, PointerToRawData
    data += bytes(body)
    data[0x400 + at:0x400 + at + len(marker)] = marker
    return bytes(data) + overlay


NSIS_HEADER = struct.pack("<I", 0) + b"\xef\xbe\xad\xdeNullsoftInst" + bytes(8)
INNO_ID = b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a"


def test_markers_inside_a_section_of_the_image_do_not_count():
    # a program that merely contains the bytes (a string constant, a signature table) is no installer
    for marker in (NSIS_HEADER, INNO_ID, b"rDlPtS02\x87eVx", b"Inno Setup Setup Data (6.2.2)"):
        assert installers.identify(pe_with_body(marker, 0x200)) is None, marker
        assert installers.identify(pe_with_body(marker, 0x200, overlay=bytes(0x400))) is None, marker
    # the same bytes appended to the image are recognised
    assert installers.identify(pe_with_body(b"", 0, overlay=NSIS_HEADER)) == "an NSIS installer"
    assert installers.identify(pe_with_body(b"", 0, overlay=bytes(0x200) + NSIS_HEADER)) == "an NSIS installer"
    assert installers.identify(pe_with_body(b"", 0, overlay=INNO_ID)) == "an Inno Setup installer"
    assert installers.identify(pe_with_body(b"", 0, overlay=b"Inno Setup Setup Data (5.5.7)")) == \
        "an Inno Setup installer"


def test_the_image_ends_where_its_headers_or_sections_end():
    # SizeOfHeaders past the section table, a section that ends past the data, and one with no raw data
    data = bytearray(pe_image((b".text", b".bss"), size=0x800))
    struct.pack_into("<I", data, 0x98 + 60, 0x600)  # SizeOfHeaders
    data[0x404:0x404 + 16] = NSIS_HEADER[4:]
    assert installers.identify(bytes(data)) is None  # inside the headers
    data[0x604:0x604 + 16] = NSIS_HEADER[4:]
    assert installers.identify(bytes(data)) == "an NSIS installer"
    struct.pack_into("<II", data, 0x188 + 16, 0x10000, 0x400)  # .text reaches past the end of the data
    assert installers.identify(bytes(data)) is None


def test_nsis_first_header_must_start_at_a_512_byte_boundary():
    for misplaced in (bytes(1), bytes(4), bytes(0x1FF)):
        assert installers.identify(pe_with_body(b"", 0, overlay=misplaced + NSIS_HEADER)) is None
    # an unaligned copy before an aligned one does not hide it
    overlay = bytes(8) + NSIS_HEADER + bytes(0x200 - 8 - len(NSIS_HEADER)) + NSIS_HEADER
    assert installers.identify(pe_with_body(b"", 0, overlay=overlay)) == "an NSIS installer"


def test_inno_offset_table_needs_its_full_signature_where_the_loader_keeps_it():
    # only the six letters: not enough
    assert installers.identify(pe_with_body(b"", 0, overlay=b"rDlPtS" + bytes(16))) is None
    # in the resource section (Inno Setup 5.1.5 and later keep it in an RCDATA resource)
    data = bytearray(pe_image((b".text", b".rsrc")))
    struct.pack_into("<II", data, 0x188 + 16, 0x200, 0x400)
    struct.pack_into("<II", data, 0x188 + 40 + 16, 0x200, 0x600)
    data += bytes(0x400)
    data[0x680:0x680 + 12] = INNO_ID
    assert installers.identify(bytes(data)) == "an Inno Setup installer"
    data[0x680:0x680 + 12] = bytes(12)
    data[0x480:0x480 + 12] = INNO_ID  # the same in .text
    assert installers.identify(bytes(data)) is None
    # where the old loader header at 0x30 points (the table itself sits in a section here)
    old = bytearray(pe_with_body(b"rDlPtS02\x87eVx", 0x100))
    old[0x30:0x3C] = b"Inno" + struct.pack("<II", 0x500, 0x500 ^ 0xFFFFFFFF)
    assert installers.identify(bytes(old)) == "an Inno Setup installer"
    struct.pack_into("<I", old, 0x38, 0)  # the complement does not match
    assert installers.identify(bytes(old)) is None
    old[0x30:0x3C] = b"Inno" + struct.pack("<II", 0x510, 0x510 ^ 0xFFFFFFFF)  # points next to the table
    assert installers.identify(bytes(old)) is None
