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
