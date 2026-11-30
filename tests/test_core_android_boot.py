from __future__ import annotations

import struct

import pytest

import _fuzz
import builders as b
from container_pack.core import android_boot as boot
from container_pack.core.errors import ParseError

# mkbootimg.py: os_version = (A << 14 | B << 7 | C) << 11 | (Y - 2000) << 4 | M
OS_11_0_0_2021_01 = 0x16000151


def _kat_v0() -> bytes:
    """A version 0 image assembled from the boot_img_hdr_v0 field offsets in bootimg.h."""
    header = bytearray(2048)
    header[0:8] = b"ANDROID!"
    struct.pack_into("<I", header, 8, 5)            # kernel_size
    struct.pack_into("<I", header, 12, 0x10008000)  # kernel_addr
    struct.pack_into("<I", header, 16, 3)           # ramdisk_size
    struct.pack_into("<I", header, 20, 0x11000000)  # ramdisk_addr
    struct.pack_into("<I", header, 24, 0)           # second_size
    struct.pack_into("<I", header, 28, 0x10F00000)  # second_addr
    struct.pack_into("<I", header, 32, 0x10000100)  # tags_addr
    struct.pack_into("<I", header, 36, 2048)        # page_size
    struct.pack_into("<I", header, 40, 0)           # header_version
    struct.pack_into("<I", header, 44, OS_11_0_0_2021_01)
    header[48:54] = b"board\x00"                    # name[16]
    header[64:77] = b"console=ttyS0"                # cmdline[512]
    header[608:614] = b" quiet"                     # extra_cmdline[1024]
    return bytes(header) + b"KERNE" + bytes(2043) + b"RAM" + bytes(2045)


def test_known_answer_v0():
    image = _kat_v0()
    assert boot.detect(image)
    entries = boot.extract(image)
    assert [(e.name, e.data, e.offset) for e in entries] == [("kernel", b"KERNE", 2048), ("ramdisk", b"RAM", 4096)]
    rows = dict(boot.info(image))
    assert rows["Header version"] == "0" and rows["Page size"] == "2048 bytes (2 KiB)"
    assert rows["OS version"] == "11.0.0" and rows["OS patch level"] == "2021-01"
    assert rows["Board name"] == "board"
    assert rows["Command line"] == "console=ttyS0 quiet"
    assert rows["Kernel load address"] == "0x10008000"
    assert image == b.boot_image(0, b"KERNE", b"RAM", cmdline=b"console=ttyS0", extra_cmdline=b" quiet",
                                 name=b"board", os_version=OS_11_0_0_2021_01)


def test_os_version_decoding_matches_unpack_bootimg():
    assert boot.decode_os_version(OS_11_0_0_2021_01) == ("11.0.0", "2021-01")
    value = ((12 << 14) | (1 << 7) | 3) << 11 | ((2023 - 2000) << 4) | 7
    assert boot.decode_os_version(value) == ("12.1.3", "2023-07")
    assert boot.decode_os_version(0) == (None, None)
    assert boot.decode_os_version(0x151) == (None, "2021-01")


@pytest.mark.parametrize("page_size", [2048, 4096, 16384])
def test_round_trip_v0_v1_v2(page_size):
    kernel, ramdisk, second, dtbo, dtb = b"K" * 5000, b"R" * 100, b"S" * 10, b"O" * 3000, b"D" * 77
    for version in (0, 1, 2):
        image = b.boot_image(version, kernel, ramdisk, second, dtbo if version >= 1 else b"", dtb if version >= 2 else b"",
                             page_size=page_size)
        entries = boot.extract(image)
        expected = [("kernel", kernel), ("ramdisk", ramdisk), ("second", second)]
        if version >= 1:
            expected.append(("recovery_dtbo", dtbo))
        if version >= 2:
            expected.append(("dtb", dtb))
        assert [(e.name, e.data) for e in entries] == expected
        assert all(e.offset % page_size == 0 and e.note == f"header v{version}" for e in entries)
        assert image[entries[0].offset:entries[0].offset + len(kernel)] == kernel


@pytest.mark.parametrize("version", [3, 4])
def test_round_trip_v3_v4(version):
    image = b.boot_image(version, b"K" * 9000, b"R" * 4096, signature=b"SIG" * 30, cmdline=b"androidboot.x=1",
                         os_version=OS_11_0_0_2021_01)
    entries = boot.extract(image)
    expected = [("kernel", b"K" * 9000, 4096), ("ramdisk", b"R" * 4096, 4096 * 4)]
    if version == 4:
        expected.append(("boot_signature", b"SIG" * 30, 4096 * 5))
    assert [(e.name, e.data, e.offset) for e in entries] == expected
    rows = dict(boot.info(image))
    assert rows["Page size"] == "4096 bytes (4 KiB)" and rows["Command line"] == "androidboot.x=1"
    assert rows["Header size field"] == ("1580 bytes (1.5 KiB)" if version == 3 else "1584 bytes (1.5 KiB)")


def test_empty_sections_are_omitted():
    entries = boot.extract(b.boot_image(2, b"kernel only"))
    assert [e.name for e in entries] == ["kernel"]
    assert boot.extract(b.boot_image(3)) == []


def test_recovery_dtbo_uses_its_explicit_offset():
    image = bytearray(b.boot_image(1, b"K" * 10, b"R" * 10, recovery_dtbo=b"DTBO"))
    struct.pack_into("<Q", image, 1636, 64)  # point recovery_dtbo_offset into the header page
    image[64:68] = b"MOVE"
    entries = {e.name: e for e in boot.extract(bytes(image))}
    assert entries["recovery_dtbo"].data == b"MOVE" and entries["recovery_dtbo"].offset == 64


def test_unknown_header_version_uses_the_v0_layout():
    image = b.boot_image(0, b"K" * 10, b"R" * 10, header_version=0x1A3000)
    entries = boot.extract(image)
    assert [e.name for e in entries] == ["kernel", "ramdisk"]
    assert entries[0].note == "unknown header v1716224, parsed as v0"
    rows = dict(boot.info(image))
    assert "unknown header version 1716224" in rows["Layout"]


def test_sections_past_the_end_are_reported():
    image = b.boot_image(2, b"K" * 5000, b"R" * 100, dtb=b"D" * 10)
    entries = boot.extract(image[:2048 + 3000])
    assert [(e.name, bool(e.error)) for e in entries] == [("kernel", True), ("ramdisk", True), ("dtb", True)]
    assert "runs past the end" in entries[0].error


@pytest.mark.parametrize("page_size", [0, 1000, 1024, 2049, 1 << 20])
def test_invalid_page_sizes(page_size):
    image = bytearray(_kat_v0())
    struct.pack_into("<I", image, 36, page_size)
    assert not boot.detect(bytes(image))
    with pytest.raises(ParseError, match="page size"):
        boot.extract(bytes(image))


@pytest.mark.parametrize("version, need", [(0, 1632), (1, 1648), (2, 1660), (3, 1580), (4, 1584)])
def test_truncated_headers(version, need):
    image = b.boot_image(version, b"K")
    with pytest.raises(ParseError, match="truncated"):
        boot.parse(image[:need - 1])
    boot.parse(image[:need])


def test_not_a_boot_image():
    for data in (b"", b"ANDROID!", b"VNDRBOOT" + bytes(4096), bytes(4096)):
        assert not boot.detect(data)
        with pytest.raises(ParseError):
            boot.extract(data)
    assert not boot.detect(1234)  # type: ignore[arg-type]


def test_truncated_inputs():
    image = b.boot_image(2, b"K" * 300, b"R" * 20, b"S" * 5, b"O" * 7, b"D" * 9)
    assert _fuzz.truncations(boot, image, step=31) > 100


def test_fuzz():
    seeds = [_kat_v0(), b.boot_image(1, b"k" * 100, b"r", recovery_dtbo=b"o"),
             b.boot_image(2, b"k", b"r", b"s", b"o", b"d", page_size=4096), b.boot_image(4, b"k" * 10, signature=b"s")]
    assert _fuzz.run(boot, seeds) == _fuzz.ITERATIONS
