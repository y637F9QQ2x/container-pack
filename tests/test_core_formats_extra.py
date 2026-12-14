"""Android vendor boot / boot integrity, PyInstaller PYZ, UF2 integrity, ASAR blocks, OLE2 property sets."""

from __future__ import annotations

import hashlib
import marshal
import random
import struct
import tracemalloc
import zlib

import pytest

import _fuzz
import _vectors as v
import builders as b
from container_pack.core import android_boot as boot
from container_pack.core import android_vendor_boot as vendor
from container_pack.core import asar, cfb, pyinstaller as pyi, registry, report, uf2
from container_pack.core.errors import ParseError

# -- Android boot images -------------------------------------------------------------------


def test_mkbootimg_v0_and_v2_ids():
    parts = v.BOOT_PARTS
    image = v.load("boot_v0.img")
    entries = {e.name: e.data for e in boot.extract(image)}
    assert entries == {"kernel": parts["kernel"], "ramdisk": parts["ramdisk"], "second": parts["second"]}
    assert dict(boot.info(image))["Image ID (SHA-1)"].endswith(", matches")
    image = v.load("boot_v2.img")
    entries = {e.name: e.data for e in boot.extract(image)}
    assert entries == {"kernel": parts["kernel"], "ramdisk": parts["ramdisk"], "recovery_dtbo": parts["recovery_dtbo"],
                       "dtb": parts["dtb"]}
    rows = dict(boot.info(image))
    assert rows["Image ID (SHA-1)"].endswith(", matches") and rows["OS patch level"] == "2021-05"
    damaged = bytearray(image)
    damaged[2048 + 10] ^= 0xFF  # one kernel byte
    assert "mismatch (computed" in dict(boot.info(bytes(damaged)))["Image ID (SHA-1)"]
    assert dict(boot.info(b.boot_image(0, b"k")))["Image ID (SHA-1)"] == "not set"
    assert "Image ID (SHA-1)" not in dict(boot.info(b.boot_image(3, b"k")))


def _avb(image: bytes, vbmeta: bytes = b"AVB0" + bytes(60), offset=None) -> bytes:
    start = len(image) if offset is None else offset
    body = image + vbmeta if offset is None else image
    footer = struct.pack(">4sIIQQQ28x", b"AVBf", 1, 0, len(image), start, len(vbmeta))
    return body + footer


def test_avb_footer_and_vbmeta():
    image = _avb(b.boot_image(0, b"kernel" * 10))
    entries = {e.name: e for e in boot.extract(image)}
    assert entries["vbmeta"].data.startswith(b"AVB0") and entries["vbmeta"].offset is not None
    assert dict(boot.info(image))["AVB footer"].startswith("version 1.0, original image size")
    bad = _avb(b.boot_image(0, b"kernel"), offset=10 ** 9)
    assert "lies outside" in {e.name: e for e in boot.extract(bad)}["vbmeta"].error
    not_vbmeta = _avb(b.boot_image(0, b"kernel"), vbmeta=b"JUNK" + bytes(60))
    assert "does not point at a vbmeta" in {e.name: e for e in boot.extract(not_vbmeta)}["vbmeta"].error
    assert boot.avb_footer(b"short") is None


def test_mediatek_section_headers():
    payload = b"\x1f\x8b" + bytes(range(200))
    mtk = b"\x88\x16\x88\x58" + struct.pack("<I", len(payload)) + b"KERNEL".ljust(32, b"\x00")
    mtk = mtk.ljust(512, b"\xff") + payload
    entries = {e.name: e for e in boot.extract(b.boot_image(0, mtk, b"ram"))}
    assert "MediaTek header 'KERNEL'" in entries["kernel"].note and entries["kernel"].data == mtk
    assert entries["kernel.payload"].data == payload
    assert boot.mtk_header(b"short") is None
    oversized = mtk[:4] + struct.pack("<I", 10 ** 6) + mtk[8:]
    assert "kernel.payload" not in {e.name for e in boot.extract(b.boot_image(0, oversized))}


def test_vendor_boot_v3_and_v4():
    parts = v.BOOT_PARTS
    image = v.load("vendor_boot_v3.img")
    assert vendor.detect(image) and not boot.detect(image)
    assert {e.name: e.data for e in vendor.extract(image)} == {"vendor_ramdisk": parts["vr1"], "dtb": parts["dtb"]}
    rows = dict(vendor.info(image))
    assert rows["Product name"] == "VENDORB" and rows["Command line"] == "androidboot.console=ttyMSM0"
    image = v.load("vendor_boot_v4.img")
    entries = {e.name: e for e in vendor.extract(image)}
    assert entries["vendor_ramdisk00"].data == parts["vr1"] and entries["vendor_ramdisk00"].note == "type platform"
    assert entries["vendor_ramdisk01_recovery"].data == parts["vr2"]
    assert entries["vendor_ramdisk02_dlkm"].note == "type dlkm, name 'dlkm', board id 0xc0ffee"
    assert entries["bootconfig"].data == parts["bootconfig"] and entries["dtb"].data == parts["dtb"]
    assert len(entries["vendor_ramdisk_table"].data) == 3 * 108
    assert dict(vendor.info(image))["Vendor ramdisk table"] == "3 entries of 108 bytes"


def test_vendor_boot_damage():
    image = bytearray(v.load("vendor_boot_v4.img"))
    for bad, message in ((b"VNDRBOOX", "missing VNDRBOOT"), ):
        with pytest.raises(ParseError, match=message):
            vendor.parse(bad + bytes(image[8:]))
    with pytest.raises(ParseError, match="unsupported vendor boot header version 2"):
        vendor.parse(bytes(image[:8]) + struct.pack("<I", 2) + bytes(image[12:]))
    with pytest.raises(ParseError, match="truncated"):
        vendor.parse(bytes(image[:200]))
    with pytest.raises(ParseError, match="page size"):
        vendor.parse(bytes(image[:12]) + struct.pack("<I", 1000) + bytes(image[16:]))
    entry_count_at = struct.calcsize("<8sIIIII2048sI16sIIQ") + 4
    broken = bytearray(image)
    struct.pack_into("<I", broken, entry_count_at, 100000)
    with pytest.raises(ParseError, match="invalid vendor ramdisk table"):
        vendor.parse(bytes(broken))
    broken = bytearray(image)
    struct.pack_into("<I", broken, entry_count_at, 5)  # 5 * 108 bytes no longer fit the table size
    with pytest.raises(ParseError, match="exceed the table size"):
        vendor.parse(bytes(broken))
    table = 2048 * (2 + 3 + 1)  # header (2 pages), vendor ramdisk (6018 bytes: 3 pages), dtb (1 page)
    broken = bytearray(image)
    struct.pack_into("<I", broken, table + 4, 10 ** 6)  # first fragment's offset beyond the section
    first = vendor.extract(bytes(broken))[0]
    assert first.error == "lies outside the vendor ramdisk section" and first.declared_size == len(v.BOOT_PARTS["vr1"])
    assert "runs past the end" in [e for e in vendor.extract(bytes(image[:6000])) if e.name == "dtb"][0].error
    assert not vendor.detect(b"junk") and not vendor.detect(None)  # type: ignore[arg-type]


def test_fuzz_vendor_boot():
    assert _fuzz.run(vendor, [v.load("vendor_boot_v4.img"), v.load("vendor_boot_v3.img")]) == _fuzz.ITERATIONS


# -- PyInstaller ----------------------------------------------------------------------------


def _code_of(entry_data: bytes):
    return marshal.loads(entry_data[16:])


def test_pyinstaller6_archive_with_pyz():
    data = v.load("pyi6_carchive.exe")
    entries = {e.name: e for e in pyi.extract(data)}
    for name in ("pyiboot01_bootstrap.pyc", "main.pyc", "PYZ-00.pyz_extracted/mod_a.pyc",
                 "PYZ-00.pyz_extracted/pkg/__init__.pyc", "PYZ-00.pyz_extracted/pkg/sub.pyc"):
        assert entries[name].ok and entries[name].data[2:4] == b"\r\n" and entries[name].data[4:16] == bytes(12)
    assert entries["PYZ-00.pyz"].data.startswith(b"PYZ\x00")
    assert entries["main.pyc"].data[:4] == entries["PYZ-00.pyz"].data[4:8]  # magic taken from the PYZ
    assert entries["link.dll"].error == "symbolic link to lib.dll"
    assert entries["pyi-python-flag Py_GIL_DISABLED"].error == "runtime option (not a file)"
    assert entries["data.txt"].data == b"payload data\n" * 50
    magic, encrypted, toc = pyi.read_pyz(entries["PYZ-00.pyz"].data)
    assert not encrypted and [e.name for e in toc] == ["mod_a", "pkg", "pkg.sub"]
    assert [e.typecode for e in toc] == [pyi.PYZ_MODULE, pyi.PYZ_PACKAGE, pyi.PYZ_MODULE]


def test_pyinstaller5_encrypted_pyz():
    data = v.load("pyi5_encrypted.exe")
    entries = {e.name: e for e in pyi.extract(data)}
    module = entries["PYZ-00.pyz_extracted/mod_a.pyc"]
    assert module.ok and module.note == "encrypted with --key; decrypted"
    assert pyi._key_candidates(entries["pyimod00_crypto_key.pyc"].data[16:]) == [b"00000MySecretKey"]
    assert "Bytecode encryption" in dict(pyi.info(data))


def test_encrypted_pyz_without_a_working_key(monkeypatch):
    monkeypatch.setattr(pyi, "_key_candidates", lambda module: [b"0000000WrongKey!"])
    entries = {e.name: e for e in pyi.extract(v.load("pyi5_encrypted.exe"))}
    problem = entries["PYZ-00.pyz_extracted/mod_a.pyc"]
    assert "no working key was found in pyimod00_crypto_key" in problem.error and problem.declared_size


def test_pyc_headers_and_magic():
    assert pyi.pyc_header(b"MAGI", (3, 11)) == b"MAGI" + bytes(12)
    assert pyi.pyc_header(b"MAGI", (3, 5)) == b"MAGI" + bytes(8)
    assert pyi.pyc_header(b"MAGI", (2, 7)) == b"MAGI" + bytes(4)
    assert pyi._magic_for((3, 12)) == (3531).to_bytes(2, "little") + b"\r\n" and pyi._magic_for((2, 6)) is None
    legacy = b"\x42\x0d\x0d\x0a" + bytes(12) + b"\xe3code"  # a module that kept its header (< 5.3)
    entries = {e.name: e for e in pyi.extract(b.pyinstaller_image([("old", legacy, "m", False),
                                                                    ("bare", b"\xe3bare", "s", False)]))}
    assert entries["old.pyc"].data == legacy and entries["bare.pyc"].data[:4] == b"\x42\x0d\x0d\x0a"
    unknown = pyi.extract(b.pyinstaller_image([("bare", b"\xe3bare", "s", False)], pyvers=26))
    assert unknown[0].name == "bare" and "no pyc header added" in unknown[0].note


def test_restricted_marshal_reader():
    value = [("a", (0, 17, 3)), ("b", (1, -5, 2 ** 40)), (b"c", (2, None, True))]
    assert pyi.unmarshal(marshal.dumps(value)) == value
    shared = marshal.dumps(["x" * 3, "x" * 3, {"k": 1.0 if False else 1}])
    assert pyi.unmarshal(shared)[2] == {"k": 1}
    for bad in (marshal.dumps(1.5), marshal.dumps(compile("1", "s", "eval")), b"[\xff\xff\xff\x7f", b"r\x05\x00\x00\x00",
                b"(\x01\x00\x00\x00" * 40 + b"N", b"l\x7f\x00\x00\x00", b"s\x10\x00\x00\x00ab"):
        with pytest.raises(ParseError):
            pyi.unmarshal(bad)


def test_pyz_problems_are_reported():
    pyz = b"PYZ\x00" + b"\x42\x0d\x0d\x0a" + struct.pack("!i", 13) + b"\x00" + marshal.dumps(
        [("good", (0, 30, 4)), ("outside", (0, 10 ** 6, 4)), ("broken", (0, 13, 4)), ("data.txt", (2, 30, 4))])
    pyz += zlib.compress(b"\xe3abc") if False else b""
    entries = {e.name: e for e in pyi.extract(b.pyinstaller_image([("PYZ-00.pyz", pyz, "z", False)]))}
    assert "outside the PYZ" in entries["PYZ-00.pyz_extracted/outside.pyc"].error
    assert entries["PYZ-00.pyz_extracted/broken.pyc"].error
    not_pyz = pyi.extract(b.pyinstaller_image([("PYZ-00.pyz", b"PYZ\x00" + bytes(4) + struct.pack("!i", 99), "z",
                                                False)]))
    assert "PYZ archive not unpacked" in not_pyz[-1].error
    with pytest.raises(ParseError):
        pyi.read_pyz(b"PYZ\x00" + bytes(4) + struct.pack("!i", 12) + marshal.dumps([("x", (0, 1))]))
    with pytest.raises(ParseError):
        pyi.read_pyz(b"PYZ\x00" + bytes(4) + struct.pack("!i", 12) + marshal.dumps("not a list"))
    assert pyi.read_pyz(b"PYZ\x00" + bytes(4) + struct.pack("!i", 12) + marshal.dumps({"m": (0, 0, 0)}))[2][0].name == "m"


def test_fuzz_pyinstaller_vectors():
    assert _fuzz.run(pyi, [v.load("pyi6_carchive.exe"), v.load("pyi5_encrypted.exe")], iterations=600) == 600


# -- UF2 -------------------------------------------------------------------------------------


def _uf2_md5_block(address: int, payload: bytes, md5_range):
    start, length, digest = md5_range
    area = payload.ljust(476 - 24, b"\x00") + struct.pack("<II", start, length) + digest
    return b.uf2_block(address, payload, 0x4000, 0, 1, 0, area[len(payload):])


def test_uf2_md5_verification():
    payload = bytes(range(64))
    good = _uf2_md5_block(0x1000, payload, (0x1000, 64, hashlib.md5(payload).digest()))
    (entry,) = uf2.extract(good)
    assert entry.data == payload and "MD5 verified (1 ranges)" in entry.note
    bad = _uf2_md5_block(0x1000, payload, (0x1000, 64, bytes(16)))
    assert "MD5 mismatch in 1 of 1 ranges" in uf2.extract(bad)[0].note
    elsewhere = _uf2_md5_block(0x1000, payload, (0x9000, 64, bytes(16)))
    assert "MD5" not in uf2.extract(elsewhere)[0].note
    assert dict(uf2.info(good))["Blocks with MD5 checksums"] == "1"


def _tag(kind: int, data: bytes) -> bytes:
    raw = struct.pack("<I", (kind << 8) | (4 + len(data))) + data
    return raw + bytes(-len(raw) % 4)


def test_uf2_extension_tags():
    tags = (_tag(uf2.TAG_VERSION, b"1.2.3") + _tag(uf2.TAG_DESCRIPTION, b"Test board\x00") +
            _tag(uf2.TAG_PAGE_SIZE, struct.pack("<I", 4096)) + _tag(uf2.TAG_DEVICE_ID, struct.pack("<I", 0xC0FFEE)) +
            _tag(uf2.TAG_SHA2, b"\xaa\xbb") + _tag(0x123456, b"zz") + b"\x00\x00\x00\x00")
    image = b.uf2_block(0, b"fw" * 4, 0x8000, 0, 1, 0, tags)
    (entry,) = uf2.extract(image)
    for text in ("firmware version '1.2.3'", "description 'Test board'", "page size 0x1000", "device type 0xc0ffee",
                 "SHA-2 checksum aabb", "tag 0x123456 7a7a"):
        assert text in entry.note
    assert "firmware version '1.2.3'" in dict(uf2.info(image))["Extension tags"]
    assert uf2._tags(b"\x20\x00\x00\x00" + bytes(8), 0) == ()  # a tag running past the area is ignored
    assert uf2._tags(b"\x02\x00\x00\x00" + bytes(8), 0) == ()  # shorter than its own header


def test_uf2_block_numbering():
    blocks = [b.uf2_block(0x100 * i, b"x" * 0x100, 0, i, 4) for i in (0, 1, 3)]
    (entry,) = uf2.extract(b"".join(blocks))
    assert "1 of 4 numbered blocks missing" in entry.note
    repeated = b"".join(b.uf2_block(0x100 * i, b"x" * 0x100, 0, 0, 2) for i in range(2))
    note = uf2.extract(repeated)[0].note
    assert "1 blocks repeat a block number" in note and "1 of 2 numbered blocks missing" in note
    beyond = b.uf2_block(0, b"x", 0, 5, 1)
    assert "1 block numbers beyond numBlocks 1" in uf2.extract(beyond)[0].note
    mixed = b.uf2_block(0, b"x", 0, 0, 2) + b.uf2_block(1, b"y", 0, 1, 3)
    assert "disagree on the total block count" in uf2.extract(mixed)[0].note


def test_uf2_family_table_matches_uf2families_json():
    assert len(uf2.FAMILIES) == 80
    assert uf2.FAMILIES[0xF71C0343] == "ESP32C5" and uf2.FAMILIES[0x3D308E94] == "ESP32P4"
    assert uf2.FAMILIES[0x4E8F1C5D] == "STM32H5" and uf2.FAMILIES[0x699B62EC] == "CH32V"
    assert uf2.family_label(0x675A40B0) == "bk7231u"


# -- ASAR ---------------------------------------------------------------------------------------


def test_asar_block_integrity():
    content = bytes(range(256)) * 40  # 10 KiB, 3 blocks of 4 KiB
    blocks = [hashlib.sha256(content[i:i + 4096]).hexdigest() for i in range(0, len(content), 4096)]
    def image(block_hashes, size=4096):
        header = {"files": {"f": {"size": len(content), "offset": "0", "integrity": {
            "algorithm": "SHA256", "hash": hashlib.sha256(content).hexdigest(), "blockSize": size,
            "blocks": block_hashes}}}}
        return b.asar_pack(header, content)
    assert asar.extract(image(blocks))[0].note == ""
    tampered = list(blocks)
    tampered[1] = "00" * 32
    assert asar.extract(image(tampered))[0].note == "integrity mismatch in block 1 (bytes 4096-8191)"
    assert "integrity lists 2 blocks, the file has 3" in asar.extract(image(blocks[:2]))[0].note
    assert asar.extract(image(blocks, size=0))[0].note == ""  # an unusable blockSize is ignored


def test_asar_links_name_their_stored_target():
    data = b.asar_image({"a.txt": b"hello", "dir": {"link": ("link", "a.txt"), "dangling": ("link", "../x"),
                                                    "nested": ("link", "dir")}})
    entries = {e.name: e for e in asar.extract(data)}
    assert entries["dir/link"].note == "the target is stored in the archive as a.txt"
    assert entries["dir/dangling"].note == "" and entries["dir/nested"].note == ""
    assert asar._link_target({"a": {"size": 1}}, "") == ""


def test_asar_unpacked_sizes_are_declared():
    entries = {e.name: e for e in asar.extract(b.asar_image({"native.node": ("unpacked", 4096)}))}
    assert entries["native.node"].declared_size == 4096


# -- OLE2 / CFB ------------------------------------------------------------------------------------


def test_cfb_property_sets_clsid_and_ole10native():
    data = v.load("cfb_props.doc")
    rows = dict(cfb.info(data))
    assert rows["Root CLSID"] == "{00020906-0000-0000-C000-000000000046}"
    assert rows["Title"] == "Quarterly report" and rows["Author"] == "Jane Example"
    assert rows["Application"] == "Microsoft Office Word" and rows["Page count"] == "7"
    assert rows["Category"] == "Reports" and rows["Company"] == "Example Corp"
    entries = {e.name: e for e in cfb.extract(data)}
    embedded = entries["ObjectPool/_1234567890/\x01Ole10Native.embedded/invoice.exe"]
    assert embedded.data.startswith(b"MZ") and embedded.data.endswith(b"embedded executable")


def _property_set(properties, codepage=1252):
    body = struct.pack("<HHI", 2, 0, codepage & 0xFFFF)  # VT_I2 code page
    entries = [(1, 0)]
    blobs = [body]
    for pid, kind, value in properties:
        if kind == 0x1E:
            raw = value.encode("cp1252") + b"\x00"
            blob = struct.pack("<HHI", kind, 0, len(raw)) + raw
        elif kind == 0x1F:
            raw = value.encode("utf-16-le") + b"\x00\x00"
            blob = struct.pack("<HHI", kind, 0, len(raw) // 2) + raw
        elif kind == 0x40:
            blob = struct.pack("<HHQ", kind, 0, value)
        elif kind == 0x0B:
            blob = struct.pack("<HHh", kind, 0, -1 if value else 0) + b"\x00\x00"
        else:
            blob = struct.pack("<HHi", kind, 0, value)
        entries.append((pid, 0))
        blob += bytes(-len(blob) % 4)
        blobs.append(blob)
    offset = 8 + 8 * len(entries)
    table = b""
    for (pid, _zero), blob in zip(entries, blobs):
        table += struct.pack("<II", pid, offset)
        offset += len(blob)
    section = struct.pack("<II", offset, len(entries)) + table + b"".join(blobs)
    header = struct.pack("<HHI16sI16sI", 0xFFFE, 0, 0x0002000A, bytes(16), 1, bytes(16), 48)
    return header + section


def test_cfb_property_set_decoding():
    filetime = (1714979289 + 11644473600) * 10_000_000
    stream = _property_set([(2, 0x1E, "Caf\u00e9"), (3, 0x1F, "Sub\u00e9ct"), (12, 0x40, filetime), (19, 0x03, 4),
                            (99, 0x0B, True), (10, 0x40, 12345), (13, 0x40, 0)])
    values = dict(cfb.property_set(stream))
    assert values[2] == "Caf\u00e9" and values[3] == "Sub\u00e9ct" and values[19] == 4 and values[99] is True
    rows = dict(cfb._property_rows(stream, cfb._SUMMARY_NAMES))
    assert rows == {"Title": "Caf\u00e9", "Subject": "Sub\u00e9ct", "Created": "2024-05-06 07:08:09 UTC",
                    "Security": "4"}
    for bad in (b"", b"\xfe\xff" + bytes(46), _property_set([])[:47] + b"\x00", b"\xfe\xff" + bytes(22) + b"\x01"
                + bytes(19) + b"\xff\xff\x00\x00"):
        with pytest.raises(ParseError):
            cfb.property_set(bad)
    utf8 = _property_set([(2, 0x1E, "x")], codepage=65001)
    assert dict(cfb.property_set(utf8))[2] == "x"
    odd = _property_set([(2, 0x1E, "x")], codepage=12345)
    assert dict(cfb.property_set(odd))[2] == "x"


def test_ole10native_parsing():
    native = b"\x02\x00" + b"a.bin\x00" + b"C:\\a.bin\x00" + b"\x00\x00\x03\x00" + struct.pack("<I", 4) + b"tmp\x00"
    native += struct.pack("<I", 3) + b"abc"
    assert cfb.ole10native(struct.pack("<I", len(native)) + native) == ("a.bin", b"abc")
    assert cfb.ole10native(bytes(20)) == ("embedded.bin", b"")  # degenerate but well formed
    for bad in (b"", b"\x00" * 9, struct.pack("<I", 9) + b"\x02\x00" + b"x" * 5000, bytes(12),
                struct.pack("<I", 9) + native[:-5] + struct.pack("<I", 99)):
        with pytest.raises(ParseError):
            cfb.ole10native(bad)
    data = b.cfb_image({"Obj/\x01Ole10Native": struct.pack("<I", 4) + b"\x02\x00junk"})
    entries = {e.name: e for e in cfb.extract(data)}
    assert entries["Obj/\x01Ole10Native.embedded"].error.startswith("Ole10Native")


def test_orphaned_streams_are_listed():
    data = bytearray(b.cfb_image({"keep": b"k" * 100, "lost": b"L" * 100}))
    parsed = cfb.CompoundFile(bytes(data))
    root = parsed.entries[0]
    keep = next(e for e in parsed.entries if e.name == "keep")
    position = 512 * (parsed.first_dir + 1)
    struct.pack_into("<I", data, position + 76, keep.index)  # the root's child now points straight at "keep"
    struct.pack_into("<II", data, position + keep.index * 128 + 68, 0xFFFFFFFF, 0xFFFFFFFF)
    entries = {e.name: e for e in cfb.extract(bytes(data))}
    lost = next(name for name in entries if name.startswith("[orphaned]/"))
    assert entries[lost].data == b"L" * 100 and "orphaned" in entries[lost].note
    assert dict(cfb.info(bytes(data)))["Orphaned streams"] == "1"
    assert root.kind == cfb.TYPE_ROOT


def test_fuzz_cfb_props():
    assert _fuzz.run(cfb, [v.load("cfb_props.doc")], iterations=600) == 600


# -- OLE2 / CFB: hostile property sets -------------------------------------------------------------


_PROPERTY_SET_HEADER = struct.pack("<HHI16sI16sI", 0xFFFE, 0, 0x0002000A, bytes(16), 1, bytes(16), 48)


def _shared_value_property_set(kind: int, count: int = 8192, size: int = 128 << 10, codepage: int = None) -> bytes:
    """A *size*-byte property set whose *count* entries all point at one string of declared length 0xFFFFFFFF."""
    section_size = size - len(_PROPERTY_SET_HEADER)
    first = 8 + 8 * count
    prefix = b""
    table = b""
    if codepage is not None:  # entry 1 sets the code page (VT_I2)
        prefix = struct.pack("<HHh", 2, 0, codepage - 0x10000 if codepage > 0x7FFF else codepage) + bytes(2)
        table = struct.pack("<II", 1, first)
        count -= 1
    string_at = first + len(prefix)
    table += struct.pack("<II", 2, string_at) * count  # property 2: Title
    room = section_size - string_at - 8
    body = "A".encode("utf-16-le") * (room // 2) if kind == 0x1F else b"A" * room
    value = struct.pack("<HHI", kind, 0, 0xFFFFFFFF) + body
    section = struct.pack("<II", section_size, len(table) // 8) + table + prefix + value
    assert len(_PROPERTY_SET_HEADER + section) == size
    return _PROPERTY_SET_HEADER + section


@pytest.mark.parametrize("kind, codepage", [(0x1E, None), (0x1F, None), (0x1E, 1200)],
                         ids=["lpstr", "lpwstr", "lpstr-utf16"])
def test_property_entries_sharing_one_long_string_are_bounded(kind, codepage):
    image = b.cfb_image({cfb.SUMMARY: _shared_value_property_set(kind, codepage=codepage)})
    tracemalloc.start()
    try:
        rows = cfb.info(image)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 16 << 20  # 8192 entries each decoded 64 KiB of the same value: 513 MiB
    titles = [value for key, value in rows if key == "Title"]
    assert 0 < len(titles) <= cfb.MAX_PROPERTIES
    assert all(0 < len(title) <= cfb.MAX_PROPERTY_TEXT for title in titles)


def test_property_set_decodes_a_bounded_number_of_properties():
    count = 100_000
    table = struct.pack("<II", 19, 8 + 8 * count) * count  # every entry names one VT_I4 value
    section = struct.pack("<II", 8 + 8 * count + 8, count) + table + struct.pack("<HHi", 3, 0, 42)
    values = cfb.property_set(_PROPERTY_SET_HEADER + section)
    assert values == [(19, 42)] * cfb.MAX_PROPERTIES
    long_value = _property_set([(2, 0x1E, "x" * 5000), (3, 0x1F, "y" * 5000)])
    decoded = dict(cfb.property_set(long_value))
    assert decoded[2] == "x" * cfb.MAX_PROPERTY_TEXT and decoded[3] == "y" * cfb.MAX_PROPERTY_TEXT


def test_duplicated_summary_entries_are_decoded_once():
    fillers = {f"\x05Summary{index:011d}": b"" for index in range(49)}
    data = bytearray(b.cfb_image({cfb.SUMMARY: _property_set([(2, 0x1E, "Only once")]), **fillers}))
    parsed = cfb.CompoundFile(bytes(data))
    summary = next(e for e in parsed.entries if e.name == cfb.SUMMARY)
    name = cfb.SUMMARY.encode("utf-16-le") + b"\x00\x00"
    for entry in parsed.entries:
        if entry.name in fillers:  # another top-level SummaryInformation entry, sharing the same stream
            position = 512 * (parsed.first_dir + 1) + 128 * entry.index
            data[position:position + 64] = name.ljust(64, b"\x00")
            struct.pack_into("<H", data, position + 64, len(name))
            struct.pack_into("<IQ", data, position + 116, summary.start, summary.size)
    reparsed = cfb.CompoundFile(bytes(data))
    assert sum(1 for e in reparsed.entries if e.name == cfb.SUMMARY) == 50
    rows = cfb.info(bytes(data))
    assert [value for key, value in rows if key == "Title"] == ["Only once"]


def test_report_caps_the_property_rows():
    rows = tuple(("Title", f"value{index}") for index in range(5000))
    analysis = registry.Analysis(registry.get("cfb"), (), rows)
    markdown, plaintext = report.render("x.doc", analysis, max_rows=2000)
    assert "| Title | value1999 |" in markdown and "value2000" not in markdown
    assert "Title: value1999" in plaintext and "value2000" not in plaintext
    assert "... 3000 more properties not shown." in markdown and "... 3000 more properties not shown." in plaintext
    short = registry.Analysis(registry.get("cfb"), (), rows[:3])
    assert "more properties" not in report.render("x.doc", short, max_rows=3)[0]


def test_fuzz_property_sets():
    seeds = [
        _property_set([(2, 0x1E, "Caf" + chr(0xE9)), (3, 0x1F, "Sub" + chr(0xE9) + "ct"), (12, 0x40, 1 << 60),
                       (19, 0x03, 4), (99, 0x0B, True)]),
        _property_set([(2, 0x1E, "x" * 300)], codepage=1200),
        _property_set([(4, 0x1E, "y")], codepage=65001),
        _shared_value_property_set(0x1E, count=40, size=1024),
        _shared_value_property_set(0x1F, count=40, size=1024, codepage=1252),
    ]
    rng = random.Random(30)
    for _ in range(_fuzz.ITERATIONS):
        data = _fuzz.mutate(rng.choice(seeds), rng)
        try:
            values = cfb.property_set(data)
        except ParseError:
            continue
        assert len(values) <= cfb.MAX_PROPERTIES
        assert all(len(value) <= cfb.MAX_PROPERTY_TEXT for _pid, value in values if isinstance(value, str))
