"""UDF, El Torito, raw CD sectors, multi-session discs and the other ISO 9660 additions."""

from __future__ import annotations

import struct
import tracemalloc

import pytest

import _fuzz
import _vectors as v
import builders as b
from container_pack.core import iso9660 as iso
from container_pack.core import udf
from container_pack.core.errors import LimitError, ParseError
from container_pack.core.limits import Budget, Collector

PVD = 16 * 2048
POSIX_WITHOUT_FIFO = {name: data for name, data in v.POSIX_FILES.items()}


def _check_tree(entries, with_fifo=True):
    by_name = {e.name: e for e in entries}
    for name, content in v.POSIX_FILES.items():
        assert by_name[name].data == content, name
    assert by_name["link_to_hello"].error == "symbolic link to hello.txt"
    if with_fifo:
        assert by_name["a_fifo"].error == "FIFO"


# -- UDF ----------------------------------------------------------------------------------


@pytest.mark.parametrize("name, revision", [
    ("udf_only_0x0102.img", "1.02"), ("udf_only_0x0150.img", "1.50"), ("udf_only_0x0200.img", "2.00"),
    ("udf_only_0x0201.img", "2.01"),
])
def test_udf_only_images(name, revision):
    data = v.load(name)
    assert iso.detect(data) and udf.detect(data)
    entries = iso.extract(data)
    _check_tree(entries)
    rows = dict(iso.info(data))
    assert rows["Hierarchy used"] == f"UDF {revision}" and "Volume identifier" not in rows
    assert rows["UDF"].startswith(f"revision {revision}, 2048-byte blocks, volume 'UDFONLY'")
    directories = {path for path, _when in entries.directories}
    assert {"emptydir", "sub", "sub/deeper", "d1/d2"} <= directories


def test_udf_with_512_byte_blocks():
    data = v.load("udf_hd_512.img")
    entries = {e.name: e for e in iso.extract(data)}
    for name, content in v.POSIX_FILES.items():
        assert entries[name].data == content
    assert "512-byte blocks" in dict(iso.info(data))["UDF"]


def test_udf_embedded_data_offsets_point_into_the_image():
    data = v.load("udf_only_0x0201.img")
    for entry in iso.extract(data):
        if entry.ok and entry.offset is not None:
            assert data[entry.offset:entry.offset + entry.size] == entry.data
    small = {e.name: e for e in iso.extract(data)}["hello.txt"]
    assert small.offset is not None  # stored inside its file entry (embedded allocation)


def test_udf_virtual_partition():
    data = v.load("udf_empty_2.50.img")
    volume = udf.parse(data)
    assert [p.kind for p in volume.maps] == ["physical", "virtual"] and volume.revision == "2.50"
    assert iso.extract(data) == []
    assert dict(iso.info(data))["Hierarchy used"] == "UDF 2.50"



def test_udf_metadata_partition_written_by_windows():
    data = v.load("udf_win_2.50.img")
    volume = udf.parse(data)
    assert [(p.kind, p.number) for p in volume.maps] == [("physical", 8192), ("metadata", 8192)]
    assert volume.revision == "2.50" and volume.block_size == 512
    entries = {e.name: e for e in iso.extract(data)}
    assert set(entries) == {"hello.txt", "big.bin", "sub/inner.txt"}
    assert entries["hello.txt"].data == b"hello udf 2.50 \r\n"
    assert entries["sub/inner.txt"].data == b"inner \r\n"
    assert entries["big.bin"].data == bytes(range(256)) * 40
    for entry in entries.values():
        assert entry.offset is not None and data[entry.offset:entry.offset + entry.size] == entry.data
        assert entry.mtime is not None and entry.mtime > 1.7e9
    rows = dict(iso.info(data))
    assert rows["UDF"] == "revision 2.50, 512-byte blocks, volume 'META250', 3 files"
    assert rows["Hierarchy used"] == "UDF 2.50"


def test_udf_metadata_partition_damage_fails_cleanly():
    data = v.load("udf_win_2.50.img")
    volume = udf.parse(data)
    metadata = volume.maps[1]
    start = volume.partitions[metadata.number]
    fe = (start + metadata.metadata_file) * volume.block_size
    broken = bytearray(data)
    broken[fe + 4] ^= 0xFF  # the metadata file entry's tag checksum
    with pytest.raises(ParseError, match="bad descriptor tag"):
        udf.parse(bytes(broken))
    reader = udf._Reader(data, volume, Budget(1 << 20))
    with pytest.raises(ParseError, match="outside the metadata file"):
        reader.physical(1, 1 << 30)
    alone = udf.Volume(volume.block_size, volume.revision, "", "", dict(volume.partitions),
                       [udf._Partition("metadata", 8192, metadata.metadata_file)], (0, 0), [])
    with pytest.raises(ParseError, match="without a physical partition"):
        udf._Reader(data, alone, Budget(1 << 20)).physical(0, 0)
    reader._meta_extents[1] = [(-1, 1 << 20, 1)]
    with pytest.raises(ParseError, match="unrecorded extent"):
        reader.physical(1, 0)


def test_udf_bridge_prefers_the_richer_tree():
    stub = v.load("udf_stub_bridge_260.iso")
    entries = {e.name: e for e in iso.extract(stub)}
    assert set(entries) == {"README.TXT", "setup.exe", "sources/install.wim", "boot/bcd"}
    assert entries["sources/install.wim"].data.startswith(b"MSWIM")
    rows = dict(iso.info(stub))
    assert rows["Hierarchy used"].startswith("UDF") and "holds only 1 of the 4 entries" in rows["Note"]
    bridge = v.load("udf_bridge_102.iso")  # both trees are complete: Rock Ridge (with the symlink) wins
    _check_tree(iso.extract(bridge), with_fifo=False)
    rows = dict(iso.info(bridge))
    assert rows["Hierarchy used"] == "primary (Rock Ridge)" and "Note" not in rows


def test_udf_damage_falls_back_or_fails_cleanly():
    data = bytearray(v.load("udf_bridge_102.iso"))
    volume = udf.parse(bytes(data))
    lvd_found = False
    for sector in range(len(data) // 2048):  # break the logical volume descriptor's tag checksum
        raw = data[sector * 2048:sector * 2048 + 16]
        if struct.unpack_from("<H", raw)[0] == 6 and udf._tag_ok(raw):
            data[sector * 2048 + 4] ^= 0xFF
            lvd_found = True
    assert lvd_found and volume.block_size == 2048
    rows = dict(iso.info(bytes(data)))
    assert rows["Hierarchy used"] == "primary (Rock Ridge)"
    assert any("UDF file system ignored" in value for key, value in iso.info(bytes(data)) if key == "Warning")
    only = bytearray(v.load("udf_only_0x0201.img"))
    for sector in range(len(only) // 2048):
        raw = only[sector * 2048:sector * 2048 + 16]
        if struct.unpack_from("<H", raw)[0] == 6 and udf._tag_ok(raw):
            only[sector * 2048 + 4] ^= 0xFF
    with pytest.raises(ParseError, match="no logical volume descriptor"):
        iso.extract(bytes(only))


def test_udf_helpers():
    assert udf._cs0(b"\x08abc") == "abc" and udf._cs0(b"\x10\x00a\x00b") == "ab" and udf._cs0(b"") == ""
    assert udf._cs0(b"\x07raw") == "raw"
    assert udf._dstring(b"\x08LABEL" + bytes(26) + bytes([6])) == "LABEL"
    assert udf._dstring(b"") == ""
    assert udf._mode(0x1CE7 | (0x1F << 10)) == 0o777 and udf._mode(0) == 0
    stamp = struct.pack("<HhBBBBBBBB", 0x1000 | 60, 2024, 5, 6, 8, 8, 9, 0, 0, 0)
    assert udf._timestamp(stamp) == 1714979289.0  # 08:08:09 at UTC+1 is 07:08:09 UTC
    assert udf._timestamp(struct.pack("<HhBBBBBBBB", 0x1000 | 0xF801, 2024, 5, 6, 7, 8, 9, 0, 0, 0)) == 1714979289.0
    assert udf._timestamp(struct.pack("<HhBBBBBBBB", 0, 2024, 13, 6, 7, 8, 9, 0, 0, 0)) is None
    assert udf._timestamp(b"short") is None
    assert udf._symlink_target(b"\x02\x00\x00\x00" + b"\x05\x04\x00\x00\x08usr" + b"\x03\x00\x00\x00") == "/usr/.."
    assert udf._symlink_target(b"\x04\x00\x00\x00\x05\x02\x00\x00\x08x") == "./x"
    assert not udf.detect(b"") and not udf.detect(bytes(40000))
    with pytest.raises(ParseError, match="no UDF volume"):
        udf.parse(bytes(40000))


def test_udf_limits_and_corrupt_entries():
    data = v.load("udf_only_0x0201.img")
    with pytest.raises(LimitError):
        iso.extract(data, max_decomp=5000)
    volume = udf.parse(data)
    sink = Collector(Budget(1 << 20))
    assert udf.extract_into(data, volume, sink) == 6 and udf.count_files(data, volume) == 8
    broken = bytearray(data)
    position = broken.find(b"\x01\x01")
    damaged = 0
    while position >= 0:  # every file identifier descriptor loses its tag checksum
        if udf._tag_ok(bytes(broken[position:position + 16])):
            broken[position + 4] ^= 0xFF
            damaged += 1
        position = broken.find(b"\x01\x01", position + 1)
    assert damaged >= 8
    entries = iso.extract(bytes(broken))
    assert entries and all(e.error for e in entries) and "file identifier" in entries[0].error


def _root_fid_offsets(data, volume):
    reader = udf._Reader(data, volume, Budget(1 << 30))
    root = reader.node(*volume.root)
    raw, pos, offsets = root.embedded, 0, []
    while pos + 38 <= len(raw):
        offsets.append(root.embedded_at + pos)
        pos += (38 + struct.unpack_from("<H", raw, pos + 36)[0] + raw[pos + 19] + 3) & ~3
    return offsets


def test_udf_damaged_identifier_keeps_the_entries_before_it():
    data = v.load("udf_only_0x0201.img")
    volume = udf.parse(data)
    offsets = _root_fid_offsets(data, volume)  # the parent, hello.txt, empty.dat, sub, emptydir, d1, ...
    broken = bytearray(data)
    broken[offsets[5] + 4] ^= 0xFF  # d1's identifier loses its tag checksum
    entries = {e.name: e for e in iso.extract(bytes(broken))}
    assert entries["/"].error.startswith("UDF: bad file identifier descriptor in directory at")
    assert entries["hello.txt"].ok and entries["empty.dat"].ok  # every entry was lost before
    assert entries["sub/random.bin"].ok and entries["sub/deeper/text.txt"].ok
    assert not any(name.startswith("d1/") for name in entries)
    reader = udf._Reader(bytes(broken), volume, Budget(1 << 30))
    root = reader.node(*volume.root)
    children, problem = reader.partial_listing(root)
    assert [name for name, *_rest in children] == ["hello.txt", "empty.dat", "sub", "emptydir"] and problem
    with pytest.raises(ParseError, match="bad file identifier"):
        reader.listing(root)
    overrun = bytearray(data)
    overrun[offsets[5] + 19] = 0xFF  # d1's name runs past the directory (the tag checksum skips byte 19)
    reader = udf._Reader(bytes(overrun), volume, Budget(1 << 30))
    children, problem = reader.partial_listing(reader.node(*volume.root))
    assert len(children) == 4 and problem == "UDF: file identifier runs past the directory"


def test_udf_file_shorter_than_its_extents_is_noted(monkeypatch):
    data = v.load("udf_only_0x0201.img")
    original = next(e for e in iso.extract(data) if e.name == "hello.txt")
    real = udf._Reader.node

    def short_extents(self, ref, block):
        node = real(self, ref, block)
        if node.file_type == udf.FT_FILE and node.size == 13 and node.embedded is not None:
            # the recorded extents cover 5 of the 13 bytes (a lost continuation, say)
            return udf._Node(node.file_type, node.size, [(node.embedded_at, 5, 0)], None, node.mtime, node.mode,
                             node.location)
        return node

    monkeypatch.setattr(udf._Reader, "node", short_extents)
    hello = next(e for e in iso.extract(data) if e.name == "hello.txt")
    assert hello.data == original.data[:5] + bytes(8)
    assert hello.note == "allocation extents cover only 5 of 13 bytes; tail zero-filled"
    sparse = udf._Node(udf.FT_FILE, 10, [(-1, 10, 1)], None, None, 0o644, 0)  # unrecorded: genuinely sparse
    assert udf._Reader(data, udf.parse(data), Budget(1 << 20)).uncovered(sparse) == 0


# -- El Torito -----------------------------------------------------------------------------


def test_el_torito_no_emulation_and_uefi():
    data = v.load("eltorito.iso")
    entries = {e.name: e for e in iso.extract(data)}
    bios, uefi = entries["[BOOT]/1-BIOS-NoEmul.img"], entries["[BOOT]/2-UEFI-NoEmul.img"]
    assert bios.data == entries["boot/loader.bin"].data and "size taken from the file" in bios.note
    assert uefi.data == entries["boot/efi.img"].data and len(uefi.data) == 65536
    assert data[bios.offset:bios.offset + bios.size] == bios.data
    assert dict(iso.info(data))["El Torito boot images"] == "2"


def test_el_torito_floppy_emulation():
    data = v.load("eltorito_floppy.iso")
    entries = {e.name: e for e in iso.extract(data)}
    floppy = entries["[BOOT]/1-BIOS-Floppy1.44M.img"]
    assert len(floppy.data) == 1474560 and floppy.data == entries["boot/floppy.img"].data


def test_el_torito_size_comes_from_the_iso_file_when_udf_is_used(monkeypatch):
    stub = v.load("udf_stub_bridge_260.iso")  # UDF is chosen; its ISO 9660 tree holds README.TXT only
    count = 0  # a no-emulation entry with sector count 0: the size must come from the file (121 bytes)
    readme = next(e for e in iso.extract(stub) if e.name == "README.TXT")
    rba = readme.offset // 2048
    validation = bytearray(struct.pack("<BBH24sHBB", 1, 0xEF, 0, b"CPTEST", 0, 0x55, 0xAA))
    struct.pack_into("<H", validation, 28, (-sum(struct.unpack("<16H", validation))) & 0xFFFF)
    catalog = bytes(validation) + struct.pack("<BBHBBHI20s", 0x88, 0, 0, 0, 0, count, rba, b"")
    catalog_sector = len(stub) // 2048
    data = stub + catalog + bytes(2048 - len(catalog))
    real = iso._sessions

    def with_catalog(view):
        sessions = real(view)
        sessions[-1].boot_catalog = catalog_sector
        return sessions

    monkeypatch.setattr(iso, "_sessions", with_catalog)
    assert dict(iso.info(data))["Hierarchy used"].startswith("UDF")
    (boot,) = [e for e in iso.extract(data) if e.name.startswith("[BOOT]")]
    assert boot.data == readme.data and "size taken from the file" in boot.note
    # the dry walk (it counts files without reading them) still learns every file's extent
    session = with_catalog(data)[-1]
    choice = iso._choose(data, session)
    walker = iso._walk(data, choice[0], choice[1], choice[2], Collector(Budget(1 << 30, standalone=True)), dry=True)
    assert walker.extents == {rba: len(readme.data)}


def _catalog_image(entries, validation_ok=True, hard_disk_mbr=None):
    """An ISO whose boot record points at a hand-built boot catalog in a spare sector."""
    image = bytearray(b.iso_image({"A.TXT": b"a" * 3000}))
    image += bytes(2048 * 8)
    catalog_sector = len(image) // 2048 - 6
    boot_sector = catalog_sector + 1
    validation = bytearray(struct.pack("<BBH24sHBB", 1, 0, 0, b"CPTEST", 0, 0x55, 0xAA))
    struct.pack_into("<H", validation, 28, (-sum(struct.unpack("<16H", validation))) & 0xFFFF)
    if not validation_ok:
        validation[28] ^= 1
    catalog = bytes(validation)
    for media, count, platform, header in entries:
        if header is not None:
            catalog += struct.pack("<BBH28s", header, platform, 1, b"")
        catalog += struct.pack("<BBHBBHI20s", 0x88, media, 0, 0, 0, count, boot_sector, b"")
    image[catalog_sector * 2048:catalog_sector * 2048 + len(catalog)] = catalog
    if hard_disk_mbr is not None:
        image[boot_sector * 2048:boot_sector * 2048 + 512] = hard_disk_mbr
    # boot record volume descriptor replaces the terminator, which moves one sector on
    descriptors = PVD + 2048
    while image[descriptors] != 255:
        descriptors += 2048
    image[descriptors + 2048:descriptors + 4096] = image[descriptors:descriptors + 2048]
    record = bytearray(2048)
    record[0:7] = b"\x00CD001\x01"
    record[7:7 + 23] = b"EL TORITO SPECIFICATION"
    struct.pack_into("<I", record, 0x47, catalog_sector)
    image[descriptors:descriptors + 2048] = record
    return bytes(image), boot_sector


def test_hand_built_catalogs():
    mbr = bytearray(512)
    struct.pack_into("<II", mbr, 446 + 8, 1, 3)  # one partition: sectors 1-3 -> a 2048-byte image
    mbr[510:512] = b"\x55\xaa"
    data, boot_sector = _catalog_image([(4, 1, 0, None), (0, 4, 0xEF, 0x90), (2, 1, 0x02, 0x91)], hard_disk_mbr=mbr)
    entries = {e.name: e for e in iso.extract(data) if e.name.startswith("[BOOT]")}
    assert len(entries["[BOOT]/1-BIOS-HardDisk.img"].data) == 2048
    assert len(entries["[BOOT]/2-UEFI-NoEmul.img"].data) == 2048
    floppy = entries["[BOOT]/3-Mac-Floppy1.44M.img"]
    assert floppy.error.startswith("boot image at") and floppy.declared_size == 1474560
    no_mbr, _ = _catalog_image([(4, 2, 0, None)])
    (disk,) = [e for e in iso.extract(no_mbr) if e.name.startswith("[BOOT]")]
    assert len(disk.data) == 1024 and "without a usable partition table" in disk.note
    broken, _ = _catalog_image([(0, 4, 0, None)], validation_ok=False)
    assert not [e for e in iso.extract(broken) if e.name.startswith("[BOOT]")]
    assert "checksum mismatch" in dict(iso.info(broken))["El Torito"]
    with pytest.raises(ParseError, match="lies outside"):
        iso.boot_entries(b"", 5)
    with pytest.raises(ParseError, match="validation entry"):
        iso.boot_entries(bytes(4096), 1)
    assert boot_sector > 16


# -- raw sectors, sessions, ISO 9660:1999, extended attributes, interleaving ------------------


def _raw(cooked: bytes, size: int, user: int) -> bytes:
    out = bytearray()
    for index in range(len(cooked) // 2048):
        sector = bytearray(size)
        if size == 2352:
            sector[0:12] = b"\x00" + b"\xff" * 10 + b"\x00"
            sector[15] = 1 if user == 16 else 2
        else:
            sector[0:8] = b"\x00\x00\x08\x00\x00\x00\x08\x00"
        sector[user:user + 2048] = cooked[index * 2048:(index + 1) * 2048]
        out += sector
    return bytes(out)


@pytest.mark.parametrize("size, user, label", iso.RAW_LAYOUTS)
def test_raw_sector_images(size, user, label):
    cooked = b.iso_image({"HELLO.TXT": b"hello", "BIG.BIN": bytes(range(256)) * 20})
    data = _raw(cooked, size, user)
    assert iso.detect(data)
    entries = {e.name: e for e in iso.extract(data)}
    assert entries["HELLO.TXT"].data == b"hello" and entries["BIG.BIN"].data == bytes(range(256)) * 20
    hello = entries["HELLO.TXT"]
    assert data[hello.offset:hello.offset + 5] == b"hello"
    assert entries["BIG.BIN"].offset is None  # spans several raw sectors
    assert dict(iso.info(data))["Sector layout"] == label


def test_raw_detection_needs_a_valid_sync_or_subheader():
    cooked = b.iso_image({"A.TXT": b"a"})
    data = bytearray(_raw(cooked, 2352, 16))
    data[16 * 2352 + 1] ^= 0xFF  # broken sync pattern
    assert not iso.detect(bytes(data))
    data = bytearray(_raw(cooked, 2336, 8))
    data[16 * 2336 + 4] ^= 0xFF  # the two subheader copies disagree
    assert not iso.detect(bytes(data))


def test_multi_session_disc_shows_the_last_session():
    data = v.load("multisession.iso")
    assert {e.name: e.data for e in iso.extract(data)} == {"one.txt": b"first session\n",
                                                           "two.txt": b"second session\n"}
    assert dict(iso.info(data))["Sessions"].startswith("2 (the last, at sector 342")
    primary, _joliet = iso.read_volumes(data)
    assert primary.root_extent > 342


def test_nested_iso_file_is_not_a_session():
    inner = b.iso_image({"INNER.TXT": b"inner"})
    outer = b.iso_image({"OUTER.TXT": b"outer", "NESTED.ISO": inner})
    assert [e.name for e in iso.extract(outer)] == ["NESTED.ISO", "OUTER.TXT"]


def test_iso9660_1999_enhanced_volume():
    data = v.load("iso1999.iso")
    entries = {e.name: e.data for e in iso.extract(data)}
    assert entries[v.UNICODE_NAME] == v.UNICODE_BODY and entries["sub/deeper/text.txt"] == v.TEXT
    assert dict(iso.info(data))["ISO 9660 hierarchy"] == "ISO 9660:1999 enhanced volume"


def _records(image: bytes):
    volume, _ = iso.read_volumes(image)
    records, _problem = iso._read_directory(image, volume, volume.root_extent, volume.root_size)
    return volume, records


def test_extended_attribute_records_are_skipped():
    image = bytearray(b.iso_image({"A.TXT": b"XARXAR" * 400 + b"payload"}))
    _volume, records = _records(bytes(image))
    record = next(r for r in records if r.name == b"A.TXT;1")
    image[record.offset + 1] = 1  # one block of extended attributes precedes the data
    struct.pack_into("<I", image, record.offset + 10, len(b"payload") + 2400 - 2048)
    (entry,) = iso.extract(bytes(image))
    assert entry.data == (b"XARXAR" * 400 + b"payload")[2048:]


def test_interleaved_files():
    content = bytes(range(256)) * 32  # 8192 bytes = four 2048-byte blocks
    image = bytearray(b.iso_image({"I.BIN": content}))
    _volume, records = _records(bytes(image))
    record = next(r for r in records if r.name == b"I.BIN;1")
    image[record.offset + 26] = 1  # file unit size: 1 block
    image[record.offset + 27] = 1  # interleave gap: 1 block
    struct.pack_into("<I", image, record.offset + 10, 4096)
    (entry,) = iso.extract(bytes(image))
    assert entry.data == content[:2048] + content[4096:6144] and entry.note == "interleaved"
    assert entry.offset is None
    image[record.offset + 26] = 0  # a gap without a unit size is invalid
    (entry,) = iso.extract(bytes(image))
    assert "zero file unit size" in entry.error


def test_record_dates_and_rock_ridge_modes():
    image = b.iso_image({"run.sh": b"#!"}, rock_ridge=True, modes={"run.sh": 0o100755})
    (entry,) = iso.extract(image)
    assert entry.mode == 0o755
    assert iso._record_time(bytes(7)) is None
    assert iso._record_time(bytes([124, 5, 6, 7, 8, 9, 4])) == 1714979289.0 - 3600
    assert iso._record_time(bytes([124, 13, 6, 7, 8, 9, 0])) is None


def test_fuzz_optical_formats():
    seeds = [v.load("udf_only_0x0201.img")[:0x90000], v.load("eltorito.iso")[:0x30000],
             _raw(b.iso_image({"A.TXT": b"a"}), 2352, 16)]
    assert _fuzz.run(iso, seeds, focus=(0x8000, 0x8000 + 0x800 * 40)) == _fuzz.ITERATIONS


# -- UDF: truncated descriptors, calendar edges, shared listings, metadata lookups ----------------------


@pytest.mark.parametrize("name", ["udf_only_0x0201.img", "udf_only_0x0102.img", "udf_hd_512.img"])
def test_udf_truncated_inside_its_descriptors_fails_cleanly(name):
    data = v.load(name)
    volume = udf.parse(data)
    block_size, anchor = udf._anchor(data)
    anchor_at = struct.unpack_from("<I", anchor, 12)[0] * block_size
    _length, location = struct.unpack_from("<II", anchor, 16)
    root = udf._Reader(data, volume, Budget(1 << 20)).physical(*volume.root)
    # cutting the image before the anchor only hides the volume; after it, the descriptors that follow
    # (the volume descriptor sequence when it comes later, the file set descriptor, the root entry) are cut
    start = min(max(anchor_at, location * block_size), root)
    stop = min(len(data), max(location * block_size, root) + 2 * block_size)
    step = max(64, (stop - start) // 3000 // 64 * 64)
    count = 0
    for end in range(start, stop, step):
        _fuzz.check(iso.extract, iso.detect, data[:end], iso.info)
        count += 1
    assert count > 10


def test_udf_timestamps_at_the_ends_of_the_calendar():
    plus_one_hour, minus_one_hour = 0x1000 | 60, 0x1000 | (0x1000 - 60)
    assert udf._timestamp(struct.pack("<HhBBBBBBBB", plus_one_hour, 1, 1, 1, 0, 0, 0, 0, 0, 0)) is None
    assert udf._timestamp(struct.pack("<HhBBBBBBBB", minus_one_hour, 9999, 12, 31, 23, 59, 0, 0, 0, 0)) is None
    assert udf._timestamp(struct.pack("<HhBBBBBBBB", plus_one_hour, 1, 1, 2, 0, 0, 0, 0, 0, 0)) is not None
    assert udf._timestamp(struct.pack("<HhBBBBBBBB", minus_one_hour, 9999, 12, 31, 22, 0, 0, 0, 0, 0)) is not None


class _SharedListingReader:
    """Stands in for ``udf._Reader``: the root lists COUNT directories that all share one listing of COUNT
    identifiers naming the root again."""

    COUNT = 300
    parsed: list = []  # replaced by each test (monkeypatch)

    def __init__(self, data, volume, budget):
        self.budget = budget

    def physical(self, ref, block):
        return block * 2048

    def node(self, ref, block):
        type(self).parsed.append(block)
        return udf._Node(udf.FT_DIRECTORY, 0, [], None, None, 0o755, block * 2048)

    def listing(self, node):
        if node.location == 0:
            return [(f"d{i:05d}", udf.FID_DIRECTORY, 0, i + 1) for i in range(self.COUNT)]
        return [(f"r{i:05d}", udf.FID_DIRECTORY, 0, 0) for i in range(self.COUNT)]

    def partial_listing(self, node):
        return self.listing(node), ""


def _shared_listing_volume():
    return udf.Volume(2048, "2.01", "", "", {}, [], (0, 0), [])


def test_udf_listing_shared_by_many_directories_is_not_reparsed(monkeypatch):
    monkeypatch.setattr(udf, "_Reader", _SharedListingReader)
    monkeypatch.setattr(_SharedListingReader, "parsed", [])
    sink = Collector(Budget(1 << 20))
    assert udf.extract_into(b"", _shared_listing_volume(), sink) == 0
    assert list(sink.entries) == [] and len(sink.entries.directories) == 300
    assert len(_SharedListingReader.parsed) == 301  # the root and each directory once, not 90,301 times
    assert udf.count_files(b"", _shared_listing_volume()) == 0


def test_udf_listings_repeating_entries_stop_the_walk(monkeypatch):
    monkeypatch.setattr(udf, "_Reader", _SharedListingReader)
    monkeypatch.setattr(_SharedListingReader, "parsed", [])
    monkeypatch.setattr(udf, "MAX_ENTRIES", 10)
    sink = Collector(Budget(1 << 20))
    udf.extract_into(b"", _shared_listing_volume(), sink)
    (entry,) = sink.entries
    assert entry.name == "/" and entry.error.endswith("the walk stopped")


def test_udf_walk_polls_for_cancellation(monkeypatch):
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    monkeypatch.setattr(udf, "_Reader", _SharedListingReader)
    monkeypatch.setattr(_SharedListingReader, "parsed", [])
    with cancellation(lambda: True):
        with pytest.raises(Cancelled):
            udf.extract_into(b"", _shared_listing_volume(), Collector(Budget(1 << 20)))


def _linear_metadata_offset(extents, wanted):
    position = 0
    for offset, length, _kind in extents:
        if position <= wanted < position + length:
            if offset < 0:
                raise ParseError("UDF: metadata block lies in an unrecorded extent")
            return offset + wanted - position
        position += length
    raise ParseError("outside the metadata file")


def test_udf_metadata_lookup_matches_a_linear_search():
    data = v.load("udf_win_2.50.img")
    volume = udf.parse(data)
    reader = udf._Reader(data, volume, Budget(1 << 20))
    reader.physical(1, 0)
    for extents in (reader._meta_extents[1], [(4096, 512, 0), (-1, 1024, 1), (9000, 1536, 0), (20000, 512, 0)]):
        reader._meta_extents[1] = extents
        total = sum(length for _offset, length, _kind in extents)
        for block in range(total // volume.block_size + 3):
            try:
                expected = _linear_metadata_offset(extents, block * volume.block_size)
            except ParseError as exc:
                with pytest.raises(ParseError, match=str(exc).split(":")[-1].strip()):
                    reader.physical(1, block)
                continue
            assert reader.physical(1, block) == expected


# -- UDF: the virtual allocation table ------------------------------------------------------------------------


def _udf_vat_image():
    """The UDF 2.50 vector with a virtual partition, the offsets of its logical volume descriptors and the
    offset of its VAT file entry (the last recorded file entry, file type 248)."""
    data = bytearray(v.load("udf_empty_2.50.img"))
    lvds, vat = [], None
    for sector in range(len(data) // 2048):
        raw = bytes(data[sector * 2048:sector * 2048 + 32])
        tag = struct.unpack_from("<H", raw)[0]
        if not tag or not udf._tag_ok(raw[:16]):
            continue
        if tag == udf.TAG_LVD:
            lvds.append(sector * 2048)
        elif tag in (udf.TAG_FE, udf.TAG_EFE) and raw[27] == 248:
            vat = sector * 2048
    assert lvds and vat is not None and struct.unpack_from("<H", data, vat)[0] == udf.TAG_EFE
    return data, lvds, vat


def test_udf_vat_larger_than_the_image_fails_cleanly():
    data, _lvds, vat = _udf_vat_image()
    flags = struct.unpack_from("<H", data, vat + 34)[0]
    struct.pack_into("<H", data, vat + 34, flags & ~7)  # short allocation descriptors...
    struct.pack_into("<Q", data, vat + 56, 64 << 20)  # ...for 64 MiB of information...
    struct.pack_into("<I", data, vat + 212, 0)  # ...but none recorded: all of it would read as zeros
    data = bytes(data)
    with pytest.raises(ParseError, match="virtual allocation table is larger than the image"):
        udf.parse(data)
    tracemalloc.start()
    try:
        for function in (iso.extract, iso.info):
            with pytest.raises(ParseError, match="larger than the image"):
                function(data)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 16 << 20  # 64 MiB of zeros, then a tuple of 16 M entries (128 MiB), per call


def test_udf_vat_is_read_once_for_duplicated_virtual_maps(monkeypatch):
    data, lvds, _vat = _udf_vat_image()
    for lvd in lvds:  # one physical map, then 40 copies of the (40-byte) virtual map: the most a sector holds
        physical, virtual = bytes(data[lvd + 440:lvd + 446]), bytearray(data[lvd + 446:lvd + 486])
        assert virtual[0] == 2 and virtual[5:27] == b"*UDF Virtual Partition"
        virtual[1] = 40
        table = physical + bytes(virtual) * 40
        data[lvd + 440:lvd + 440 + len(table)] = table
        struct.pack_into("<II", data, lvd + 264, len(table), 41)
    calls = []
    real = udf._vat

    def counting(*args):
        calls.append(args[3])
        return real(*args)

    monkeypatch.setattr(udf, "_vat", counting)
    tracemalloc.start()
    try:
        volume = udf.parse(bytes(data))
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    virtual_maps = [part for part in volume.maps if part.kind == "virtual"]
    assert len(virtual_maps) == 40 and len({id(part.table) for part in virtual_maps}) == 1
    assert calls == [0]  # the table was read (and the image scanned for it) once per map
    assert peak < 16 << 20
    assert iso.extract(bytes(data)) == [] and dict(iso.info(bytes(data)))["Hierarchy used"] == "UDF 2.50"


def test_udf_vat_is_charged_and_stored_compactly(monkeypatch):
    data = v.load("udf_empty_2.50.img")
    volume = udf.parse(data)
    part = volume.maps[1]
    assert part.kind == "virtual" and isinstance(part.table, bytes) and len(part.table) % 4 == 0
    reader = udf._Reader(data, volume, Budget(1 << 20))
    start = volume.partitions[part.number]
    for block in range(len(part.table) // 4):
        mapped = struct.unpack_from("<I", part.table, 4 * block)[0]
        if mapped == 0xFFFFFFFF:
            with pytest.raises(ParseError, match="is not mapped"):
                reader.physical(1, block)
        else:
            assert reader.physical(1, block) == (start + mapped) * volume.block_size
    with pytest.raises(ParseError, match=f"virtual block {len(part.table) // 4} is not mapped"):
        reader.physical(1, len(part.table) // 4)
    budget = Budget(200, standalone=True)
    reader = udf._Reader(data, volume, budget)
    last = udf._last_used_sector(data, volume.block_size)
    assert udf._vat(data, volume, reader, part.number, last) == part.table
    assert budget.extracted == 160  # the VAT file's size
    with pytest.raises(LimitError):  # a second table no longer fits the volume's metadata budget
        udf._vat(data, volume, reader, part.number, last)
    part.table = b"\xff\xff\xff\xff"
    with pytest.raises(ParseError, match="virtual block 0 is not mapped"):
        udf._Reader(data, volume, Budget(1 << 20)).physical(1, 0)
    monkeypatch.setattr(udf, "Budget", lambda limit, **options: Budget(100, **options))
    with pytest.raises(LimitError):
        udf.parse(data)


@pytest.mark.parametrize("region", ["logical volume descriptor", "VAT file entry"])
def test_fuzz_udf_virtual_allocation_table(region):
    data, lvds, vat = _udf_vat_image()
    seed = bytes(data[:vat + 2048])  # the VAT file entry is the last recorded sector
    start = lvds[0] if region == "logical volume descriptor" else vat
    assert _fuzz.run(iso, [seed], focus=(start, start + 2048)) == _fuzz.ITERATIONS


class _LargeDirectoriesReader(_SharedListingReader):
    """The root lists COUNT distinct directories, and every directory claims the whole 1 MiB image."""

    listed: list = []  # replaced by each test (monkeypatch)

    def node(self, ref, block):
        return udf._Node(udf.FT_DIRECTORY, 1 << 20, [], None, None, 0o755, block * 2048)

    def listing(self, node):
        type(self).listed.append(node.location)
        if node.location == 0:
            return [(f"d{i:05d}", udf.FID_DIRECTORY, 0, i + 1) for i in range(self.COUNT)]
        return []


def test_udf_directory_bytes_listed_are_bounded(monkeypatch):
    monkeypatch.setattr(udf, "_Reader", _LargeDirectoriesReader)
    monkeypatch.setattr(_LargeDirectoriesReader, "listed", [])
    sink = Collector(Budget(1 << 20))
    udf.extract_into(bytes(1 << 20), _shared_listing_volume(), sink)
    assert len(_LargeDirectoriesReader.listed) <= 6  # all 301 directories (301 MiB) before
    assert any(entry.error.startswith("directory listings cover more data") for entry in sink.entries)


def _deleted_fid() -> bytes:
    raw = bytearray(40)  # a 38-byte identifier without a name, padded to 4 bytes
    struct.pack_into("<H", raw, 0, udf.TAG_FID)
    raw[18] = udf.FID_DELETED
    raw[4] = (sum(raw[0:4]) + sum(raw[5:16])) & 0xFF
    return bytes(raw)


def test_udf_listing_polls_for_cancellation():
    from container_pack.core.limits import cancellation

    raw = _deleted_fid() * 20_000
    reader = udf._Reader(raw, _shared_listing_volume(), Budget(1 << 30))
    node = udf._Node(udf.FT_DIRECTORY, len(raw), [], raw, None, 0o755, 0)
    calls = []
    with cancellation(lambda: calls.append(1) is not None):
        assert reader.listing(node) == []
    assert len(calls) >= 4  # once per 4096 identifiers


# -- caps are reported, never silent (El Torito catalog, session search) ----------------------------------


def _validation(platform=0):
    validation = bytearray(struct.pack("<BBH24sHBB", 1, platform, 0, b"CPTEST", 0, 0x55, 0xAA))
    struct.pack_into("<H", validation, 28, (-sum(struct.unpack("<16H", validation))) & 0xFFFF)
    return bytes(validation)


def _boot_entry(rba=20, count=4):
    return struct.pack("<BBHBBHI20s", 0x88, 0, 0, 0, 0, count, rba, b"")


def test_boot_catalog_within_its_caps_is_not_cut():
    data, _boot_sector = _catalog_image([(0, 4, 0, None), (0, 4, 0xEF, 0x90), (0, 4, 0x02, 0x91)])
    assert dict(iso.info(data))["El Torito boot images"] == "3"
    catalog = (_validation() + _boot_entry() + struct.pack("<BBH28s", 0x91, 0xEF, 2, b"") + _boot_entry() * 2)
    entries, cut = iso._boot_catalog(catalog.ljust(2048, b"\x00"), 0)
    assert len(entries) == 3 and not cut and iso.boot_entries(catalog.ljust(2048, b"\x00"), 0) == entries


def test_boot_catalog_declaring_more_than_its_sector_holds_is_reported():
    data, boot_sector = _catalog_image([(0, 4, 0, None), (0, 4, 0xEF, 0x91)])
    patched = bytearray(data)
    header = (boot_sector - 1) * 2048 + 64
    assert patched[header] == 0x91
    struct.pack_into("<H", patched, header + 2, 500)  # 500 entries cannot fit in one 2048-byte sector
    row = dict(iso.info(bytes(patched)))["El Torito boot images"]
    count = len(iso.boot_entries(bytes(patched), boot_sector - 1))
    assert row.startswith(f"at least {count} (") and f"only the first {count} were read" in row
    # a 0x90 header announces another section, but the sector ends exactly after this one
    section = struct.pack("<BBH28s", 0x90, 0, 30, b"") + _boot_entry() * 30
    catalog = _validation() + _boot_entry() + section * 2
    assert len(catalog) == 2048
    entries, cut = iso._boot_catalog(catalog, 0)
    assert len(entries) == 61 and cut
    # the same layout ending with 0x91 is complete
    last = struct.pack("<BBH28s", 0x91, 0, 30, b"") + _boot_entry() * 30
    entries, cut = iso._boot_catalog(_validation() + _boot_entry() + section + last, 0)
    assert len(entries) == 61 and not cut


def test_boot_catalog_entry_cap_is_reported(monkeypatch):
    data, _boot_sector = _catalog_image([(0, 4, 0, None), (0, 4, 0xEF, 0x90), (0, 4, 0x02, 0x91)])
    monkeypatch.setattr(iso, "MAX_BOOT_ENTRIES", 2)
    row = dict(iso.info(data))["El Torito boot images"]
    assert row.startswith("at least 2 (") and "limit of 2" in row
    monkeypatch.setattr(iso, "MAX_BOOT_ENTRIES", 1)  # the cap is reached before the first section header
    assert dict(iso.info(data))["El Torito boot images"].startswith("at least 1 (")


def test_session_cap_is_reported(monkeypatch):
    disc = v.load("multisession.iso")
    sessions = iso._sessions(disc)
    assert len(sessions) > 1 and not any(s.problems for s in sessions)
    assert not [value for key, value in iso.info(disc) if key == "Warning" and "session" in value]
    monkeypatch.setattr(iso, "MAX_SESSIONS", 1)
    (only,) = iso._sessions(disc)
    assert only.problems == [f"at least 1 sessions; only the first 1 were read; the session at sector "
                             f"{only.sector} is shown"]
    assert any(key == "Warning" and value.startswith("at least 1 sessions") for key, value in iso.info(disc))
    # at the cap with nothing left to examine: no note
    assert iso._sessions(b.iso_image({"a.txt": b"a"}))[0].problems == []
