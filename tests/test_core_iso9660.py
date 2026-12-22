from __future__ import annotations

import os
import random
import struct
import time
import tracemalloc

import pytest

import _fuzz
import _vectors as v
import builders as b
from container_pack.core import iso9660 as iso
from container_pack.core.errors import Cancelled, LimitError, ParseError
from container_pack.core.limits import MAX_DEPTH, cancellation

PVD = 16 * 2048


def _records(data: bytes, extent: int = None, size: int = None):
    volume, _joliet = iso.read_volumes(data)
    extent = volume.root_extent if extent is None else extent
    size = volume.root_size if size is None else size
    records, problem = iso._read_directory(data, volume, extent, size)
    assert problem == ""
    return volume, records


def _patch_u32_both(image: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<I", image, offset, value)
    struct.pack_into(">I", image, offset + 4, value)


# -- known answers from real tools -------------------------------------------------


def test_pycdlib_plain_iso9660_names():
    data = v.load("pycdlib_plain.iso")
    assert iso.detect(data)
    entries = iso.extract(data)
    assert [(e.name, e.data) for e in entries] == [
        ("EMPTY", b""), ("HELLO.TXT", v.HELLO), ("SUB/RANDOM.BIN", v.RANDOM_BIN), ("SUB/DEEPER/TEXT.TXT", v.TEXT)]
    for entry in entries[1:]:
        assert data[entry.offset:entry.offset + entry.size] == entry.data
    rows = dict(iso.info(data))
    assert rows["Volume identifier"] == "PLAIN" and rows["Joliet"] == "no"
    assert rows["Hierarchy used"] == "primary (ISO 9660 names)" and rows["Path table directories"] == "3"


def test_pycdlib_joliet_unicode_names():
    data = v.load("pycdlib_joliet.iso")
    entries = {e.name: e.data for e in iso.extract(data)}
    assert entries == {"café 日本 long name.txt": b"unicode\n", "hello.txt": v.HELLO,
                       "sub/random.bin": v.RANDOM_BIN}
    assert dict(iso.info(data))["Hierarchy used"] == "Joliet"


def test_pycdlib_rock_ridge_deep_tree_and_symlink():
    entries = {e.name: e for e in iso.extract(v.load("pycdlib_rr_deep.iso"))}
    assert entries["Hello World.txt"].data == v.HELLO
    assert entries["link"].error == "symbolic link to Hello World.txt"
    deep = "/".join(f"dir{i}" for i in range(1, 11)) + "/deep file.txt"
    assert entries[deep].data == b"deep file\n"


def test_xorriso_rock_ridge_and_joliet():
    data = v.load("xorriso_rr_joliet.iso")
    entries = {e.name: e for e in iso.extract(data)}
    for name, content in v.POSIX_FILES.items():
        assert entries[name].data == content, name
    assert entries["link_to_hello"].error == "symbolic link to hello.txt"
    assert entries["a_fifo"].error == "FIFO"
    rows = dict(iso.info(data))
    assert rows["Volume identifier"] == "TESTVOL" and rows["Joliet"] == "yes"
    assert rows["Hierarchy used"] == "primary (Rock Ridge)"


# -- round trips -----------------------------------------------------------------


def test_round_trip_plain():
    files = {"HELLO.TXT": b"hello", "DIR/SUB/FILE.BIN": bytes(range(256)) * 20, "EMPTY.DAT": b"", "NOEXT": b"x"}
    entries = {e.name: e.data for e in iso.extract(b.iso_image(files, dirs=["EMPTYDIR"]))}
    assert entries == files


def test_round_trip_joliet():
    files = {"hello.txt": b"hi", "dir/long name with spaces.bin": b"x" * 5000, "日本/ü.txt": b"u"}
    assert {e.name: e.data for e in iso.extract(b.iso_image(files, joliet=True))} == files


def test_rock_ridge_is_preferred_over_joliet():
    image = b.iso_image({"MixedCase Name.txt": b"m"}, joliet=True, rock_ridge=True)
    (entry,) = iso.extract(image)
    assert entry.name == "MixedCase Name.txt"
    assert dict(iso.info(image))["Hierarchy used"] == "primary (Rock Ridge)"


def test_rock_ridge_links_devices_relocation_and_continuations():
    image = b.iso_image(
        {"hello.txt": b"hi", "a/b/c/deep.txt": b"deep", "a/b/other.txt": b"o"},
        rock_ridge=True,
        symlinks={"abs": "/etc/passwd", "rel": "../a/./b"},
        modes={"fifo": 0o010644, "chr": 0o020644, "blk": 0o060644, "sock": 0o140644},
        relocate=["a/b"],
        continuation=True,
    )
    entries = {e.name: e for e in iso.extract(image)}
    assert entries["hello.txt"].data == b"hi"
    assert entries["a/b/c/deep.txt"].data == b"deep"  # followed through the CL placeholder
    assert entries["a/b/other.txt"].data == b"o"
    assert entries["abs"].error == "symbolic link to /etc/passwd"
    assert entries["rel"].error == "symbolic link to ../a/./b"
    assert [entries[n].error for n in ("fifo", "chr", "blk", "sock")] == [
        "FIFO", "character device", "block device", "socket"]
    assert not any(name.startswith("rr_moved/") for name in entries)  # RE directories are skipped


def test_multi_extent_files_are_concatenated():
    data = bytes(range(256)) * 40
    (entry,) = iso.extract(b.iso_image({"big.bin": data}, multi_extent={"big.bin": 4096}))
    assert entry.data == data and entry.offset is None and entry.note == "multi-extent file (3 extents)"


def test_many_records_span_directory_sectors():
    files = {f"FILE{index:04d}.BIN": bytes([index % 256]) * (index % 7) for index in range(300)}
    entries = iso.extract(b.iso_image(files))
    assert {e.name: e.data for e in entries} == files


# -- damage ----------------------------------------------------------------------


def test_path_table_fallback_when_the_root_record_is_broken():
    image = bytearray(b.iso_image({"HELLO.TXT": b"hello", "DIR/INNER.TXT": b"inner"}))
    _patch_u32_both(image, PVD + 156 + 2, 0x00FFFFFF)  # root directory extent far outside the image
    entries = {e.name: e.data for e in iso.extract(bytes(image))}
    assert entries == {"HELLO.TXT": b"hello", "DIR/INNER.TXT": b"inner"}
    volume, _ = iso.read_volumes(bytes(image))
    assert [path for path, _extent in iso.parse_path_table(bytes(image), volume)] == ["", "DIR"]


def test_path_table_fallback_for_joliet():
    image = bytearray(b.iso_image({"hello.txt": b"h", "dir/x.txt": b"x"}, joliet=True))
    _patch_u32_both(image, PVD + 2048 + 156 + 2, 0x00FFFFFF)
    assert {e.name: e.data for e in iso.extract(bytes(image))} == {"hello.txt": b"h", "dir/x.txt": b"x"}


def test_unusable_root_and_path_table():
    image = bytearray(b.iso_image({"HELLO.TXT": b"hello"}))
    _patch_u32_both(image, PVD + 156 + 2, 0x00FFFFFF)
    struct.pack_into("<I", image, PVD + 140, 0x00FFFFFF)
    with pytest.raises(ParseError, match="both unusable"):
        iso.extract(bytes(image))


def test_directory_loops_are_not_followed():
    image = bytearray(b.iso_image({"A/X.TXT": b"x", "TOP.TXT": b"t"}))
    volume, records = _records(bytes(image))
    subdir = next(r for r in records if r.name == b"A")
    _patch_u32_both(image, subdir.offset + 2, volume.root_extent)
    _patch_u32_both(image, subdir.offset + 10, volume.root_size)
    assert [e.name for e in iso.extract(bytes(image))] == ["TOP.TXT"]


def test_nesting_limit():
    path = "/".join(["D"] * (MAX_DEPTH + 3)) + "/F.TXT"
    entries = iso.extract(b.iso_image({path: b"deep"}))
    assert any("deeper than" in e.error for e in entries)
    assert not any(e.ok for e in entries)


def test_broken_records_and_extents_become_error_entries():
    image = bytearray(b.iso_image({"A.TXT": b"a", "B.TXT": b"b", "C.TXT": b"c", "SUB/D.TXT": b"d"}))
    volume, records = _records(bytes(image))
    by_name = {r.name: r for r in records}
    struct.pack_into("<I", image, by_name[b"A.TXT;1"].offset + 10, 0x7FFFFFFF)  # size beyond the image
    image[by_name[b"B.TXT;1"].offset + 26] = 1  # interleaved: 1-block units, no gap
    sub = by_name[b"SUB"]
    _patch_u32_both(image, sub.offset + 2, 0x00FFFFFF)  # subdirectory extent outside the image
    entries = {e.name: e for e in iso.extract(bytes(image))}
    assert "runs past the end of the image" in entries["A.TXT"].error
    assert entries["B.TXT"].data == b"b" and entries["B.TXT"].note == "interleaved"
    assert entries["C.TXT"].data == b"c"
    assert entries["SUB/"].error == "directory extent lies outside the image"


def test_malformed_record_stops_the_directory_listing():
    image = bytearray(b.iso_image({"A.TXT": b"a", "B.TXT": b"b"}))
    _volume, records = _records(bytes(image))
    target = next(r for r in records if r.name == b"B.TXT;1")
    image[target.offset] = 20  # shorter than the 34-byte minimum
    entries = iso.extract(bytes(image))
    assert [e.name for e in entries] == ["/", "A.TXT"]
    assert "malformed directory record" in entries[0].error


def test_oversized_name_and_truncated_directory():
    image = bytearray(b.iso_image({"A.TXT": b"a"}))
    _volume, records = _records(bytes(image))
    image[records[2].offset + 32] = 250  # identifier longer than the record
    assert "oversized name" in iso.extract(bytes(image))[0].error
    image = b.iso_image({"A.TXT": b"a"})
    volume, _ = iso.read_volumes(image)
    end = volume.root_extent * 2048 + 1000
    records, problem = iso._read_directory(image[:end], volume, volume.root_extent, volume.root_size)
    assert problem == "directory runs past the end of the image" and len(records) == 3


def test_incomplete_multi_extent_file():
    image = bytearray(b.iso_image({"BIG.BIN": b"z" * 5000}, multi_extent={"BIG.BIN": 2048}))
    _volume, records = _records(bytes(image))
    last = [r for r in records if r.name == b"BIG.BIN;1"][-1]
    image[last.offset + 25] |= 0x80
    (entry,) = iso.extract(bytes(image))
    assert entry.error == "multi-extent file is incomplete"
    image = bytearray(b.iso_image({"BIG.BIN": b"z" * 5000, "SUB/X": b"x"}, multi_extent={"BIG.BIN": 2048}))
    _volume, records = _records(bytes(image))
    first = [r for r in records if r.name == b"BIG.BIN;1"][0]
    image[first.offset + 33:first.offset + 36] = b"BAG"  # the continuation no longer matches
    names = {e.name: e for e in iso.extract(bytes(image))}
    assert names["BAG.BIN"].error == "multi-extent file is incomplete"


def test_volume_descriptor_errors():
    image = bytearray(b.iso_image({"A.TXT": b"a"}))
    struct.pack_into("<H", image, PVD + 128, 1000)
    with pytest.raises(ParseError, match="block size"):
        iso.extract(bytes(image))
    image = bytearray(b.iso_image({"A.TXT": b"a"}))
    image[PVD] = 3  # partition descriptor instead of the primary
    with pytest.raises(ParseError, match="no primary volume descriptor"):
        iso.extract(bytes(image))
    joliet = bytearray(b.iso_image({"a.txt": b"a"}, joliet=True))
    struct.pack_into("<H", joliet, PVD + 2048 + 128, 3)  # unusable Joliet volume is ignored
    assert iso.extract(bytes(joliet))[0].name == "A.TXT"


def test_not_an_iso():
    for data in (b"", bytes(PVD + 2048), b"CD001" * 10000):
        assert not iso.detect(data)
        with pytest.raises(ParseError):
            iso.extract(data)
        with pytest.raises(ParseError):
            iso.info(data)
    assert not iso.detect(3.5)  # type: ignore[arg-type]


def test_overlapping_extents_are_bounded_by_the_output_limit():
    files = {"BIG.BIN": b"B" * 200_000}
    files.update({f"S{index:03d}": b"s" for index in range(60)})
    image = bytearray(b.iso_image(files))
    _volume, records = _records(bytes(image))
    big = next(r for r in records if r.name == b"BIG.BIN;1")
    for record in records:
        if record.name.startswith(b"S"):
            _patch_u32_both(image, record.offset + 2, big.extent)
            _patch_u32_both(image, record.offset + 10, big.size)
    with pytest.raises(LimitError):
        iso.extract(bytes(image), max_decomp=4_000_000)
    assert len(iso.extract(bytes(image), max_decomp=20_000_000)) == 61


def test_truncated_inputs():
    image = b.iso_image({"A.TXT": b"a" * 100, "D/B.TXT": b"b"}, rock_ridge=True, joliet=True)
    count = 0
    for end in list(range(PVD - 1, PVD + 10 * 2048, 61)) + [len(image) - 1]:
        _fuzz.check(iso.extract, iso.detect, image[:end], iso.info)
        count += 1
    assert count > 300


def test_fuzz():
    seeds = [
        b.iso_image({"A.TXT": b"a" * 100, "D/B.TXT": b"b", "E/F/G.TXT": b"g"}, rock_ridge=True, joliet=True,
                    symlinks={"L": "A.TXT"}),
        b.iso_image({"x.bin": b"x" * 3000}, joliet=True, multi_extent={"x.bin": 1024}),
        b.iso_image({"a/b/c.txt": b"c"}, rock_ridge=True, relocate=["a/b"], continuation=True),
    ]
    focus = (PVD, PVD + 12 * 2048)
    assert _fuzz.run(iso, seeds, focus=focus) == _fuzz.ITERATIONS


def test_symlink_component_records():
    # SL component records: flags 0x01 = continues in the next record, 0x02 = ".", 0x04 = "..", 0x08 = root
    assert iso._symlink_target([b"\x08\x00" + b"\x00\x03usr" + b"\x01\x02lo" + b"\x00\x03cal"]) == "/usr/local"
    assert iso._symlink_target([b"\x04\x00\x02\x00\x00\x01x"]) == "/".join(["..", ".", "x"])
    assert iso._symlink_target([b"\x04\x00", b"\x01\x01a", b"\x00\x01b"]) == "../ab"  # spans SL entries
    assert iso._symlink_target([b"\x01\x02ab"]) == "ab"  # a dangling continuation is kept
    assert iso._symlink_target([b"\x00\x05ab"]) == "ab"  # a short final component is taken as is


def test_path_table_walk_edge_cases():
    image = bytearray(b.iso_image({"HELLO.TXT": b"hello", "DIR/INNER.TXT": b"inner"}))
    volume, _ = iso.read_volumes(bytes(image))
    _patch_u32_both(image, PVD + 156 + 2, 0x00FFFFFF)  # force the path-table fallback
    table = volume.path_table_lba * 2048
    struct.pack_into("<I", image, table + 10 + 2, volume.root_extent)  # DIR's entry now points at the root
    entries = iso.extract(bytes(image))
    assert [e.name for e in entries] == ["HELLO.TXT"]  # each extent is listed once
    image = bytearray(b.iso_image({"HELLO.TXT": b"hello", "DIR/INNER.TXT": b"inner"}))
    _patch_u32_both(image, PVD + 156 + 2, 0x00FFFFFF)
    struct.pack_into("<I", image, table + 10 + 2, 0x00FFFFF0)  # DIR's extent outside the image
    names = {e.name: e for e in iso.extract(bytes(image))}
    assert names["DIR/"].error == "directory extent lies outside the image"


def test_path_table_problems_are_reported():
    image = bytearray(b.iso_image({"A.TXT": b"a", "B.TXT": b"b"}))
    volume, records = _records(bytes(image))
    _patch_u32_both(image, PVD + 156 + 2, 0x00FFFFFF)
    target = next(r for r in records if r.name == b"B.TXT;1")
    image[target.offset] = 20
    entries = iso.extract(bytes(image))
    assert [e.name for e in entries] == ["/", "A.TXT"] and "malformed" in entries[0].error


def test_path_table_early_stops_are_reported(monkeypatch):
    files = {"HELLO.TXT": b"hello", "DIR/INNER.TXT": b"inner", "ZED/LAST.TXT": b"last"}
    image = bytearray(b.iso_image(files))
    _patch_u32_both(image, PVD + 156 + 2, 0x00FFFFFF)  # root directory unusable: the path table is walked
    volume, _ = iso.read_volumes(bytes(image))
    table = volume.path_table_lba * 2048
    assert iso.extract(bytes(image))[0].name != "/"  # an intact table: no note
    broken = bytearray(image)
    struct.pack_into("<H", broken, table + 10 + 6, 99)  # DIR names a parent that does not exist yet
    stop = []
    assert [path for path, _extent in iso.parse_path_table(bytes(broken), volume, stop)] == [""]
    assert stop == ["directory 2 names parent 99, which is not listed before it"]
    entries = {e.name: e for e in iso.extract(bytes(broken))}
    assert entries["/"].error == ("path table stopped after 1 directories: directory 2 names parent 99, which is "
                                  "not listed before it; at least 1 directories listed")
    assert entries["HELLO.TXT"].data == b"hello" and "DIR/INNER.TXT" not in entries
    malformed = bytearray(image)
    malformed[table + 10] = 0xFF  # DIR's name runs past the table
    stop = []
    assert len(iso.parse_path_table(bytes(malformed), volume, stop)) == 1 and stop == ["malformed record"]
    deep = b.iso_image({"/".join(["D"] * 70) + "/F.TXT": b"x"})
    stop = []
    iso.parse_path_table(deep, iso.read_volumes(deep)[0], stop)
    assert stop == [f"directory nesting deeper than {MAX_DEPTH} levels"]
    monkeypatch.setattr(iso, "MAX_PATH_TABLE_TEXT", 1)
    stop = []
    assert len(iso.parse_path_table(bytes(image), volume, stop)) == 1
    assert stop == ["paths longer than 1 characters in all"]
    monkeypatch.setattr(iso, "MAX_PATH_TABLE_TEXT", 64 << 20)
    monkeypatch.setattr(iso, "entry_cap", lambda total, size: 2)
    stop = []
    assert len(iso.parse_path_table(bytes(image), volume, stop)) == 2 and stop == ["more than 2 directories"]


def test_path_table_parsing_rules():
    deep = "/".join(["D"] * 70) + "/F.TXT"
    image = b.iso_image({deep: b"x", "E/G.TXT": b"g"})
    volume, _ = iso.read_volumes(image)
    paths = [path for path, _extent in iso.parse_path_table(image, volume)]
    assert paths[0] == "" and "E" in paths
    assert max(p.count("/") for p in paths) == MAX_DEPTH - 1 and len(paths) < 72  # deeper levels are dropped
    broken = bytearray(image)
    table = volume.path_table_lba * 2048
    struct.pack_into("<H", broken, table + 10 + 6, 99)  # second entry names a parent that does not exist yet
    assert iso.parse_path_table(bytes(broken), volume) == [("", volume.root_extent)]
    empty = iso.Volume(False, 2048, 0, 0, 0, 0, 10 ** 6, "", "")
    assert iso.parse_path_table(image, empty) == []


# -- hostile layouts: overlapping directories, CE loops, interleaved run explosions ------------------------


def _serialize(records) -> bytes:
    out = bytearray()
    for record in records:
        room = 2048 - len(out) % 2048
        if len(record) > room:
            out += bytes(room)
        out += record
    out += bytes((-len(out)) % 2048)
    return bytes(out)


def _hand_built_iso(root_records, sectors: int, root_extent: int = 20, fill=None, dot_su: bytes = b"") -> bytes:
    """An ISO whose root directory (at *root_extent*) holds *root_records* after "." and "..".

    *fill* maps a sector number to the 2048 bytes stored there; *dot_su* is the
    system use area of the root's "." record (``SP`` marks Rock Ridge).
    """
    image = bytearray(sectors * 2048)
    for sector, raw in (fill or {}).items():
        image[sector * 2048:(sector + 1) * 2048] = raw

    def root_directory(size: int) -> bytes:
        return _serialize([b.iso_record(root_extent, size, 2, b"\x00", dot_su),
                           b.iso_record(root_extent, size, 2, b"\x01")] + list(root_records))

    root = root_directory(len(root_directory(0)))  # a record's length does not depend on the size it holds
    image[root_extent * 2048:root_extent * 2048 + len(root)] = root
    desc = bytearray(2048)
    desc[0:7] = b"\x01CD001\x01"
    desc[80:88] = struct.pack("<I", sectors) + struct.pack(">I", sectors)
    desc[128:132] = struct.pack("<H", 2048) + struct.pack(">H", 2048)
    desc[156:190] = b.iso_record(root_extent, len(root), 2, b"\x00")
    image[16 * 2048:17 * 2048] = desc
    image[17 * 2048:17 * 2048 + 7] = b"\xffCD001\x01"
    return bytes(image)


def _overlapping_directories_image() -> bytes:
    sectors = 1024  # 2 MiB
    first = 100
    associated = b.iso_record(0, 0, 0x04, b"A")  # parsed, but never an entry
    full_sector = (associated * (2048 // len(associated))).ljust(2048, b"\x00")
    records = [b.iso_record(first + i, (sectors - first - i) * 2048, 2, f"D{i:03d}".encode())
               for i in range(sectors - first)]
    return _hand_built_iso(records, sectors, fill={s: full_sector for s in range(first, sectors)})


def test_overlapping_directory_extents_stop_the_walk():
    data = _overlapping_directories_image()
    started = time.monotonic()
    entries = iso.extract(data)
    rows = dict(iso.info(data))
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 60  # each directory re-parsed the image tail: minutes per walk
    problems = [e for e in entries if "the walk stopped" in e.error]
    assert len(problems) == 1 and problems[0].error.startswith("directories overlap")
    assert rows["Hierarchy used"] == "primary (ISO 9660 names)"


def test_walks_poll_for_cancellation():
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    data = _overlapping_directories_image()
    with cancellation(lambda: True):
        with pytest.raises(Cancelled):
            iso.info(data)
        with pytest.raises(Cancelled):
            iso.extract(data)


def test_self_referencing_continuation_areas_are_bounded():
    ce_sector = 60
    ce = b"CE\x1c\x01" + struct.pack("<I", ce_sector) + struct.pack(">I", ce_sector) + bytes(8) \
        + struct.pack("<I", 8192) + struct.pack(">I", 8192)
    area = ce + b"XX\x04\x01" * ((8192 - len(ce)) // 4)  # the area continues in itself, full of tiny entries
    fill = {ce_sector + i: area[i * 2048:(i + 1) * 2048] for i in range(4)}
    records = [b.iso_record(64, 0, 0, f"F{i:04d}".encode(), ce) for i in range(1000)]
    data = _hand_built_iso(records, 64, fill=fill, dot_su=b"SP\x07\x01\xbe\xef\x00")  # SP: Rock Ridge
    started = time.monotonic()
    entries = iso.extract(data)
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 60  # 16 hops of 8 KiB per record took minutes
    assert len(entries) == 1000 and all(e.ok and e.data == b"" for e in entries)
    assert dict(iso.info(data))["Hierarchy used"] == "primary (Rock Ridge)"
    # a single record still follows its continuation areas (up to the hop limit)
    walker = iso._Walker(data, iso.read_volumes(data)[0], True, 0, None, dry=True)
    assert iso._rock_ridge(data, walker.volume, ce, walker._charge) == iso._RockRidge()
    assert walker.work == 16 * 8192


def _interleaved_parts_image(parts: int) -> bytes:
    records = []
    for index in range(parts):
        record = bytearray(b.iso_record(19, 1 << 31, 0x80 if index < parts - 1 else 0, b"BIG.BIN;1"))
        record[26] = 1  # file unit size: one block
        record[27] = 1  # interleave gap: one block -> 2^20 runs of 2048 bytes per part
        records.append(bytes(record))
    return _hand_built_iso(records, 22)


@pytest.mark.parametrize("parts", [4, 60])
def test_interleaved_parts_are_validated_without_listing_their_runs(parts):
    import tracemalloc

    data = _interleaved_parts_image(parts)
    tracemalloc.start()
    try:
        started = time.monotonic()
        (entry,) = iso.extract(data)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 16 << 20
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 30
    assert entry.name == "BIG.BIN" and "runs past the end of the image" in entry.error
    # runs 0 and 1 (sectors 19 and 21) fit the 22-sector image; run 2 (sector 23) is the first that does not
    assert entry.error == f"file data at {23 * 2048:#x} (+0x800) runs past the end of the image"


def _reference_runs(part, block):
    """The original run list of one extent (raises like the parser)."""
    start = (part.extent + part.xar) * block
    if not part.unit_size and not part.gap:
        return [(start, part.size)]
    if not part.unit_size:
        raise ParseError("interleaved file with a zero file unit size")
    unit = part.unit_size * block
    stride = (part.unit_size + part.gap) * block
    runs = []
    remaining = part.size
    position = start
    while remaining > 0:
        take = min(unit, remaining)
        runs.append((position, take))
        remaining -= take
        position += stride
        if len(runs) > (1 << 20):
            raise ParseError("interleaved file has too many units")
    return runs


def test_analytic_run_checks_match_the_listed_runs():
    import random

    from container_pack.core.limits import Budget, Collector

    rng = random.Random(5)
    for _ in range(3000):
        block = rng.choice([512, 2048])
        data = bytes(rng.randint(0, 40) * 512 + rng.randint(0, 3))
        volume = iso.Volume(False, block, 0, 0, 0, 0, 0, "", "")
        walker = iso._Walker(data, volume, False, 0, Collector(Budget(1 << 30)))
        part = iso._Record(0, rng.randint(0, 30), rng.choice([0, 1, rng.randint(0, 30000)]), 0,
                           rng.choice([0, 0, 1, 2, 3]), rng.choice([0, 0, 1, 2]), b"F", b"", xar=rng.choice([0, 0, 1]))
        try:
            expected = _reference_runs(part, block)
        except ParseError as exc:
            with pytest.raises(ParseError, match=str(exc)):
                walker._shape(part)
            continue
        shape = walker._shape(part)
        assert [walker._run(part, shape, index) for index in range(shape[3])] == expected
        bad = next(((s, n) for s, n in expected if s > len(data) or n > len(data) - s), None)
        assert walker._first_bad_run(part, shape) == bad
    huge = iso._Record(0, 1, (1 << 31) + 1, 0, 1, 0, b"F", b"")
    with pytest.raises(ParseError, match="too many units"):
        iso._Walker(b"", iso.Volume(False, 2048, 0, 0, 0, 0, 0, "", ""), False, 0, None)._shape(huge)


# -- path tables: long names under deep chains ------------------------------------------------------------


def _path_table_record(name: bytes, extent: int, parent: int) -> bytes:
    return bytes([len(name), 0]) + struct.pack("<IH", extent, parent) + name + bytes(len(name) & 1)


def _with_path_table(table: bytes, root_size: int = None):
    """A small ISO whose primary volume's L path table is replaced by *table* (appended to the image)."""
    image = bytearray(b.iso_image({"A.TXT": b"a"}))
    location = len(image) // 2048
    image += table + bytes(-len(table) % 2048)
    _patch_u32_both(image, PVD + 132, len(table))
    struct.pack_into("<I", image, PVD + 140, location)
    if root_size is not None:
        _patch_u32_both(image, PVD + 156 + 10, root_size)
    return bytes(image), iso.read_volumes(bytes(image))[0]


def _deep_path_table(leaves: int, chain: int = MAX_DEPTH - 1, name_length: int = 255) -> bytes:
    """The root, a chain of *chain* nested directories with *name_length*-character names, then *leaves*
    one-character directories under the deepest one (10 bytes each, each with a path of ~16 K characters)."""
    extent = iso.read_volumes(b.iso_image({"A.TXT": b"a"}))[0].root_extent
    table = bytearray(_path_table_record(b"\x00", extent, 1))
    for level in range(chain):
        table += _path_table_record(bytes([0x41 + level % 26]) * name_length, extent, level + 1)
    table += _path_table_record(b"X", extent, chain + 1) * leaves
    return bytes(table)


def test_path_table_count_does_not_build_paths():
    image, _volume = _with_path_table(_deep_path_table(20_000))
    tracemalloc.start()
    try:
        rows = dict(iso.info(image))
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert rows["Path table directories"] == str(1 + (MAX_DEPTH - 1) + 20_000)
    assert peak < 16 << 20  # every directory's 16 K-character path was built just to be counted: 310 MiB


def test_path_table_text_is_capped(monkeypatch):
    small, volume = _with_path_table(_deep_path_table(10, chain=5, name_length=100))
    uncapped = iso.parse_path_table(small, volume)
    assert len(uncapped) == 16
    monkeypatch.setattr(iso, "MAX_PATH_TABLE_TEXT", 3000)
    capped = iso.parse_path_table(small, volume)
    assert 0 < len(capped) < len(uncapped) and capped == uncapped[:len(capped)]
    assert sum(len(path) for path, _extent in capped) <= 3000
    monkeypatch.setattr(iso, "MAX_PATH_TABLE_TEXT", 1 << 20)
    image, volume = _with_path_table(_deep_path_table(20_000), root_size=0)  # forces the path-table walk
    assert sum(len(path) for path, _extent in iso.parse_path_table(image, volume)) <= 1 << 20
    tracemalloc.start()
    try:
        entries = iso.extract(image)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    # every directory record names the root extent: walked once; the dropped directories are noted
    assert [e.name for e in entries] == ["/", "A.TXT"] and entries[0].error.startswith("path table stopped after ")
    assert peak < 16 << 20


def _random_path_table(rng: random.Random) -> bytes:
    table = bytearray(_path_table_record(b"\x00", 20, 1))
    count = 1
    for _ in range(rng.randint(40, 160)):
        name = rng.choice([b"D", b"x/y", b"//", b"N" * rng.randint(1, 40), b"\x00/", b"\x00a\x00/\x00b", b";1", b"."])
        roll = rng.random()
        parent = count if roll < 0.85 else rng.randint(1, count) if roll < 0.98 else count + rng.randint(1, 3)
        table += _path_table_record(name, rng.randrange(1 << 32), parent)
        count += 1
    return bytes(table)


def test_counted_and_built_path_tables_agree():
    rng = random.Random(34)
    seeds = [_random_path_table(rng) for _ in range(12)]
    checked = deepest = 0
    for _ in range(_fuzz.ITERATIONS):
        table = _fuzz.mutate(rng.choice(seeds), rng)
        image, volume = _with_path_table(table) if rng.random() < 0.05 else (table, iso.Volume(
            rng.random() < 0.3, 2048, 0, 0, 0, rng.choice([len(table), len(table) // 2, 0xFFFFFFFF]), 0, "", "",
            rng.random() < 0.1))
        try:
            paths = iso.parse_path_table(image, volume)
            count = sum(1 for _record in iso._path_table_records(image, volume))
        except ParseError:  # the only exception type allowed to escape
            continue
        assert count == len(paths)  # the text cap (64 M characters) is far away
        assert all(path.count("/") < MAX_DEPTH for path, _extent in paths)
        deepest += any(path.count("/") == MAX_DEPTH - 1 for path, _extent in paths)
        checked += 1
    assert checked > _fuzz.ITERATIONS // 2
    assert deepest >= _fuzz.ITERATIONS // 50  # the depth rule is reached, with names that contain "/"


def test_path_table_parsing_polls_for_cancellation():
    image, volume = _with_path_table(_deep_path_table(5000, chain=1, name_length=1))
    assert len(iso.parse_path_table(image, volume)) == 5002
    with cancellation(lambda: True):
        with pytest.raises(Cancelled):
            iso.parse_path_table(image, volume)
        with pytest.raises(Cancelled):
            sum(1 for _record in iso._path_table_records(image, volume))


# -- work bounds: session candidates, directory extents covering the image ----------------------------------


def _primary_descriptor(root_extent: int, root_size: int) -> bytes:
    image = b.iso_image({"a.txt": b"a"})
    pvd = bytearray(image[16 * 2048:17 * 2048])
    _patch_u32_both(pvd, 156 + 2, root_extent)
    _patch_u32_both(pvd, 156 + 10, root_size)
    _patch_u32_both(pvd, 132, 0)  # no path table
    return bytes(pvd)


def test_rejected_session_candidates_are_bounded(monkeypatch):
    # 4 MiB of primary descriptors whose root lies before them: every sector is a rejected session candidate
    data = _primary_descriptor(1, 2048) * 2048
    examined = []
    real = iso._volume
    monkeypatch.setattr(iso, "_volume", lambda *args, **kwargs: examined.append(1) or real(*args, **kwargs))
    assert len(iso._sessions(data)) == 1
    assert len(examined) <= 4 * iso.MAX_DESCRIPTORS * iso.MAX_SESSIONS + 2 * iso.MAX_DESCRIPTORS  # 500,000 before
    unparsable = bytearray(_primary_descriptor(1, 2048))
    struct.pack_into("<HH", unparsable, 128, 3, 0x0300)  # logical block size 3 (both byte orders)
    terminator = bytes([255]) + b"CD001" + bytes([1]) + bytes(2041)
    data = _primary_descriptor(1, 2048) * 17 + terminator + bytes(22 * 2048) + bytes(unparsable)  # at sector 40
    assert len(iso._sessions(data)) == 1


def test_directory_extent_covering_the_image_is_not_held_as_a_list():
    record = bytearray(34)
    record[0] = 34
    record[32] = 1  # a "." record (name 0x00), which the walk skips
    sectors = 1024
    terminator = bytearray(2048)
    terminator[0:7] = b"\xffCD001\x01"
    data = (bytes(16 * 2048) + _primary_descriptor(18, sectors * 2048) + bytes(terminator)
            + (bytes(record) * 60 + bytes(8)) * sectors)
    tracemalloc.start()
    try:
        entries = iso.extract(data)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert not any(entry.ok for entry in entries)
    assert peak < 4 << 20  # about 12 MiB of record objects for this 2 MiB directory before


def test_exhausted_session_search_is_reported():
    data = _primary_descriptor(1, 2048) * 2048  # every sector a rejected candidate: the search budget runs out
    (session,) = iso._sessions(data)
    assert len(session.problems) == 1
    assert session.problems[0].startswith("the search for later sessions stopped at its limit")
    single = b.iso_image({"a.txt": b"a"})
    assert iso._sessions(single)[0].problems == []
