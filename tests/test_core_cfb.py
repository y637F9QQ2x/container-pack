from __future__ import annotations

import random
import struct

import pytest

import _fuzz
import _vectors as v
import builders as b
from container_pack.core import cfb
from container_pack.core.errors import LimitError, ParseError
from container_pack.core.limits import MAX_DEPTH

DEEP = b"deep stream\n" * 500


# -- known answers -----------------------------------------------------------------


def test_windows_structured_storage_v3():
    data = v.load("cfb_v3.cfb")
    assert cfb.detect(data)
    entries = cfb.extract(data)
    assert [(e.name, e.data) for e in entries] == [
        ("empty", b""), ("hello", v.HELLO), ("\x05SummaryInformation", b"\x05summary-bytes"),
        ("Sub/text", v.TEXT), ("Sub/random", v.RANDOM_BIN), ("Sub/Deeper/deep", DEEP)]
    text = entries[3]
    assert text.offset is not None and data[text.offset:text.offset + len(v.TEXT)] == v.TEXT
    assert entries[1].offset is None  # mini-stream data is not contiguous in the file
    rows = dict(cfb.info(data))
    assert rows["Version"] == "3 (minor 0x003e)" and rows["Sector size"] == "512 bytes"
    assert rows["Streams"] == "6" and rows["Storages"] == "2" and rows["Mini stream cutoff"] == "4096 bytes (4 KiB)"


def test_windows_structured_storage_v4():
    data = v.load("cfb_v4.cfb")
    entries = cfb.extract(data)
    assert [(e.name, e.data) for e in entries] == [("hello", v.HELLO), ("Sub/text", v.TEXT),
                                                   ("Sub/random", v.RANDOM_BIN)]
    assert dict(cfb.info(data))["Sector size"] == "4096 bytes (4 KiB)"


def test_windows_installer_stream_names():
    data = v.load("msi_tiny.msi")
    raw = {e.name: e for e in cfb.CompoundFile(data).entries if e.kind == cfb.TYPE_STREAM}
    decoded = {cfb.decode_msi_name(name): name for name in raw}
    assert decoded["!_Tables"] == "䡀㽿䅤䈯䠶"
    assert decoded["!_StringPool"] == "䡀㼿䕷䑬㹪䒲䠯"
    names = [e.name for e in cfb.extract(data)]
    assert sorted(names) == sorted(["!_Tables", "!_Columns", "!_StringPool", "!_StringData", "!Property"])


def test_msi_name_decoding_rules():
    assert cfb.decode_msi_name("") == ""
    assert cfb.decode_msi_name("Root Entry") == "Root Entry"
    assert cfb.decode_msi_name("\x05SummaryInformation") == "\x05SummaryInformation"
    assert cfb.decode_msi_name("䡀") == "!"
    assert cfb.decode_msi_name("A䡀") == "A䡀"  # mixed names are left alone, as 7-Zip does
    rng = random.Random(7)
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
    for _ in range(200):
        name = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 30)))
        assert cfb.decode_msi_name(b.msi_encode(name)) == name
        assert cfb.decode_msi_name(b.msi_encode(name, table=True)) == "!" + name


# -- round trips --------------------------------------------------------------------


@pytest.mark.parametrize("version", [3, 4])
def test_round_trip(version):
    rng = random.Random(version)
    streams = {
        "tiny": b"t",
        "empty": b"",
        "below": rng.randbytes(4095),
        "at": rng.randbytes(4096),
        "above": rng.randbytes(4097),
        "Storage/inner": rng.randbytes(100),
        "Storage/Nested/big": rng.randbytes(70000),
    }
    data = b.cfb_image(streams, version=version, storages=["EmptyStorage"])
    entries = {e.name: e for e in cfb.extract(data)}
    assert {name: e.data for name, e in entries.items()} == streams
    for name in ("at", "above", "Storage/Nested/big"):
        entry = entries[name]
        assert data[entry.offset:entry.offset + entry.size] == entry.data
    assert entries["below"].offset is None


def test_many_streams_and_difat_sectors():
    streams = {f"s{index:03d}": bytes([index]) * (index * 37 % 5000) for index in range(150)}
    data = b.cfb_image(streams, extra_fat_sectors=120)
    parsed = cfb.CompoundFile(data)
    assert parsed.num_fat > 109 and parsed.num_difat >= 1
    assert {e.name: e.data for e in cfb.extract(data)} == streams


def test_custom_mini_cutoff():
    data = b.cfb_image({"a": b"x" * 100, "b": b"y" * 300}, mini_cutoff=200)
    assert {e.name: e.data for e in cfb.extract(data)} == {"a": b"x" * 100, "b": b"y" * 300}


# -- damage ----------------------------------------------------------------------


def _dir_entry_offset(data: bytes, index: int) -> int:
    parsed = cfb.CompoundFile(data)
    per = parsed.sector_size // 128
    sectors = parsed.chain(parsed.first_dir, parsed.fat, parsed.num_sectors, "directory")
    return (sectors[index // per] + 1) * parsed.sector_size + (index % per) * 128


@pytest.mark.parametrize("offset, fmt, value, message", [
    (28, "<H", 0xFEFF, "byte-order"),
    (30, "<H", 10, "sector shift"),
    (32, "<H", 7, "mini sector shift"),
    (44, "<I", 10_000, "FAT sectors"),
])
def test_header_validation(offset, fmt, value, message):
    data = bytearray(b.cfb_image({"a": b"a"}))
    struct.pack_into(fmt, data, offset, value)
    with pytest.raises(ParseError, match=message):
        cfb.extract(bytes(data))


def test_not_a_compound_file():
    for data in (b"", bytes(512), b.cfb_image({"a": b"a"})[:511]):
        assert not cfb.detect(data)
        with pytest.raises(ParseError):
            cfb.extract(data)
    assert not cfb.detect(object())  # type: ignore[arg-type]


def test_missing_root_entry():
    data = bytearray(b.cfb_image({"a": b"a"}))
    data[_dir_entry_offset(bytes(data), 0) + 66] = cfb.TYPE_STORAGE
    with pytest.raises(ParseError, match="root entry"):
        cfb.extract(bytes(data))


def test_directory_chain_loop():
    data = bytearray(b.cfb_image({"a": b"a"}))
    parsed = cfb.CompoundFile(bytes(data))
    fat_sector = struct.unpack_from("<I", data, 76)[0]
    struct.pack_into("<I", data, (fat_sector + 1) * 512 + 4 * parsed.first_dir, parsed.first_dir)
    with pytest.raises(ParseError, match="loops"):
        cfb.extract(bytes(data))


def test_difat_chain_loop():
    data = bytearray(b.cfb_image({"a": b"a"}, extra_fat_sectors=120))
    parsed = cfb.CompoundFile(bytes(data))
    difat = parsed.first_difat
    struct.pack_into("<I", data, (difat + 1) * 512 + 508, difat)  # next DIFAT sector = itself
    struct.pack_into("<I", data, 44, parsed.num_fat + 200)  # demand more FAT sectors than exist in the chain
    with pytest.raises(ParseError):
        cfb.extract(bytes(data))


def test_broken_stream_chains_become_error_entries():
    streams = {"big": b"B" * 9000, "small": b"s" * 100, "ok": b"o" * 5000}
    data = bytearray(b.cfb_image(streams))
    parsed = cfb.CompoundFile(bytes(data))
    by_name = {e.name: e for e in parsed.entries}
    fat_sector = struct.unpack_from("<I", data, 76)[0]
    big = by_name["big"]
    struct.pack_into("<I", data, (fat_sector + 1) * 512 + 4 * (big.start + 1), big.start)  # cycle
    small = _dir_entry_offset(bytes(data), by_name["small"].index)
    struct.pack_into("<Q", data, small + 120, 3000)  # bigger than the mini stream
    entries = {e.name: e for e in cfb.extract(bytes(data))}
    assert "loops" in entries["big"].error
    assert "mini stream holds" in entries["small"].error
    assert entries["ok"].data == b"o" * 5000


def test_stream_size_beyond_file_and_short_chain():
    data = bytearray(b.cfb_image({"big": b"B" * 9000}))
    offset = _dir_entry_offset(bytes(data), 1)
    struct.pack_into("<Q", data, offset + 120, 0x7FFFFFFF)
    (entry,) = cfb.extract(bytes(data))
    assert "but the file holds" in entry.error
    data = bytearray(b.cfb_image({"big": b"B" * 9000, "pad": b"p" * 9000}))
    parsed = cfb.CompoundFile(bytes(data))
    first = next(e for e in parsed.entries if e.name == "big")
    fat_sector = struct.unpack_from("<I", data, 76)[0]
    struct.pack_into("<I", data, (fat_sector + 1) * 512 + 4 * (first.start + 3), cfb.ENDOFCHAIN)
    entries = {e.name: e for e in cfb.extract(bytes(data))}
    assert "sector chain ends after 2048 of 9000 bytes" in entries["big"].error


def test_version3_ignores_the_high_size_bits():
    data = bytearray(b.cfb_image({"a": b"a" * 10}))
    offset = _dir_entry_offset(bytes(data), 1)
    struct.pack_into("<I", data, offset + 124, 0xDEADBEEF)
    assert cfb.extract(bytes(data))[0].data == b"a" * 10


def test_sibling_cycles_and_depth_limit():
    data = bytearray(b.cfb_image({"a": b"a", "b": b"b", "c": b"c"}))
    parsed = cfb.CompoundFile(bytes(data))
    for entry in parsed.entries[1:4]:  # every sibling points back at the first child
        offset = _dir_entry_offset(bytes(data), entry.index)
        struct.pack_into("<II", data, offset + 68, 1, 1)
    names = [e.name for e in cfb.extract(bytes(data))]
    assert len(names) == len(set(names)) <= 3
    path = "/".join(["S"] * (MAX_DEPTH + 2)) + "/leaf"
    entries = cfb.extract(b.cfb_image({path: b"x"}))
    assert any("nesting deeper" in e.error for e in entries) and not any(e.ok for e in entries)


def test_partial_last_sector_is_padded():
    data = b.cfb_image({"a": b"a" * 5000})
    assert cfb.extract(data[:-100])[0].data == b"a" * 5000


def test_shared_chains_are_bounded_by_the_output_limit():
    data = bytearray(b.cfb_image({f"s{i:02d}": (b"x" * 5000 if i == 0 else b"y" * 4100) for i in range(40)}))
    parsed = cfb.CompoundFile(bytes(data))
    target = parsed.entries[1]
    for entry in parsed.entries[2:]:
        offset = _dir_entry_offset(bytes(data), entry.index)
        struct.pack_into("<IQ", data, offset + 116, target.start, target.size)
    with pytest.raises(LimitError):
        cfb.extract(bytes(data), max_decomp=100_000)
    assert len(cfb.extract(bytes(data), max_decomp=400_000)) == 40


def test_truncated_inputs():
    data = b.cfb_image({"a": b"a" * 100, "S/b": b"b" * 5000})
    assert _fuzz.truncations(cfb, data, step=13) > 400


def test_fuzz():
    seeds = [
        b.cfb_image({"a": b"a" * 100, "S/b": b"b" * 5000, "S/T/c": b""}),
        b.cfb_image({"x": b"x" * 4096}, version=4)[:9000],
        b.cfb_image({b.msi_encode("Tables", True): b"tt"}),
        v.load("cfb_v3.cfb"),
    ]
    assert _fuzz.run(cfb, seeds) == _fuzz.ITERATIONS


def test_difat_chain_that_loops_back_to_itself():
    data = bytearray(b.cfb_image({"a": b"a"}, extra_fat_sectors=120))
    parsed = cfb.CompoundFile(bytes(data))
    difat = parsed.first_difat
    struct.pack_into("<I", data, (difat + 1) * 512 + 508, difat)
    struct.pack_into("<I", data, 44, min(parsed.num_sectors, parsed.num_fat + 4))
    with pytest.raises(ParseError, match="DIFAT chain loops"):
        cfb.extract(bytes(data))


def test_mini_sector_outside_the_mini_stream():
    data = bytearray(b.cfb_image({"a": b"a" * 100}))
    parsed = cfb.CompoundFile(bytes(data))
    entry = next(e for e in parsed.entries if e.name == "a")
    struct.pack_into("<I", data, _dir_entry_offset(bytes(data), entry.index) + 116, 5)  # start at mini sector 5
    struct.pack_into("<I", data, (parsed.first_minifat + 1) * 512 + 4 * 5, 0)  # 5 -> 0
    (result,) = cfb.extract(bytes(data))
    assert result.error == "mini sector lies outside the mini stream"


def test_stream_offset_of_a_broken_chain():
    data = bytearray(b.cfb_image({"big": b"B" * 9000}))
    parsed = cfb.CompoundFile(bytes(data))
    big = next(e for e in parsed.entries if e.name == "big")
    fat_sector = struct.unpack_from("<I", data, 76)[0]
    struct.pack_into("<I", data, (fat_sector + 1) * 512 + 4 * big.start, cfb.FREESECT)
    broken = cfb.CompoundFile(bytes(data))
    assert broken.stream_offset(big) is None
    assert parsed.stream_offset(big) == (big.start + 1) * 512
