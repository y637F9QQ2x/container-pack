from __future__ import annotations

import lzma
import os
import random
import struct
import time
import zlib

import pytest

import _fuzz
import _vectors as v
import builders as b
from container_pack.core import sevenzip as sz
from container_pack.core.errors import LimitError, ParseError

SUPPORTED_VECTORS = ["7z_copy.7z", "7z_lzma.7z", "7z_lzma2.7z", "7z_lzma2_nonsolid.7z", "7z_deflate.7z",
                     "7z_bzip2.7z", "7z_bcj_lzma.7z", "7z_bcj_lzma2.7z", "7z_arm_lzma.7z", "7z_delta_lzma2.7z"]
FILES = [("dir", None), ("dir/a.txt", b"hello" * 100), ("dir/b.bin", bytes(range(256))), ("empty.txt", b""),
         ("z.dat", b"\x00\x01" * 3000)]
EXPECTED = {name: data for name, data in FILES if data is not None}


def fix_crcs(data: bytes) -> bytes:
    """Recompute the next-header and start-header CRCs after a test edited the archive."""
    raw = bytearray(data)
    offset, size = struct.unpack_from("<QQ", raw, 12)
    header = raw[32 + offset:32 + offset + size]
    struct.pack_into("<I", raw, 28, zlib.crc32(header))
    struct.pack_into("<I", raw, 8, zlib.crc32(raw[12:32]))
    return bytes(raw)


# -- known answers from 7-Zip 26.01 ---------------------------------------------------


@pytest.mark.parametrize("name", SUPPORTED_VECTORS)
def test_7zip_archives(name):
    data = v.load(name)
    assert sz.detect(data)
    entries = sz.extract(data)
    assert {e.name: e.data for e in entries} == v.SOURCE_FILES
    assert all(e.ok and e.note == "" for e in entries)


def test_7zip_archive_metadata():
    rows = dict(sz.info(v.load("7z_lzma2.7z")))
    assert rows == {"Format version": "0.4", "Files": "7", "Folders": "1", "Coders": "LZMA2", "Solid": "yes",
                    "Encoded header": "yes"}
    rows = dict(sz.info(v.load("7z_copy.7z")))
    assert rows["Encoded header"] == "no" and rows["Coders"] == "Copy" and rows["Folders"] == "3"
    assert dict(sz.info(v.load("7z_bcj_lzma2.7z")))["Coders"] == "LZMA2+BCJ"


def test_7zip_copy_offsets_point_into_the_archive():
    data = v.load("7z_copy.7z")
    for entry in sz.extract(data):
        if entry.size:
            assert data[entry.offset:entry.offset + entry.size] == entry.data


def test_7zip_bcj2_archive():
    entries = sz.extract(v.load("7z_bcj2.7z"))
    assert {e.name: e.data for e in entries} == v.SOURCE_FILES and all(e.ok and e.note == "" for e in entries)


@pytest.mark.parametrize("name, method", [("7z_ppmd.7z", "PPMd"), ("7z_arm64.7z", "ARM64"), ("7z_riscv.7z", "RISCV")])
def test_7zip_methods_without_a_public_specification_are_listed_not_decoded(name, method):
    data = v.load(name)
    entries = {e.name: e for e in sz.extract(data)}
    assert entries["empty.dat"].ok
    unreadable = [e for e in entries.values() if not e.ok]
    assert unreadable and all(f"method {method} is not supported" in e.error for e in unreadable)
    assert all(e.declared_size is not None for e in unreadable)
    assert method in dict(sz.info(data))["Coders"]


def test_7zip_aes_needs_the_password():
    data = v.load("7z_aes.7z")
    entries = {e.name: e for e in sz.extract(data)}
    assert entries["empty.dat"].ok
    for path in ("hello.txt", "sub/random.bin", "sub/deeper/text.txt"):
        assert entries[path].needs_password and "password is required" in entries[path].error
        assert entries[path].declared_size == len(v.SOURCE_FILES[path])
    assert {e.name: e.data for e in sz.extract(data, password="Secret")} == v.SOURCE_FILES
    wrong = {e.name: e for e in sz.extract(data, password="secret")}
    assert all(wrong[p].needs_password and "wrong password" in wrong[p].error for p in ("hello.txt", "sub/random.bin"))
    assert dict(sz.info(data))["Encryption"] == "AES-256 (data)"


@pytest.mark.parametrize("raw, value", [
    (b"\x00", 0), (b"\x7f", 127), (b"\x80\x80", 128), (b"\xbf\xff", 0x3FFF), (b"\xc0\x00\x40", 0x4000),
    (b"\xdf\xff\xff", 0x1FFFFF), (b"\xff" + b"\xff" * 8, 2 ** 64 - 1), (b"\xfe" + bytes(range(1, 8)), 0x07060504030201),
])
def test_number_encoding(raw, value):
    reader = sz._Reader(raw)
    assert reader.number() == value and reader.remaining == 0
    assert b.sz_number(value) == raw or value == 0x07060504030201


def test_number_round_trip_and_truncation():
    rng = random.Random(77)
    for _ in range(500):
        value = rng.getrandbits(rng.choice([7, 14, 21, 35, 49, 56, 63, 64]))
        assert sz._Reader(b.sz_number(value)).number() == value
    with pytest.raises(ParseError):
        sz._Reader(b"\xc0\x00").number()


# -- round trips ------------------------------------------------------------------------


@pytest.mark.parametrize("method", ["copy", "lzma", "lzma2", "deflate", "bzip2", "bcj_lzma2", "bcj_lzma", "delta_lzma"])
@pytest.mark.parametrize("solid", [True, False])
@pytest.mark.parametrize("encode_header", [False, True])
def test_round_trip(method, solid, encode_header):
    data = b.sevenzip_image(FILES, method=method, solid=solid, encode_header=encode_header)
    assert {e.name: e.data for e in sz.extract(data)} == EXPECTED
    assert dict(sz.info(data))["Encoded header"] == ("yes" if encode_header else "no")


def test_files_without_names_attributes_or_crcs():
    data = b.sevenzip_image([("a", b"x" * 10), ("b", b"y" * 10)], crcs=False, attributes=False)
    assert [(e.name, e.data) for e in sz.extract(data)] == [("a", b"x" * 10), ("b", b"y" * 10)]
    raw = bytearray(data)
    offset, size = struct.unpack_from("<QQ", raw, 12)
    header = raw[32 + offset:32 + offset + size]
    position = header.index(b"\x11")  # kName -> unknown property 0x30 (skipped by size)
    header[position] = 0x30
    raw[32 + offset:32 + offset + size] = header
    assert [e.name for e in sz.extract(fix_crcs(bytes(raw)))] == ["file_0", "file_1"]


def test_anti_items_and_empty_archive():
    data = b.sevenzip_image([("gone", b""), ("keep", b"k")], anti=["gone"])
    assert [e.name for e in sz.extract(data)] == ["keep"]
    empty = b.SEVENZIP_SIGNATURE + b"\x00\x04" + struct.pack("<I", zlib.crc32(bytes(20))) + bytes(20)
    assert sz.extract(empty) == [] and dict(sz.info(empty))["Files"] == "0"


def test_backslash_names_are_normalised():
    data = b.sevenzip_image([("dir\\file.txt", b"f")])
    assert sz.extract(data)[0].name == "dir/file.txt"


# -- damage ----------------------------------------------------------------------------


def test_signature_header_checks():
    good = b.sevenzip_image(FILES)
    for raw in (b"", good[:31], b"7z\xbc\xaf\x27\x1d" + good[6:]):
        assert not sz.detect(raw)
        with pytest.raises(ParseError):
            sz.extract(raw)
    bad_version = bytearray(good)
    bad_version[6] = 1
    with pytest.raises(ParseError, match="format version"):
        sz.extract(bytes(bad_version))
    bad_start = bytearray(good)
    bad_start[8] ^= 1
    with pytest.raises(ParseError, match="signature header CRC"):
        sz.extract(bytes(bad_start))
    bad_header = bytearray(good)
    bad_header[-3] ^= 0x40
    with pytest.raises(ParseError, match="header CRC mismatch"):
        sz.extract(bytes(bad_header))
    outside = bytearray(good)
    struct.pack_into("<Q", outside, 12, 1 << 40)
    with pytest.raises(ParseError, match="next header"):
        sz.extract(fix_crcs(bytes(outside)))
    assert not sz.detect(None)  # type: ignore[arg-type]


def _with_header(header: bytes, body: bytes = b"") -> bytes:
    tail = struct.pack("<QQI", len(body), len(header), zlib.crc32(header))
    return b.SEVENZIP_SIGNATURE + b"\x00\x04" + struct.pack("<I", zlib.crc32(tail)) + tail + body + header


@pytest.mark.parametrize("header, message", [
    (b"\x42", "unknown header type"),
    (b"\x01\x05\x00\x00\x09", "unexpected property"),
    (b"\x01\x04\x07\x0b\x01\x01", "external folder"),
    (b"\x01\x04\x07\x0b\x01\x00\x01\xc1\x00", "unsupported coder flags"),
    (b"\x01\x04\x07\x0b\x01\x00\x01\x11\x00\x01\x02", "several output streams"),
    (b"\x01\x04\x07\x0b\x01\x00\x00", "folder without coders"),
    # one Copy folder of 5 bytes split into two substreams, the first claiming 7 bytes
    (b"\x01\x04\x07\x0b\x01\x00\x01\x01\x00\x0c\x05\x00\x08\x0d\x02\x09\x07", "substream sizes exceed"),
    (b"\x01\x04\x07\x0b\x01\x00\x01\x01\x00\x0c\x05\x00\x08\x0d\x02\x00\x00\x00\x00",
     "several substreams without sizes"),
    (b"\x01\x04\x07\x0b\x01\x00\x01\x01\x00\x0c\x05\x00\x08\x0d\x02\x00", "substream count does not fit"),
    (b"\x01\x04\x06\x00\x01\x00\x00", "missing header property"),
])
def test_malformed_headers(header, message):
    with pytest.raises(ParseError, match=message):
        sz.extract(_with_header(header))


def test_nested_header_encodings_are_bounded():
    # an encoded header whose Copy-coded payload is the very same encoded header
    size = 18
    header = (b"\x17\x06" + b.sz_number(0) + b"\x01\x09" + b.sz_number(size) + b"\x00"
              + b"\x07\x0b\x01\x00\x01\x01\x00\x0c" + b.sz_number(size) + b"\x00\x00")
    assert len(header) == size
    with pytest.raises(ParseError, match="too many nested header encodings"):
        sz.extract(_with_header(header, header))


def test_encoded_header_problems():
    data = b.sevenzip_image(FILES, encode_header=True)
    offset, _size = struct.unpack_from("<QQ", data, 12)
    corrupted = bytearray(data)
    corrupted[32 + offset - 1] ^= 0x55  # last byte of the packed (LZMA) header stream
    with pytest.raises(ParseError):
        sz.extract(bytes(corrupted))
    with pytest.raises(ParseError, match="encoded header without folders"):
        sz.extract(_with_header(b"\x17\x06\x00\x00\x09\x00\x00"))
    # a Copy-coded header whose folder CRC does not match
    inner = b"\x01\x00"
    header = (b"\x17\x06\x00\x01\x09\x02\x00\x07\x0b\x01\x00\x01\x01\x00\x0c\x02\x0a\x01"
              + struct.pack("<I", zlib.crc32(inner) ^ 1) + b"\x00\x00")
    with pytest.raises(ParseError, match="encoded header CRC mismatch"):
        sz.extract(_with_header(header, inner))
    header = header[:18] + struct.pack("<I", zlib.crc32(inner)) + b"\x00\x00"
    assert sz.extract(_with_header(header, inner)) == []


def test_file_crc_mismatch_is_noted():
    data = bytearray(b.sevenzip_image([("a", b"abc" * 10)], method="copy"))
    data[32] ^= 0x01  # first byte of the stored stream
    (entry,) = sz.extract(bytes(data))
    assert entry.note == "CRC32 mismatch" and entry.data[0] == ord("a") ^ 1


def _two_files(pack_size: int, unpack_size: int) -> bytes:
    """One Copy folder (one substream) but two files that both claim a data stream."""
    names = b"\x00" + "a".encode("utf-16-le") + b"\x00\x00" + "b".encode("utf-16-le") + b"\x00\x00"
    header = (b"\x01\x04"
              + b"\x06\x00\x01\x09" + b.sz_number(pack_size) + b"\x00"
              + b"\x07\x0b\x01\x00\x01\x01\x00\x0c" + b.sz_number(unpack_size) + b"\x00"
              + b"\x00"
              + b"\x05\x02\x11" + b.sz_number(len(names)) + names + b"\x00"
              + b"\x00")
    return _with_header(header, b"hello"[:pack_size])


def test_missing_substreams_and_short_folders():
    entries = sz.extract(_two_files(5, 5))
    assert [(e.name, e.data, e.error) for e in entries] == [
        ("a", b"hello", ""), ("b", b"", "header lists no data stream for this file")]
    entries = sz.extract(_two_files(5, 10))
    assert "stored data is shorter than 10 bytes" in entries[0].error


def test_corrupt_folder_data_becomes_error_entries():
    data = bytearray(b.sevenzip_image(FILES, method="lzma2"))
    data[40:48] = b"\xff" * 8
    entries = sz.extract(bytes(data))
    assert entries and all(e.error or e.size == 0 for e in entries)


def test_symbolic_links_from_unix_attributes():
    data = bytearray(b.sevenzip_image([("link", b"target/path"), ("file", b"f")], method="copy"))
    offset, size = struct.unpack_from("<QQ", data, 12)
    header = bytearray(data[32 + offset:32 + offset + size])
    position = header.index(b"\x15\x0a\x01\x00")  # kWinAttributes, size 10, all defined, not external
    struct.pack_into("<I", header, position + 4, 0x8000 | (0o120777 << 16))
    data[32 + offset:32 + offset + size] = header
    entries = {e.name: e for e in sz.extract(fix_crcs(bytes(data)))}
    assert entries["link"].error == "symbolic link to target/path" and entries["file"].data == b"f"


def test_lzma_bomb_is_stopped():
    data = b.sevenzip_image([("zeros", bytes(16 << 20))], method="lzma2")
    assert len(data) < 10000
    with pytest.raises(LimitError):
        sz.extract(data, max_decomp=1 << 20)
    assert sz.extract(data, max_decomp=32 << 20)[0].data == bytes(16 << 20)


def test_forged_dictionary_size_is_clamped():
    data = bytearray(b.sevenzip_image([("a", b"abc" * 100)], method="lzma2"))
    offset, size = struct.unpack_from("<QQ", data, 12)
    header = bytearray(data[32 + offset:32 + offset + size])
    position = header.index(b"\x21\x21\x01\x08")  # LZMA2 coder, 1 property byte: dictionary 64 KiB
    header[position + 3] = 40  # 0xFFFFFFFF -- 4 GiB if taken literally
    data[32 + offset:32 + offset + size] = header
    assert sz.extract(fix_crcs(bytes(data)))[0].data == b"abc" * 100
    header[position + 3] = 41  # not a valid LZMA2 dictionary property at all
    data[32 + offset:32 + offset + size] = header
    (entry,) = sz.extract(fix_crcs(bytes(data)))
    assert "invalid LZMA2 dictionary property 41" in entry.error


def test_bad_lzma_properties():
    with pytest.raises(ParseError):
        sz.decompress.lzma1_options(b"\xe1" + bytes(4), 100)
    with pytest.raises(ParseError):
        sz.decompress.lzma1_options(b"\x5d", 100)


def test_method_names():
    assert sz.method_name(b"\x21") == "LZMA2" and sz.method_name(b"\x99\x01") == "9901"
    assert sz.method_name(b"") == "empty"


def test_truncated_inputs():
    data = b.sevenzip_image(FILES[:3], method="lzma", encode_header=True)
    assert _fuzz.truncations(sz, data) == len(data)


def test_fuzz():
    seeds = [b.sevenzip_image(FILES, method="lzma2"), b.sevenzip_image(FILES, method="copy", solid=False),
             b.sevenzip_image(FILES[:3], method="bcj_lzma", encode_header=True), v.load("7z_lzma.7z")]
    assert _fuzz.run(sz, seeds) == _fuzz.ITERATIONS


def test_fuzz_with_valid_crcs():
    """Mutate the header only and fix the CRCs, so the header parser itself is exercised."""
    seeds = [b.sevenzip_image(FILES, method=m, solid=s) for m in ("copy", "lzma2", "deflate") for s in (True, False)]
    rng = random.Random(42)
    for _ in range(_fuzz.ITERATIONS):
        seed = rng.choice(seeds)
        offset, size = struct.unpack_from("<QQ", seed, 12)
        start = 32 + offset
        header = _fuzz.mutate(seed[start:start + size], rng)
        data = seed[:12] + struct.pack("<QQ", offset, len(header)) + seed[28:start] + header
        _fuzz.check(sz.extract, sz.detect, fix_crcs(data), sz.info)


# -- hand-built folders exercising the coder-graph checks ------------------------------


def _files_info(names):
    raw = b"\x00" + b"".join(name.encode("utf-16-le") + b"\x00\x00" for name in names)
    return b"\x05" + b.sz_number(len(names)) + b"\x11" + b.sz_number(len(raw)) + raw + b"\x00"


def _folder_archive(folder, unpack_sizes, pack_sizes=(5,), body=b"hello", streams_tail=b"", names=("f",),
                    prefix=b""):
    header = (b"\x01" + prefix + b"\x04"
              + b"\x06\x00" + b.sz_number(len(pack_sizes)) + b"\x09"
              + b"".join(b.sz_number(s) for s in pack_sizes) + b"\x00"
              + b"\x07\x0b\x01\x00" + folder + b"\x0c" + b"".join(b.sz_number(s) for s in unpack_sizes) + b"\x00"
              + streams_tail + b"\x00"
              + _files_info(names) + b"\x00")
    return _with_header(header, body)


COPY = b"\x01\x00"
LZMA2 = b"\x21\x21\x01\x08"


def test_copy_folder_by_hand():
    assert sz.extract(_folder_archive(b"\x01" + COPY, [5]))[0].data == b"hello"


@pytest.mark.parametrize("folder, sizes, pack_sizes, message", [
    (b"\x03" + COPY * 3 + b"\x00\x01\x01\x01", [5, 5, 5], (5,), "no single output stream"),
    (b"\x02\x11\x00\x40\x01" + COPY, [5, 5], (5,), "too many coder streams"),
    (b"\x01\x11\x00\x00\x01", [5], (5,), "folder without packed streams"),
])
def test_invalid_coder_graphs_reject_the_header(folder, sizes, pack_sizes, message):
    with pytest.raises(ParseError, match=message):
        sz.extract(_folder_archive(folder, sizes, pack_sizes))


@pytest.mark.parametrize("folder, sizes, pack_sizes, message", [
    (b"\x01" + COPY, [5], (), "has no packed stream"),
    (b"\x02" + COPY + COPY + b"\x01\x01", [5, 5], (5,), "has unused coders"),
    (b"\x02\x01\x03" + LZMA2 + b"\x00\x01", [5, 5], (5,), "invalid Delta properties"),
    (b"\x02\x01\x99" + COPY + b"\x00\x01", [5, 5], (5,), "method 99 is not supported"),
    (b"\x02\x24\x03\x03\x01\x03\x02\x00\x10" + LZMA2 + b"\x00\x01", [5, 5], (5,), "invalid BCJ properties"),
    (b"\x01\x21\x21\x00", [5], (5,), "invalid LZMA2 properties"),
])
def test_unsupported_or_invalid_folders_become_error_entries(folder, sizes, pack_sizes, message):
    (entry,) = sz.extract(_folder_archive(folder, sizes, pack_sizes))
    assert message in entry.error


def test_bcj_start_offset_property_is_applied():
    raw = (b"\x90\xe8\x10\x00\x00\x00" * 200) + b"tail"
    packed = lzma.compress(raw, format=lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_X86, "start_offset": 0x1000}, {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}])
    folder = b"\x02\x24\x03\x03\x01\x03\x04" + struct.pack("<I", 0x1000) + LZMA2 + b"\x00\x01"
    data = _folder_archive(folder, [len(raw), len(raw)], (len(packed),), packed)
    assert sz.extract(data)[0].data == raw
    zero = _folder_archive(b"\x02\x24\x03\x03\x01\x03\x04" + bytes(4) + LZMA2 + b"\x00\x01", [len(raw), len(raw)],
                           (len(packed),), packed)
    assert sz.extract(zero)[0].data != raw  # the offset really matters for this payload


def test_archive_properties_and_additional_streams_are_skipped():
    plain = _folder_archive(b"\x01" + COPY, [5])
    with_props = _folder_archive(b"\x01" + COPY, [5], prefix=b"\x02\x05\x01\x00\x00")
    with_extra = _folder_archive(b"\x01" + COPY, [5], prefix=b"\x03\x00")
    assert sz.extract(plain) == sz.extract(with_props) == sz.extract(with_extra)


def test_substream_crcs_mix_folder_and_stream_digests():
    first, second = b"hello", b"abcdef"
    folders = b"\x07\x0b\x02\x00" + b"\x01" + COPY + b"\x01" + COPY + b"\x0c\x05\x06"
    folders += b"\x0a\x01" + struct.pack("<II", zlib.crc32(first), 0) + b"\x00"
    substreams = (b"\x08\x0d\x01\x02\x09\x03\x0a\x01"
                  + struct.pack("<II", zlib.crc32(b"abc"), zlib.crc32(b"def") ^ 1) + b"\x00")
    header = (b"\x01\x04\x06\x00\x02\x09\x05\x06\x00" + folders + substreams + b"\x00"
              + _files_info(["a", "b", "c"]) + b"\x00")
    entries = sz.extract(_with_header(header, first + second))
    assert [(e.name, e.data, e.note) for e in entries] == [
        ("a", b"hello", ""), ("b", b"abc", ""), ("c", b"def", "CRC32 mismatch")]


def _encoded_header(inner: bytes) -> bytes:
    """An archive whose (LZMA-compressed) encoded header decodes to *inner*."""
    packed = lzma.compress(inner, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16,
                                                                    "lc": 3, "lp": 0, "pb": 2}])
    props = bytes([(2 * 5 + 0) * 9 + 3]) + struct.pack("<I", 1 << 16)
    header = (b"\x17\x06" + b.sz_number(0) + b.sz_number(1) + b"\x09" + b.sz_number(len(packed)) + b"\x00"
              + b"\x07\x0b" + b.sz_number(1) + b"\x00" + b.sz_number(1) + bytes([0x23, 0x03, 0x01, 0x01, 0x05])
              + props + b"\x0c" + b.sz_number(len(inner)) + b"\x00\x00")
    return _with_header(header, packed)


def test_folder_and_packed_stream_tables_are_bounded():
    import tracemalloc

    # a few-KB archive whose encoded header claims 1.5 million one-coder folders (2 bytes each): more than
    # the entry limit, though the decoded header could hold them
    inner = b"\x01\x04\x07\x0b" + b.sz_number(1_500_000) + b"\x00" + b"\x01\x00" * 2_000_000
    data = _encoded_header(inner)
    assert len(data) < 64 << 10
    tracemalloc.start()
    try:
        started = time.monotonic()
        with pytest.raises(ParseError, match="folders 1500000 exceeds the limit of 1000000"):
            sz.extract(data)
        with pytest.raises(ParseError, match="folders 1500000 exceeds the limit of 1000000"):
            sz.info(data)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 64 << 20
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 60
    # a folder needs at least two header bytes, a packed stream one (counted from the count itself)
    with pytest.raises(ParseError, match="folders 60 exceeds the limit of 5"):
        sz.extract(_with_header(b"\x01\x04\x07\x0b" + b.sz_number(60) + b"\x00" + b"\x01\x00" * 4))
    with pytest.raises(ParseError, match="packed streams 9 exceeds the limit of 4"):
        sz.extract(_with_header(b"\x01\x04\x06\x00" + b.sz_number(9) + b"\x09\x01\x01"))


def test_header_tables_poll_for_cancellation():
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    calls = []

    def check():
        calls.append(1)
        return len(calls) > 3

    header = b"\x01\x04\x07\x0b" + b.sz_number(100_000) + b"\x00" + b"\x01\x00" * 100_000 + b"\x0c"
    with cancellation(check):
        with pytest.raises(Cancelled):
            sz.extract(_with_header(header))
    assert len(calls) == 4  # polled every 4096 folders, not only once
    with cancellation(lambda: True):
        with pytest.raises(Cancelled):
            sz.extract(_with_header(b"\x01\x04\x06\x00" + b.sz_number(3) + b"\x09\x01\x01\x01\x00\x00"))


def _reference_pack_streams(streams, folder_index):
    """The original per-call computation of pack_streams (prefix sums recomputed every time)."""
    from itertools import accumulate

    first = sum(len(f.packed) for f in streams.folders[:folder_index])
    count = len(streams.folders[folder_index].packed)
    if first + count > len(streams.pack_sizes):
        raise ParseError(f"folder {folder_index} has no packed stream")
    starts = [0] + list(accumulate(streams.pack_sizes[:first + count]))
    base = sz.SIGNATURE_HEADER_SIZE + streams.pack_pos
    return [(base + starts[first + k], streams.pack_sizes[first + k],
             streams.pack_crcs[first + k] if first + k < len(streams.pack_crcs) else None) for k in range(count)]


@pytest.mark.parametrize("name", ["7z_copy.7z", "7z_lzma2_nonsolid.7z", "7z_bcj2.7z", "7z_lzma2.7z"])
def test_pack_streams_match_the_reference(name):
    data = v.load(name)
    streams = sz._parse(data, sz.Budget(1 << 30), sz._Keys(None)).streams
    for index in range(len(streams.folders)):
        assert streams.pack_streams(index) == _reference_pack_streams(streams, index)


def test_pack_streams_reports_a_folder_without_its_stream():
    streams = sz._Streams(pack_sizes=[5], folders=[sz._Folder([], [], [0]), sz._Folder([], [], [0])])
    assert streams.pack_streams(0) == [(sz.SIGNATURE_HEADER_SIZE, 5, None)]
    with pytest.raises(ParseError, match="folder 1 has no packed stream"):
        streams.pack_streams(1)


def test_many_non_solid_folders_extract_in_linear_time():
    files = [(f"f{i:05d}", bytes([i & 0xFF])) for i in range(50_000)]
    data = b.sevenzip_image(files, method="copy", solid=False, attributes=False)
    started = time.monotonic()
    entries = sz.extract(data)
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 60  # quadratic prefix sums took over ten minutes
    assert len(entries) == 50_000 and entries[-1].data == bytes([49_999 & 0xFF])
    assert data[entries[123].offset:entries[123].offset + 1] == bytes([123])


def test_info_honours_the_extraction_limit(monkeypatch):
    from container_pack.core import registry

    data = b.sevenzip_image(FILES, method="lzma2", encode_header=True)
    seen = []
    real = sz.read_archive

    def recording(data_, max_decomp=sz.DEFAULT_MAX_DECOMP, *, password=None):
        seen.append(max_decomp)
        return real(data_, max_decomp, password=password)

    monkeypatch.setattr(sz, "read_archive", recording)
    analysis = registry.analyze(data, max_decomp=123_456)
    assert seen == [123_456] and dict(analysis.info)["Encoded header"] == "yes"
    seen.clear()
    small = registry.analyze(data, max_decomp=100, tolerant=True)  # the header alone needs more
    assert seen == [100] and small.info == () and small.limit_hit
    assert registry.get("7z").info_accepts_limit and not registry.get("cab").info_accepts_limit


def test_odd_length_names_are_rejected():
    header = b"\x01\x05\x01\x11\x04\x00\x61\x00\x00\x00"
    with pytest.raises(ParseError, match="odd byte length"):
        sz.extract(_with_header(header))
    with pytest.raises(ParseError, match="holds 0 names for 1 files"):
        sz.extract(_with_header(b"\x01\x05\x01\x11\x01\x00\x00\x00"))


# -- work bounds on hostile headers ---------------------------------------------------------------------


def test_repeated_empty_file_properties_cost_linear_time(monkeypatch):
    # 1,000 two-byte kEmptyFile properties for 16,000 files: each one summed the whole kEmptyStream vector
    # (16,000 properties for 256,008 files took 14 to 83 s)
    import builtins

    summed = []

    def counting_sum(values, *start):
        values = list(values)
        summed.append(len(values))
        return builtins.sum(values, *start)

    monkeypatch.setattr(sz, "sum", counting_sum, raising=False)
    data = _with_header(b"\x01\x05" + b.sz_number(16_000) + b"\x0f\x00" * 1000 + b"\x00\x00")
    try:
        sz.extract(data)
    except ParseError:
        pass
    assert builtins.sum(summed) <= 4 * 16_000  # 16,000,000 values summed before


def test_file_properties_poll_for_cancellation():
    from container_pack.core.limits import cancellation

    def polls(properties: int) -> int:
        calls = []
        with cancellation(lambda: calls.append(1) is not None):
            try:
                sz.extract(_with_header(b"\x01\x05\x01" + b"\x0f\x00" * properties + b"\x00\x00"))
            except ParseError:
                pass
        return len(calls)

    assert polls(9000) - polls(5) >= 2  # once per 4096 properties


def test_key_derivation_polls_for_cancellation():
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    calls = []
    with cancellation(lambda: calls.append(1) is not None):
        assert sz.derive_key("pw", b"salt", 16) == sz.derive_key("pw", b"salt", 16)
    assert len(calls) >= 16  # once per 4096 rounds
    with cancellation(lambda: True):
        with pytest.raises(Cancelled):
            sz.derive_key("pw", b"", 24)


@pytest.mark.parametrize("method", ["lzma", "lzma2"])
def test_lzma_dictionary_is_capped_by_the_budget(monkeypatch, method):
    caps = []
    for name in ("lzma1_options", "lzma2_options"):
        real = getattr(sz.decompress, name)
        monkeypatch.setattr(sz.decompress, name,
                            lambda props, cap, _real=real: caps.append(cap) or _real(props, cap))
    data = b.sevenzip_image(FILES, method=method)  # one solid folder of 6,756 bytes
    try:
        sz.extract(data, 4096)
    except LimitError:
        pass
    # liblzma allocates the dictionary up front: it was sized by the declared unpack size, not the limit
    assert caps and max(caps) <= 4097
