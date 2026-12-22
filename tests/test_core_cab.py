from __future__ import annotations

import os
import random
import struct
import time
import tracemalloc
import zlib

import pytest

import _fuzz
import _vectors as v
import builders as b
from container_pack.core import cab
from container_pack.core.errors import Cancelled, LimitError, ParseError
from container_pack.core.limits import cancellation

# makecab.exe /D CompressionType=MSZIP hello.txt (Windows 11): one folder, one
# MSZIP data block whose CFDATA checksum makecab computed as 0xB221E304.
HELLO_CAB = bytes.fromhex(
    "4d534346000000005f000000000000002c000000000000000301010001000000"
    "0000000046000000010001000d0000000000000000007d5d959b200068656c6c"
    "6f2e7478740004e321b211000d00434bcb48cdc9c9d75128cf2fca49e10200"
)


def test_embedded_vector_matches_the_file():
    assert HELLO_CAB == v.load("cab_hello_mszip.cab")


def test_makecab_mszip_known_answer():
    data = HELLO_CAB
    assert len(data) == 95 and data[:4] == b"MSCF"
    assert cab.detect(data)
    (entry,) = cab.extract(data)
    assert (entry.name, entry.data, entry.note) == ("hello.txt", v.HELLO, "")
    parsed = cab.parse(data)
    folder = parsed.folders[0]
    header = folder.data_offset
    stored, packed, unpacked = struct.unpack_from("<IHH", data, header)
    assert (stored, packed, unpacked) == (0xB221E304, 17, 13)
    block = data[header + 8:header + 8 + packed]
    assert block[:2] == b"CK"
    assert cab.checksum(data[header + 4:header + 8], cab.checksum(block)) == 0xB221E304
    rows = dict(cab.info(data))
    assert rows["Version"] == "1.3" and rows["Compression"] == "MSZIP" and rows["Files"] == "1"


def test_makecab_multi_block_mszip_with_history():
    entries = cab.extract(v.load("cab_multi_mszip.cab"))
    assert [(e.name, e.data, e.note) for e in entries] == [
        ("hello.txt", v.HELLO, ""), ("sub/random.bin", v.RANDOM_BIN, ""),
        ("sub/deeper/text.txt", v.TEXT, ""), ("big.txt", v.BIG, "")]


def test_makecab_stored_and_lzx():
    data = v.load("cab_stored.cab")
    entries = cab.extract(data)
    assert [(e.name, e.data) for e in entries] == [("hello.txt", v.HELLO), ("sub/random.bin", v.RANDOM_BIN),
                                                   ("sub/deeper/text.txt", v.TEXT)]
    for entry in entries:  # one uncompressed data block: every file is contiguous in the cabinet
        assert data[entry.offset:entry.offset + entry.size] == entry.data
    multi_block = b.cab_image([(0, [("a", b"a" * 40000)])])
    assert cab.extract(multi_block)[0].offset is None  # spans two CFDATA blocks
    lzx = cab.extract(v.load("cab_lzx.cab"))
    assert [(e.name, e.data) for e in lzx] == [("hello.txt", v.HELLO), ("sub/random.bin", v.RANDOM_BIN),
                                               ("sub/deeper/text.txt", v.TEXT)]
    assert dict(cab.info(v.load("cab_lzx.cab")))["Compression"] == "LZX"


def test_checksum_algorithm():
    assert cab.checksum(b"") == 0
    assert cab.checksum(b"\x01\x02\x03\x04") == 0x04030201
    assert cab.checksum(b"\x01\x02\x03") == 0x010203  # remainder folded most-significant first
    assert cab.checksum(b"\x01\x02") == 0x0102
    assert cab.checksum(b"\x01", 0xFF) == 0xFE
    for data in (b"", b"a", b"ab", b"abc", b"abcd", b"abcde" * 77):
        assert cab.checksum(data, 0x1234) == b.cab_checksum(data, 0x1234)


# -- round trips --------------------------------------------------------------------


def test_round_trip_folders_and_blocks():
    payload = bytes(range(256)) * 400  # 100 KiB: four MSZIP blocks
    data = b.cab_image([
        (1, [("a.txt", b"A" * 70000), ("dir\\b.txt", b"hello"), ("big.bin", payload)]),
        (0, [("stored.bin", b"stored data"), ("empty", b"")]),
    ])
    entries = cab.extract(data)
    assert [(e.name, e.data) for e in entries] == [
        ("a.txt", b"A" * 70000), ("dir/b.txt", b"hello"), ("big.bin", payload),
        ("stored.bin", b"stored data"), ("empty", b"")]
    stored = entries[3]
    assert data[stored.offset:stored.offset + stored.size] == b"stored data"


def test_reserve_fields_strings_and_utf8_names():
    data = b.cab_image([(1, [("über/日本.txt", b"x" * 10)])], reserve=(20, 4, 8),
                       prev=("prev.cab", "Disk 1"), next_cab=("next.cab", "Disk 3"), utf8=True)
    (entry,) = cab.extract(data)
    assert entry.name == "über/日本.txt" and entry.data == b"x" * 10
    rows = dict(cab.info(data))
    assert rows["Previous cabinet"] == "prev.cab" and rows["Next cabinet"] == "next.cab"
    latin = b.cab_image([(0, [("café.txt", b"y")])])
    assert cab.extract(latin)[0].name == "café.txt"


def test_continued_and_misplaced_files():
    data = b.cab_image([(0, [("prev", b"p"), ("next", b"n"), ("both", b"b"), ("missing", b"m"), ("ok", b"o")])],
                       folder_ids=[0xFFFD, 0xFFFE, 0xFFFF, 7, 0])
    entries = {e.name: e for e in cab.extract(data)}
    assert entries["prev"].error == entries["next"].error == entries["both"].error == \
        "file is continued in another cabinet of the set"
    assert entries["missing"].error == "file refers to missing folder 7"
    assert entries["ok"].data == b"o"  # offset 4 in the folder holding b"pnbmo"


def test_checksum_mismatch_is_noted():
    data = bytearray(b.cab_image([(1, [("a", b"a" * 100)])]))
    folder = cab.parse(bytes(data)).folders[0]
    data[folder.data_offset] ^= 0xFF
    (entry,) = cab.extract(bytes(data))
    assert entry.data == b"a" * 100 and entry.note == "checksum mismatch in data block 0"
    assert cab.extract(b.cab_image([(1, [("a", b"a")])], checksums=False))[0].note == ""


@pytest.mark.parametrize("damage, message", [
    ("signature", "lacks the CK signature"),
    ("deflate", "folder 0"),
    ("size", "produced"),
])
def test_corrupt_mszip_blocks(damage, message):
    data = bytearray(b.cab_image([(1, [("a", b"abc" * 1000)])], checksums=False))
    folder = cab.parse(bytes(data)).folders[0]
    body = folder.data_offset + 8
    if damage == "signature":
        data[body:body + 2] = b"XX"
    elif damage == "deflate":
        data[body + 2:body + 6] = b"\xff\xff\xff\xff"
    else:
        struct.pack_into("<H", data, folder.data_offset + 6, 2999)
    (entry,) = cab.extract(bytes(data))
    assert message in entry.error


def test_truncated_and_split_data_blocks():
    data = b.cab_image([(0, [("a", b"a" * 40000)])], checksums=False)
    (entry,) = cab.extract(data[:-100])
    assert "folder 0 holds 32768 bytes, file needs 40000" in entry.error
    assert entry.note == "data block 1 is truncated"
    split = bytearray(data)
    folder = cab.parse(data).folders[0]
    struct.pack_into("<H", split, folder.data_offset + 6, 0)  # first block continues in the next cabinet
    (entry,) = cab.extract(bytes(split))
    assert entry.note == "data block 0 continues in the next cabinet"
    beyond = bytearray(data)
    struct.pack_into("<I", beyond, 36, len(data) + 10)  # first CFDATA offset outside the file
    (entry,) = cab.extract(bytes(beyond))
    assert entry.note == "data block 0 lies outside the file"


def test_unsupported_and_corrupt_compression_types():
    data = bytearray(b.cab_image([(0, [("q", b"q")])]))
    for window in (16, 9):  # Quantum is listed, never decoded (it has no public specification)
        struct.pack_into("<H", data, 36 + 6, cab.COMP_QUANTUM | (window << 8))
        (entry,) = cab.extract(bytes(data))
        assert not entry.ok and entry.error == "Quantum compression is not supported" and entry.declared_size == 1
    assert dict(cab.info(bytes(data)))["Compression"] == "Quantum"
    struct.pack_into("<H", data, 36 + 6, cab.COMP_LZX | (9 << 8))
    assert "invalid LZX window size 2^9" in cab.extract(bytes(data))[0].error
    struct.pack_into("<H", data, 36 + 6, 0x000F)
    assert cab.extract(bytes(data))[0].error == "type 15 compression is not supported"


@pytest.mark.parametrize("name", ["cab_lzx15.cab", "cab_lzx21.cab"])
def test_makecab_lzx_windows_and_multiple_frames(name):
    data = v.load(name)
    entries = cab.extract(data)
    assert {e.name: e.data for e in entries} == v.CAB_LZX_FILES
    assert all(e.ok and e.offset is None for e in entries)
    folder = cab.parse(data).folders[0]
    assert folder.method == cab.COMP_LZX and folder.num_blocks >= 4


def test_lzx_mszip_stored_and_quantum_folders_in_one_cabinet():
    text, code = v.BIG[:40000], v.CODE
    data = b.cab_image([
        (cab.COMP_MSZIP, [("mszip.txt", v.TEXT)]),
        (cab.COMP_LZX | (16 << 8), [("lzx/big.txt", text), ("lzx/code.bin", code)]),
        (cab.COMP_NONE, [("stored.bin", v.RANDOM_BIN)]),
        (cab.COMP_QUANTUM | (16 << 8), [("qtm.txt", b"never decoded")]),
    ], lzx_blocks=[(1, 30000), (3, 4001), (2, len(text) + len(code) - 34001)], lzx_translation=12000000)
    entries = {e.name: e for e in cab.extract(data)}
    assert entries["mszip.txt"].data == v.TEXT and entries["stored.bin"].data == v.RANDOM_BIN
    assert entries["lzx/big.txt"].data == text and entries["lzx/code.bin"].data == code
    assert entries["lzx/big.txt"].offset is None and entries["stored.bin"].offset is not None
    assert entries["qtm.txt"].error == "Quantum compression is not supported"
    assert dict(cab.info(data))["Compression"] == "LZX, MSZIP, Quantum, none"
    folder = cab.parse(data).folders[1]
    assert folder.method == cab.COMP_LZX and folder.num_blocks == 2  # 43344 bytes: two 32 KiB frames


@pytest.mark.parametrize("window", [15, 18, 21])
def test_lzx_folders_round_trip_through_the_test_encoder(window):
    rng = random.Random(window)
    lines = v.CODE.splitlines(keepends=True)
    files = [
        ("text", b"".join(rng.choice(lines) for _ in range(2500))[:70000]),
        ("runs", b"\x00" * 40000 + b"ab" * 5000),  # long overlapping matches up to the frame ends
        ("noise", rng.randbytes(9000)),
        ("tiny", b"q"),
    ]
    total = sum(len(body) for _name, body in files)
    blocks = [(2, 50000), (3, 9001), (1, total - 59001)]
    entries = {e.name: e.data for e in cab.extract(b.cab_image([(3 | window << 8, files)], lzx_blocks=blocks))}
    assert entries == dict(files)


def test_damaged_lzx_frame_is_noted_or_rejected():
    image = bytearray(v.load("cab_lzx15.cab"))
    start = cab.parse(bytes(image)).folders[0].data_offset
    payload_length = struct.unpack_from("<H", image, start + 4)[0]
    image[start + 8 + payload_length // 2] ^= 0x55  # inside the first frame
    entries = cab.extract(bytes(image))
    assert all("checksum mismatch in data block 0" in e.note or e.error for e in entries)


def test_lzx_counts_against_the_limit():
    with pytest.raises(LimitError):
        cab.extract(v.load("cab_lzx21.cab"), max_decomp=50_000)


def test_file_dates_and_attributes():
    data = bytearray(b.cab_image([(0, [("ro.txt", b"r"), ("tool.exe", b"t"), ("odd", b"o")])]))
    parsed = cab.parse(bytes(data))
    position = 36 + 8
    stamps = [(0x5A21, 0x6000 | (5 << 5) | 3, 0x03), (0x5A21, 0x6000, 0x40 | 0x20), (0x0000, 0xFFFF, 0x06)]
    for (date, time_, attributes), _item in zip(stamps, parsed.files):
        struct.pack_into("<HHH", data, position + 10, date, time_, attributes)
        position += 16 + data[position + 16:].index(b"\x00") + 1
    entries = {e.name: e for e in cab.extract(bytes(data))}
    import datetime
    expected = datetime.datetime(1980 + (0x5A21 >> 9), (0x5A21 >> 5) & 15, 0x5A21 & 31, 12, 5, 6).timestamp()
    assert entries["ro.txt"].mtime == expected and entries["ro.txt"].mode == 0o444
    assert entries["ro.txt"].note == "attributes: read-only, hidden"
    assert entries["tool.exe"].mode == 0o755 and "executable" in entries["tool.exe"].note
    assert entries["odd"].mtime is None and entries["odd"].note == "attributes: hidden, system"


def test_stored_offsets_inside_one_of_several_blocks():
    data = b.cab_image([(0, [("big", b"B" * 40000), ("tail", b"tail data")])])
    entries = {e.name: e for e in cab.extract(data)}
    assert entries["big"].offset is None
    tail = entries["tail"]
    assert tail.offset is not None and data[tail.offset:tail.offset + tail.size] == b"tail data"


def test_header_errors():
    for data in (b"", b"MSCF" + bytes(20), b"MSCF" + bytes(21) + b"\x02" + bytes(20), b"XSCF" + bytes(40)):
        assert not cab.detect(data)
        with pytest.raises(ParseError):
            cab.extract(data)
    good = b.cab_image([(0, [("a", b"a")])])
    with pytest.raises(ParseError):
        cab.extract(good[:40])
    bad_offset = bytearray(good)
    struct.pack_into("<I", bad_offset, 16, 1 << 30)
    with pytest.raises(ParseError, match="file table offset"):
        cab.parse(bytes(bad_offset))
    with pytest.raises(ParseError, match="unterminated"):  # the last file name loses its NUL
        cab.parse(b.cab_image([(0, [("a", b"")])])[:-1])
    assert not cab.detect(None)  # type: ignore[arg-type]


def test_decompression_bomb_is_stopped():
    zeros = bytes(32768)
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    block = b"CK" + compressor.compress(zeros) + compressor.flush()
    blocks = 300  # ~10 MiB of output from a few kilobytes
    header_len, folder_len = 36, 8
    file_record = struct.pack("<IIHHHH", 32768 * blocks, 0, 0, 0, 0, 0x20) + b"bomb\x00"
    data_offset = header_len + folder_len + len(file_record)
    cabinet = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, 0, 0, header_len + folder_len, 0, 3, 1, 1, 1, 0, 0, 0)
    cabinet += struct.pack("<IHH", data_offset, blocks, 1) + file_record
    for _ in range(blocks):
        cabinet += struct.pack("<IHH", 0, len(block), 32768) + block
    with pytest.raises(LimitError):
        cab.extract(cabinet, max_decomp=1 << 20)
    assert len(cab.extract(cabinet, max_decomp=64 << 20)[0].data) == 32768 * blocks


def test_overlapping_files_are_bounded_by_the_output_limit():
    data = bytearray(b.cab_image([(0, [(f"f{i}", b"x" * 1000) for i in range(50)])]))
    parsed = cab.parse(bytes(data))
    position = 36 + 8
    for _item in parsed.files:  # make every file cover the whole 50 000-byte folder
        struct.pack_into("<II", data, position, 50000, 0)
        position += 16 + data[position + 16:].index(b"\x00") + 1
    with pytest.raises(LimitError):
        cab.extract(bytes(data), max_decomp=1_000_000)
    assert len(cab.extract(bytes(data), max_decomp=3_000_000)) == 50


def test_truncated_inputs():
    data = b.cab_image([(1, [("a", b"a" * 100), ("b", b"b")]), (0, [("c", b"c")])], reserve=(4, 2, 2),
                       prev=("p", "d"))
    assert _fuzz.truncations(cab, data) == len(data)


def test_fuzz():
    seeds = [
        HELLO_CAB,
        b.cab_image([(1, [("a", b"a" * 3000), ("b", bytes(range(256)))]), (0, [("c", b"c" * 10)])]),
        b.cab_image([(0, [("x", b"x")])], reserve=(8, 4, 4), next_cab=("n", "d")),
    ]
    assert _fuzz.run(cab, seeds) == _fuzz.ITERATIONS


# -- folders that share data blocks ----------------------------------------------------------------------


def _shared_chain_cabinet(folders: int, method: int, blocks) -> bytes:
    """*folders* CFFOLDER records that all point at one chain of ``(payload, cbUncomp)`` CFDATA blocks
    (checksums 0), and one 0-byte file per folder at the end of the folder's data."""
    end = sum(unpacked for _payload, unpacked in blocks)
    files = b"".join(struct.pack("<IIHHHH", 0, end, index, 0x5B21, 0x6000, 0x20) + f"f{index:05d}".encode() + b"\x00"
                     for index in range(folders))
    files_offset = 36 + 8 * folders
    data_offset = files_offset + len(files)
    chain = b"".join(struct.pack("<IHH", 0, len(payload), unpacked) + payload for payload, unpacked in blocks)
    header = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, data_offset + len(chain), 0, files_offset, 0, 3, 1, folders,
                         folders, 0, 0x1234, 0)
    return header + struct.pack("<IHH", data_offset, len(blocks), method) * folders + files + chain


def _mszip_padded_block() -> bytes:
    """An MSZIP block of 65,535 bytes that inflates to one byte (zlib ignores the junk after the stream)."""
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    block = b"CK" + compressor.compress(b"m") + compressor.flush()
    return block + b"\xa5" * (65535 - len(block))


@pytest.mark.parametrize("method, blocks", [
    (cab.COMP_NONE, [(bytes(range(256)) * 128, 32768)] * 8),  # 256 KiB stored
    (cab.COMP_MSZIP, [(_mszip_padded_block(), 1)] * 4),  # 256 KiB of payload that inflates to 4 bytes
], ids=["stored", "mszip"])
def test_folders_sharing_data_blocks_are_rejected(method, blocks):
    data = _shared_chain_cabinet(200, method, blocks)
    tracemalloc.start()
    try:
        entries = cab.extract(data)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 4 << 20  # every folder kept its stream and its payload copies: 50 to 100 MiB
    assert len(entries) == 200 and entries[0].ok and entries[0].data == b""
    assert all("overlaps the data of another folder" in e.error for e in entries[1:])


def test_stored_folder_counts_against_the_limit():
    data = _shared_chain_cabinet(1, cab.COMP_NONE, [(bytes(32768), 32768)] * 32)  # 1 MiB, a 0-byte file at its end
    with pytest.raises(LimitError, match="stored data block"):
        cab.extract(data, max_decomp=512 << 10)
    (entry,) = cab.extract(data, max_decomp=2 << 20)
    assert entry.ok and entry.data == b""


def test_shared_tiny_block_walk_is_bounded():
    data = _shared_chain_cabinet(2000, cab.COMP_NONE, [(b"", 1)] * 20_000)  # 20,000 empty 8-byte blocks
    started = time.process_time()
    entries = cab.extract(data)
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.process_time() - started < 30  # every folder walked the whole chain again: minutes
    assert len(entries) == 2000 and "produced 0 bytes, header says 1" in entries[0].error
    assert all("overlaps the data of another folder" in e.error for e in entries[1:])


def test_stored_blocks_poll_cancellation():
    data = _shared_chain_cabinet(1, cab.COMP_NONE, [(bytes(512), 512)] * 64)
    calls = []
    with cancellation(lambda: calls.append(1) is not None):
        assert cab.extract(data)[0].ok
    assert len(calls) >= 64  # once per entry before: a large stored folder could not be cancelled
    calls.clear()
    with cancellation(lambda: calls.append(1) or len(calls) >= 3):
        with pytest.raises(Cancelled):
            cab.extract(data)


def test_fuzz_folders_sharing_data_blocks():
    seeds = [
        _shared_chain_cabinet(6, cab.COMP_NONE, [(b"s" * 300, 300)] * 3),
        _shared_chain_cabinet(6, cab.COMP_MSZIP, [(b"CK" + zlib.compress(b"q" * 50)[2:-4], 50)] * 2),
        b.cab_image([(0, [("a", b"a" * 40000), ("b", b"b")]), (0, [("c", b"c" * 100)]), (1, [("d", b"d" * 70)])]),
    ]
    assert _fuzz.run(cab, seeds) == _fuzz.ITERATIONS


class _CountingBlock:
    """A kept CFDATA block that counts how often its folder position is read."""

    reads = 0

    def __init__(self, block):
        self._block = block

    @property
    def start(self):
        type(self).reads += 1
        return self._block.start

    def __getattr__(self, name):
        return getattr(self._block, name)


def test_stored_file_offsets_are_found_by_bisection(monkeypatch):
    import dataclasses
    import types

    count = 2000
    files = b"".join(struct.pack("<IIHHHH", 2, index % (count - 1), 0, 0x5B21, 0x6000, 0x20)
                     + f"f{index:05d}".encode() + b"\x00" for index in range(count))
    files_offset = 36 + 8
    data_offset = files_offset + len(files)
    chain = b"".join(struct.pack("<IHH", 0, 1, 1) + b"x" for _ in range(count))
    header = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, data_offset + len(chain), 0, files_offset, 0, 3, 1, 1,
                         count, 0, 0x1234, 0)
    data = header + struct.pack("<IHH", data_offset, count, cab.COMP_NONE) + files + chain
    monkeypatch.setattr(_CountingBlock, "reads", 0)
    monkeypatch.setattr(cab, "dataclasses", types.SimpleNamespace(
        replace=lambda block, **changes: _CountingBlock(dataclasses.replace(block, **changes))))
    entries = cab.extract(data)
    assert len(entries) == count and all(entry.ok and entry.data == b"xx" for entry in entries)
    assert all(entry.offset is None for entry in entries)  # every file spans two blocks
    assert _CountingBlock.reads <= 16 * count  # every block for every file (4,000,000 reads) before
