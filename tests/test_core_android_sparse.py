from __future__ import annotations

import random
import struct
import zlib

import pytest

import _fuzz
import builders as b
from container_pack.core import android_sparse as sparse
from container_pack.core.errors import LimitError, ParseError

# Assembled by hand from AOSP libsparse/sparse_format.h: a 28-byte header and
# RAW, FILL and DONT_CARE chunks with 12-byte chunk headers.
KAT = (
    bytes.fromhex("3AFF26ED 0100 0000 1C00 0C00 00100000 03000000 04000000 00000000")
    + bytes.fromhex("C1CA0000 01000000 0C100000") + b"R" * 4096
    + bytes.fromhex("C2CA0000 01000000 10000000 DEADBEEF")
    + bytes.fromhex("C3CA0000 01000000 0C000000")
    + bytes.fromhex("C4CA0000 00000000 10000000") + struct.pack(
        "<I", zlib.crc32(b"R" * 4096 + bytes.fromhex("DEADBEEF") * 1024 + bytes(4096)))
)
KAT_IMAGE = b"R" * 4096 + bytes.fromhex("DEADBEEF") * 1024 + bytes(4096)


def test_known_answer_image():
    assert sparse.detect(KAT)
    header = sparse.parse_header(KAT)
    assert (header.blk_sz, header.total_blks, header.total_chunks) == (4096, 3, 4)
    (entry,) = sparse.extract(KAT)
    assert entry.name == sparse.IMAGE_NAME
    assert entry.data == KAT_IMAGE
    assert entry.note == ""
    rows = dict(sparse.info(KAT))
    assert rows["Expanded size"] == "12288 bytes (12 KiB)" and rows["Chunks"] == "4"


@pytest.mark.parametrize("blk_sz", [4, 512, 4096])
def test_round_trip(blk_sz):
    rng = random.Random(blk_sz)
    chunks = [("raw", rng.randbytes(blk_sz * 3)), ("fill", b"\x01\x02\x03\x04", 5), ("skip", 2), ("crc",),
              ("raw", rng.randbytes(blk_sz)), ("fill", b"\xff" * 4, 1), ("crc",)]
    image, expanded = b.sparse_image(chunks, blk_sz)
    (entry,) = sparse.extract(image)
    assert entry.data == expanded and entry.note == ""


def test_larger_header_fields_are_skipped():
    image, expanded = b.sparse_image([("raw", b"x" * 4096), ("fill", b"abcd", 1)], file_hdr_extra=4,
                                     chunk_hdr_extra=4)
    assert sparse.parse_header(image).file_hdr_sz == 32
    assert sparse.extract(image)[0].data == expanded


def test_uncovered_blocks_are_zero_filled():
    image, expanded = b.sparse_image([("raw", b"x" * 4096)], total_blks=3)
    (entry,) = sparse.extract(image)
    assert entry.data == expanded == b"x" * 4096 + bytes(8192)
    assert "8192 bytes not covered by chunks" in entry.note


def test_crc_mismatch_is_noted():
    image, expanded = b.sparse_image([("raw", b"x" * 4096), ("crc", 0x12345678)])
    (entry,) = sparse.extract(image)
    assert entry.data == expanded
    assert "CRC32 mismatch at chunk 1" in entry.note


@pytest.mark.parametrize("problem, message", [
    ("unknown", "unknown chunk type 0xcac5"),
    ("raw_size", "RAW chunk holds"),
    ("fill_short", "FILL chunk without a pattern"),
    ("crc_short", "CRC32 chunk without a checksum"),
    ("too_long", "runs past the end of the file"),
    ("too_small", "is invalid"),
    ("past_image", "data runs past the 1-block image size"),
])
def test_bad_chunks_stop_with_a_note(problem, message):
    head = struct.pack("<IHHHHIIII", sparse.MAGIC, 1, 0, 28, 12, 4096, 1, 2, 0)
    good = struct.pack("<HHII", 0xCAC1, 0, 1, 12 + 4096) + b"g" * 4096
    bad = {
        "unknown": struct.pack("<HHII", 0xCAC5, 0, 1, 12),
        "raw_size": struct.pack("<HHII", 0xCAC1, 0, 1, 12 + 10) + b"r" * 10,
        "fill_short": struct.pack("<HHII", 0xCAC2, 0, 1, 12 + 2) + b"ff",
        "crc_short": struct.pack("<HHII", 0xCAC4, 0, 0, 12),
        "too_long": struct.pack("<HHII", 0xCAC1, 0, 1, 1 << 30),
        "too_small": struct.pack("<HHII", 0xCAC3, 0, 1, 4),
        "past_image": struct.pack("<HHII", 0xCAC3, 0, 5, 12),
    }[problem]
    if problem == "past_image":  # one-block image whose first chunk covers five blocks
        image = head + bad + good
    else:  # two-block image: a good RAW chunk, then the bad one
        image = struct.pack("<IHHHHIIII", sparse.MAGIC, 1, 0, 28, 12, 4096, 2, 2, 0) + good + bad
    (entry,) = sparse.extract(image)
    assert message in entry.note
    assert len(entry.data) == sparse.parse_header(image).image_size


def test_truncated_chunk_list_is_noted():
    image, _expanded = b.sparse_image([("raw", b"x" * 4096), ("fill", b"abcd", 1)])
    header = bytearray(image[:28])
    struct.pack_into("<I", header, 20, 5)  # claim five chunks
    (entry,) = sparse.extract(bytes(header) + image[28:])
    assert "truncated after 2 of 5 chunks" in entry.note


@pytest.mark.parametrize("field, value", [(0, 0), (4, 2), (8, 20), (10, 8), (12, 0), (12, 6)])
def test_header_validation(field, value):
    image = bytearray(KAT)
    fmt = "<I" if field in (0, 12) else "<H"
    struct.pack_into(fmt, image, field, value)
    assert not sparse.detect(bytes(image))
    with pytest.raises(ParseError):
        sparse.extract(bytes(image))


def test_short_and_foreign_inputs():
    for data in (b"", KAT[:27], b"\x00" * 64):
        assert not sparse.detect(data)
        with pytest.raises(ParseError):
            sparse.extract(data)
    header = bytearray(KAT[:28])
    struct.pack_into("<H", header, 8, 64)  # file header claims 64 bytes
    with pytest.raises(ParseError, match="truncated"):
        sparse.parse_header(bytes(header))
    assert not sparse.detect(None)  # type: ignore[arg-type]


def test_expansion_limits():
    bomb = struct.pack("<IHHHHIIII", sparse.MAGIC, 1, 0, 28, 12, 4096, 0x00FFFFFF, 1, 0) + struct.pack(
        "<HHII", 0xCAC2, 0, 0x00FFFFFF, 16) + b"BOMB"
    with pytest.raises(LimitError):
        sparse.extract(bomb)
    image, expanded = b.sparse_image([("fill", b"abcd", 4)])
    assert sparse.extract(image, max_decomp=len(expanded))[0].data == expanded
    with pytest.raises(LimitError):
        sparse.extract(image, max_decomp=len(expanded) - 1)


def test_truncated_inputs():
    image, _ = b.sparse_image([("raw", b"x" * 64), ("fill", b"abcd", 2), ("skip", 1), ("crc",)], blk_sz=64)
    assert _fuzz.truncations(sparse, image) == len(image)


def test_fuzz():
    seeds = [KAT,
             b.sparse_image([("raw", b"y" * 128), ("crc",), ("skip", 3)], blk_sz=64)[0],
             b.sparse_image([("fill", b"\x00\x11\x22\x33", 8), ("raw", bytes(256))], blk_sz=128, chunk_hdr_extra=4)[0]]
    assert _fuzz.run(sparse, seeds) == _fuzz.ITERATIONS


# -- zero-length chunks ---------------------------------------------------------------------------------


def _zero_length_raw_chunks(count: int) -> bytes:
    header = struct.pack("<IHHHHIIII", 0xED26FF3A, 1, 0, 28, 12, 4096, 1, count, 0)
    return header + struct.pack("<HHII", 0xCAC1, 0, 0, 12) * count


def test_zero_length_chunks_add_nothing():
    import tracemalloc

    data = _zero_length_raw_chunks(200_000)
    tracemalloc.start()
    try:
        (entry,) = sparse.extract(data)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert entry.data == bytes(4096)
    assert peak < 4 << 20  # one memoryview per 12-byte chunk before: about 40 MiB


def test_chunk_loop_polls_for_cancellation():
    from container_pack.core.limits import cancellation

    def polls(count: int) -> int:
        calls = []
        with cancellation(lambda: calls.append(1) is not None):
            sparse.extract(_zero_length_raw_chunks(count))
        return len(calls)

    assert polls(40_000) - polls(4) >= 9  # once per 4096 chunks
