"""The pure-Python decoders: branch filters, BCJ2, AES, Deflate64, LZO, LZ4, Zstandard and LZX."""

from __future__ import annotations

import random
import struct
import zlib

import pytest

import _vectors as v
import builders as b
from container_pack.core import aes, decompress, filters, inflate, lz, lzx, zstd
from container_pack.core.errors import LimitError, OutputOverflow, ParseError
from container_pack.core.limits import Budget

try:
    from compression import zstd as stdlib_zstd  # type: ignore[import-not-found]
except ImportError:  # Python 3.10-3.13
    stdlib_zstd = None

needs_stdlib_zstd = pytest.mark.skipif(stdlib_zstd is None, reason="compression.zstd needs Python 3.14+")


def _mutations(blob: bytes, count: int = 60, seed: int = 1):
    rng = random.Random(seed)
    for _ in range(count):
        data = bytearray(blob)
        for _ in range(rng.randint(1, 4)):
            if data:
                data[rng.randrange(len(data))] = rng.getrandbits(8)
        yield bytes(data[:rng.randint(0, len(data))] if rng.random() < 0.3 else data)


# -- filters -------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["x86", "powerpc", "ia64", "arm", "armthumb", "sparc"])
def test_liblzma_filters_round_trip(name):
    import lzma
    packed = lzma.compress(v.CODE, format=lzma.FORMAT_RAW,
                           filters=[{"id": filters.LZMA_FILTERS[name], "start_offset": 0x400},
                                    {"id": lzma.FILTER_LZMA2}])
    filtered = lzma.decompress(packed, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2}])
    assert filters.lzma_filter(name, filtered, 0x400) == v.CODE
    assert filters.lzma_filter(name, b"") == b""
    with pytest.raises(ParseError, match="unknown branch converter"):
        filters.lzma_filter("vax", b"x")


def test_delta_and_swap():
    import lzma
    raw = bytes(range(200)) * 3
    filtered = lzma.decompress(lzma.compress(raw, format=lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_DELTA, "dist": 3}, {"id": lzma.FILTER_LZMA2}]),
        format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2}])
    assert filters.delta(filtered, 3) == raw
    for bad in (0, 257):
        with pytest.raises(ParseError):
            filters.delta(b"x", bad)
    assert filters.swap(b"\x01\x02\x03\x04\x05", 2) == b"\x02\x01\x04\x03\x05"
    assert filters.swap(b"\x01\x02\x03\x04\x05\x06", 4) == b"\x04\x03\x02\x01\x05\x06"
    with pytest.raises(ParseError):
        filters.swap(b"abc", 3)


def test_bcj2_streams_are_checked():
    with pytest.raises(ParseError, match="range coder"):
        filters.bcj2_decode(b"", b"", b"", b"\x01\x00\x00\x00\x00", 0)
    with pytest.raises(ParseError, match="range coder"):
        filters.bcj2_decode(b"", b"", b"", b"\x00\xff\xff\xff\xff", 0)
    assert filters.bcj2_decode(b"abc", b"", b"", bytes(5), 3) == b"abc"  # no candidates at all
    with pytest.raises(ParseError, match="main stream ends"):
        filters.bcj2_decode(b"abc", b"", b"", bytes(5), 10)
    # an E8 whose bit decodes as "converted" with an empty CALL stream
    with pytest.raises(ParseError, match="CALL stream ends early"):
        filters.bcj2_decode(b"\xe8" + bytes(8), b"", b"", b"\x00\xff\xff\xff\xf0" + bytes(8), 9)
    with pytest.raises(ParseError, match="JUMP stream ends early"):
        filters.bcj2_decode(b"\xe9" + bytes(8), b"", b"", b"\x00\xff\xff\xff\xf0" + bytes(8), 9)


def test_bcj2_known_answer_from_7zip():
    from container_pack.core import sevenzip as sz
    entries = {e.name: e.data for e in sz.extract(v.load("7z_bcj2_code.7z"))}
    assert entries["code.bin"] == v.CODE


# -- AES ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("key, cipher", [
    ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
    ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
    ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"),
])
def test_aes_fips197(key, cipher):
    plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    engine = aes.AES(bytes.fromhex(key))
    assert engine.encrypt_block(plain).hex() == cipher
    assert engine.decrypt_block(bytes.fromhex(cipher)) == plain


def test_aes_modes():
    # NIST SP 800-38A F.2.5 (CBC-AES256.Decrypt) and F.5.1 (CTR-AES128), first block
    key256 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    assert aes.cbc_decrypt(key256, iv, bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd6") + b"xx") == \
        bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    key128 = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    counter = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    assert aes.ctr_xcrypt(key128, counter, bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d")) == \
        bytes.fromhex("874d6191b620e3261bef6864990db6ce9806")
    for bad in (lambda: aes.AES(b"short"), lambda: aes.cbc_decrypt(key256, b"iv", b""),
                lambda: aes.ctr_xcrypt(key128, b"c", b"")):
        with pytest.raises(ParseError):
            bad()


# -- Deflate64 / inflate ------------------------------------------------------------------------


@pytest.mark.parametrize("level", [0, 1, 6, 9])
def test_inflate_matches_zlib(level):
    rng = random.Random(level)
    raw = b"".join(rng.choice([b"alpha ", b"beta ", b"gamma\n", bytes([rng.getrandbits(8)])]) for _ in range(20000))
    packer = zlib.compressobj(level, zlib.DEFLATED, -15)
    blob = packer.compress(raw) + packer.flush()
    assert inflate.inflate(blob, len(raw), deflate64=False) == (raw, True)
    with pytest.raises(OutputOverflow):
        inflate.inflate(blob, len(raw) - 1, deflate64=False)


def test_inflate_errors():
    for blob in (b"", b"\x07", b"\x01\x05\x00\xfa\xff", b"\x01\x05\x00\xfa\xff" + b"abc"):
        with pytest.raises(ParseError):
            inflate.inflate(blob, 100, deflate64=False)
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    blob = packer.compress(b"abc" * 1000) + packer.flush()
    for broken in _mutations(blob, 2000, 3):
        try:
            inflate.inflate(broken, 3000, deflate64=False)
        except ParseError:
            pass


def test_deflate64_vector_and_wrapper():
    from container_pack.core import sevenzip as sz
    assert {e.name: e.data for e in sz.extract(v.load("7z_deflate64.7z"))} == v.CODE_FILES
    budget = Budget(100)
    packer = zlib.compressobj(0, zlib.DEFLATED, -15)  # stored blocks read the same in Deflate64
    blob = packer.compress(bytes(1000)) + packer.flush()
    with pytest.raises(LimitError):
        decompress.deflate64(blob, 1000, budget)
    with pytest.raises(ParseError, match="more than the expected"):
        decompress.deflate64(blob, 50, Budget(1 << 20))
    with pytest.raises(ParseError, match="Deflate64 stream"):
        decompress.deflate64(b"\xff\xff", 50, Budget(1 << 20))


# -- LZO / LZ4 -------------------------------------------------------------------------------------


def _lz4_block(literals: bytes, matches=()) -> bytes:
    """A hand-built LZ4 block: one literal run, optional (offset, length) matches, a final literal."""
    out = bytearray()
    lit = len(literals)
    if not matches:
        token = min(lit, 15) << 4
        out.append(token)
        if lit >= 15:
            rest = lit - 15
            while rest >= 255:
                out.append(255)
                rest -= 255
            out.append(rest)
        return bytes(out) + literals
    offset, length = matches[0]
    token = (min(lit, 15) << 4) | min(length - 4, 15)
    out.append(token)
    out += literals
    out += struct.pack("<H", offset)
    if length - 4 >= 15:
        rest = length - 4 - 15
        while rest >= 255:
            out.append(255)
            rest -= 255
        out.append(rest)
    out.append(0x10)
    out += b"!"
    return bytes(out)


def test_lz4_blocks():
    assert lz.lz4_block(_lz4_block(b"hello"), 100) == b"hello"
    assert lz.lz4_block(_lz4_block(b"x" * 300), 1000) == b"x" * 300
    assert lz.lz4_block(_lz4_block(b"ab", [(2, 600)]), 1000) == b"ab" * 301 + b"!"
    for bad in (b"", b"\xf0", b"\x50abc", b"\x11ab", b"\x11a\x00\x00", b"\x11a\x05\x00", b"\x1fa\x01\x00"):
        with pytest.raises(ParseError):
            lz.lz4_block(bad, 100)
    with pytest.raises(OutputOverflow):
        lz.lz4_block(_lz4_block(b"ab", [(2, 600)]), 100)
    with pytest.raises(OutputOverflow):
        lz.lz4_block(_lz4_block(b"x" * 300), 10)


def test_lzo_streams():
    # literal-only stream: first byte 17 + n encodes n literals, then the end marker (0x11 0x00 0x00)
    assert lz.lzo1x(bytes([17 + 5]) + b"hello" + b"\x11\x00\x00", 10) == b"hello"
    for bad in (b"", b"\x11\x00", bytes([17 + 5]) + b"hel", bytes([17 + 5]) + b"hello" + b"\x11\x00\x00\x00"):
        with pytest.raises(ParseError):
            lz.lzo1x(bad, 10)
    with pytest.raises(OutputOverflow):
        lz.lzo1x(bytes([17 + 5]) + b"hello" + b"\x11\x00\x00", 3)


def test_lzo_bitstream_version_1_is_refused():
    # a first byte of 17 followed by a version byte marks LZO-RLE (zram), which SquashFS never writes
    with pytest.raises(ParseError, match="LZO-RLE"):
        lz.lzo1x(b"\x11\x01" + bytes([17 + 5]) + b"hello\x11\x00\x00", 10)
    assert lz.lzo1x(b"\x11\x00\x00", 10) == b""  # the empty stream is just the end marker


def _lzo_literal_run(data: bytes) -> bytes:
    """A run of 19 or more literals after no literals (state 0): 0x00, then zero bytes of 255 each, then the rest."""
    zeros, rest = divmod(len(data) - 3 - 15, 255)
    if rest == 0:
        zeros, rest = zeros - 1, 255
    return b"\x00" + bytes(zeros) + bytes([rest]) + data


def test_lzo_long_runs_and_far_matches():
    body = bytes(range(256)) + bytes(range(44))
    # a 300-byte literal run, then a 32-63 match with an extended length (40 bytes) at distance 1
    stream = _lzo_literal_run(body) + bytes([0x20, 40 - 2 - 31]) + (0 << 2).to_bytes(2, "little")
    assert lz.lzo1x(stream + b"\x11\x00\x00", 1000) == body + bytes([body[-1]]) * 40
    # a 16-31 match reaching 16 KiB + 2 bytes back (3 bytes)
    far = bytes(range(256)) * 65
    stream = _lzo_literal_run(far) + bytes([0x10 | 0x01]) + (2 << 2).to_bytes(2, "little")
    assert lz.lzo1x(stream + b"\x11\x00\x00", 20000) == far + far[-16386:][:3]
    with pytest.raises(ParseError, match="before the start"):
        lz.lzo1x(bytes([17 + 4]) + b"abcd" + bytes([0x11]) + (8 << 2).to_bytes(2, "little") + b"\x11\x00\x00", 100)
    with pytest.raises(ParseError, match="truncated"):
        lz.lzo1x(b"\x00" + bytes(8), 100)  # a literal length whose zero bytes never end


#: 4 literals, an M2 match (distance 1, length 3) with one trailing literal, then <M1>, then the end marker.
def _lzo_m1_stream(m1: bytes) -> bytes:
    return bytes([17 + 4]) + b"abcd" + b"\x41\x00" + b"x" + m1 + b"\x11\x00\x00"


def test_lzo_m1_match_at_distance_one_overlaps_itself():
    # an M1 match (2 bytes, after a match with 1-3 trailing literals) at distance 1 repeats the last byte twice
    assert lz.lzo1x(_lzo_m1_stream(b"\x00\x00"), 100) == b"abcdddd" + b"xxx"
    # distance 2 (no overlap) and the largest M1 distance (1 + 3 + 255 * 4 = 1024)
    assert lz.lzo1x(_lzo_m1_stream(b"\x04\x00"), 100) == b"abcdddd" + b"xdx"
    with pytest.raises(ParseError, match="before the start"):
        lz.lzo1x(_lzo_m1_stream(b"\x0c\xff"), 100)
    # the 2 bytes count against the output limit (8 bytes are out before the M1 match)
    with pytest.raises(OutputOverflow):
        lz.lzo1x(_lzo_m1_stream(b"\x00\x00"), 9)
    assert lz.lzo1x(_lzo_m1_stream(b"\x00\x00"), 10) == b"abcddddxxx"


def test_lzo_default_block_size_image_with_distance_one_m1_matches():
    """mksquashfs -comp lzo (lzo1x_999) with the default 128 KiB blocks: a full block, a tail block and a fragment."""
    from container_pack.core import squashfs
    data = v.load("sq_lzo_128k.sqfs")
    rows = dict(squashfs.info(data))
    assert rows["Compression"] == "lzo" and rows["Block size"] == "131072 bytes (128 KiB)"
    entries = {e.name: e for e in squashfs.extract(data)}
    assert all(e.ok for e in entries.values())
    assert entries["triples.bin"].data == v.LZO_TRIPLES
    assert entries["small.bin"].data == v.LZO_TRIPLES[:20000]  # packed into the fragment block with hello.txt
    assert entries["hello.txt"].data == v.HELLO


def test_lzo_and_lz4_through_squashfs_vectors_and_fuzz():
    from container_pack.core import squashfs
    for name in ("sq_lzo_big.sqfs", "sq_lzo999_big.sqfs", "sq_lz4_big.sqfs"):
        entries = {e.name: e.data for e in squashfs.extract(v.load(name))}
        assert entries["big.txt"] == v.BIG
    image = squashfs._Image(v.load("sq_lzo_big.sqfs"), Budget(1 << 30))
    blob = image.data[96:96 + 2000]
    for broken in _mutations(blob, 2000, 5):
        try:
            lz.lzo1x(broken, 8192)
        except ParseError:
            pass
        try:
            lz.lz4_block(broken, 8192)
        except ParseError:
            pass


# -- Zstandard ------------------------------------------------------------------------------------


def test_xxh64_known_answers():
    assert zstd.xxh64(b"") == 0xEF46DB3751D8E999
    assert zstd.xxh64(b"a") == 0xD24EC4F1A98C6E5B
    assert zstd.xxh64(b"abc") == 0x44BC2CF5AD770999
    assert zstd.xxh64(b"Nobody inspects the spammish repetition") == 0xFBCEA83C8A378BF1


@needs_stdlib_zstd
@pytest.mark.parametrize("level", [1, 3, 9, 19, -3])
def test_pure_zstd_matches_the_standard_library(level):
    rng = random.Random(level + 10)
    words = [bytes(rng.choice(b"abcdefgh") for _ in range(rng.randint(1, 8))) for _ in range(200)]
    for raw in (b"", b"x", bytes(100000), b" ".join(rng.choice(words) for _ in range(30000)),
                bytes(rng.getrandbits(8) for _ in range(3000))):
        options = {stdlib_zstd.CompressionParameter.compression_level: level,
                   stdlib_zstd.CompressionParameter.checksum_flag: 1}
        blob = stdlib_zstd.compress(raw, options=options)
        assert zstd.decompress(blob, len(raw)) == (raw, True)


def test_pure_zstd_through_squashfs_vectors(monkeypatch):
    from container_pack.core import squashfs
    monkeypatch.setattr(decompress, "_zstd", None)
    assert not decompress.zstd_available()
    for name in ("sq_zstd.sqfs", "sq_zstd_big.sqfs"):
        entries = {e.name: e for e in squashfs.extract(v.load(name))}
        for path, content in v.POSIX_FILES.items():
            assert entries[path].data == content
    assert "pure-Python" in dict(squashfs.info(v.load("sq_zstd.sqfs")))["Compression"]


#: Frames libzstd wrote (``tools/make_zstd_vectors.py``) and what they hold.
ZSTD_VECTORS = {
    "zstd_big_l19.zst": v.BIG,
    "zstd_code_l1.zst": v.CODE * 4 + v.RANDOM_BIN + v.TEXT,
    "zstd_text_fast.zst": v.TEXT + v.BIG[:20000],
    "zstd_two_frames.zst": v.HELLO + v.TEXT,
}


@pytest.mark.parametrize("name", sorted(ZSTD_VECTORS))
def test_pure_zstd_decodes_frames_of_the_reference_library(name):
    """The pure decoder is what Python 3.10-3.13 use, so it is checked against libzstd output on every Python."""
    expected = ZSTD_VECTORS[name]
    blob = v.load(name)
    assert zstd.decompress(blob, len(expected)) == (expected, True)
    with pytest.raises(OutputOverflow):
        zstd.decompress(blob, len(expected) - 1)
    if stdlib_zstd is not None:
        assert stdlib_zstd.decompress(blob) == expected


def test_zstd_content_checksum_is_verified():
    blob = bytearray(v.load("zstd_code_l1.zst"))
    blob[-1] ^= 0x01  # the last byte belongs to the XXH64 content checksum
    with pytest.raises(ParseError, match="checksum mismatch"):
        zstd.decompress(bytes(blob), 1 << 20)
    with pytest.raises(ParseError, match="truncated content checksum"):
        zstd.decompress(bytes(blob[:-2]), 1 << 20)


def test_zstd_frames_and_errors():
    raw_block = zstd.MAGIC.to_bytes(4, "little") + bytes([0x20, 5]) + bytes([0x29, 0, 0]) + b"hello"
    assert zstd.decompress(raw_block, 10) == (b"hello", True)
    rle_block = zstd.MAGIC.to_bytes(4, "little") + bytes([0x20, 7]) + bytes([0x3B, 0, 0]) + b"z"
    assert zstd.decompress(rle_block, 10) == (b"zzzzzzz", True)
    skippable = (0x184D2A50).to_bytes(4, "little") + (3).to_bytes(4, "little") + b"abc"
    assert zstd.decompress(skippable + raw_block + bytes(3), 10) == (b"hello", True)  # trailing padding ignored
    with pytest.raises(OutputOverflow):
        zstd.decompress(rle_block, 3)
    for bad in (b"", b"\x00\x01", b"\x28\xb5\x2f\xfd", skippable, raw_block[:-1], b"nope" + raw_block,
                zstd.MAGIC.to_bytes(4, "little") + bytes([0x28]) + raw_block[6:],  # reserved bit
                zstd.MAGIC.to_bytes(4, "little") + bytes([0x21, 5, 1]) + raw_block[6:],  # dictionary id
                zstd.MAGIC.to_bytes(4, "little") + bytes([0x20, 6]) + raw_block[6:],  # size mismatch
                zstd.MAGIC.to_bytes(4, "little") + bytes([0x20, 5]) + bytes([0x2F, 0, 0]) + b"hello"):
        with pytest.raises(ParseError):
            zstd.decompress(bad, 100)


@needs_stdlib_zstd
def test_zstd_fuzzed_frames_fail_cleanly():
    blob = stdlib_zstd.compress(b" ".join(b"word%d" % (i % 97) for i in range(3000)), 19)
    for broken in _mutations(blob, 120, 9):
        try:
            zstd.decompress(broken, 1 << 20)
        except ParseError:
            pass


# -- LZX ------------------------------------------------------------------------------------------


def test_lzx_rejects_bad_windows_and_data():
    with pytest.raises(ParseError, match="window"):
        lzx.decompress(b"", 14, 10)
    with pytest.raises(ParseError, match="window"):
        lzx.decompress(b"", 22, 10)
    for blob in (b"", b"\x00", b"\xff" * 40):
        with pytest.raises(ParseError):
            lzx.decompress(blob, 16, 1000)
    assert lzx.decompress(b"", 16, 0) == b""


LZX_TEXT = v.BIG[:50000]


@pytest.mark.parametrize("window, blocks", [
    (15, None),                                  # one verbatim block over two frames
    (16, [(2, 50000)]),                          # aligned offsets
    (17, [(1, 1001), (3, 33333), (2, 15666)]),   # an odd-sized uncompressed block across a frame end
    (21, [(3, 32768), (1, 17232)]),              # an uncompressed block that fills a frame exactly
])
def test_lzx_block_types_round_trip(window, blocks):
    stream = b.lzx_stream(LZX_TEXT, window, blocks)
    assert lzx.decompress(stream, window, len(LZX_TEXT)) == LZX_TEXT


@pytest.mark.parametrize("translation", [len(v.CODE) * 3, 12000000])
def test_lzx_e8_translation_round_trip(translation):
    # matches copy E8 operands between the three copies, so the window must keep the untranslated bytes;
    # an E8 within the last 10 bytes of the final frame is left as it is
    data = v.CODE * 3 + bytes(40000) + b"\xe8\x01\x02\x03\x04"
    stream = b.lzx_stream(data, 16, [(1, 20000), (3, 4001), (2, len(data) - 24001)], translation)
    assert lzx.decompress(stream, 16, len(data)) == data


def test_lzx_structural_errors():
    cases = [
        (b.lzx_block_stream([(0, 3, 0)]), 100, "outside the data decoded so far"),  # R0 = 1 before any output
        (b.lzx_block_stream([97, 98, (3, 5, 0)], size=3), 100, "past the end of its block or frame"),
        (b.lzx_block_stream([97] + [(3, 257, 0)] * 130, size=40000), 40000, "past the end of its block or frame"),
        (b.lzx_block_stream([97, (3, 20, 0)], length_lengths=[0] * 249), 100, "length tree does not define"),
        (b.lzx_block_stream([97, 98], main_lengths=[1] + [0] * 495), 100, "not a complete prefix code"),
        (b.lzx_block_stream([97, 98, 99, (8, 3, 5)], kind=2, main_lengths=[0] * 97 + [2] * 3 + [0] * 221 + [2]
                            + [0] * 174), 100, "outside the data decoded so far"),
    ]
    for stream, size, message in cases:
        with pytest.raises(ParseError, match=message):
            lzx.decompress(stream, 15, size)
    header = b._LzxWriter()
    header.put(0, 1)
    header.put(0, 3)  # block type 0 does not exist
    header.put(10, 24)
    header.align()
    with pytest.raises(ParseError, match="invalid LZX block type 0"):
        lzx.decompress(bytes(header.out) + bytes(8), 15, 10)
    for body, message in ((b"", "header is truncated"), (bytes(12) + b"abc", "uncompressed block is truncated")):
        writer = b._LzxWriter()
        writer.put(0, 1)
        writer.put(3, 3)
        writer.put(10, 24)
        writer.align(at_least_one=True)
        with pytest.raises(ParseError, match=message):
            lzx.decompress(bytes(writer.out) + body, 15, 10)


def test_lzx_vectors_fuzz():
    from container_pack.core import cab
    data = v.load("cab_lzx15.cab")
    folder = cab.parse(data).folders[0]
    blocks, _notes = cab._read_blocks(data, cab.parse(data), folder, None)
    stream = b"".join(block.payload for block in blocks)
    total = sum(block.unpacked for block in blocks)
    assert lzx.decompress(stream, 15, total)[:13] == v.HELLO
    for broken in _mutations(stream[:3000], 2000, 11):
        try:
            lzx.decompress(broken, 15, 32768)
        except ParseError:
            pass


def test_lzx_aligned_and_uncompressed_blocks_fuzz():
    data = v.CODE + LZX_TEXT[:6000]
    stream = b.lzx_stream(data, 16, [(2, 3000), (3, 1001), (1, len(data) - 4001)], 1 << 20)
    assert lzx.decompress(stream, 16, len(data)) == data
    for broken in _mutations(stream, 2000, 17):
        try:
            out = lzx.decompress(broken, 16, len(data))
        except ParseError:
            continue
        assert len(out) == len(data)


def _zstd_frames():
    """Zstandard frames cut out of the committed SquashFS vectors (no compressor needed on any Python)."""
    magic = zstd.MAGIC.to_bytes(4, "little")
    frames = []
    for name in ("sq_zstd.sqfs", "sq_zstd_big.sqfs"):
        data = v.load(name)
        starts = []
        position = data.find(magic)
        while position >= 0:
            starts.append(position)
            position = data.find(magic, position + 4)
        for start, end in zip(starts, starts[1:] + [len(data)]):
            frames.append(data[start:min(end, start + 8192)])
    frames += [v.load("zstd_two_frames.zst"), v.load("zstd_code_l1.zst"), v.load("zstd_text_fast.zst")]
    return frames


def test_pure_zstd_fuzzed_frames_fail_cleanly():
    frames = _zstd_frames()
    assert frames
    decoded = 0
    for frame in frames:
        try:
            zstd.decompress(frame, 1 << 20)
            decoded += 1
        except ParseError:
            pass  # a frame cut short by the next block's magic
    assert decoded
    rng = random.Random(21)
    for index in range(2000):
        for broken in _mutations(frames[index % len(frames)], 1, rng.getrandbits(32)):
            try:
                out, complete = zstd.decompress(broken, 1 << 20)
            except ParseError:
                continue
            assert isinstance(out, bytes) and complete is True


# -- cancellation: every pure-Python decoder polls, and nothing turns Cancelled into a ParseError ------


def _cab_stream(name: str, method: int, trailer: bytes = b""):
    from container_pack.core import cab
    data = v.load(name)
    parsed = cab.parse(data)
    folder = next(f for f in parsed.folders if f.method == method)
    blocks, _notes = cab._read_blocks(data, parsed, folder, None)
    return b"".join(block.payload + trailer for block in blocks), sum(block.unpacked for block in blocks)


def _decoders():
    from container_pack.core import cab
    from container_pack.core import sevenzip as sz
    lzx_stream, lzx_total = _cab_stream("cab_lzx15.cab", cab.COMP_LZX)
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = packer.compress(b"abc" * 1000) + packer.flush()
    packer = zlib.compressobj(0, zlib.DEFLATED, -15)  # stored blocks read the same in Deflate64
    stored = packer.compress(b"abc" * 1000) + packer.flush()
    zstd_frame = zstd.MAGIC.to_bytes(4, "little") + bytes([0x20, 5]) + bytes([0x29, 0, 0]) + b"hello"
    lzo_stream = bytes([17 + 5]) + b"hello" + b"\x11\x00\x00"
    key = bytes(range(32))
    return {
        "lzx": lambda: lzx.decompress(lzx_stream, 15, lzx_total),
        "zstd": lambda: zstd.decompress(zstd_frame, 10),
        "inflate": lambda: inflate.inflate(deflated, 3000, deflate64=False),
        "lzo1x": lambda: lz.lzo1x(lzo_stream, 10),
        "lz4_block": lambda: lz.lz4_block(_lz4_block(b"hello"), 100),
        "bcj2": lambda: filters.bcj2_decode(b"abc", b"", b"", bytes(5), 3),
        "aes_cbc": lambda: aes.cbc_decrypt(key, bytes(16), bytes(64)),
        "aes_ctr": lambda: aes.ctr_xcrypt(key[:16], bytes(16), bytes(64)),
        "deflate64_wrapper": lambda: decompress.deflate64(stored, 3000, Budget(1 << 20)),
        "lzo_wrapper": lambda: decompress.lzo(lzo_stream, 10, Budget(1 << 20)),
        "lz4_wrapper": lambda: decompress.lz4(_lz4_block(b"hello"), 100, Budget(1 << 20)),
        "zstd_wrapper": lambda: decompress.zstd_frame(zstd_frame, 10, Budget(1 << 20), pure=True),
    }


DECODERS = ("lzx", "zstd", "inflate", "lzo1x", "lz4_block", "bcj2", "aes_cbc", "aes_ctr", "deflate64_wrapper",
            "lzo_wrapper", "lz4_wrapper", "zstd_wrapper")


def test_every_decoder_is_checked_for_cancellation():
    assert sorted(_decoders()) == sorted(DECODERS)


@pytest.mark.parametrize("name", DECODERS)
def test_decoders_poll_for_cancellation(name):
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    decode = _decoders()[name]
    decode()  # works when not cancelled
    with cancellation(lambda: True):
        with pytest.raises(Cancelled) as caught:
            decode()
    assert type(caught.value) is Cancelled  # not re-wrapped into a plain ParseError


def test_long_decodes_poll_more_than_once():
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    calls = []

    def check():
        calls.append(1)
        return len(calls) > 2

    from container_pack.core import cab
    stream, total = _cab_stream("cab_lzx15.cab", cab.COMP_LZX)
    with cancellation(check):
        with pytest.raises(Cancelled):
            lzx.decompress(stream, 15, total)  # polled once per 32 KiB frame (four frames)
    with cancellation(lambda: False):
        assert len(lzx.decompress(stream, 15, total)) == total
    calls.clear()
    with cancellation(check):
        with pytest.raises(Cancelled):
            aes.ctr_xcrypt(bytes(16), bytes(16), bytes(4 << 16))  # polled every 4096 blocks
