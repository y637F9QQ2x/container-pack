"""The pure-Python decoders: branch filters, BCJ2, PPMd, AES, Deflate64, LZO, LZ4, Zstandard, LZX, Quantum."""

from __future__ import annotations

import random
import struct
import zlib

import pytest

import _vectors as v
from container_pack.core import aes, decompress, filters, inflate, lz, lzx, ppmd, quantum, zstd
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


def _arm64_encode(data: bytes, start: int = 0) -> bytes:
    """Reference ARM64 encoder (xz src/liblzma/simple/arm64.c, is_encoder=true)."""
    out = bytearray(data)
    for i in range(0, len(out) & ~3, 4):
        pc = (start + i) & 0xFFFFFFFF
        instr = struct.unpack_from("<I", out, i)[0]
        if instr >> 26 == 0x25:
            instr = 0x94000000 | ((instr + (pc >> 2)) & 0x03FFFFFF)
        elif instr & 0x9F000000 == 0x90000000:
            src = ((instr >> 29) & 3) | ((instr >> 3) & 0x001FFFFC)
            if (src + 0x00020000) & 0x001C0000:
                continue
            dest = (src + (pc >> 12)) & 0xFFFFFFFF
            instr &= 0x9000001F
            instr |= (dest & 3) << 29
            instr |= (dest & 0x0003FFFC) << 3
            instr |= (-(dest & 0x00020000)) & 0x00E00000
        struct.pack_into("<I", out, i, instr & 0xFFFFFFFF)
    return bytes(out)


@pytest.mark.parametrize("start", [0, 0x1000, 0xFFFFF000])
def test_arm64_round_trip(start):
    sample = v.CODE + bytes(3)
    assert filters.arm64(_arm64_encode(sample, start), start) == sample
    assert filters.arm64(b"\x01\x02") == b"\x01\x02"


def test_riscv_small_inputs_and_plain_data():
    assert filters.riscv(b"\xef\x00\x00") == b"\xef\x00\x00"
    plain = bytes(range(64))
    assert filters.riscv(plain) == plain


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


# -- PPMd ------------------------------------------------------------------------------------


def test_ppmd_properties():
    assert ppmd.parse_props(b"\x06\x00\x00\x00\x01") == (6, 1 << 24)
    for bad in (b"\x06", b"\x01\x00\x00\x10\x00", b"\x41\x00\x00\x10\x00", b"\x06\x00\x01\x00\x00"):
        with pytest.raises(ParseError):
            ppmd.parse_props(bad)


def test_ppmd_errors():
    props = b"\x06\x00\x00\x10\x00"
    with pytest.raises(ParseError, match="range coder header"):
        ppmd.decode(b"\x01\x00\x00\x00\x00", props, 10, 1 << 20)
    with pytest.raises(ParseError, match="range coder header"):
        ppmd.decode(b"\x00\xff\xff\xff\xff", props, 10, 1 << 20)
    with pytest.raises(ParseError, match="model needs"):
        ppmd.decode(b"\x00" * 5, props, 10, 1 << 10)
    with pytest.raises(ParseError):
        ppmd.decode(b"\x00" * 5, props, 100, 1 << 20)  # runs out of input


def test_ppmd_fuzzed_streams_fail_cleanly():
    from container_pack.core import sevenzip as sz
    data = v.load("7z_ppmd_o2.7z")
    parsed = sz._parse(data, Budget(1 << 30), sz._Keys(None))
    folder = parsed.streams.folders[0]
    offset, size = parsed.streams.pack_offset(0)
    packed = data[offset:offset + size]
    for blob in _mutations(packed, 25):
        try:
            ppmd.decode(blob, folder.coders[0].props, 2000, 1 << 20)
        except ParseError:
            pass


def test_ppmd_large_model_uses_a_memory_map():
    out = ppmd.decode(bytes(5) + b"\x00" * 64, b"\x04\x00\x00\x00\x02", 3, 1 << 26)  # 32 MiB model
    assert len(out) == 3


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
    for broken in _mutations(blob, 80, 3):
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
    for broken in _mutations(blob, 60, 5):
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


# -- LZX / Quantum ---------------------------------------------------------------------------------


def test_lzx_and_quantum_reject_bad_windows_and_data():
    with pytest.raises(ParseError, match="window"):
        lzx.decompress(b"", 14, 10)
    with pytest.raises(ParseError, match="window"):
        quantum.decompress(b"", 22, 10)
    for blob in (b"", b"\x00", b"\xff" * 40):
        with pytest.raises(ParseError):
            lzx.decompress(blob, 16, 1000)
    with pytest.raises(ParseError):
        quantum.decompress(b"\x00\x00", 16, 1000)


def test_lzx_vectors_fuzz():
    from container_pack.core import cab
    data = v.load("cab_lzx15.cab")
    folder = cab.parse(data).folders[0]
    blocks, _notes = cab._read_blocks(data, cab.parse(data), folder, None)
    stream = b"".join(block.payload for block in blocks)
    total = sum(block.unpacked for block in blocks)
    assert lzx.decompress(stream, 15, total)[:13] == v.HELLO
    for broken in _mutations(stream[:3000], 40, 11):
        try:
            lzx.decompress(broken, 15, 32768)
        except ParseError:
            pass


def test_quantum_fuzz():
    from container_pack.core import cab
    data = v.load("mszip_lzx_qtm.cab")
    parsed = cab.parse(data)
    folder = next(f for f in parsed.folders if f.method == cab.COMP_QUANTUM)
    blocks, _notes = cab._read_blocks(data, parsed, folder, None)
    stream = b"".join(block.payload + b"\xff" for block in blocks)
    assert quantum.decompress(stream, 18, 59).startswith(b"If you can read this")
    for broken in _mutations(stream, 60, 13):
        try:
            quantum.decompress(broken, 18, 59)
        except ParseError:
            pass
