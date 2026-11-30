from __future__ import annotations

import bz2
import lzma
import zlib

import pytest

from container_pack.core import decompress as d
from container_pack.core.errors import LimitError, ParseError
from container_pack.core.limits import Budget

DATA = bytes(range(256)) * 64  # 16 KiB


def _raw_deflate(data: bytes, zdict: bytes = b"") -> bytes:
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=zdict) if zdict else zlib.compressobj(9, zlib.DEFLATED, -15)
    return compressor.compress(data) + compressor.flush()


def test_inflate_variants():
    budget = Budget(1 << 20)
    assert d.inflate(_raw_deflate(DATA), len(DATA), budget) == (DATA, True)
    assert d.inflate(zlib.compress(DATA), len(DATA), budget, wbits=15) == (DATA, True)
    gz = zlib.compressobj(9, zlib.DEFLATED, 31)
    assert d.inflate(gz.compress(DATA) + gz.flush(), len(DATA), budget, wbits=47) == (DATA, True)
    assert d.inflate(_raw_deflate(DATA, b"dictionary"), len(DATA), budget, zdict=b"dictionary")[0] == DATA
    out, complete = d.inflate(_raw_deflate(DATA)[:100], len(DATA), budget)
    assert not complete and len(out) < len(DATA)
    assert budget.inflated == 4 * len(DATA) + len(out)


def test_inflate_errors():
    with pytest.raises(ParseError, match="more than the expected 100 bytes"):
        d.inflate(_raw_deflate(DATA), 100, Budget(1 << 20))
    with pytest.raises(LimitError):
        d.inflate(_raw_deflate(DATA), len(DATA), Budget(1000))
    with pytest.raises(ParseError):
        d.inflate(b"\xff\xff\xff\xff", 100, Budget(100))
    with pytest.raises(ParseError):
        d.inflate(b"", -1, Budget(100))
    exact = Budget(len(DATA))
    assert d.inflate(_raw_deflate(DATA), len(DATA), exact)[0] == DATA and exact.inflate_room == 0


def test_lzma_raw_lzma1_lzma2_and_filters():
    budget = Budget(1 << 20)
    options = d.lzma1_options(bytes([0x5D]) + (1 << 16).to_bytes(4, "little"), len(DATA))
    assert (options["lc"], options["lp"], options["pb"]) == (3, 0, 2)
    packed = lzma.compress(DATA, format=lzma.FORMAT_RAW, filters=[options])
    assert d.lzma_raw(packed, len(DATA), budget, [options]) == (DATA, True)
    assert d.lzma_raw(packed, 100, budget, [options], truncate=True)[0] == DATA[:100]
    with pytest.raises(ParseError):
        d.lzma_raw(packed, 100, budget, [options])
    lzma2 = d.lzma2_options(8, len(DATA))
    packed = lzma.compress(DATA, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_X86}, lzma2])
    assert d.lzma_raw(packed, len(DATA), budget, [{"id": lzma.FILTER_X86}, lzma2])[0] == DATA
    with pytest.raises(ParseError):
        d.lzma_raw(b"\x00" * 10, 10, budget, [{"id": 0x7777}])
    with pytest.raises(LimitError):
        d.lzma_raw(lzma.compress(DATA, format=lzma.FORMAT_RAW, filters=[lzma2]), len(DATA), Budget(10), [lzma2])


def test_lzma_property_decoding_and_dictionary_clamp():
    assert d.lzma2_options(40, 1 << 40)["dict_size"] == 1 << 30  # 0xFFFFFFFF clamped
    assert d.lzma2_options(0, 1)["dict_size"] == 4096
    assert d.lzma2_options(19, 1 << 40)["dict_size"] == (2 | 1) << (9 + 11)
    with pytest.raises(ParseError):
        d.lzma2_options(41, 100)
    assert d.lzma1_options(b"\x5d\xff\xff\xff\xff", 5000)["dict_size"] == 5000
    with pytest.raises(ParseError):
        d.lzma1_options(b"\xe1\x00\x00\x01\x00", 100)
    with pytest.raises(ParseError):
        d.lzma1_options(b"\x5d\x00", 100)


def test_lzma2_stored_wrapper():
    for payload in (b"", b"x", DATA, bytes(65536), bytes(65537) + b"tail"):
        wrapped = d.lzma2_stored(payload)
        assert lzma.decompress(wrapped, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2}]) == payload


def test_lzma_containers():
    budget = Budget(1 << 20)
    assert d.lzma_container(lzma.compress(DATA), len(DATA), budget) == (DATA, True)
    alone = lzma.compress(DATA, format=lzma.FORMAT_ALONE)
    assert d.lzma_container(alone, len(DATA), budget, lzma.FORMAT_ALONE)[0] == DATA
    with pytest.raises(ParseError):
        d.lzma_container(b"definitely not an xz stream", 100, budget)
    assert d.lzma_container(b"short", 100, budget) == (b"", False)  # needs more input: incomplete
    # .lzma with an unknown size (all ones) and an end marker
    assert d.lzma_alone(alone, len(DATA), budget) == (DATA, True)
    # squashfs-tools style: real size patched into the header *and* an end marker
    patched = alone[:5] + len(DATA).to_bytes(8, "little") + alone[13:]
    assert d.lzma_alone(patched, len(DATA), budget) == (DATA, True)
    short = alone[:5] + (len(DATA) + 10).to_bytes(8, "little") + alone[13:]
    assert d.lzma_alone(short, len(DATA) + 10, budget) == (DATA, False)
    with pytest.raises(ParseError, match="more than the expected"):
        d.lzma_alone(patched, 100, budget)
    with pytest.raises(ParseError, match="truncated LZMA header"):
        d.lzma_alone(b"\x5d\x00", 100, budget)


def test_bzip2():
    budget = Budget(1 << 20)
    assert d.bz2_available()
    assert d.bzip2(bz2.compress(DATA), len(DATA), budget) == (DATA, True)
    with pytest.raises(ParseError):
        d.bzip2(b"BZh9garbage", 100, budget)
    with pytest.raises(LimitError):
        d.bzip2(bz2.compress(DATA), len(DATA), Budget(100))


@pytest.mark.skipif(not d.zstd_available(), reason="compression.zstd needs Python 3.14+")
def test_zstd():
    from compression import zstd

    budget = Budget(1 << 20)
    assert d.zstd_frame(zstd.compress(DATA), len(DATA), budget) == (DATA, True)
    with pytest.raises(ParseError):
        d.zstd_frame(b"\x28\xb5\x2f\xfd garbage", 100, budget)
    with pytest.raises(LimitError):
        d.zstd_frame(zstd.compress(DATA), len(DATA), Budget(10))
