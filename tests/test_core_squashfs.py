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
from container_pack.core import decompress, registry, squashfs
from container_pack.core.errors import Cancelled, LimitError, ParseError
from container_pack.core.limits import MAX_DEPTH, Budget, cancellation

needs_zstd = pytest.mark.skipif(not decompress.zstd_available(), reason="compression.zstd needs Python 3.14+")


def _expected_posix_tree(entries):
    by_name = {e.name: e for e in entries}
    for name, content in v.POSIX_FILES.items():
        assert by_name[name].data == content, name
    assert by_name["link_to_hello"].error == "symbolic link to hello.txt"
    assert by_name["a_fifo"].error == "FIFO"
    assert len(entries) == len(v.POSIX_FILES) + 2


# -- known answers from mksquashfs 4.7.5 -------------------------------------------


@pytest.mark.parametrize("name, compression", [
    ("sq_gzip.sqfs", "gzip"), ("sq_xz.sqfs", "xz"), ("sq_lzma.sqfs", "lzma"),
    ("sq_uncompressed.sqfs", "gzip"), ("sq_xz_nofrag.sqfs", "xz"), ("sq_lzo.sqfs", "lzo"),
    ("sq_lz4.sqfs", "lz4"), ("sq_lz4hc.sqfs", "lz4"),
    ("sq_zstd.sqfs", "zstd"),  # decoded by the pure-Python zstd fallback before Python 3.14
])
def test_mksquashfs_images(name, compression):
    data = v.load(name)
    assert squashfs.detect(data)
    _expected_posix_tree(squashfs.extract(data))
    rows = dict(squashfs.info(data))
    expected = {compression}
    if compression == "zstd":
        expected.add("zstd (pure-Python decoder; slower)")  # Python < 3.14 has no compression.zstd
    assert rows["Compression"] in expected and rows["Block size"] == "4096 bytes (4 KiB)" and rows["Version"] == "4.0"
    assert rows["Byte order"] == "little-endian"


@pytest.mark.parametrize("name, version, order", [
    ("sq3_le.sqfs", "3.1", "little-endian"), ("sq3_be.sqfs", "3.1", "big-endian"),
    ("sq3_le_nofrag.sqfs", "3.1", "little-endian"), ("sq2_le.sqfs", "2.1", "little-endian"),
    ("sq2_be.sqfs", "2.1", "big-endian"), ("sq20_le.sqfs", "2.0", "little-endian"),
    ("sq20_be.sqfs", "2.0", "big-endian"),
])
def test_legacy_mksquashfs_images(name, version, order):
    data = v.load(name)
    assert squashfs.detect(data)
    _expected_posix_tree(squashfs.extract(data))
    rows = dict(squashfs.info(data))
    assert rows["Version"] == version and rows["Byte order"] == order and rows["Compression"] == "gzip"


@pytest.mark.parametrize("name", ["sq3_be_big.sqfs", "sq_lz4_big.sqfs", "sq_lzo_big.sqfs", "sq_lzo999_big.sqfs",
                                  "sq_zstd_big.sqfs"])
def test_multi_block_files_in_every_codec(name):
    entries = {e.name: e.data for e in squashfs.extract(v.load(name))}
    assert entries["big.txt"] == v.BIG


def test_squashfs_1_and_unknown_legacy_versions():
    data = bytearray(v.load("sq3_le.sqfs"))
    struct.pack_into("<H", data, 28, 1)
    assert not squashfs.detect(bytes(data))
    with pytest.raises(ParseError, match="SquashFS 1.x images are not supported"):
        squashfs.extract(bytes(data))
    struct.pack_into("<HH", data, 28, 3, 7)
    with pytest.raises(ParseError, match="unsupported SquashFS version 3.7"):
        squashfs.extract(bytes(data))
    with pytest.raises(ParseError, match="truncated"):
        squashfs.parse_superblock(b"sqsh" + bytes(50))
    with pytest.raises(ParseError, match="truncated"):
        squashfs.parse_superblock(b"hsqs" + bytes(20))


def test_legacy_check_data_flag_and_vendor_lzma(monkeypatch):
    image = squashfs._Image(v.load("sq3_le.sqfs"), Budget(1 << 30))
    assert image.meta_skip == 0 and image.layout is not None
    # a zlib failure on a block that starts like an LZMA stream is retried as LZMA ("alone")
    import lzma
    packed = lzma.compress(b"vendor block" * 10, format=lzma.FORMAT_ALONE)
    packed = packed[:5] + struct.pack("<Q", 120) + packed[13:]
    assert image._decompress(packed, 4096, "block") == b"vendor block" * 10 and image.vendor_lzma
    with pytest.raises(ParseError):
        image._decompress(b"\x00garbage", 4096, "block")


def test_mksquashfs_multi_block_file():
    entries = {e.name: e for e in squashfs.extract(v.load("sq_gzip_big.sqfs"))}
    assert entries["big.txt"].data == v.BIG


def test_lzo_images_decode_with_the_pure_python_decoder():
    data = v.load("sq_lzo.sqfs")
    assert squashfs.detect(data) and dict(squashfs.info(data))["Compression"] == "lzo"
    _expected_posix_tree(squashfs.extract(data))


# -- round trips ----------------------------------------------------------------------

TREE = {
    "hello.txt": b"hello",
    "dir/big.bin": bytes(range(256)) * 50,
    "dir/exact.bin": b"e" * 8192,
    "dir/sub/tail.bin": b"t" * 4100,
    "dir/link": ("symlink", "../hello.txt"),
    "fifo": ("fifo",),
    "chr": ("chrdev", 0x0501),
    "blk": ("blkdev", 0x0801),
    "sock": ("socket",),
    "emptydir": ("dir",),
    "empty": b"",
}


def _check_tree(entries):
    by_name = {e.name: e for e in entries}
    for name, value in TREE.items():
        if isinstance(value, bytes):
            assert by_name[name].data == value, name
    assert by_name["dir/link"].error == "symbolic link to ../hello.txt"
    assert [by_name[n].error for n in ("fifo", "chr", "blk", "sock")] == [
        "FIFO", "character device", "block device", "socket"]
    assert "emptydir" not in by_name


@pytest.mark.parametrize("comp", ["gzip", "xz", "lzma", "none", pytest.param("zstd", marks=needs_zstd)])
def test_round_trip_compressors(comp):
    _check_tree(squashfs.extract(b.squashfs_image(TREE, comp=comp)))


@pytest.mark.parametrize("options", [
    {"extended": True}, {"fragments": False}, {"block_size": 8192}, {"block_size": 131072},
    {"extended": True, "fragments": False, "sparse": True},
])
def test_round_trip_layouts(options):
    _check_tree(squashfs.extract(b.squashfs_image(TREE, **options)))


def test_sparse_blocks_and_large_directories():
    files = {"zeros.bin": bytes(20000), "mixed.bin": b"a" * 4096 + bytes(8192) + b"b" * 10}
    files.update({f"many/file{index:04d}": bytes([index % 256]) * (index % 13) for index in range(700)})
    data = b.squashfs_image(files, sparse=True)
    entries = {e.name: e.data for e in squashfs.extract(data)}
    assert entries == files


def test_random_contents_round_trip():
    rng = random.Random(9)
    files = {f"d{rng.randrange(5)}/f{index}": rng.randbytes(rng.randrange(0, 20000)) for index in range(40)}
    assert {e.name: e.data for e in squashfs.extract(b.squashfs_image(files, comp="xz"))} == files


# -- damage ----------------------------------------------------------------------------


def _image(data: bytes) -> squashfs._Image:
    return squashfs._Image(data, Budget(1 << 30))


@pytest.mark.parametrize("offset, fmt, value, message", [
    (0, "<I", 0x68737174, "bad magic"),
    (28, "<H", 5, "unsupported SquashFS version"),
    (12, "<I", 3000, "block size"),
    (22, "<H", 13, "block size"),
])
def test_superblock_validation(offset, fmt, value, message):
    data = bytearray(b.squashfs_image({"a": b"a"}))
    struct.pack_into(fmt, data, offset, value)
    assert not squashfs.detect(bytes(data))
    with pytest.raises(ParseError, match=message):
        squashfs.extract(bytes(data))


def test_unknown_compressor_and_short_input():
    data = bytearray(b.squashfs_image({"a": b"a"}))
    struct.pack_into("<H", data, 20, 9)
    with pytest.raises(ParseError, match="unknown SquashFS compressor"):
        squashfs.extract(bytes(data))
    assert dict(squashfs.info(bytes(data)))["Compression"] == "unknown (9)"
    for raw in (b"", b"hsqs" + bytes(50)):
        assert not squashfs.detect(raw)
        with pytest.raises(ParseError):
            squashfs.extract(raw)
    assert not squashfs.detect([1, 2])  # type: ignore[arg-type]


def test_truncated_image_is_flagged_in_info():
    data = b.squashfs_image({"a": b"a" * 5000})
    assert dict(squashfs.info(data[:-10]))["Warning"].startswith("image is shorter")


def test_root_must_be_a_directory():
    data = bytearray(b.squashfs_image({"a": b"a"}))
    image = _image(bytes(data))
    (_name, ref), = image.listing(image.inode(image.sb.root_inode))
    struct.pack_into("<Q", data, 32, ref)
    with pytest.raises(ParseError, match="root inode is not a directory"):
        squashfs.extract(bytes(data))


def test_directory_loops_are_not_followed_and_depth_is_limited():
    data = b.squashfs_image({"top": b"t", "sub/inner": b"i"}, comp="none")
    image = _image(data)
    root_ref = image.sb.root_inode
    listing = dict(image.listing(image.inode(root_ref)))
    sub = image.inode(listing["sub"])
    raw = bytearray(data)
    # rewrite the "inner" entry of sub/ so it points back at the root directory inode
    dir_pos = image.sb.directory_table + 2 + sub.dir_offset  # uncompressed metadata: 2-byte header
    struct.pack_into("<IIi", raw, dir_pos, 0, root_ref >> 16, 0)
    struct.pack_into("<H", raw, dir_pos + 12, root_ref & 0xFFFF)
    names = [e.name for e in squashfs.extract(bytes(raw))]
    assert names == ["top"]
    path = "/".join(["d"] * (MAX_DEPTH + 2)) + "/leaf"
    entries = squashfs.extract(b.squashfs_image({path: b"x"}))
    assert any("deeper than" in e.error for e in entries) and not any(e.ok for e in entries)


def test_per_file_damage_becomes_error_entries():
    data = bytearray(b.squashfs_image({"a.bin": b"a" * 10000, "b.bin": b"b" * 100, "c.bin": b"c" * 10},
                                      comp="none"))
    image = _image(bytes(data))
    refs = dict(image.listing(image.inode(image.sb.root_inode)))

    def inode_pos(ref):
        return image.sb.inode_table + 2 + (ref & 0xFFFF)  # single uncompressed metadata block

    struct.pack_into("<I", data, inode_pos(refs["a.bin"]) + 16, len(data) + 100)  # start_block beyond the image
    struct.pack_into("<I", data, inode_pos(refs["b.bin"]) + 20, 99)              # fragment index out of range
    struct.pack_into("<H", data, inode_pos(refs["c.bin"]), 42)                   # unknown inode type
    entries = {e.name: e for e in squashfs.extract(bytes(data))}
    assert "outside the image" in entries["a.bin"].error
    assert "fragment 99 out of range" in entries["b.bin"].error
    assert entries["c.bin"].error == "unknown inode type 42"


def test_forged_file_size_is_an_error_not_a_limit():
    data = bytearray(b.squashfs_image({"a": b"a" * 10}, comp="none"))
    image = _image(bytes(data))
    ((_name, ref),) = image.listing(image.inode(image.sb.root_inode))
    struct.pack_into("<I", data, image.sb.inode_table + 2 + (ref & 0xFFFF) + 28, 0xFFFFFFF0)
    (entry,) = squashfs.extract(bytes(data))
    assert entry.error


def test_bad_metadata_and_directory_headers():
    data = bytearray(b.squashfs_image({"a": b"a"}, comp="none"))
    image = _image(bytes(data))
    struct.pack_into("<H", data, image.sb.inode_table, 0x8000)  # zero-length metadata block
    with pytest.raises(ParseError, match="invalid metadata block"):
        squashfs.extract(bytes(data))
    data = bytearray(b.squashfs_image({"a": b"a"}, comp="none"))
    struct.pack_into("<I", data, image.sb.directory_table + 2, 300)  # 301 entries in one header
    with pytest.raises(ParseError, match="claims 301 entries"):
        squashfs.extract(bytes(data))
    data = bytearray(b.squashfs_image({"a": b"a"}, comp="none"))
    struct.pack_into("<H", data, image.sb.directory_table + 2 + 12 + 6, 300)  # name longer than allowed
    with pytest.raises(ParseError, match="oversized directory entry name"):
        squashfs.extract(bytes(data))


def test_symlink_target_size_limit():
    data = bytearray(b.squashfs_image({"l": ("symlink", "target")}, comp="none"))
    image = _image(bytes(data))
    ((_name, ref),) = image.listing(image.inode(image.sb.root_inode))
    struct.pack_into("<I", data, image.sb.inode_table + 2 + (ref & 0xFFFF) + 20, 70000)
    (entry,) = squashfs.extract(bytes(data))
    assert "symbolic link target of 70000 bytes" in entry.error


def test_corrupt_compressed_block():
    data = bytearray(b.squashfs_image({"a": bytes(range(256)) * 64}, comp="gzip", fragments=False))
    data[100:110] = b"\xff" * 10  # inside the first compressed data block
    (entry,) = squashfs.extract(bytes(data))
    assert entry.error


def test_sparse_bomb_is_stopped():
    data = b.squashfs_image({"zeros": bytes(8 << 20)}, sparse=True)
    assert len(data) < 20000
    with pytest.raises(LimitError):
        squashfs.extract(data, max_decomp=1 << 20)
    assert len(squashfs.extract(data, max_decomp=16 << 20)[0].data) == 8 << 20


def test_metadata_counts_against_the_limit():
    files = {f"f{index:04d}": b"" for index in range(2000)}
    data = b.squashfs_image(files, comp="gzip")
    with pytest.raises(LimitError):
        squashfs.extract(data, max_decomp=8192)


def test_truncated_inputs():
    data = b.squashfs_image({"a": b"a" * 5000, "d/b": b"b", "l": ("symlink", "a")})
    assert _fuzz.truncations(squashfs, data) == len(data)
    data = v.load("sq_xz.sqfs")
    assert _fuzz.truncations(squashfs, data, step=3) == (len(data) + 2) // 3


def test_fuzz():
    seeds = [
        v.load("sq_gzip.sqfs"),
        b.squashfs_image({"a": b"a" * 5000, "d/b": b"b", "l": ("symlink", "a"), "f": ("fifo",)}),
        b.squashfs_image({"x": bytes(9000), "y": b"y" * 10}, comp="none", extended=True, sparse=True),
        b.squashfs_image({"z": b"zz" * 3000}, comp="xz", fragments=False),
    ]
    assert _fuzz.run(squashfs, seeds) == _fuzz.ITERATIONS


# -- listings shared by many directories ---------------------------------------------------------------


def test_a_listing_shared_by_many_directories_is_not_reparsed_entry_by_entry(monkeypatch):
    data = b.squashfs_shared_listing(600)
    parsed = []
    real = squashfs._Image.inode

    def counting(self, ref):
        parsed.append(ref)
        return real(self, ref)

    monkeypatch.setattr(squashfs._Image, "inode", counting)
    started = time.monotonic()
    entries = squashfs.extract(data)
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 60
    assert list(entries) == [] and len(entries.directories) == 600
    assert len(parsed) == 601  # the root and each directory once, not once per listing entry (360,600 times)


def test_listings_repeating_entries_stop_the_walk(monkeypatch):
    monkeypatch.setattr(squashfs, "MAX_ENTRIES", 10)  # a valid image has at most 4 * MAX_ENTRIES listing entries
    (entry,) = squashfs.extract(b.squashfs_shared_listing(300))
    assert entry.name == "d00000/" and entry.error.endswith("the walk stopped")


def test_walking_shared_listings_polls_for_cancellation():
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    data = b.squashfs_shared_listing(300)
    with cancellation(lambda: True):
        with pytest.raises(Cancelled):
            squashfs.extract(data)


# -- caches hold only charged (decompressed) blocks ---------------------------------------------------------


def _traced_extract(data: bytes, **options):
    tracemalloc.start()
    try:
        entries = squashfs.extract(data, **options)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return entries, peak


def test_stored_fragments_are_not_copied_per_index():
    block_size = 128 << 10
    data = b.squashfs_shared_fragment(2000, block_size)
    entries, peak = _traced_extract(data, max_decomp=64 << 20)
    block = bytes(range(256)) * (block_size // 256)
    assert [e.data for e in entries] == [block[index:index + 1] for index in range(2000)]
    assert peak < 32 << 20  # each fragment index cached its own 128 KiB copy of the block: 256 MiB


def test_stored_metadata_blocks_are_not_cached_per_position():
    entries, peak = _traced_extract(b.squashfs_stored_metadata_run(4000))
    assert len(entries) == 4000 and all(e.error == "unknown inode type 40960" for e in entries)
    assert peak < 16 << 20  # each position cached an 8 KiB copy of a stored metadata block: 32 MiB


def test_one_compressed_fragment_named_by_many_indices_is_inflated_once():
    data = b.squashfs_shared_fragment(300, 1 << 20, stored=False)
    block = bytes(range(256)) * 4096
    entries = squashfs.extract(data, max_decomp=4 << 20)  # each index inflated the 1 MiB block again
    assert [e.data for e in entries] == [block[index:index + 1] for index in range(300)]
    analysis = registry.analyze(data, registry.get("squashfs"), max_decomp=4 << 20)
    assert len(analysis.entries) == 300 and analysis.inflated < 2 << 20


# -- listings are read lazily ---------------------------------------------------------------------------------


def test_a_listing_shared_by_nested_directories_is_not_materialised(monkeypatch):
    data = b.squashfs_nested_shared_listing(MAX_DEPTH, 200_000)
    assert len(data) < 64 << 10
    monkeypatch.setattr(squashfs, "MAX_ENTRIES", 10_000)  # stop the walk after 40,000 listing entries
    entries, peak = _traced_extract(data)
    assert peak < 64 << 20  # each of the 65 levels held its own parsed copy of the listing: about 1.3 GB
    assert len(entries.directories) == MAX_DEPTH
    assert entries[-1].error.endswith("the walk stopped")
    assert entries[-1].name == "/".join(f"d{level:02d}" for level in range(1, MAX_DEPTH + 1)) + "/"


def test_listing_parsing_polls_for_cancellation(monkeypatch):
    data = b.squashfs_nested_shared_listing(MAX_DEPTH, 50_000, comp="none")  # 450 KB: nothing is inflated
    requested = []
    real = squashfs._Image.read_meta

    def counting(self, pos, offset, length):
        requested.append(length)
        return real(self, pos, offset, length)

    monkeypatch.setattr(squashfs._Image, "read_meta", counting)
    calls = []
    with cancellation(lambda: calls.append(1) or len(calls) > 1):
        with pytest.raises(Cancelled):
            squashfs.extract(data)
    assert len(calls) == 2
    assert len(requested) < 3 * 8192
    assert sum(requested) < 256 << 10  # each level read the whole 450 KB listing before the first poll


def _listing_headers(image: squashfs._Image, node) -> list:
    """``(offset, entry count)`` of each header of a directory's (4.0) listing."""
    raw, _pos, _offset = image.read_meta(image.sb.directory_table + node.dir_block, node.dir_offset,
                                         node.dir_size - 3)
    headers, pos = [], 0
    while pos + 12 <= len(raw):
        count = struct.unpack_from("<I", raw, pos)[0] + 1
        headers.append((pos, count))
        pos += 12
        for _ in range(count):
            pos += 8 + struct.unpack_from("<H", raw, pos + 6)[0] + 1
    return headers


def test_damage_inside_a_subdirectory_listing_keeps_the_entries_before_it():
    files = {"a.txt": b"a", "z.txt": b"z"}
    files.update({f"sub/f{index:03d}": bytes([index & 0xFF]) for index in range(300)})
    data = bytearray(b.squashfs_image(files, comp="none"))
    image = _image(bytes(data))
    sub = image.inode(dict(image.listing(image.inode(image.sb.root_inode)))["sub"])
    (_first, intact), (second, _count) = _listing_headers(image, sub)[:2]
    assert sub.dir_block == 0 and sub.dir_offset + second + 12 <= 8192  # inside the first stored block
    struct.pack_into("<I", data, image.sb.directory_table + 2 + sub.dir_offset + second, 300)
    entries = {e.name: e for e in squashfs.extract(bytes(data))}
    assert entries["sub"].error == "directory header claims 301 entries"
    assert entries["a.txt"].data == b"a" and entries["z.txt"].data == b"z"
    kept = sorted(name for name in entries if name.startswith("sub/"))
    assert kept == sorted(files)[1:1 + intact]  # the whole subdirectory was lost before
    assert all(entries[name].data == files[name] for name in kept)


def test_damage_inside_the_root_listing_keeps_the_entries_before_it():
    files = {f"f{index:03d}": bytes([index & 0xFF]) for index in range(300)}
    files["sub/inner.txt"] = b"inner"
    data = bytearray(b.squashfs_image(files, comp="none"))
    image = _image(bytes(data))
    root = image.inode(image.sb.root_inode)
    (_first, intact), (second, _count) = _listing_headers(image, root)[:2]
    assert root.dir_offset + second + 12 <= 8192  # inside the first stored block
    struct.pack_into("<I", data, image.sb.directory_table + 2 + root.dir_block + root.dir_offset + second, 300)
    entries = squashfs.extract(bytes(data))
    by_name = {e.name: e for e in entries}
    assert by_name["/"].error == "root directory listing damaged: directory header claims 301 entries"
    kept = [e for e in entries if e.ok]
    assert len(kept) == intact and all(e.data == files[e.name] for e in kept)  # every entry was lost before
    # damage at the root's first header still means the image cannot be listed at all
    first = bytearray(b.squashfs_image(files, comp="none"))
    struct.pack_into("<I", first, image.sb.directory_table + 2 + root.dir_block + root.dir_offset, 300)
    with pytest.raises(ParseError, match="claims 301 entries"):
        squashfs.extract(bytes(first))


def _legacy_listing_bytes(entries, count=None):
    """A little-endian SquashFS 3.x listing: a 9-byte header and 5-byte entries (bit fields, LSB first)."""
    count = len(entries) if count is None else count
    out = (count - 1 | 0x1234 << 8).to_bytes(9, "little")
    for name, offset, size in entries:
        out += (offset | 2 << 13 | size << 16).to_bytes(5, "little") + name
    return out


def _legacy_listing(raw: bytes, length: int = None):
    image = _image(v.load("sq3_le.sqfs"))
    image._meta[1 << 40] = (raw, (1 << 40) + 1)  # a decoded metadata block the listing is read from
    return list(image._legacy_listing(1 << 40, 0, len(raw) if length is None else length))


def test_legacy_listings_are_read_lazily(monkeypatch):
    good = _legacy_listing_bytes([(b"ab", 5, 1), (b"c", 9, 0)])
    assert _legacy_listing(good) == [("ab", 0x1234 << 16 | 5), ("c", 0x1234 << 16 | 9)]
    with pytest.raises(ParseError, match="truncated directory entry"):
        _legacy_listing(_legacy_listing_bytes([(b"ab", 5, 1)], count=2))
    with pytest.raises(ParseError, match="oversized directory entry name"):
        _legacy_listing(_legacy_listing_bytes([(b"ab", 5, 200)]))
    monkeypatch.setattr(squashfs, "MAX_DIR_RUN", 1)
    with pytest.raises(ParseError, match="claims 2 entries"):
        _legacy_listing(good)


def test_fuzz_hostile_layouts():
    seeds = [
        b.squashfs_shared_fragment(24, 4096),
        b.squashfs_shared_fragment(24, 4096, stored=False),
        b.squashfs_stored_metadata_run(24),
        b.squashfs_nested_shared_listing(6, 12),
    ]
    assert _fuzz.run(squashfs, seeds) == _fuzz.ITERATIONS


def test_fuzz_nested_shared_listing():
    seed = b.squashfs_nested_shared_listing(8, 24, comp="none")
    assert _fuzz.run(squashfs, [seed], seed=32) == _fuzz.ITERATIONS
