"""SquashFS images: version 4.0 (little-endian ``hsqs``) and the legacy 2.x/3.x formats in either byte order.

The on-disk layout is the one documented by the Linux kernel
(``Documentation/filesystems/squashfs.rst`` and the structure definitions of
``fs/squashfs/squashfs_fs.h``) and by squashfs-tools for the 2.x and 3.x
formats; this is an independent reader and contains no code from either
project.  The superblock
locates the inode, directory and fragment tables.  Tables are sequences of
metadata blocks (16-bit header: bit 15 = stored uncompressed, low 15 bits =
size, at most 8 KiB uncompressed); inodes and directory listings may
straddle blocks.  File data is a run of blocks (32-bit size words: bit 24 =
stored uncompressed, size 0 = sparse block of zeros) plus an optional tail
packed in a fragment block.

* 4.0 images may use gzip, xz, lzma, LZO, LZ4 or zstd.  gzip, xz and lzma
  are decoded by the standard library; LZO and LZ4 by the pure-Python
  decoders in :mod:`.lz`; zstd by ``compression.zstd`` on Python 3.14+ and
  otherwise by the pure-Python decoder in :mod:`.zstd`.
* 3.x and 2.x images (``hsqs`` little-endian or ``sqsh`` big-endian, as on
  MIPS-BE routers) use gzip.  Their inode, directory and fragment records
  are bit-packed structures whose layout depends on the byte order; they are
  decoded field by field at the documented bit positions.  Blocks
  that are not zlib streams but start like an LZMA stream (the vendor LZMA
  variants of the 2.6-kernel era) are tried as LZMA.  SquashFS 1.x is
  recognised but not supported.

The tree is walked iteratively from the root inode with a visited set and a
depth limit.  Symbolic links, device nodes, FIFOs and sockets are listed with
an error instead of data.  Every decompressed byte, metadata included, counts
against ``max_decomp``.
"""

from __future__ import annotations

import lzma
import struct
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Dict, Iterator, List, Optional, Set, Tuple, Union

from . import decompress
from .errors import LimitError, ParseError
from .limits import DEFAULT_MAX_DECOMP, MAX_DEPTH, MAX_ENTRIES, Budget, Collector, check_cancelled, size_text
from .model import Entry
from .names import join
from .reader import as_bytes

__all__ = ["NAME", "TITLE", "detect", "extract", "info", "parse_superblock", "Superblock", "COMPRESSORS"]

NAME = "squashfs"
TITLE = "SquashFS image"

MAGIC = 0x73717368
MAGIC_LE = b"hsqs"
MAGIC_BE = b"sqsh"
SUPERBLOCK = struct.Struct("<IIIIIHHHHHHQQQQQQQQ")
LEGACY_SUPERBLOCK_SIZE = 119  # squashfs_super_block_3 (packed)
METADATA_SIZE = 8192
INVALID_FRAGMENT = 0xFFFFFFFF
BLOCK_UNCOMPRESSED = 1 << 24
META_UNCOMPRESSED = 1 << 15
FRAGMENTS_PER_BLOCK = METADATA_SIZE // 16
FLAG_CHECK = 0x04  # 2.x/3.x: metadata blocks carry an extra check byte

COMP_GZIP, COMP_LZMA, COMP_LZO, COMP_XZ, COMP_LZ4, COMP_ZSTD = 1, 2, 3, 4, 5, 6
COMPRESSORS = MappingProxyType({COMP_GZIP: "gzip", COMP_LZMA: "lzma", COMP_LZO: "lzo", COMP_XZ: "xz",
                                COMP_LZ4: "lz4", COMP_ZSTD: "zstd"})

T_DIR, T_FILE, T_SYMLINK, T_BLKDEV, T_CHRDEV, T_FIFO, T_SOCKET = 1, 2, 3, 4, 5, 6, 7
T_LDIR, T_LFILE, T_LSYMLINK, T_LBLKDEV, T_LCHRDEV, T_LFIFO, T_LSOCKET = 8, 9, 10, 11, 12, 13, 14
_SPECIAL = MappingProxyType({
    T_BLKDEV: "block device", T_CHRDEV: "character device", T_FIFO: "FIFO", T_SOCKET: "socket",
    T_LBLKDEV: "block device", T_LCHRDEV: "character device", T_LFIFO: "FIFO", T_LSOCKET: "socket",
})
_DIRS = (T_DIR, T_LDIR)
_FILES = (T_FILE, T_LFILE)
_LINKS = (T_SYMLINK, T_LSYMLINK)

# A directory header covers at most 256 entries, a name is at most 256 bytes.
MAX_DIR_RUN = 256
MAX_NAME = 256

#: A block of the image: a view of the image's bytes (stored blocks) or decompressed bytes.
_Block = Union[bytes, memoryview]


# -- legacy (2.x / 3.x) record layouts: (field, bit position, width) -----------------------

_SB3 = MappingProxyType({
    "magic": (0, 32), "inodes": (32, 32), "bytes_used_2": (64, 32), "inode_table_2": (160, 32),
    "directory_table_2": (192, 32), "major": (224, 16), "minor": (240, 16), "block_size_1": (256, 16),
    "block_log": (272, 16), "flags": (288, 8), "mkfs_time": (312, 32), "root_inode": (344, 64),
    "block_size": (408, 32), "fragments": (440, 32), "fragment_table_2": (472, 32), "bytes_used": (504, 64),
    "inode_table": (696, 64), "directory_table": (760, 64), "fragment_table": (824, 64),
    "lookup_table": (888, 64),
})

#: Per version: inode record sizes (bytes) and field positions.
_LEGACY = MappingProxyType({
    3: MappingProxyType({
        "base": 12,
        "dir_bias": 3,  # a directory's size field counts 3 bytes more than its listing
        "mtime": MappingProxyType({kind: 32 for kind in (T_DIR, T_LDIR, T_FILE, T_LFILE, T_SYMLINK, T_BLKDEV,
                                                         T_CHRDEV, T_FIFO, T_SOCKET)}),
        "sizes": MappingProxyType({T_DIR: 28, T_LDIR: 31, T_FILE: 32, T_LFILE: 40, T_SYMLINK: 18,
                                   T_BLKDEV: 18, T_CHRDEV: 18, T_FIFO: 16, T_SOCKET: 16}),
        T_DIR: (("dir_size", 128, 19), ("dir_offset", 147, 13), ("dir_block", 160, 32)),
        T_LDIR: (("dir_size", 128, 27), ("dir_offset", 155, 13), ("dir_block", 168, 32)),
        T_FILE: (("start_block", 96, 64), ("fragment", 160, 32), ("frag_offset", 192, 32), ("file_size", 224, 32)),
        T_LFILE: (("start_block", 128, 64), ("fragment", 192, 32), ("frag_offset", 224, 32),
                  ("file_size", 256, 64)),
        T_SYMLINK: (("target_size", 128, 16),),
        "dir_header": (9, ("count", 0, 8), ("start_block", 8, 32)),
        "dir_entry": (5, ("offset", 0, 13), ("type", 13, 3), ("size", 16, 8)),
        "fragment": (16, ("start", 0, 64), ("size", 64, 32)),
        "fragment_pointer": 8,
    }),
    2: MappingProxyType({
        "base": 4,
        "dir_bias": 0,
        "mtime": MappingProxyType({T_FILE: 32, T_DIR: 64, T_LDIR: 72}),
        "sizes": MappingProxyType({T_DIR: 15, T_LDIR: 18, T_FILE: 24, T_SYMLINK: 6, T_BLKDEV: 6,
                                   T_CHRDEV: 6, T_FIFO: 4, T_SOCKET: 4}),
        T_DIR: (("dir_size", 32, 19), ("dir_offset", 51, 13), ("dir_block", 96, 24)),
        T_LDIR: (("dir_size", 32, 27), ("dir_offset", 59, 13), ("dir_block", 104, 24)),
        T_FILE: (("start_block", 64, 32), ("fragment", 96, 32), ("frag_offset", 128, 32), ("file_size", 160, 32)),
        T_SYMLINK: (("target_size", 32, 16),),
        "dir_header": (4, ("count", 0, 8), ("start_block", 8, 24)),
        "dir_entry": (3, ("offset", 0, 13), ("type", 13, 3), ("size", 16, 8)),
        "fragment": (8, ("start", 0, 32), ("size", 32, 32)),
        "fragment_pointer": 4,
    }),
})


def _bits(raw: bytes, big_endian: bool, pos: int, width: int) -> int:
    """A bit field of a packed squashfs-tools structure (LSB-first for LE images, MSB-first for BE)."""
    if big_endian:
        return (int.from_bytes(raw, "big") >> (8 * len(raw) - pos - width)) & ((1 << width) - 1)
    return (int.from_bytes(raw, "little") >> pos) & ((1 << width) - 1)


def _fields(raw: bytes, big_endian: bool, layout: Tuple[Tuple[str, int, int], ...]) -> Dict[str, int]:
    return {name: _bits(raw, big_endian, pos, width) for name, pos, width in layout}


@dataclass(frozen=True)
class Superblock:
    inodes: int
    mkfs_time: int
    block_size: int
    fragments: int
    compression: int
    block_log: int
    flags: int
    ids: int
    version: Tuple[int, int]
    root_inode: int
    bytes_used: int
    id_table: int
    xattr_table: int
    inode_table: int
    directory_table: int
    fragment_table: int
    export_table: int
    big_endian: bool = False

    @property
    def legacy(self) -> bool:
        return self.version[0] < 4


def _check_block_size(block_size: int, block_log: int) -> None:
    if block_size & (block_size - 1) or not 4096 <= block_size <= 1 << 20 or 1 << block_log != block_size:
        raise ParseError(f"invalid SquashFS block size {block_size} (log {block_log})")


def _legacy_superblock(data: bytes, big_endian: bool) -> Superblock:
    if len(data) < LEGACY_SUPERBLOCK_SIZE:
        raise ParseError("truncated SquashFS superblock")
    raw = data[:LEGACY_SUPERBLOCK_SIZE]
    f = {name: _bits(raw, big_endian, pos, width) for name, (pos, width) in _SB3.items()}
    major, minor = f["major"], f["minor"]
    if major == 1:
        raise ParseError("SquashFS 1.x images are not supported")
    if major not in (2, 3) or minor > 1:
        raise ParseError(f"unsupported SquashFS version {major}.{minor}")
    _check_block_size(f["block_size"], f["block_log"])
    if major == 3:
        tables = (f["bytes_used"], f["inode_table"], f["directory_table"], f["fragment_table"], f["lookup_table"])
    else:
        tables = (f["bytes_used_2"], f["inode_table_2"], f["directory_table_2"], f["fragment_table_2"], 0)
    bytes_used, inode_table, directory_table, fragment_table, export_table = tables
    mkfs_time = f["mkfs_time"]
    return Superblock(f["inodes"], mkfs_time, f["block_size"], f["fragments"], COMP_GZIP, f["block_log"],
                      f["flags"], 0, (major, minor), f["root_inode"], bytes_used, 0, 0, inode_table,
                      directory_table, fragment_table, export_table, big_endian)


def parse_superblock(data: bytes) -> Superblock:
    data = as_bytes(data)
    magic = data[:4]
    if magic == MAGIC_BE:
        return _legacy_superblock(data, True)
    if magic != MAGIC_LE:
        raise ParseError("not a SquashFS image (bad magic)")
    if len(data) < 32:
        raise ParseError("truncated SquashFS superblock")
    if struct.unpack_from("<H", data, 28)[0] in (1, 2, 3):
        return _legacy_superblock(data, False)
    if len(data) < SUPERBLOCK.size:
        raise ParseError("truncated SquashFS superblock")
    (_magic, inodes, mkfs_time, block_size, fragments, compression, block_log, flags, ids, major, minor,
     root_inode, bytes_used, id_table, xattr_table, inode_table, directory_table, fragment_table,
     export_table) = SUPERBLOCK.unpack_from(data)
    if (major, minor) != (4, 0):
        raise ParseError(f"unsupported SquashFS version {major}.{minor}")
    _check_block_size(block_size, block_log)
    return Superblock(inodes, mkfs_time, block_size, fragments, compression, block_log, flags, ids,
                      (major, minor), root_inode, bytes_used, id_table, xattr_table, inode_table,
                      directory_table, fragment_table, export_table)


def detect(data: bytes) -> bool:
    try:
        parse_superblock(data)
    except (ParseError, TypeError):
        return False
    return True


@dataclass
class _Inode:
    kind: int
    dir_block: int = 0
    dir_offset: int = 0
    dir_size: int = 0
    start_block: int = 0
    file_size: int = 0
    fragment: int = INVALID_FRAGMENT
    frag_offset: int = 0
    blocks: List[int] = field(default_factory=list)
    target: str = ""
    mode: Optional[int] = None  # permission bits
    mtime: Optional[float] = None


class _Image:
    def __init__(self, data: bytes, budget: Budget) -> None:
        self.data = data
        self.view = memoryview(data)  # stored blocks are handed out as views: no copy per use
        self.budget = budget
        self.sb = parse_superblock(data)
        if self.sb.compression not in COMPRESSORS:
            raise ParseError(f"unknown SquashFS compressor id {self.sb.compression}")
        self.big = self.sb.big_endian
        self.endian = ">" if self.big else "<"
        self.layout = _LEGACY.get(self.sb.version[0]) if self.sb.legacy else None
        self.meta_skip = 1 if self.sb.legacy and self.sb.flags & FLAG_CHECK else 0
        self.vendor_lzma = False
        # Only decompressed blocks are cached: each was charged to the budget once, so the caches stay
        # within the limit.  Stored blocks are views of the image, recomputed on every use.
        self._meta: Dict[int, Tuple[bytes, int]] = {}
        self._fragments: Dict[Tuple[int, int], bytes] = {}  # by (start, size word): shared blocks inflate once

    # -- decompression ------------------------------------------------------

    def _decompress(self, blob: bytes, max_out: int, what: str) -> bytes:
        comp = self.sb.compression
        if comp == COMP_GZIP:
            try:
                out, complete = decompress.inflate(blob, max_out, self.budget, what, wbits=15)
            except LimitError:
                raise
            except ParseError:
                if not (self.sb.legacy and blob[:1] == b"\x5d"):
                    raise
                # vendor-patched 2.x/3.x images store LZMA ("alone") blocks
                out, complete = decompress.lzma_alone(blob, max_out, self.budget, what)
                self.vendor_lzma = True
        elif comp == COMP_XZ:
            out, complete = decompress.lzma_container(blob, max_out, self.budget, lzma.FORMAT_XZ, what)
        elif comp == COMP_LZMA:
            out, complete = decompress.lzma_alone(blob, max_out, self.budget, what)
        elif comp == COMP_LZO:
            out, complete = decompress.lzo(blob, max_out, self.budget, what)
        elif comp == COMP_LZ4:
            out, complete = decompress.lz4(blob, max_out, self.budget, what)
        else:
            out, complete = decompress.zstd_frame(blob, max_out, self.budget, what)
        if not complete:
            raise ParseError(f"{what}: truncated compressed data")
        return out

    # -- metadata -------------------------------------------------------------

    def meta_block(self, pos: int) -> Tuple[_Block, int]:
        """Uncompressed metadata block at absolute *pos* and the position of the next block."""
        cached = self._meta.get(pos)
        if cached is not None:
            return cached
        if pos < 0 or pos + 2 > len(self.data):
            raise ParseError(f"metadata block at {pos:#x} lies outside the image")
        header = struct.unpack_from(self.endian + "H", self.data, pos)[0]
        size = header & ~META_UNCOMPRESSED & 0xFFFF
        body = pos + 2 + self.meta_skip
        if size == 0 or size > METADATA_SIZE or size > len(self.data) - body:
            raise ParseError(f"invalid metadata block at {pos:#x}")
        if header & META_UNCOMPRESSED:
            return self.view[body:body + size], body + size
        block = self._decompress(self.data[body:body + size], METADATA_SIZE, f"metadata block at {pos:#x}")
        result = (block, body + size)
        self._meta[pos] = result
        return result

    def read_meta(self, pos: int, offset: int, length: int) -> Tuple[bytes, int, int]:
        """Read *length* bytes starting *offset* bytes into the block at *pos*; returns (bytes, pos, offset)."""
        out = bytearray()
        while len(out) < length:
            block, following = self.meta_block(pos)
            if offset > len(block):
                raise ParseError(f"metadata offset {offset} beyond block at {pos:#x}")
            if offset == len(block):
                pos, offset = following, 0
                continue
            take = min(length - len(out), len(block) - offset)
            out += block[offset:offset + take]
            offset += take
        return bytes(out), pos, offset

    # -- inodes ---------------------------------------------------------------

    def _block_list(self, size: int, fragment: int, pos: int, offset: int) -> List[int]:
        if fragment == INVALID_FRAGMENT:
            count = (size + self.sb.block_size - 1) >> self.sb.block_log
        else:
            count = size >> self.sb.block_log
        # the block list is metadata: it must fit in what the image can hold
        if 4 * count > len(self.data) + self.budget.inflate_room:
            raise ParseError(f"file size {size} implies a block list larger than the image")
        raw, _pos, _offset = self.read_meta(pos, offset, 4 * count)
        self.budget.require_output(size, "file")
        return list(struct.unpack(f"{self.endian}{count}I", raw))

    def inode(self, ref: int) -> _Inode:
        node = self._legacy_inode(ref) if self.layout is not None else self._inode4(ref)
        if node.mtime == 0:
            node.mtime = None  # images built with -all-time 0 record no real time
        return node

    def _inode4(self, ref: int) -> _Inode:
        pos = self.sb.inode_table + (ref >> 16)
        offset = ref & 0xFFFF
        raw, pos, offset = self.read_meta(pos, offset, 16)
        kind, mode = struct.unpack_from("<HH", raw)
        node = self._inode4_body(kind, pos, offset)
        node.mode = mode & 0o7777
        node.mtime = struct.unpack_from("<I", raw, 8)[0]
        return node

    def _inode4_body(self, kind: int, pos: int, offset: int) -> _Inode:
        if kind == T_DIR:
            raw, pos, offset = self.read_meta(pos, offset, 16)
            start, _nlink, size, dir_offset, _parent = struct.unpack("<IIHHI", raw)
            return _Inode(kind, dir_block=start, dir_offset=dir_offset, dir_size=size)
        if kind == T_LDIR:
            raw, pos, offset = self.read_meta(pos, offset, 24)
            _nlink, size, start, _parent, _count, dir_offset, _xattr = struct.unpack("<IIIIHHI", raw)
            return _Inode(kind, dir_block=start, dir_offset=dir_offset, dir_size=size)
        if kind in _FILES:
            if kind == T_FILE:
                raw, pos, offset = self.read_meta(pos, offset, 16)
                start, fragment, frag_offset, size = struct.unpack("<IIII", raw)
            else:
                raw, pos, offset = self.read_meta(pos, offset, 40)
                start, size, _sparse, _nlink, fragment, frag_offset, _xattr = struct.unpack("<QQQIIII", raw)
            blocks = self._block_list(size, fragment, pos, offset)
            return _Inode(kind, start_block=start, file_size=size, fragment=fragment, frag_offset=frag_offset,
                          blocks=blocks)
        if kind in _LINKS:
            raw, pos, offset = self.read_meta(pos, offset, 8)
            _nlink, target_size = struct.unpack("<II", raw)
            if target_size > 65535:
                raise ParseError(f"symbolic link target of {target_size} bytes")
            raw, pos, offset = self.read_meta(pos, offset, target_size)
            return _Inode(kind, target=raw.decode("utf-8", errors="replace"))
        if kind in _SPECIAL:
            return _Inode(kind)
        raise ParseError(f"unknown inode type {kind}")

    def _legacy_inode(self, ref: int) -> _Inode:
        layout = self.layout
        assert layout is not None
        pos = self.sb.inode_table + (ref >> 16)
        offset = ref & 0xFFFF
        base, _pos, _offset = self.read_meta(pos, offset, layout["base"])
        kind = _bits(base, self.big, 0, 4)
        size = layout["sizes"].get(kind)
        if size is None:
            raise ParseError(f"unknown inode type {kind}")
        raw, pos, offset = self.read_meta(pos, offset, size)
        node = self._legacy_body(kind, raw, pos, offset)
        node.mode = _bits(raw, self.big, 4, 12)
        time_field = layout["mtime"].get(kind)
        if time_field is not None:
            node.mtime = _bits(raw, self.big, time_field, 32)
        return node

    def _legacy_body(self, kind: int, raw: bytes, pos: int, offset: int) -> _Inode:
        layout = self.layout
        assert layout is not None
        if kind in _SPECIAL:
            return _Inode(kind)
        f = _fields(raw, self.big, layout[kind])
        if kind in _DIRS:
            return _Inode(kind, dir_block=f["dir_block"], dir_offset=f["dir_offset"], dir_size=f["dir_size"])
        if kind in _FILES:
            blocks = self._block_list(f["file_size"], f["fragment"], pos, offset)
            return _Inode(kind, start_block=f["start_block"], file_size=f["file_size"], fragment=f["fragment"],
                          frag_offset=f["frag_offset"], blocks=blocks)
        raw, pos, offset = self.read_meta(pos, offset, f["target_size"])
        return _Inode(kind, target=raw.decode("utf-8", errors="replace"))

    def listing(self, node: _Inode) -> Iterator[Tuple[str, int]]:
        """``(name, inode reference)`` for each entry of a directory inode, parsed as it is iterated.

        The listing is read with a cursor straight from the metadata blocks, so a walk keeps no copy of
        any listing alive, however many directories share one.
        """
        bias = 3 if self.layout is None else self.layout["dir_bias"]
        remaining = node.dir_size - bias
        pos, offset = self.sb.directory_table + node.dir_block, node.dir_offset
        if self.layout is not None:
            yield from self._legacy_listing(pos, offset, remaining)
            return
        while remaining >= 12:
            raw, pos, offset = self.read_meta(pos, offset, 12)
            remaining -= 12
            count, start, _inode_base = struct.unpack("<III", raw)
            if count + 1 > MAX_DIR_RUN:
                raise ParseError(f"directory header claims {count + 1} entries")
            for _ in range(count + 1):
                if remaining < 8:
                    raise ParseError("truncated directory entry")
                raw, pos, offset = self.read_meta(pos, offset, 8)
                remaining -= 8
                entry_offset, _delta, _type, name_size = struct.unpack("<HhHH", raw)
                if name_size + 1 > MAX_NAME or name_size + 1 > remaining:
                    raise ParseError("truncated or oversized directory entry name")
                raw, pos, offset = self.read_meta(pos, offset, name_size + 1)
                remaining -= name_size + 1
                yield raw.decode("utf-8", errors="replace"), (start << 16) | entry_offset

    def _legacy_listing(self, pos: int, offset: int, remaining: int) -> Iterator[Tuple[str, int]]:
        layout = self.layout
        assert layout is not None
        header_size, *header_fields = layout["dir_header"]
        entry_size, *entry_fields = layout["dir_entry"]
        header_layout, entry_layout = tuple(header_fields), tuple(entry_fields)
        while remaining >= header_size:
            raw, pos, offset = self.read_meta(pos, offset, header_size)
            remaining -= header_size
            header = _fields(raw, self.big, header_layout)
            count = header["count"] + 1
            if count > MAX_DIR_RUN:
                raise ParseError(f"directory header claims {count} entries")
            for _ in range(count):
                if remaining < entry_size:
                    raise ParseError("truncated directory entry")
                raw, pos, offset = self.read_meta(pos, offset, entry_size)
                remaining -= entry_size
                entry = _fields(raw, self.big, entry_layout)
                name_size = entry["size"] + 1
                if name_size > MAX_NAME or name_size > remaining:
                    raise ParseError("truncated or oversized directory entry name")
                raw, pos, offset = self.read_meta(pos, offset, name_size)
                remaining -= name_size
                yield raw.decode("utf-8", errors="replace"), (header["start_block"] << 16) | entry["offset"]

    # -- file data ------------------------------------------------------------

    def fragment(self, index: int) -> _Block:
        if index >= self.sb.fragments:
            raise ParseError(f"fragment {index} out of range ({self.sb.fragments} fragments)")
        if self.layout is not None:
            entry_size, *entry_fields = self.layout["fragment"]
            pointer_size = self.layout["fragment_pointer"]
        else:
            entry_size, entry_fields, pointer_size = 16, None, 8
        per_block = METADATA_SIZE // entry_size
        pointer_pos = self.sb.fragment_table + pointer_size * (index // per_block)
        if pointer_pos + pointer_size > len(self.data):
            raise ParseError("fragment table lies outside the image")
        pointer = int.from_bytes(self.data[pointer_pos:pointer_pos + pointer_size],
                                 "big" if self.big else "little")
        raw, _pos, _offset = self.read_meta(pointer, (index % per_block) * entry_size, entry_size)
        if entry_fields is None:
            start, size, _unused = struct.unpack("<QII", raw)
        else:
            values = _fields(raw, self.big, tuple(entry_fields))
            start, size = values["start"], values["size"]
        if size & BLOCK_UNCOMPRESSED:  # a view of the image: nothing to cache
            return self._data_block(start, size, self.sb.block_size, f"fragment {index}")
        cached = self._fragments.get((start, size))
        if cached is None:
            cached = self._data_block(start, size, self.sb.block_size, f"fragment {index}")
            self._fragments[(start, size)] = cached
        return cached

    def _data_block(self, start: int, word: int, expected_max: int, what: str) -> _Block:
        on_disk = word & ~BLOCK_UNCOMPRESSED
        if on_disk > self.sb.block_size or start > len(self.data) or on_disk > len(self.data) - start:
            raise ParseError(f"{what}: block at {start:#x} (+{on_disk:#x}) is invalid or outside the image")
        if word & BLOCK_UNCOMPRESSED:
            return self.view[start:start + on_disk]
        return self._decompress(self.data[start:start + on_disk], expected_max, what)

    def file_data(self, node: _Inode, name: str) -> bytes:
        size = node.file_size
        block_size = self.sb.block_size
        parts: List[_Block] = []
        pos = node.start_block
        produced = 0
        for number, word in enumerate(node.blocks):  # the list length was derived from the size
            expected = min(block_size, size - produced)
            on_disk = word & ~BLOCK_UNCOMPRESSED
            if on_disk == 0:
                parts.append(bytes(expected))  # sparse block
            else:
                block = self._data_block(pos, word, block_size, f"{name} block {number}")
                if len(block) < expected:
                    raise ParseError(f"{name} block {number} holds {len(block)} bytes, expected {expected}")
                parts.append(block[:expected])
                pos += on_disk
            produced += expected
        if node.fragment != INVALID_FRAGMENT and produced < size:
            tail = size - produced
            fragment = self.fragment(node.fragment)
            if node.frag_offset + tail > len(fragment):
                raise ParseError(f"{name}: tail lies outside fragment {node.fragment}")
            parts.append(fragment[node.frag_offset:node.frag_offset + tail])
        return b"".join(parts)


def _walk(image: _Image, sink: Collector) -> None:
    root_ref = image.sb.root_inode
    root = image.inode(root_ref)
    if root.kind not in _DIRS:
        raise ParseError("root inode is not a directory")
    visited: Set[int] = {root_ref}
    stack: List[Tuple[Iterator[Tuple[str, int]], str, int]] = [(iter(image.listing(root)), "", 0)]
    processed = 0  # listing entries handled: a valid image has one per file or directory
    while stack:
        children, prefix, depth = stack[-1]
        try:
            name, ref = next(children)
        except StopIteration:
            stack.pop()
            continue
        except LimitError:
            raise
        except ParseError as exc:  # a damaged listing (read lazily, so the entries before the damage are kept)
            if depth == 0 and processed == 0:
                raise  # the root's first entry: the image cannot be listed at all
            stack.pop()
            sink.fail(prefix if depth else "/", f"root directory listing damaged: {exc}" if depth == 0 else str(exc))
            continue
        processed += 1
        if not processed & 0xFFF:
            check_cancelled()
        if processed > 4 * MAX_ENTRIES:
            sink.fail(prefix + "/", "directory listings repeat entries more than a valid image can; "
                      "the walk stopped")
            break
        if ref in visited:  # only directories already walked are in it, and an inode always parses the same
            continue
        path = join(prefix, name)
        try:
            node = image.inode(ref)
            if node.kind in _DIRS:
                if depth + 1 > MAX_DEPTH:
                    sink.fail(path + "/", f"directory nesting deeper than {MAX_DEPTH} levels")
                    continue
                visited.add(ref)
                sink.directory(path, node.mtime)
                stack.append((iter(image.listing(node)), path, depth + 1))
            elif node.kind in _FILES:
                sink.add(path, image.file_data(node, path), note="vendor LZMA" if image.vendor_lzma else "",
                         mtime=node.mtime, mode=node.mode)
            elif node.kind in _LINKS:
                sink.fail(path, f"symbolic link to {node.target}", mtime=node.mtime)
            else:
                sink.fail(path, _SPECIAL[node.kind], mtime=node.mtime)
        except LimitError:
            raise
        except ParseError as exc:
            sink.fail(path, str(exc))


def extract(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP) -> List[Entry]:
    """Every regular file in the image, by path."""
    data = as_bytes(data)
    budget = Budget(max_decomp)
    image = _Image(data, budget)
    sink = Collector(budget, MAX_ENTRIES)
    _walk(image, sink)
    return sink.entries


def info(data: bytes) -> List[Tuple[str, str]]:
    sb = parse_superblock(data)
    compression = COMPRESSORS.get(sb.compression, f"unknown ({sb.compression})")
    if sb.compression == COMP_ZSTD and not decompress.zstd_available():
        compression += " (pure-Python decoder; slower)"
    rows = [
        ("Version", f"{sb.version[0]}.{sb.version[1]}"),
        ("Byte order", "big-endian" if sb.big_endian else "little-endian"),
        ("Compression", compression),
        ("Block size", size_text(sb.block_size)),
        ("Inodes", str(sb.inodes)),
        ("Fragments", str(sb.fragments)),
        ("Bytes used", size_text(sb.bytes_used)),
        ("Flags", f"{sb.flags:#06x}"),
    ]
    if sb.bytes_used > len(as_bytes(data)):
        rows.append(("Warning", "image is shorter than the superblock's bytes_used"))
    return rows
