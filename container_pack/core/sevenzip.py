"""7-Zip (``.7z``) archives.

Written from the public 7z format documentation of the LZMA SDK
(``DOC/7zFormat.txt`` and ``DOC/Methods.txt``, public domain).  The 32-byte
signature header points at the next header (CRC-checked).  That header is
either a plain ``kHeader`` or a ``kEncodedHeader`` whose streams info
describes a compressed (and possibly encrypted, ``-mhe=on``) copy of the real
header.

A folder is a small graph of coders: each coder has one output and one or
more inputs, which are either packed streams or other coders' outputs.  The
graph is evaluated recursively from the folder's single unbound output, so
any combination works -- including BCJ2's four inputs and filters in front
of any coder.

Supported coders: Copy, LZMA, LZMA2, Deflate, Deflate64, BZip2, BCJ2, the
branch converters BCJ (x86), PPC, IA64, ARM, ARMT and SPARC, Delta,
SWAP2/SWAP4 and 7zAES (AES-256-CBC with the SHA-256 key derivation; a
password must be supplied).  PPMd and the ARM64 and RISC-V filters are
listed but not decoded: no public specification defines them apart from
their reference source code, which this plugin does not copy.  Decompressed
bytes are charged to the budget once; size-preserving filters and
decryption are not charged again.  LZMA dictionaries are bounded so a forged
header cannot make the decoder allocate gigabytes.  Packed stream, folder
and file CRC-32s are verified; mismatches are noted.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field
from itertools import accumulate
from types import MappingProxyType
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import aes, decompress, filters
from .errors import LimitError, ParseError, PasswordRequired
from .limits import DEFAULT_MAX_DECOMP, MAX_ENTRIES, Budget, Collector, check_cancelled
from .model import Entry
from .names import normalize, printable, utf16le
from .reader import ByteReader, as_bytes, take

__all__ = ["NAME", "TITLE", "detect", "extract", "info", "read_archive", "Archive", "SIGNATURE", "method_name",
           "derive_key"]

NAME = "7z"
TITLE = "7-Zip archive"

SIGNATURE = b"7z\xbc\xaf\x27\x1c"
SIGNATURE_HEADER_SIZE = 32
MAX_HEADER_NESTING = 4
MAX_CODERS = 64
#: 7-Zip refuses AES key derivations above 2**24 SHA-256 rounds; so do we.
MAX_AES_CYCLES = 24

K_END = 0x00
K_HEADER = 0x01
K_ARCHIVE_PROPERTIES = 0x02
K_ADDITIONAL_STREAMS = 0x03
K_MAIN_STREAMS = 0x04
K_FILES_INFO = 0x05
K_PACK_INFO = 0x06
K_UNPACK_INFO = 0x07
K_SUBSTREAMS_INFO = 0x08
K_SIZE = 0x09
K_CRC = 0x0A
K_FOLDER = 0x0B
K_CODERS_UNPACK_SIZE = 0x0C
K_NUM_UNPACK_STREAM = 0x0D
K_EMPTY_STREAM = 0x0E
K_EMPTY_FILE = 0x0F
K_ANTI = 0x10
K_NAME = 0x11
K_CTIME = 0x12
K_ATIME = 0x13
K_MTIME = 0x14
K_WIN_ATTRIBUTES = 0x15
K_ENCODED_HEADER = 0x17
K_DUMMY = 0x19

M_COPY = b"\x00"
M_DELTA = b"\x03"
M_X86 = b"\x03\x03\x01\x03"
M_PPC = b"\x03\x03\x02\x05"
M_IA64 = b"\x03\x03\x04\x01"
M_ARM = b"\x03\x03\x05\x01"
M_ARMT = b"\x03\x03\x07\x01"
M_SPARC = b"\x03\x03\x08\x05"
M_ARM64 = b"\x0a"
M_RISCV = b"\x0b"
M_SWAP2 = b"\x02\x03\x02"
M_SWAP4 = b"\x02\x03\x04"
M_LZMA = b"\x03\x01\x01"
M_LZMA2 = b"\x21"
M_DEFLATE = b"\x04\x01\x08"
M_DEFLATE64 = b"\x04\x01\x09"
M_BZIP2 = b"\x04\x02\x02"
M_AES = b"\x06\xf1\x07\x01"
M_BCJ2 = b"\x03\x03\x01\x1b"
M_PPMD = b"\x03\x04\x01"

_METHOD_NAMES = MappingProxyType({
    M_COPY: "Copy", M_DELTA: "Delta", M_X86: "BCJ", M_PPC: "PPC", M_IA64: "IA64", M_ARM: "ARM",
    M_ARMT: "ARMT", M_SPARC: "SPARC", M_ARM64: "ARM64", M_RISCV: "RISCV", M_SWAP2: "SWAP2", M_SWAP4: "SWAP4",
    M_LZMA: "LZMA", M_LZMA2: "LZMA2", M_DEFLATE: "Deflate", M_DEFLATE64: "Deflate64", M_BZIP2: "BZip2",
    M_AES: "7zAES", M_BCJ2: "BCJ2", M_PPMD: "PPMd",
    b"\x04\xf7\x11\x01": "ZSTD", b"\x04\xf7\x11\x02": "Brotli", b"\x04\xf7\x11\x04": "LZ4",
    b"\x04\xf7\x11\x05": "LZ5", b"\x04\xf7\x11\x06": "Lizard",
})
_LIBLZMA_FILTERS = MappingProxyType({
    M_X86: "x86", M_PPC: "powerpc", M_IA64: "ia64", M_ARM: "arm", M_ARMT: "armthumb", M_SPARC: "sparc",
})
_INPUTS = MappingProxyType({M_BCJ2: 4})

ATTR_READONLY = 0x01
ATTR_DIRECTORY = 0x10
ATTR_REPARSE_POINT = 0x400
ATTR_UNIX_EXTENSION = 0x8000
S_IFMT = 0o170000
S_IFLNK = 0o120000
S_IFREG = 0o100000
S_IFDIR = 0o040000
_SPECIAL_MODES = MappingProxyType({
    0o010000: "FIFO", 0o020000: "character device", 0o060000: "block device", 0o140000: "socket",
})
#: Seconds between 1601-01-01 (FILETIME epoch) and 1970-01-01.
_FILETIME_EPOCH = 11644473600
_REPARSE_SYMLINK = 0xA000000C
_REPARSE_MOUNT_POINT = 0xA0000003


def method_name(method: bytes) -> str:
    return _METHOD_NAMES.get(method, method.hex() or "empty")


class _Reader(ByteReader):
    """ByteReader with 7z's variable-length numbers, bit vectors and digests."""

    __slots__ = ()

    def number(self) -> int:
        first = self.u8()
        mask = 0x80
        value = 0
        for index in range(8):
            if not first & mask:
                return value | ((first & (mask - 1)) << (8 * index))
            value |= self.u8() << (8 * index)
            mask >>= 1
        return value

    def num(self, cap: int, what: str = "count") -> int:
        value = self.number()
        if value > cap:
            raise ParseError(f"{what} {value} exceeds the limit of {cap}")
        return value

    def bits(self, count: int) -> List[bool]:
        raw = self.read((count + 7) // 8)
        return [bool(raw[i >> 3] & (0x80 >> (i & 7))) for i in range(count)]

    def defined(self, count: int) -> List[bool]:
        return [True] * count if self.u8() else self.bits(count)

    def digests(self, count: int) -> List[Optional[int]]:
        return [self.u32() if present else None for present in self.defined(count)]

    def skip_data(self) -> None:
        size = self.number()
        if size > self.remaining:
            raise ParseError("property size runs past the end of the header")
        self.skip(size)

    def wait(self, wanted: int) -> None:
        while True:
            kind = self.number()
            if kind == wanted:
                return
            if kind == K_END:
                raise ParseError(f"missing header property {wanted:#04x}")
            self.skip_data()


@dataclass
class _Coder:
    method: bytes
    num_in: int
    props: bytes


@dataclass
class _Folder:
    coders: List[_Coder]
    bonds: List[Tuple[int, int]]  # (in-stream index, out-stream (coder) index)
    packed: List[int]  # in-stream indices fed by packed streams, in packed-stream order
    unpack_sizes: List[int] = field(default_factory=list)
    crc: Optional[int] = None

    def main_out(self) -> int:
        bound = {out for _in, out in self.bonds}
        mains = [index for index in range(len(self.coders)) if index not in bound]
        if len(mains) != 1:
            raise ParseError("folder has no single output stream")
        return mains[0]

    @property
    def unpack_size(self) -> int:
        return self.unpack_sizes[self.main_out()] if self.unpack_sizes else 0

    def methods(self) -> str:
        return "+".join(method_name(c.method) for c in self.coders)

    @property
    def encrypted(self) -> bool:
        return any(coder.method == M_AES for coder in self.coders)


@dataclass
class _Streams:
    pack_pos: int = 0
    pack_sizes: List[int] = field(default_factory=list)
    pack_crcs: List[Optional[int]] = field(default_factory=list)
    folders: List[_Folder] = field(default_factory=list)
    counts: List[int] = field(default_factory=list)
    sizes: List[int] = field(default_factory=list)
    crcs: List[Optional[int]] = field(default_factory=list)
    #: Prefix sums computed once (by :meth:`pack_streams`, after parsing): the first packed stream of
    #: every folder, and the start of every packed stream relative to ``pack_pos``.
    _first: List[int] = field(default_factory=list, repr=False, compare=False)
    _starts: List[int] = field(default_factory=list, repr=False, compare=False)

    def pack_streams(self, folder_index: int) -> List[Tuple[int, int, Optional[int]]]:
        """``(absolute offset, size, crc)`` of every packed stream a folder reads."""
        if len(self._first) != len(self.folders) + 1:
            self._first = [0] + list(accumulate(len(f.packed) for f in self.folders))
            self._starts = [0] + list(accumulate(self.pack_sizes))
        first = self._first[folder_index]
        count = len(self.folders[folder_index].packed)
        if first + count > len(self.pack_sizes):
            raise ParseError(f"folder {folder_index} has no packed stream")
        starts = self._starts
        base = SIGNATURE_HEADER_SIZE + self.pack_pos
        return [(base + starts[first + k], self.pack_sizes[first + k],
                 self.pack_crcs[first + k] if first + k < len(self.pack_crcs) else None) for k in range(count)]

    def pack_offset(self, folder_index: int) -> Tuple[int, int]:
        """(absolute offset, size) of the first packed stream of a folder."""
        offset, size, _crc = self.pack_streams(folder_index)[0]
        return offset, size

    def substreams(self) -> List[Tuple[int, int, int, Optional[int]]]:
        """(folder, offset in folder, size, crc) for every unpacked stream, in order."""
        result = []
        index = 0
        for folder_index, count in enumerate(self.counts):
            offset = 0
            for _ in range(count):
                size = self.sizes[index]
                crc = self.crcs[index] if index < len(self.crcs) else None
                result.append((folder_index, offset, size, crc))
                offset += size
                index += 1
        return result


@dataclass
class _File:
    name: str
    has_stream: bool
    is_dir: bool = False
    anti: bool = False
    attributes: Optional[int] = None
    mtime: Optional[float] = None
    stream: Optional[Tuple[int, int, int, Optional[int]]] = None


@dataclass(frozen=True)
class Archive:
    version: Tuple[int, int]
    encoded_header: bool
    folders: Tuple[str, ...]  # method chain per folder
    solid: bool
    files: int
    encrypted_header: bool = False
    encrypted_data: bool = False


# -- header structures ---------------------------------------------------------


def _read_folder(reader: _Reader) -> _Folder:
    num_coders = reader.num(MAX_CODERS, "coders per folder")
    if num_coders == 0:
        raise ParseError("folder without coders")
    coders: List[_Coder] = []
    total_in = 0
    for _ in range(num_coders):
        flags = reader.u8()
        if flags & 0xC0:
            raise ParseError(f"unsupported coder flags {flags:#04x}")
        method = reader.read(flags & 0x0F)
        num_in = 1
        if flags & 0x10:
            num_in = reader.num(MAX_CODERS, "coder input streams")
            if reader.number() != 1:
                raise ParseError("coders with several output streams are not supported")
        props = b""
        if flags & 0x20:
            props = reader.read(reader.num(reader.remaining, "coder properties size"))
        total_in += num_in
        if total_in > MAX_CODERS:
            raise ParseError("too many coder streams in one folder")
        coders.append(_Coder(method, num_in, props))
    bonds = []
    for _ in range(num_coders - 1):
        in_index = reader.num(max(total_in - 1, 0), "bond input index")
        out_index = reader.num(num_coders - 1, "bond output index")
        bonds.append((in_index, out_index))
    num_packed = total_in - len(bonds)
    if num_packed < 1:
        raise ParseError("folder without packed streams")
    if num_packed == 1:
        # num_coders - 1 bonds cannot bind all num_coders inputs, so one is always free
        bound_inputs = {index for index, _out in bonds}
        packed = [index for index in range(total_in) if index not in bound_inputs][:1]
    else:
        packed = [reader.num(total_in - 1, "packed stream index") for _ in range(num_packed)]
    return _Folder(coders, bonds, packed)


def _read_substreams(reader: _Reader, streams: _Streams) -> None:
    folders = streams.folders
    counts = [1] * len(folders)
    kind = reader.number()
    while kind not in (K_CRC, K_SIZE, K_END):
        if kind == K_NUM_UNPACK_STREAM:
            counts = [reader.num(reader.remaining + 1, "streams per folder") for _ in folders]
        else:
            reader.skip_data()
        kind = reader.number()
    if sum(counts) > min(MAX_ENTRIES, reader.remaining + len(folders)):
        raise ParseError("substream count does not fit the header")
    sizes: List[int] = []
    if kind == K_SIZE:
        for folder, count in zip(folders, counts):
            if count == 0:
                continue
            used = 0
            for _ in range(count - 1):
                size = reader.number()
                used += size
                sizes.append(size)
            if used > folder.unpack_size:
                raise ParseError("substream sizes exceed the folder size")
            sizes.append(folder.unpack_size - used)
        kind = reader.number()
    else:
        for folder, count in zip(folders, counts):
            if count > 1:
                raise ParseError("several substreams without sizes")
            if count == 1:
                sizes.append(folder.unpack_size)
    need = sum(count for folder, count in zip(folders, counts) if not (count == 1 and folder.crc is not None))
    crcs: Optional[List[Optional[int]]] = None
    while kind != K_END:
        if kind == K_CRC:
            digests = iter(reader.digests(need))
            crcs = []
            for folder, count in zip(folders, counts):
                if count == 1 and folder.crc is not None:
                    crcs.append(folder.crc)
                else:
                    crcs.extend(next(digests) for _ in range(count))
        else:
            reader.skip_data()
        kind = reader.number()
    if crcs is None:
        crcs = []
        for folder, count in zip(folders, counts):
            crcs.extend([folder.crc] if count == 1 else [None] * count)
    streams.counts = counts
    streams.sizes = sizes
    streams.crcs = crcs


def _read_streams(reader: _Reader) -> _Streams:
    streams = _Streams()
    kind = reader.number()
    if kind == K_PACK_INFO:
        streams.pack_pos = reader.number()
        # each size takes at least one byte; 4x the entry limit leaves room for BCJ2's 4 streams per folder
        count = reader.num(min(4 * MAX_ENTRIES, reader.remaining), "packed streams")
        reader.wait(K_SIZE)
        pack_sizes: List[int] = []
        for index in range(count):
            if not index & 0xFFF:
                check_cancelled()
            pack_sizes.append(reader.number())
        streams.pack_sizes = pack_sizes
        while True:
            sub = reader.number()
            if sub == K_END:
                break
            if sub == K_CRC:
                streams.pack_crcs = reader.digests(count)
                continue
            reader.skip_data()
        kind = reader.number()
    if kind == K_UNPACK_INFO:
        reader.wait(K_FOLDER)
        # a folder takes at least two header bytes (number of coders and the first coder's flags)
        count = reader.num(min(MAX_ENTRIES, reader.remaining // 2), "folders")
        if reader.u8():
            raise ParseError("external folder definitions are not supported")
        folders: List[_Folder] = []
        for index in range(count):
            if not index & 0xFFF:
                check_cancelled()
            folders.append(_read_folder(reader))
        streams.folders = folders
        reader.wait(K_CODERS_UNPACK_SIZE)
        for folder in streams.folders:
            folder.unpack_sizes = [reader.number() for _ in folder.coders]
        while True:
            sub = reader.number()
            if sub == K_END:
                break
            if sub == K_CRC:
                for folder, crc in zip(streams.folders, reader.digests(len(streams.folders))):
                    folder.crc = crc
                continue
            reader.skip_data()
        kind = reader.number()
    if kind == K_SUBSTREAMS_INFO:
        _read_substreams(reader, streams)
        kind = reader.number()
    else:
        streams.counts = [1] * len(streams.folders)
        streams.sizes = [folder.unpack_size for folder in streams.folders]
        streams.crcs = [folder.crc for folder in streams.folders]
    if kind != K_END:
        raise ParseError(f"unexpected property {kind:#04x} in streams info")
    return streams


def _names(raw: bytes, count: int) -> List[str]:
    if len(raw) % 2:
        raise ParseError("file names have an odd byte length")
    parts = raw.decode("utf-16-le", errors="replace").split("\x00")
    if len(parts) - 1 < count:
        raise ParseError(f"header holds {len(parts) - 1} names for {count} files")
    return parts[:count]


def _filetime(value: int) -> Optional[float]:
    """FILETIME (100 ns ticks since 1601) as POSIX seconds, or ``None`` when zero or absurd."""
    if value == 0:
        return None
    seconds = value / 10_000_000 - _FILETIME_EPOCH
    if not -62135596800 <= seconds <= 253402300799:  # years 1-9999
        return None
    return seconds


def _read_files(reader: _Reader, header_size: int) -> List[_File]:
    count = reader.num(min(MAX_ENTRIES, 8 * header_size + 8), "files")
    empty_stream = [False] * count
    empty_count = 0  # sum(empty_stream), counted once: a header may repeat kEmptyFile/kAnti many times
    empty_file: List[bool] = []
    anti: List[bool] = []
    names: Optional[List[str]] = None
    attributes: List[Optional[int]] = [None] * count
    mtimes: List[Optional[float]] = [None] * count
    properties = 0
    while True:
        properties += 1
        if not properties & 0xFFF:
            check_cancelled()
        kind = reader.number()
        if kind == K_END:
            break
        size = reader.num(reader.remaining, "property size")
        prop = reader.sub(reader.tell(), size)
        reader.skip(size)
        if kind == K_EMPTY_STREAM:
            empty_stream = prop.bits(count)
            empty_count = sum(empty_stream)
            empty_file = []
            anti = []
        elif kind == K_EMPTY_FILE:
            empty_file = prop.bits(empty_count)
        elif kind == K_ANTI:
            anti = prop.bits(empty_count)
        elif kind == K_NAME:
            if prop.u8():
                raise ParseError("external file names are not supported")
            names = _names(prop.rest(), count)
        elif kind == K_WIN_ATTRIBUTES:
            defined = prop.defined(count)
            if prop.u8():
                raise ParseError("external attributes are not supported")
            attributes = [prop.u32() if present else None for present in defined]
        elif kind == K_MTIME:
            defined = prop.defined(count)
            if prop.u8():
                raise ParseError("external times are not supported")
            mtimes = [_filetime(prop.u64()) if present else None for present in defined]
    files: List[_File] = []
    empty_index = 0
    for index in range(count):
        name = normalize(names[index], backslash=True) if names is not None else ""
        name = name or f"file_{index}"
        if not empty_stream[index]:
            files.append(_File(name, True, attributes=attributes[index], mtime=mtimes[index]))
            continue
        is_empty_file = empty_index < len(empty_file) and empty_file[empty_index]
        is_anti = empty_index < len(anti) and anti[empty_index]
        empty_index += 1
        attr = attributes[index]
        is_dir = not is_empty_file or (attr is not None and bool(attr & ATTR_DIRECTORY))
        files.append(_File(name, False, is_dir=is_dir, anti=is_anti, attributes=attr, mtime=mtimes[index]))
    return files


# -- 7zAES ---------------------------------------------------------------------------


def _aes_props(props: bytes) -> Tuple[int, bytes, bytes]:
    """``(NumCyclesPower, salt, iv)`` from 7zAES coder properties."""
    if not props:
        raise ParseError("7zAES coder has no properties")
    first = props[0]
    cycles = first & 0x3F
    if not first & 0xC0:
        return cycles, b"", bytes(16)
    if len(props) < 2:
        raise ParseError("invalid 7zAES properties")
    second = props[1]
    salt_size = ((first >> 7) & 1) + (second >> 4)
    iv_size = ((first >> 6) & 1) + (second & 0x0F)
    if 2 + salt_size + iv_size > len(props):
        raise ParseError("invalid 7zAES properties")
    salt = props[2:2 + salt_size]
    iv = props[2 + salt_size:2 + salt_size + iv_size]
    return cycles, salt, iv + bytes(16 - len(iv))


def derive_key(password: str, salt: bytes, cycles: int) -> bytes:
    """7-Zip's AES-256 key: SHA-256 over 2**cycles rounds of ``salt + UTF-16LE(password) + counter``."""
    secret = password.encode("utf-16-le", errors="surrogatepass")
    if cycles == 0x3F:
        return (salt + secret + bytes(32))[:32]
    if cycles > MAX_AES_CYCLES:
        raise ParseError(f"7zAES key derivation with 2^{cycles} rounds is not supported")
    digest = hashlib.sha256()
    prefix = salt + secret
    total = 1 << cycles
    pack = struct.Struct("<Q").pack
    for start in range(0, total, 4096):
        check_cancelled()
        digest.update(b"".join(prefix + pack(i) for i in range(start, min(total, start + 4096))))
    return digest.digest()


class _Keys:
    """Per-extraction password and derived-key cache (key derivation is deliberately slow)."""

    def __init__(self, password: Optional[str]) -> None:
        self.password = password
        self._cache: Dict[Tuple[int, bytes], bytes] = {}

    def key(self, cycles: int, salt: bytes) -> bytes:
        if self.password is None:
            raise PasswordRequired("the data is encrypted; a password is required")
        cached = self._cache.get((cycles, salt))
        if cached is None:
            cached = derive_key(self.password, salt, cycles)
            self._cache[(cycles, salt)] = cached
        return cached


# -- decoding --------------------------------------------------------------------


def _start(coder: _Coder) -> int:
    """Optional 4-byte start offset of a branch converter."""
    if len(coder.props) == 4:
        return struct.unpack("<I", coder.props)[0]
    if coder.props:
        raise ParseError(f"invalid {method_name(coder.method)} properties")
    return 0


_SUPPORTED = frozenset([M_COPY, M_LZMA, M_LZMA2, M_DEFLATE, M_DEFLATE64, M_BZIP2, M_AES, M_BCJ2, M_DELTA,
                        M_SWAP2, M_SWAP4]) | frozenset(_LIBLZMA_FILTERS)


def _validate(coder: _Coder) -> None:
    """Reject an unsupported method or malformed properties before anything is decoded."""
    method = coder.method
    if method not in _SUPPORTED:
        raise ParseError(f"method {method_name(method)} is not supported")
    expected = _INPUTS.get(method, 1)
    if coder.num_in != expected:
        raise ParseError(f"{method_name(method)} coder with {coder.num_in} inputs is not supported")
    if method == M_DELTA and len(coder.props) != 1:
        raise ParseError("invalid Delta properties")
    if method in _LIBLZMA_FILTERS and len(coder.props) not in (0, 4):
        raise ParseError(f"invalid {method_name(method)} properties")
    if method == M_LZMA:
        decompress.lzma1_options(coder.props, 4096)
    elif method == M_LZMA2:
        if len(coder.props) != 1:
            raise ParseError("invalid LZMA2 properties")
        decompress.lzma2_options(coder.props[0], 4096)
    elif method == M_AES:
        _aes_props(coder.props)


def _run_coder(coder: _Coder, inputs: Sequence[bytes], size: int, budget: Budget, keys: _Keys,
               what: str) -> bytes:
    method = coder.method
    expected = _INPUTS.get(method, 1)
    if coder.num_in != expected or len(inputs) != expected:
        raise ParseError(f"{method_name(method)} coder with {coder.num_in} inputs is not supported")
    if method == M_BCJ2:
        return filters.bcj2_decode(inputs[0], inputs[1], inputs[2], inputs[3], size, what)
    source = inputs[0]
    if method == M_COPY:
        if len(source) < size:
            raise ParseError(f"{what}: stored data is shorter than {size} bytes")
        return source[:size]
    # liblzma allocates the whole dictionary up front: never larger than what the budget lets the decoder produce
    dict_cap = min(size, budget.inflate_room + 1)
    if method == M_LZMA:
        out, _complete = decompress.lzma_raw(source, size, budget, [decompress.lzma1_options(coder.props, dict_cap)],
                                             what, truncate=True)
        if len(out) != size:
            raise ParseError(f"{what}: LZMA data ends after {len(out)} of {size} bytes")
        return out
    if method == M_LZMA2:
        if len(coder.props) != 1:
            raise ParseError("invalid LZMA2 properties")
        out, _complete = decompress.lzma_raw(source, size, budget,
                                             [decompress.lzma2_options(coder.props[0], dict_cap)], what)
        return out
    if method == M_DEFLATE:
        return decompress.inflate(source, size, budget, what, wbits=-15)[0]
    if method == M_DEFLATE64:
        return decompress.deflate64(source, size, budget, what)[0]
    if method == M_BZIP2:
        return decompress.bzip2(source, size, budget, what)[0]
    if method == M_AES:
        cycles, salt, iv = _aes_props(coder.props)
        # CBC: a prefix of whole blocks decrypts to the same leading plaintext, so only decrypt what is needed
        needed = -(-size // aes.BLOCK) * aes.BLOCK
        plain = aes.cbc_decrypt(keys.key(cycles, salt), iv, source[:needed])
        if len(plain) < size:
            raise ParseError(f"{what}: encrypted data is shorter than {size} bytes")
        return plain[:size]
    # size-preserving filters: the output is as long as the input
    if len(source) < size:
        raise ParseError(f"{what}: filter input is shorter than {size} bytes")
    body = source[:size]
    name = _LIBLZMA_FILTERS.get(method)
    if name is not None:
        return filters.lzma_filter(name, body, _start(coder), what)
    if method == M_DELTA:
        if len(coder.props) != 1:
            raise ParseError("invalid Delta properties")
        return filters.delta(body, coder.props[0] + 1, what)
    if method in (M_SWAP2, M_SWAP4):
        return filters.swap(body, 2 if method == M_SWAP2 else 4)
    raise ParseError(f"method {method_name(method)} is not supported")


def _check_graph(folder: _Folder, first_input: Sequence[int], bound: Dict[int, int],
                 packed_by_input: Dict[int, int]) -> None:
    """Every coder must be reachable from the folder's output, without loops, and every input connected."""
    seen: Set[int] = set()
    pending = [(folder.main_out(), 0)]
    while pending:
        index, depth = pending.pop()
        if index in seen or depth > len(folder.coders):
            raise ParseError("coder bonds form a loop")
        seen.add(index)
        for slot in range(folder.coders[index].num_in):
            in_index = first_input[index] + slot
            if in_index in bound:
                pending.append((bound[in_index], depth + 1))
            elif in_index not in packed_by_input:
                raise ParseError(f"coder input {in_index} is not connected")
    if len(seen) != len(folder.coders):
        raise ParseError(f"coder graph {folder.methods()} has unused coders")


def _decode_folder(data: bytes, streams: _Streams, index: int, budget: Budget, keys: _Keys,
                   notes: Optional[List[str]] = None) -> bytes:
    folder = streams.folders[index]
    what = f"folder {index} ({folder.methods()})"
    packed_streams = streams.pack_streams(index)
    first_input: List[int] = []
    total = 0
    for coder in folder.coders:
        first_input.append(total)
        total += coder.num_in
    bound = dict(folder.bonds)
    packed_by_input = {in_index: k for k, in_index in enumerate(folder.packed)}
    active: Set[int] = set()

    def produce(coder_index: int) -> bytes:
        if coder_index in active or len(active) > MAX_CODERS:
            raise ParseError("coder bonds form a loop")
        active.add(coder_index)
        coder = folder.coders[coder_index]
        inputs = []
        for slot in range(coder.num_in):
            in_index = first_input[coder_index] + slot
            if in_index in bound:
                inputs.append(produce(bound[in_index]))
            elif in_index in packed_by_input:
                offset, size, crc = packed_streams[packed_by_input[in_index]]
                blob = take(data, offset, size, f"folder {index} packed stream")
                if crc is not None and zlib.crc32(blob) != crc and notes is not None:
                    notes.append("packed stream CRC32 mismatch")
                inputs.append(blob)
            else:
                raise ParseError(f"{what}: coder input {in_index} is not connected")
        out = _run_coder(coder, inputs, folder.unpack_sizes[coder_index], budget, keys, what)
        active.discard(coder_index)
        return out

    for coder in folder.coders:
        _validate(coder)
    _check_graph(folder, first_input, bound, packed_by_input)
    out = produce(folder.main_out())
    size = folder.unpack_size
    if len(out) != size:
        raise ParseError(f"{what}: decoded {len(out)} of {size} bytes")
    return out


def _signature_header(data: bytes) -> Tuple[Tuple[int, int], bytes]:
    if len(data) < SIGNATURE_HEADER_SIZE or data[:6] != SIGNATURE:
        raise ParseError("not a 7z archive (bad signature)")
    major, minor = data[6], data[7]
    if major != 0:
        raise ParseError(f"unsupported 7z format version {major}.{minor}")
    start_crc, next_offset, next_size, next_crc = struct.unpack_from("<IQQI", data, 8)
    if zlib.crc32(data[12:32]) != start_crc:
        raise ParseError("signature header CRC mismatch")
    start = SIGNATURE_HEADER_SIZE + next_offset
    header = take(data, start, next_size, "next header")
    if next_size and zlib.crc32(header) != next_crc:
        raise ParseError("header CRC mismatch")
    return (major, minor), header


def _load_header(data: bytes, raw: bytes, budget: Budget, keys: _Keys) -> Tuple[_Reader, bool, bool]:
    reader = _Reader(raw)
    encoded = encrypted = False
    for _ in range(MAX_HEADER_NESTING):
        kind = reader.number()
        if kind == K_HEADER:
            return reader, encoded, encrypted
        if kind != K_ENCODED_HEADER:
            raise ParseError(f"unknown header type {kind:#04x}")
        encoded = True
        streams = _read_streams(reader)
        if not streams.folders:
            raise ParseError("encoded header without folders")
        folder = streams.folders[0]
        encrypted = encrypted or folder.encrypted
        if folder.encrypted and keys.password is None:
            raise PasswordRequired("the archive header is encrypted; a password is required to list the files")
        try:
            decoded = _decode_folder(data, streams, 0, budget, keys)
        except LimitError:
            raise
        except ParseError as exc:
            if folder.encrypted:
                raise PasswordRequired(f"wrong password (the encrypted header could not be decoded: {exc})") from None
            raise
        if folder.crc is not None and zlib.crc32(decoded) != folder.crc:
            if folder.encrypted:
                raise PasswordRequired("wrong password (the decrypted header fails its CRC check)")
            raise ParseError("encoded header CRC mismatch")
        reader = _Reader(decoded)
    raise ParseError("too many nested header encodings")


@dataclass
class _Parsed:
    version: Tuple[int, int]
    encoded: bool
    encrypted_header: bool
    streams: _Streams
    files: List[_File]


def _parse(data: bytes, budget: Budget, keys: _Keys) -> _Parsed:
    version, raw = _signature_header(data)
    if not raw:
        return _Parsed(version, False, False, _Streams(), [])
    reader, encoded, encrypted = _load_header(data, raw, budget, keys)
    kind = reader.number()
    if kind == K_ARCHIVE_PROPERTIES:
        while reader.number() != K_END:
            reader.skip_data()
        kind = reader.number()
    if kind == K_ADDITIONAL_STREAMS:
        _read_streams(reader)
        kind = reader.number()
    streams = _Streams()
    if kind == K_MAIN_STREAMS:
        streams = _read_streams(reader)
        kind = reader.number()
    files: List[_File] = []
    if kind == K_FILES_INFO:
        files = _read_files(reader, reader.size)
        kind = reader.number()
    if kind != K_END:
        raise ParseError(f"unexpected property {kind:#04x} in header")
    substreams = iter(streams.substreams())
    for item in files:
        if item.has_stream:
            item.stream = next(substreams, None)
    return _Parsed(version, encoded, encrypted, streams, files)


def read_archive(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP, *, password: Optional[str] = None) -> Archive:
    """Summary of the archive structure (decodes the header only)."""
    data = as_bytes(data)
    parsed = _parse(data, Budget(max_decomp), _Keys(password))
    folders = parsed.streams.folders
    return Archive(parsed.version, parsed.encoded, tuple(f.methods() for f in folders),
                   any(count > 1 for count in parsed.streams.counts), len(parsed.files),
                   parsed.encrypted_header, any(f.encrypted for f in folders))


def detect(data: bytes) -> bool:
    try:
        data = as_bytes(data)
    except TypeError:
        return False
    return len(data) >= SIGNATURE_HEADER_SIZE and data[:6] == SIGNATURE and data[6] == 0


def _reparse_target(blob: bytes) -> str:
    """The print name of a Windows symbolic-link or junction reparse buffer (empty when unknown)."""
    if len(blob) < 16:
        return ""
    tag, _length, _reserved = struct.unpack_from("<IHH", blob)
    if tag not in (_REPARSE_SYMLINK, _REPARSE_MOUNT_POINT):
        return ""
    sub_off, sub_len, print_off, print_len = struct.unpack_from("<HHHH", blob, 8)
    base = 16 + (4 if tag == _REPARSE_SYMLINK else 0)
    for off, length in ((print_off, print_len), (sub_off, sub_len)):
        start = base + off
        if length and start + length <= len(blob):
            return utf16le(blob[start:start + length])
    return ""


def extract(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP, *, password: Optional[str] = None) -> List[Entry]:
    """Every file of the archive (directories and anti-items are skipped).

    Encrypted folders need *password*; without it their files are listed
    with ``needs_password`` set, and an encrypted header raises
    :class:`~.errors.PasswordRequired`.
    """
    data = as_bytes(data)
    budget = Budget(max_decomp)
    keys = _Keys(password)
    parsed = _parse(data, budget, keys)
    streams, files = parsed.streams, parsed.files
    sink = Collector(budget, len(files) + 1)
    current = -1
    folder_data: Optional[bytes] = None
    problem = ""
    locked = False
    folder_notes: List[str] = []
    for item in files:
        if item.anti:
            continue
        if not item.has_stream and item.is_dir:
            if item.attributes is not None and item.attributes & ATTR_REPARSE_POINT:
                sink.fail(item.name + "/", "Windows reparse point (directory junction or link); not recreated",
                          mtime=item.mtime)
            else:
                sink.directory(item.name, item.mtime)
            continue
        mode = (item.attributes >> 16) & 0xFFFF if item.attributes is not None and \
            item.attributes & ATTR_UNIX_EXTENSION else None
        if mode is not None and mode & S_IFMT in _SPECIAL_MODES:
            sink.fail(item.name, _SPECIAL_MODES[mode & S_IFMT], mtime=item.mtime)
            continue
        if not item.has_stream:
            sink.add(item.name, b"", mtime=item.mtime, mode=mode & 0o7777 if mode is not None else None)
            continue
        if item.stream is None:
            sink.fail(item.name, "header lists no data stream for this file")
            continue
        folder_index, offset, size, crc = item.stream
        folder = streams.folders[folder_index]
        if folder_index != current:
            current = folder_index
            folder_notes = []
            locked = False
            try:
                folder_data = _decode_folder(data, streams, folder_index, budget, keys, folder_notes)
                problem = ""
            except PasswordRequired as exc:
                folder_data = None
                problem = str(exc)
                locked = True
            except LimitError:
                raise
            except ParseError as exc:
                folder_data = None
                problem = str(exc)
                if folder.encrypted:
                    problem = f"wrong password or corrupt data ({exc})"
                    locked = True
        if folder_data is None:
            sink.fail(item.name, problem, declared_size=size, needs_password=locked, mtime=item.mtime)
            continue
        if offset + size > len(folder_data):  # pragma: no cover - substream sizes were checked to sum to it
            sink.fail(item.name, f"stream runs past the end of folder {folder_index}", declared_size=size)
            continue
        blob = folder_data[offset:offset + size]
        bad_crc = crc is not None and zlib.crc32(blob) != crc
        if bad_crc and folder.encrypted:
            sink.fail(item.name, "wrong password (CRC32 mismatch after decryption)", declared_size=size,
                      needs_password=True, mtime=item.mtime)
            continue
        attr = item.attributes
        if mode is not None and mode & S_IFMT == S_IFLNK:
            sink.fail(item.name, f"symbolic link to {printable(blob.decode('utf-8', errors='replace'))}",
                      mtime=item.mtime)
            continue
        if attr is not None and attr & ATTR_REPARSE_POINT:
            target = _reparse_target(blob)
            sink.fail(item.name, "Windows reparse point (symbolic link or junction)"
                      + (f" to {printable(target)}" if target else ""), mtime=item.mtime)
            continue
        notes = list(dict.fromkeys(folder_notes))
        if bad_crc:
            notes.insert(0, "CRC32 mismatch")
        location = None
        if len(folder.coders) == 1 and folder.coders[0].method == M_COPY:
            location = streams.pack_offset(folder_index)[0] + offset
        permissions = mode & 0o7777 if mode is not None else (
            0o444 if attr is not None and attr & ATTR_READONLY else None)
        sink.add(item.name, blob, location, "; ".join(notes), mtime=item.mtime, mode=permissions)
    return sink.entries


def info(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP, *, password: Optional[str] = None) -> List[Tuple[str, str]]:
    try:
        archive = read_archive(data, max_decomp, password=password)
    except PasswordRequired:
        version, _raw = _signature_header(as_bytes(data))
        return [
            ("Format version", f"{version[0]}.{version[1]}"),
            ("Encrypted header", "yes (the file list needs the password)"),
        ]
    methods = sorted(set(archive.folders))
    rows = [
        ("Format version", f"{archive.version[0]}.{archive.version[1]}"),
        ("Files", str(archive.files)),
        ("Folders", str(len(archive.folders))),
        ("Coders", ", ".join(methods) or "none"),
        ("Solid", "yes" if archive.solid else "no"),
        ("Encoded header", "yes" if archive.encoded_header else "no"),
    ]
    if archive.encrypted_header or archive.encrypted_data:
        rows.append(("Encryption", "AES-256" + (" (header and data)" if archive.encrypted_header else " (data)")))
    return rows
