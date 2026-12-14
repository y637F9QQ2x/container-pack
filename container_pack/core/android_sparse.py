"""Android sparse images (``img2simg`` / ``simg2img`` format).

The format is the one AOSP's libsparse defines (``sparse_format.h``,
Apache-2.0); no AOSP code is used.  A 28-byte file header is followed by
``total_chunks`` chunks, each with a 12-byte header:

* ``0xCAC1`` RAW: ``chunk_sz * blk_sz`` literal bytes follow
* ``0xCAC2`` FILL: a 4-byte pattern repeated over ``chunk_sz`` blocks
* ``0xCAC3`` DONT_CARE: ``chunk_sz`` blocks of unspecified content (zeros here)
* ``0xCAC4`` CRC32: CRC-32 of all output so far (checked; a mismatch is noted)

The single entry is the expanded image, ``total_blks * blk_sz`` bytes.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from typing import List, Tuple, Union

from .errors import ParseError
from .limits import DEFAULT_MAX_DECOMP, Budget, Collector, check_cancelled, size_text
from .model import Entry
from .reader import as_bytes

__all__ = ["NAME", "TITLE", "detect", "extract", "info", "parse_header", "SparseHeader", "IMAGE_NAME"]

NAME = "android-sparse"
TITLE = "Android sparse image"
IMAGE_NAME = "image.raw"

MAGIC = 0xED26FF3A
CHUNK_RAW = 0xCAC1
CHUNK_FILL = 0xCAC2
CHUNK_DONT_CARE = 0xCAC3
CHUNK_CRC32 = 0xCAC4

FILE_HEADER_SIZE = 28
CHUNK_HEADER_SIZE = 12

_HEADER = struct.Struct("<IHHHHIIII")
_CHUNK = struct.Struct("<HHII")


@dataclass(frozen=True)
class SparseHeader:
    major: int
    minor: int
    file_hdr_sz: int
    chunk_hdr_sz: int
    blk_sz: int
    total_blks: int
    total_chunks: int
    image_checksum: int

    @property
    def image_size(self) -> int:
        return self.blk_sz * self.total_blks


def parse_header(data: bytes) -> SparseHeader:
    data = as_bytes(data)
    if len(data) < FILE_HEADER_SIZE:
        raise ParseError("truncated sparse image header")
    magic, major, minor, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, checksum = _HEADER.unpack_from(data)
    if magic != MAGIC:
        raise ParseError("not an Android sparse image (bad magic)")
    if major != 1:
        raise ParseError(f"unsupported sparse image major version {major}")
    if file_hdr_sz < FILE_HEADER_SIZE or chunk_hdr_sz < CHUNK_HEADER_SIZE:
        raise ParseError("sparse header sizes are smaller than the format minimum")
    if file_hdr_sz > len(data):
        raise ParseError("truncated sparse image header")
    if blk_sz == 0 or blk_sz % 4:
        raise ParseError(f"invalid sparse block size {blk_sz}")
    return SparseHeader(major, minor, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, checksum)


def detect(data: bytes) -> bool:
    try:
        parse_header(data)
    except (ParseError, TypeError):
        return False
    return True


def extract(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP) -> List[Entry]:
    """Expand the sparse image into one raw image entry."""
    data = as_bytes(data)
    budget = Budget(max_decomp)
    header = parse_header(data)
    image_size = header.image_size
    budget.require_output(image_size, IMAGE_NAME)

    view = memoryview(data)
    parts: List[Union[bytes, memoryview]] = []
    notes: List[str] = []
    produced = 0  # bytes of output described so far
    crc = 0
    crc_index = 0  # parts already folded into ``crc``
    pos = header.file_hdr_sz
    for index in range(header.total_chunks):
        if not (index + 1) & 0xFFF:
            check_cancelled()
        if pos + header.chunk_hdr_sz > len(data):
            notes.append(f"truncated after {index} of {header.total_chunks} chunks")
            break
        chunk_type, _reserved, chunk_blocks, total_sz = _CHUNK.unpack_from(data, pos)
        body = pos + header.chunk_hdr_sz
        if total_sz < header.chunk_hdr_sz or total_sz > len(data) - pos:
            notes.append(f"chunk {index}: size {total_sz} is invalid or runs past the end of the file")
            break
        payload = total_sz - header.chunk_hdr_sz
        if chunk_type == CHUNK_CRC32:
            if payload < 4:
                notes.append(f"chunk {index}: CRC32 chunk without a checksum")
                break
            for part in parts[crc_index:]:
                crc = zlib.crc32(part, crc)
            crc_index = len(parts)
            expected = struct.unpack_from("<I", data, body)[0]
            if crc != expected:
                notes.append(f"CRC32 mismatch at chunk {index} (stored {expected:#010x}, computed {crc:#010x})")
            pos += total_sz
            continue
        length = chunk_blocks * header.blk_sz
        if length > image_size - produced:
            notes.append(f"chunk {index}: data runs past the {header.total_blks}-block image size")
            break
        if chunk_type == CHUNK_RAW:
            if payload != length:
                notes.append(f"chunk {index}: RAW chunk holds {payload} bytes, expected {length}")
                break
            if length:  # a zero-length chunk adds nothing (and must not cost a part each)
                parts.append(view[body:body + length])
        elif chunk_type == CHUNK_FILL:
            if payload < 4:
                notes.append(f"chunk {index}: FILL chunk without a pattern")
                break
            if length:
                parts.append(data[body:body + 4] * (length // 4))
        elif chunk_type == CHUNK_DONT_CARE:
            if length:
                parts.append(bytes(length))
        else:
            notes.append(f"chunk {index}: unknown chunk type {chunk_type:#06x}")
            break
        produced += length
        pos += total_sz
    if produced < image_size:
        notes.append(f"{image_size - produced} bytes not covered by chunks (zero-filled)")
        parts.append(bytes(image_size - produced))
    sink = Collector(budget, 1)
    sink.add(IMAGE_NAME, b"".join(parts), None, "; ".join(notes))
    return sink.entries


def info(data: bytes) -> List[Tuple[str, str]]:
    header = parse_header(data)
    return [
        ("Version", f"{header.major}.{header.minor}"),
        ("Block size", size_text(header.blk_sz)),
        ("Blocks", str(header.total_blks)),
        ("Chunks", str(header.total_chunks)),
        ("Expanded size", size_text(header.image_size)),
        ("Image checksum field", f"{header.image_checksum:#010x}"),
    ]
