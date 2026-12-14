"""Electron ASAR archives.

The layout is the one Electron's ``asar`` project (MIT) documents in its
README; no code from it is used.  The archive starts with two Chromium
pickles:

* bytes 0-7: a size pickle -- ``uint32 4`` (payload size) and ``uint32 header_size``;
* bytes 8-(8+header_size): the header pickle -- ``uint32 payload size``,
  ``int32 json_length`` and the UTF-8 JSON directory tree (padded to 4 bytes).

File data follows at ``8 + header_size``; each file node gives its ``offset``
(a decimal string) relative to that point and its ``size``.  Nodes flagged
``unpacked`` live outside the archive and ``link`` nodes are symbolic links;
both are listed with an error instead of data (a link whose target is a file
stored in the archive says so).  When a node carries an ``integrity``
record, the whole-file SHA-256 and the per-block hashes (``blockSize`` /
``blocks``, as Electron's ASAR integrity checking uses them) are verified and
the first mismatching block is named.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
from typing import Any, Dict, Iterator, List, Tuple

from .errors import ParseError
from .limits import DEFAULT_MAX_DECOMP, MAX_DEPTH, MAX_ENTRIES, Budget, Collector, check_cancelled, entry_cap, size_text
from .model import Entry
from .names import join, printable
from .reader import as_bytes

__all__ = ["NAME", "TITLE", "detect", "extract", "info", "read_header", "MAX_JSON_NESTING", "MAX_JSON_LENGTH",
           "MAX_JSON_CONTAINERS"]

NAME = "asar"
TITLE = "Electron ASAR archive"

#: JSON nesting accepted before ``json.loads`` is called (each directory level uses two).
MAX_JSON_NESTING = 2 * MAX_DEPTH + 16
#: Largest JSON header accepted (Electron headers are a few MiB); also bounds the one ``json.loads`` call.
MAX_JSON_LENGTH = 32 << 20
#: Objects and arrays accepted in the JSON header before ``json.loads`` is called.
MAX_JSON_CONTAINERS = 4 * MAX_ENTRIES

#: The bytes that matter for nesting: string quotes, escapes and brackets.
_SPECIAL = re.compile(rb'[\\"\[\]{}]')
_OFFSET = re.compile(r"[0-9]{1,20}")


def _layout(data: bytes) -> Tuple[int, int]:
    """``(json_length, data_base)`` after validating both pickles."""
    if len(data) < 16:
        raise ParseError("truncated ASAR header")
    size_payload, header_size, header_payload, json_length = struct.unpack_from("<IIIi", data, 0)
    if size_payload != 4:
        raise ParseError("not an ASAR archive (bad size pickle)")
    if header_size < 8 or header_size > len(data) - 8:
        raise ParseError(f"ASAR header size {header_size} does not fit the file")
    if header_payload > header_size - 4 or json_length < 0 or json_length > header_payload - 4:
        raise ParseError("inconsistent ASAR header pickle")
    return json_length, 8 + header_size


def _check_nesting(raw: bytes) -> None:
    """Reject headers that nest too deeply or hold too many containers, in one linear pass.

    Brackets inside JSON strings do not count.  Only single-byte matches are
    used (no general regex repeat), so the scan is linear in the header size
    and releases the GIL between matches.
    """
    depth = containers = 0
    in_string = False
    skip = -1  # the position right after a backslash inside a string (an escaped byte)
    for index, match in enumerate(_SPECIAL.finditer(raw), 1):
        if not index & 0xFFFF:  # a 32 MiB header can hold tens of millions of matches
            check_cancelled()
        pos = match.start()
        char = raw[pos]
        if in_string:
            if pos == skip:
                continue
            if char == 0x5C:  # backslash
                skip = pos + 1
            elif char == 0x22:  # closing quote
                in_string = False
            continue
        if char == 0x22:
            in_string = True
        elif char in (0x7B, 0x5B):  # { [
            depth += 1
            if depth > MAX_JSON_NESTING:
                raise ParseError(f"ASAR header nests deeper than {MAX_JSON_NESTING} levels")
            containers += 1
            if containers > MAX_JSON_CONTAINERS:
                raise ParseError(f"ASAR header has more than {MAX_JSON_CONTAINERS} objects and arrays")
        elif char in (0x7D, 0x5D):  # } ]
            depth -= 1


def read_header(data: bytes) -> Tuple[Dict[str, Any], int]:
    """The decoded JSON header and the absolute offset where file data starts."""
    data = as_bytes(data)
    json_length, base = _layout(data)
    if json_length > MAX_JSON_LENGTH:
        raise ParseError(f"ASAR header of {json_length} bytes is larger than the {MAX_JSON_LENGTH >> 20} MiB "
                         "this reader accepts")
    raw = data[16:16 + json_length]
    _check_nesting(raw)
    try:
        header = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ParseError(f"ASAR header is not valid JSON: {exc}") from None
    except MemoryError:
        raise ParseError("ASAR header is too large to decode") from None
    if not isinstance(header, dict) or not isinstance(header.get("files"), dict):
        raise ParseError("ASAR header has no 'files' object")
    return header, base


def detect(data: bytes) -> bool:
    try:
        data = as_bytes(data)
        json_length, _base = _layout(data)
    except (ParseError, TypeError):
        return False
    return json_length > 0 and data[16:17] == b"{"


def _walk(files: Dict[str, Any]) -> Iterator[Tuple[str, Any, int]]:
    """Pre-order ``(path, node, depth)`` over the tree, iteratively."""
    stack = [(iter(files.items()), "", 0)]
    while stack:
        items, prefix, depth = stack[-1]
        try:
            key, node = next(items)
        except StopIteration:
            stack.pop()
            continue
        path = join(prefix, str(key))
        yield path, node, depth
        if isinstance(node, dict) and isinstance(node.get("files"), dict) and depth + 1 <= MAX_DEPTH:
            stack.append((iter(node["files"].items()), path, depth + 1))


def _integer(value: Any) -> int:
    if isinstance(value, bool):
        raise ParseError("boolean where a number was expected")
    if isinstance(value, int):
        if value < 0:
            raise ParseError("negative value")
        return value
    if isinstance(value, str) and _OFFSET.fullmatch(value):
        return int(value)
    raise ParseError(f"invalid number {printable(repr(value), 40)}")


def extract(data: bytes, max_decomp: int = DEFAULT_MAX_DECOMP) -> List[Entry]:
    """Every file stored inside the archive, in header order."""
    data = as_bytes(data)
    budget = Budget(max_decomp)
    header, base = read_header(data)
    sink = Collector(budget, entry_cap(len(data), 8))
    for path, node, depth in _walk(header["files"]):
        if not isinstance(node, dict):
            sink.fail(path, "malformed header node")
            continue
        if "files" in node:
            if not isinstance(node["files"], dict):
                sink.fail(path + "/", "malformed directory node")
            elif depth + 1 > MAX_DEPTH:
                sink.fail(path + "/", f"directory nesting deeper than {MAX_DEPTH} levels")
            continue
        if "link" in node:
            link = str(node["link"])
            stored = _link_target(header["files"], link)
            sink.fail(path, f"symbolic link to {printable(link)}",
                      f"the target is stored in the archive as {printable(stored)}" if stored else "")
            continue
        if node.get("unpacked") is True:
            declared = node.get("size")
            sink.fail(path, "stored outside the archive (in the .asar.unpacked folder)",
                      declared_size=declared if isinstance(declared, int) and not isinstance(declared, bool)
                      and declared >= 0 else None)
            continue
        try:
            size = _integer(node.get("size", 0))
            offset = _integer(node.get("offset", "0"))
        except ParseError as exc:
            sink.fail(path, f"bad size/offset: {exc}")
            continue
        start = base + offset
        if start > len(data) or size > len(data) - start:
            sink.fail(path, f"data at {start:#x} (+{size:#x}) runs past the end of the archive")
            continue
        blob = data[start:start + size]
        note = _integrity(node.get("integrity"), blob)
        executable = node.get("executable") is True
        if executable:
            note = "; ".join(filter(None, [note, "executable"]))
        sink.add(path, blob, start, note, mode=0o755 if executable else None)
    return sink.entries


def _integrity(integrity: Any, blob: bytes) -> str:
    """Verify the whole-file hash and, when present, each ``blockSize`` chunk against ``blocks``."""
    if not isinstance(integrity, dict) or str(integrity.get("algorithm", "")).upper() != "SHA256":
        return ""
    notes = []
    expected = integrity.get("hash")
    if isinstance(expected, str) and hashlib.sha256(blob).hexdigest() != expected.lower():
        notes.append("integrity SHA-256 mismatch")
    block_size = integrity.get("blockSize")
    blocks = integrity.get("blocks")
    if isinstance(block_size, int) and not isinstance(block_size, bool) and block_size > 0 and isinstance(blocks, list):
        count = max(1, (len(blob) + block_size - 1) // block_size)
        if len(blocks) != count:
            notes.append(f"integrity lists {len(blocks)} blocks, the file has {count}")
        for index, digest in enumerate(blocks[:count]):
            chunk = blob[index * block_size:(index + 1) * block_size]
            if not isinstance(digest, str) or hashlib.sha256(chunk).hexdigest() != digest.lower():
                notes.append(f"integrity mismatch in block {index} (bytes {index * block_size}-"
                             f"{index * block_size + len(chunk) - 1})")
                break
    return "; ".join(notes)


def _link_target(files: Dict[str, Any], link: str) -> str:
    """The archive path a link node names, when that path is a file stored in the archive (else "")."""
    node: Any = {"files": files}
    parts = [part for part in link.replace("\\", "/").split("/") if part not in ("", ".")]
    if not parts or ".." in parts:
        return ""
    for part in parts:
        children = node.get("files") if isinstance(node, dict) else None
        if not isinstance(children, dict) or part not in children:
            return ""
        node = children[part]
    if isinstance(node, dict) and "files" not in node and "link" not in node and node.get("unpacked") is not True:
        return "/".join(parts)
    return ""


def info(data: bytes) -> List[Tuple[str, str]]:
    data = as_bytes(data)
    header, base = read_header(data)
    files = links = unpacked = directories = 0
    for _path, node, _depth in _walk(header["files"]):
        if not isinstance(node, dict):
            continue
        if "files" in node:
            directories += 1
        elif "link" in node:
            links += 1
        elif node.get("unpacked") is True:
            unpacked += 1
        else:
            files += 1
    return [
        ("Header size", size_text(base - 8)),
        ("Data offset", f"{base:#x}"),
        ("Files", str(files)),
        ("Directories", str(directories)),
        ("Symbolic links", str(links)),
        ("Unpacked files", str(unpacked)),
    ]
