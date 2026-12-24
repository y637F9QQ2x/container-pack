"""Safe, unique relative output paths for extracted entries.

Entry names come straight from untrusted containers.  Before they touch a
file system they are split on ``/`` and ``\\``, stripped of empty, ``.`` and
``..`` components (so nothing can escape the output directory), cleaned of
characters Windows rejects, kept clear of reserved device names, shortened
(in characters and in UTF-8 bytes), and finally made unique case-insensitively
(and normalization-insensitively), also against directories other entries
need.
"""

from __future__ import annotations

import posixpath
import unicodedata
from typing import Dict, List, Sequence, Set, Tuple

__all__ = ["MAX_COMPONENT", "MAX_COMPONENT_BYTES", "MAX_COMPONENTS", "sanitize_component", "split_name",
           "directory_path", "plan", "respell", "path_key"]

MAX_COMPONENT = 120
#: UTF-8 bytes per component (Linux and macOS allow 255; a ``~N`` suffix may still be added).
MAX_COMPONENT_BYTES = 240
MAX_COMPONENTS = 32
_ILLEGAL = frozenset('<>:"|?*\\/')
_RESERVED = frozenset(
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
    + [f"COM{i}" for i in range(10)]
    + [f"LPT{i}" for i in range(10)]
    + ["COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"]
)


def path_key(path: str) -> str:
    """The form under which two paths are the same file on a case-insensitive file system (NTFS, APFS)."""
    return unicodedata.normalize("NFC", path).casefold()


def _utf8_size(text: str) -> int:
    """UTF-8 length of *text* (a lone surrogate counts as the 3 bytes it would take escaped)."""
    return sum(1 if code < 0x80 else 2 if code < 0x800 else 3 if code < 0x10000 else 4
               for code in map(ord, text))


def _fit(text: str, room: int) -> str:
    """The longest prefix of *text* (cut at a code-point boundary) that takes at most *room* UTF-8 bytes."""
    used = 0
    for index, code in enumerate(map(ord, text)):
        used += 1 if code < 0x80 else 2 if code < 0x800 else 3 if code < 0x10000 else 4
        if used > room:
            return text[:index]
    return text


def _shorten(name: str) -> str:
    if len(name) <= MAX_COMPONENT and _utf8_size(name) <= MAX_COMPONENT_BYTES:
        return name
    stem, ext = posixpath.splitext(name)
    if len(ext) > 16:
        stem, ext = name, ""
    stem = _fit(stem[:MAX_COMPONENT - len(ext)], MAX_COMPONENT_BYTES - _utf8_size(ext))
    # Windows drops trailing dots and spaces, so a cut must not leave one (two names would alias)
    return (stem + ext).rstrip(" .") or "_"


def sanitize_component(part: str) -> str:
    """One path component that is valid on Windows, macOS and Linux."""
    out = "".join("_" if ord(char) < 32 or ord(char) == 0x7F or char in _ILLEGAL else char for char in part)
    out = out.rstrip(" .")
    if not out:
        out = "_"
    if out.split(".", 1)[0].rstrip(" ").upper() in _RESERVED:
        out = "_" + out
    return _shorten(out)


def split_name(name: str) -> List[str]:
    """Sanitised components of an entry name (never empty, never ``..``)."""
    raw = [part for part in name.replace("\\", "/").split("/") if part not in ("", ".", "..")]
    parts = [sanitize_component(part) for part in raw] or ["entry"]
    if len(parts) > MAX_COMPONENTS:
        parts = parts[:MAX_COMPONENTS - 1] + [_shorten("_".join(parts[MAX_COMPONENTS - 1:]))]
    return parts


def directory_path(name: str) -> str:
    """The sanitised ``/``-separated relative path of a directory recorded by a container.

    Directory components are never renamed by :func:`plan` (only file names
    are), so this is the same folder that files below the directory go to.
    A name without a usable component (``""``, ``"/"``, ``".."``) is the
    extraction folder itself: ``""``.
    """
    if not any(part not in ("", ".", "..") for part in name.replace("\\", "/").split("/")):
        return ""
    return "/".join(split_name(name))


def plan(names: Sequence[str], directories: Sequence[str] = ()) -> List[str]:
    """A unique ``/``-separated relative path for every (file) name, in order.

    Uniqueness is case-insensitive (see :func:`path_key`), and a file never
    takes a path that is needed as a directory, whether by another entry below it
    or by one of the container's own *directories* (see :func:`directory_path`);
    clashes get a ``~N`` suffix.  Directories themselves are not renamed:
    several entries in one folder share it.
    """
    split = [split_name(name) for name in names]
    folders = [path for path in (directory_path(name) for name in directories) if path]
    # Every needed directory is a node keyed by (parent node, path_key of its component); node 0 is the
    # extraction folder.  path_key works per component (NFC never composes across "/", casefold never makes
    # one), so this matches keying whole paths while storing one component per directory instead of every
    # full prefix (deep, distinct paths would otherwise cost about depth/2 times their text).
    needed: Dict[Tuple[int, str], int] = {}

    def folder_node(parts: Sequence[str]) -> int:
        node = 0
        for part in parts:
            node = needed.setdefault((node, path_key(part)), len(needed) + 1)
        return node

    parents = [folder_node(parts[:-1]) for parts in split]
    for path in folders:
        folder_node(path.split("/"))
    taken: Set[Tuple[int, str]] = set()
    # The next ~N counter worth trying per (folder, stem, extension): taken only grows and needed is fixed,
    # so every counter below it was already found not free and stays so (N identical names cost O(N)).
    next_free: Dict[Tuple[int, str], int] = {}
    result: List[str] = []
    for parts, parent in zip(split, parents):
        candidate = "/".join(parts)
        key = (parent, path_key(parts[-1]))
        if key in taken or key in needed:
            stem, ext = posixpath.splitext(parts[-1])
            if len(ext) > 16:
                stem, ext = parts[-1], ""
            series = (parent, path_key(stem + "\x00" + ext))
            counter = next_free.get(series, 1)
            while True:
                suffix = f"~{counter}"
                leaf = stem[:MAX_COMPONENT - len(ext) - len(suffix)] + suffix + ext
                candidate = "/".join(parts[:-1] + [leaf])
                key = (parent, path_key(leaf))
                if key not in taken and key not in needed:
                    break
                counter += 1
            next_free[series] = counter + 1
        taken.add(key)
        result.append(candidate)
    return result


def respell(path: str, spellings: Dict[str, str], directory: bool = False) -> str:
    """*path* with every folder spelled the way it was first seen in *spellings*.

    Paths are unique case-insensitively (see :func:`plan`), so ``bin/x`` and
    ``BIN/y`` belong to one folder.  A case-insensitive file system (Windows,
    macOS) puts them there by itself; on a case-sensitive one (Linux) they
    would land in two sibling folders.  Spelling each folder like its first
    occurrence gives the same tree everywhere.  *spellings* maps a folder's
    :func:`path_key` to its first spelling and is updated in place; with
    *directory* the last component is a folder too (it is a file otherwise).
    """
    parts = path.split("/") if path else []
    count = len(parts) if directory else max(len(parts) - 1, 0)
    folders: List[str] = []
    for part in parts[:count]:
        key = path_key("/".join(folders + [part]))
        folders.append(spellings.setdefault(key, part))
    return "/".join(folders + parts[count:])
