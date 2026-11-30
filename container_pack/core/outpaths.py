"""Safe, unique relative output paths for extracted entries.

Entry names come straight from untrusted containers.  Before they touch a
file system they are split on ``/`` and ``\\``, stripped of empty, ``.`` and
``..`` components (so nothing can escape the output directory), cleaned of
characters Windows rejects, kept clear of reserved device names, shortened,
and finally made unique case-insensitively -- also against directories
other entries need.
"""

from __future__ import annotations

import posixpath
from typing import Dict, List, Sequence

__all__ = ["MAX_COMPONENT", "MAX_COMPONENTS", "sanitize_component", "split_name", "directory_path", "plan",
           "respell"]

MAX_COMPONENT = 120
MAX_COMPONENTS = 32
_ILLEGAL = frozenset('<>:"|?*\\/')
_RESERVED = frozenset(
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
    + [f"COM{i}" for i in range(10)]
    + [f"LPT{i}" for i in range(10)]
    + ["COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"]
)


def _shorten(name: str) -> str:
    if len(name) <= MAX_COMPONENT:
        return name
    stem, ext = posixpath.splitext(name)
    if len(ext) > 16:
        stem, ext = name, ""
    return stem[:MAX_COMPONENT - len(ext)] + ext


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

    Uniqueness is case-insensitive, and a file never takes a path that is
    needed as a directory -- by another entry below it or by one of the
    container's own *directories* (see :func:`directory_path`); clashes get a
    ``~N`` suffix.  Directories themselves are not renamed: several entries
    in one folder share it.
    """
    split = [split_name(name) for name in names]
    folders = [path for path in (directory_path(name) for name in directories) if path]
    needed = set()
    for parts in split:
        for depth in range(1, len(parts)):
            needed.add("/".join(parts[:depth]).lower())
    for path in folders:
        parts = path.split("/")
        for depth in range(1, len(parts) + 1):
            needed.add("/".join(parts[:depth]).lower())
    taken = set()
    result: List[str] = []
    for parts in split:
        candidate = "/".join(parts)
        if candidate.lower() in taken or candidate.lower() in needed:
            stem, ext = posixpath.splitext(parts[-1])
            if len(ext) > 16:
                stem, ext = parts[-1], ""
            counter = 1
            while True:
                suffix = f"~{counter}"
                leaf = stem[:MAX_COMPONENT - len(ext) - len(suffix)] + suffix + ext
                candidate = "/".join(parts[:-1] + [leaf])
                if candidate.lower() not in taken and candidate.lower() not in needed:
                    break
                counter += 1
        taken.add(candidate.lower())
        result.append(candidate)
    return result


def respell(path: str, spellings: Dict[str, str], directory: bool = False) -> str:
    """*path* with every folder spelled the way it was first seen in *spellings*.

    Paths are unique case-insensitively (see :func:`plan`), so ``bin/x`` and
    ``BIN/y`` belong to one folder.  A case-insensitive file system (Windows,
    macOS) puts them there by itself; on a case-sensitive one (Linux) they
    would land in two sibling folders.  Spelling each folder like its first
    occurrence gives the same tree everywhere.  *spellings* maps a lower-case
    folder path to its first spelling and is updated in place; with
    *directory* the last component is a folder too (it is a file otherwise).
    """
    parts = path.split("/") if path else []
    count = len(parts) if directory else max(len(parts) - 1, 0)
    folders: List[str] = []
    for part in parts[:count]:
        key = "/".join(folders + [part]).lower()
        folders.append(spellings.setdefault(key, part))
    return "/".join(folders + parts[count:])
