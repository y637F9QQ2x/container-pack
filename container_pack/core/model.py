"""The data model shared by every container parser."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

__all__ = ["Entry", "EntryList"]


@dataclass(frozen=True, repr=False)
class Entry:
    """One member of a container.

    ``name``
        Member path as recorded in the container, ``/``-separated.  It is
        *not* sanitised: it may contain ``..`` components, control
        characters or anything else the container says.  Use
        :mod:`.outpaths` before using it as a file-system path.
    ``data``
        The member's bytes (empty when ``error`` is set).
    ``offset``
        Absolute offset of ``data`` inside the container when the member is
        stored there contiguously and uncompressed, otherwise ``None``.
    ``note``
        Optional human-readable detail (integrity warnings, type, ...).
    ``error``
        Non-empty when the member's data could not be produced; it says why
        (corrupt data, unsupported compression, symbolic link, ...).
    ``declared_size``
        The size the container records for a member whose data could not be
        produced (``None`` when unknown or when ``data`` is present).
    ``mtime`` / ``mode``
        Modification time (POSIX seconds, UTC) and permission bits, when the
        container records them.
    ``needs_password``
        True when the member is encrypted and no (or a wrong) password was given.
    """

    name: str
    data: bytes = b""
    offset: Optional[int] = None
    note: str = ""
    error: str = ""
    declared_size: Optional[int] = None
    mtime: Optional[float] = None
    mode: Optional[int] = None
    needs_password: bool = False

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def ok(self) -> bool:
        return not self.error

    def __repr__(self) -> str:
        parts = [f"name={self.name!r}", f"size={len(self.data)}"]
        if self.offset is not None:
            parts.append(f"offset={self.offset:#x}")
        if self.note:
            parts.append(f"note={self.note!r}")
        if self.error:
            parts.append(f"error={self.error!r}")
        if self.declared_size is not None:
            parts.append(f"declared_size={self.declared_size}")
        return "Entry(" + ", ".join(parts) + ")"


class EntryList(List[Entry]):
    """The list ``extract`` returns, plus the directories the container records.

    ``directories`` holds ``(path, mtime)`` pairs (``mtime`` may be ``None``)
    so that empty directories can be recreated on extraction.
    """

    def __init__(self, entries: Iterable[Entry] = ()) -> None:
        super().__init__(entries)
        self.directories: List[Tuple[str, Optional[float]]] = []
