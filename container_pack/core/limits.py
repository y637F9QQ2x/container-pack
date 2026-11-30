"""Resource limits and the per-call accounting objects that enforce them.

Nothing here is global state: every ``extract`` call creates its own
:class:`Budget` and :class:`Collector`.  Within :func:`shared_budget` every
new budget additionally charges a common parent budget, so one limit can
cover several containers (an archive and the archives nested inside it).
"""

from __future__ import annotations

import contextlib
from contextvars import ContextVar
from typing import Callable, Iterator, List, Optional

from .errors import Cancelled, LimitError
from .model import Entry, EntryList

__all__ = [
    "DEFAULT_MAX_DECOMP",
    "MAX_ENTRIES",
    "MAX_DEPTH",
    "Budget",
    "shared_budget",
    "Collector",
    "check_max_decomp",
    "size_text",
    "cancellation",
    "check_cancelled",
    "entry_cap",
]

#: Default cap (bytes) on decompressed data and, separately, on extracted data.
DEFAULT_MAX_DECOMP = 256 * 1024 * 1024
#: Hard cap on the number of entries a single container may produce.
MAX_ENTRIES = 1_000_000
#: Maximum directory nesting followed inside a container.
MAX_DEPTH = 64
#: Internal ceiling so limits always fit a C ``ssize_t``.
_LIMIT_CEILING = 1 << 62


#: The cancellation check of the current context (set by :func:`cancellation`).
_CANCEL: "ContextVar[Optional[Callable[[], bool]]]" = ContextVar("container_pack_cancel", default=None)


@contextlib.contextmanager
def cancellation(check: Callable[[], bool]) -> Iterator[None]:
    """Within the block, parsers raise :class:`~.errors.Cancelled` as soon as *check* returns true.

    The check runs whenever data is charged to a budget or an entry is
    collected, i.e. between blocks and entries of every format.
    """
    token = _CANCEL.set(check)
    try:
        yield
    finally:
        _CANCEL.reset(token)


def check_cancelled() -> None:
    check = _CANCEL.get()
    if check is not None and check():
        raise Cancelled("cancelled")


def size_text(count: int) -> str:
    """``"268435456 bytes (256 MiB)"``: an exact byte count with a human-readable size."""
    if count < 1024:
        return f"{count} bytes"
    value = float(count)
    for unit in ("KiB", "MiB", "GiB", "TiB", "PiB"):
        value /= 1024
        if value < 1024 or unit == "PiB":
            text = f"{value:.1f}".rstrip("0").rstrip(".")
            return f"{count} bytes ({text} {unit})"
    return f"{count} bytes"  # pragma: no cover - the loop always returns


def check_max_decomp(value: object) -> int:
    """Validate a ``max_decomp`` argument (a non-negative ``int``)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"max_decomp must be an int, not {type(value).__name__}")
    if value < 0:
        raise ValueError("max_decomp must not be negative")
    return min(value, _LIMIT_CEILING)


def entry_cap(total_bytes: int, min_record_size: int) -> int:
    """Upper bound on entries for a container whose records need *min_record_size* bytes each."""
    return max(1, min(MAX_ENTRIES, total_bytes // max(1, min_record_size) + 1))


class Budget:
    """Counts decompressed bytes and extracted bytes against the same limit.

    ``inflated`` covers everything produced by a decompressor (including
    metadata such as compressed directory tables); ``extracted`` covers the
    bytes of every returned entry (so overlapping entries cannot amplify a
    small input either).  Each is checked *before* the bytes are produced
    whenever the size is known up front.

    A budget created inside :func:`shared_budget` also charges that block's
    budget (its *parent*), unless it is *standalone*: a private counter for
    a dry run or for bytes that were already charged.  *scope* is appended
    to the limit messages (e.g. ``" for this extraction"``).
    """

    __slots__ = ("limit", "inflated", "extracted", "parent", "scope")

    def __init__(self, limit: int, *, standalone: bool = False, scope: str = "") -> None:
        self.limit = check_max_decomp(limit)
        self.inflated = 0
        self.extracted = 0
        self.parent: Optional[Budget] = None if standalone else _SHARED.get()
        self.scope = scope

    @property
    def inflate_room(self) -> int:
        room = self.limit - self.inflated
        return room if self.parent is None else min(room, self.parent.inflate_room)

    @property
    def output_room(self) -> int:
        room = self.limit - self.extracted
        return room if self.parent is None else min(room, self.parent.output_room)

    def charge_inflate(self, count: int, what: str = "data") -> None:
        check_cancelled()
        if count > self.limit - self.inflated:
            raise LimitError(f"{what}: decompressed data would exceed the limit of {size_text(self.limit)}"
                             f"{self.scope}", self.inflated + count)
        if self.parent is not None:
            self.parent.charge_inflate(count, what)
        self.inflated += count

    def require_output(self, count: int, what: str = "entry") -> None:
        """Check (without charging) that *count* more extracted bytes would fit."""
        check_cancelled()
        if count > self.limit - self.extracted:
            raise LimitError(f"{what}: extracted data would exceed the limit of {size_text(self.limit)}"
                             f"{self.scope}", self.extracted + count)
        if self.parent is not None:
            self.parent.require_output(count, what)

    def charge_output(self, count: int, what: str = "entry") -> None:
        self.require_output(count, what)
        budget: Optional[Budget] = self
        while budget is not None:
            budget.extracted += count
            budget = budget.parent


#: The budget every new :class:`Budget` also charges (set by :func:`shared_budget`).
_SHARED: "ContextVar[Optional[Budget]]" = ContextVar("container_pack_shared_budget", default=None)


@contextlib.contextmanager
def shared_budget(budget: Optional[Budget]) -> Iterator[Optional[Budget]]:
    """Within the block, every new (not standalone) :class:`Budget` also charges *budget*.

    ``None`` detaches the block from any enclosing shared budget.
    """
    token = _SHARED.set(budget)
    try:
        yield budget
    finally:
        _SHARED.reset(token)


class Collector:
    """Accumulates entries while enforcing the entry-count and output-size limits."""

    __slots__ = ("budget", "max_entries", "entries")

    def __init__(self, budget: Budget, max_entries: int = MAX_ENTRIES) -> None:
        self.budget = budget
        self.max_entries = max(1, min(int(max_entries), MAX_ENTRIES))
        self.entries: EntryList = EntryList()

    def _room(self) -> None:
        check_cancelled()
        if len(self.entries) >= self.max_entries:
            raise LimitError(f"container has more than {self.max_entries} entries")

    def add(self, name: str, data: bytes, offset: Optional[int] = None, note: str = "", *,
            mtime: Optional[float] = None, mode: Optional[int] = None) -> Entry:
        self._room()
        self.budget.charge_output(len(data), name or "entry")
        entry = Entry(name, data, offset if data else None, note, mtime=mtime, mode=mode)
        self.entries.append(entry)
        return entry

    def fail(self, name: str, error: str, note: str = "", *, declared_size: Optional[int] = None,
             needs_password: bool = False, mtime: Optional[float] = None) -> Entry:
        self._room()
        entry = Entry(name, b"", None, note, error or "unreadable", declared_size=declared_size, mtime=mtime,
                      needs_password=needs_password)
        self.entries.append(entry)
        return entry

    def directory(self, name: str, mtime: Optional[float] = None) -> None:
        """Record a directory of the container (so an empty one can be recreated)."""
        if name and len(self.entries.directories) < self.max_entries:
            self.entries.directories.append((name, mtime))
