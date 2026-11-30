"""Minimal stand-in for ``binaryninjaui`` (only what Container Pack touches), used by the tests."""

from __future__ import annotations

from typing import List, Optional, Tuple

OPENED: List[Tuple[str, bool]] = []


class UIContext:
    """``activeContext()`` returns a context that records the files it is asked to open."""

    available = True

    @classmethod
    def activeContext(cls) -> Optional["UIContext"]:
        return cls() if cls.available else None

    def openFilename(self, path: str, openOptions: bool = False) -> bool:
        OPENED.append((path, openOptions))
        return True
