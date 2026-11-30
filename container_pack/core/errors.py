"""Exceptions raised by the container parsers.

Every parser converts malformed, truncated or unsupported input into
:class:`ParseError`.  :class:`LimitError` is the subclass raised when a
resource limit (decompressed size, extracted size, entry count, nesting depth)
would be exceeded, so callers that only care about "could not parse" can catch
the base class.
"""

from __future__ import annotations

from typing import Optional

__all__ = ["ParseError", "LimitError", "Cancelled", "PasswordRequired", "OutputOverflow"]


class ParseError(ValueError):
    """The input is not a valid (or not a supported) instance of the format."""


class LimitError(ParseError):
    """Parsing stopped because a configured resource limit would be exceeded.

    ``needed`` is the number of bytes the operation would have needed in
    total, when that is known (``None`` otherwise).
    """

    def __init__(self, message: str = "", needed: Optional[int] = None) -> None:
        super().__init__(message)
        self.needed = needed


class PasswordRequired(ParseError):
    """The data is encrypted and no password, or a wrong one, was supplied."""


class OutputOverflow(ParseError):
    """A decoder would produce more bytes than its caller allowed.

    Raised by the pure-Python decompressors; :mod:`.decompress` turns it into
    :class:`ParseError` (more data than the container declares) or
    :class:`LimitError` (the extraction limit) as appropriate.
    """


class Cancelled(LimitError):
    """The caller cancelled the operation (see :func:`.limits.cancellation`).

    A :class:`LimitError` subclass so that every parser, which lets resource
    limits through instead of turning them into per-entry errors, stops at once.
    """
