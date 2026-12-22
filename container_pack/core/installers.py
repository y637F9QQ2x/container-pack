"""Recognise common Windows installer stubs that Container Pack does not unpack.

Only signatures are checked; nothing is decoded.  The result names the
installer type so that the "no supported container format" message can say
what the file most likely is instead of leaving the user guessing:

* NSIS: the first header written by ``makensis`` (``0xDEADBEEF`` followed by
  ``NullsoftInst``) in the data appended to the stub;
* Inno Setup: the setup loader's offset table signature (``rDlPtS``) or the
  ``Inno Setup Setup Data (`` header of its setup data;
* WiX Burn: a PE section named ``.wixburn``.

Every check is bounded: the marker searches cover the first
:data:`SEARCH_LIMIT` bytes only (installer stubs are small and their markers
follow them directly), in windows with cancellation polls, and the PE
section table walk stops at the end of the data.
"""

from __future__ import annotations

import struct
from typing import Optional, Tuple

from .reader import as_bytes, find

__all__ = ["SEARCH_LIMIT", "KINDS", "identify"]

#: Bytes from the start searched for the NSIS and Inno Setup markers.
SEARCH_LIMIT = 32 << 20
#: The installer types :func:`identify` can name, with the article they take.
KINDS = ("an NSIS installer", "an Inno Setup installer", "a WiX Burn bundle")

_NSIS = b"\xef\xbe\xad\xdeNullsoftInst"
_INNO = (b"rDlPtS", b"Inno Setup Setup Data (")
_WIX_SECTION = b".wixburn"
_U16 = struct.Struct("<H")
_U32 = struct.Struct("<I")


def _section_names(data: bytes) -> Tuple[bytes, ...]:
    """The 8-byte section names of the PE image *data* (empty when it is no PE image)."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return ()
    header = _U32.unpack_from(data, 0x3C)[0]
    if header + 24 > len(data) or data[header:header + 4] != b"PE\x00\x00":
        return ()
    count = _U16.unpack_from(data, header + 6)[0]
    table = header + 24 + _U16.unpack_from(data, header + 20)[0]
    names = []
    for index in range(count):  # at most 65535, and the loop ends at the end of the data
        position = table + 40 * index
        if position + 40 > len(data):
            break
        names.append(data[position:position + 8])
    return tuple(names)


def identify(data: bytes) -> Optional[str]:
    """``"an NSIS installer"``, ``"an Inno Setup installer"``, ``"a WiX Burn bundle"`` or ``None``.

    Only executables (``MZ``) are considered; never raises for any input.
    """
    data = as_bytes(data)
    if data[:2] != b"MZ":
        return None
    if _WIX_SECTION in _section_names(data):
        return KINDS[2]
    end = min(len(data), SEARCH_LIMIT)
    if find(data, _NSIS, 0, end) >= 0:
        return KINDS[0]
    if any(find(data, marker, 0, end) >= 0 for marker in _INNO):
        return KINDS[1]
    return None
