"""Recognise common Windows installer stubs that Container Pack does not unpack.

Only signatures are checked; nothing is decoded.  The result names the
installer type so that the "no supported container format" message can say
what the file most likely is instead of leaving the user guessing:

* NSIS: the first header written by ``makensis`` (``0xDEADBEEF`` followed by
  ``NullsoftInst``) at offset 4 of a 512-byte aligned block in the data
  appended to the PE image (the overlay), where the NSIS stub looks for it;
* Inno Setup: the full setup loader offset table signature (``rDlPtS`` and
  the six bytes after it, or the older ``rDlPtS02`` form) in the overlay, in
  the ``.rsrc`` section or where the old loader header at file offset 0x30
  points, or the ``Inno Setup Setup Data (`` header in the overlay;
* WiX Burn: a PE section named ``.wixburn``.

Markers inside the PE image itself (the bytes of an ordinary section, for
example a string constant in a program that is no installer) do not count.
The image ends at the end of the section table, the headers or the last
section's raw data, whichever is furthest.

Every check is bounded: the marker searches cover the first
:data:`SEARCH_LIMIT` bytes only (installer stubs are small and their markers
follow them directly), in windows with cancellation polls, and the PE
section table walk stops at the end of the data.
"""

from __future__ import annotations

import struct
from typing import NamedTuple, Optional, Tuple

from .limits import check_cancelled
from .reader import as_bytes, find

__all__ = ["SEARCH_LIMIT", "KINDS", "identify"]

#: Bytes from the start searched for the NSIS and Inno Setup markers.
SEARCH_LIMIT = 32 << 20
#: The installer types :func:`identify` can name, with the article they take.
KINDS = ("an NSIS installer", "an Inno Setup installer", "a WiX Burn bundle")

_NSIS = b"\xef\xbe\xad\xdeNullsoftInst"
#: NSIS looks for its first header at every 512-byte boundary; the signature is 4 bytes into it.
_NSIS_ALIGN = 512
_NSIS_AT = 4
#: SetupLdrOffsetTableID of Inno Setup 5.1.5 and later, and of older versions.
_INNO_IDS = (b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a", b"rDlPtS02\x87\x65\x56\x78")
_INNO_DATA = b"Inno Setup Setup Data ("
#: The old setup loader header: ``Inno``, the offset table position and its complement.
_INNO_HEADER = 0x30
_WIX_SECTION = b".wixburn"
_U16 = struct.Struct("<H")
_U32 = struct.Struct("<I")


class _Image(NamedTuple):
    """The parts of a PE image :func:`identify` needs: section names, where the image ends, the resource bytes."""

    names: Tuple[bytes, ...]
    end: int
    resources: Tuple[Tuple[int, int], ...]


def _pe_image(data: bytes) -> Optional[_Image]:
    """The section table of the PE image *data*, or ``None`` when it is no PE image."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    header = _U32.unpack_from(data, 0x3C)[0]
    if header + 24 > len(data) or data[header:header + 4] != b"PE\x00\x00":
        return None
    count = _U16.unpack_from(data, header + 6)[0]
    optional = header + 24
    table = optional + _U16.unpack_from(data, header + 20)[0]
    end = min(len(data), table)
    if optional + 64 <= len(data):  # SizeOfHeaders
        end = max(end, min(len(data), _U32.unpack_from(data, optional + 60)[0]))
    names = []
    resources = []
    for index in range(count):  # at most 65535, and the loop ends at the end of the data
        position = table + 40 * index
        if position + 40 > len(data):
            break
        name = data[position:position + 8]
        size, pointer = struct.unpack_from("<II", data, position + 16)
        names.append(name)
        end = max(end, position + 40)
        if size:
            low, high = min(len(data), pointer), min(len(data), pointer + size)
            end = max(end, high)
            if name.rstrip(b"\x00") == b".rsrc":
                resources.append((low, high))
    return _Image(tuple(names), end, tuple(resources))


def _nsis(data: bytes, start: int, end: int) -> bool:
    """Whether an NSIS first header starts at a 512-byte boundary in ``data[start:end]``."""
    block = -(-start // _NSIS_ALIGN) * _NSIS_ALIGN
    while True:
        hit = find(data, _NSIS, block + _NSIS_AT, end)
        if hit < 0:
            return False
        if (hit - _NSIS_AT) % _NSIS_ALIGN == 0:
            return True
        block = -(-(hit - _NSIS_AT + 1) // _NSIS_ALIGN) * _NSIS_ALIGN  # the next boundary after this hit
        check_cancelled()


def _inno(data: bytes, image: _Image, end: int) -> bool:
    """Whether *data* carries the Inno Setup loader offset table or setup data where the loader keeps them."""
    for low, high in ((image.end, end),) + image.resources:
        if any(find(data, marker, low, min(high, end)) >= 0 for marker in _INNO_IDS):
            return True
    if data[_INNO_HEADER:_INNO_HEADER + 4] == b"Inno":  # identify() made sure the data reaches 0x40
        table, complement = struct.unpack_from("<II", data, _INNO_HEADER + 4)
        if table ^ complement == 0xFFFFFFFF and any(data[table:table + len(m)] == m for m in _INNO_IDS):
            return True
    return find(data, _INNO_DATA, image.end, end) >= 0


def identify(data: bytes) -> Optional[str]:
    """``"an NSIS installer"``, ``"an Inno Setup installer"``, ``"a WiX Burn bundle"`` or ``None``.

    Only PE executables are considered; never raises for any input.
    """
    data = as_bytes(data)
    image = _pe_image(data)
    if image is None:
        return None
    if _WIX_SECTION in image.names:
        return KINDS[2]
    end = min(len(data), SEARCH_LIMIT)
    if _nsis(data, image.end, end):
        return KINDS[0]
    if _inno(data, image, end):
        return KINDS[1]
    return None
