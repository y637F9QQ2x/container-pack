"""Helpers for turning recorded member names into ``/``-separated entry names."""

from __future__ import annotations

from typing import Iterable

__all__ = ["join", "normalize", "utf16le", "printable", "with_article"]


def utf16le(raw: bytes) -> str:
    """Decode UTF-16LE, replacing undecodable units (including a dangling odd byte)."""
    return raw.decode("utf-16-le", errors="replace")


def join(prefix: str, name: str) -> str:
    """Join a directory prefix and a member name with ``/``."""
    return f"{prefix}/{name}" if prefix else name


def normalize(name: str, backslash: bool = False) -> str:
    """Canonical ``/``-separated form of a recorded path.

    Empty and ``.`` components are dropped and leading separators removed;
    ``..`` components are *kept* so a report can show a traversal attempt
    (output paths are sanitised separately by :mod:`.outpaths`).
    """
    if backslash:
        name = name.replace("\\", "/")
    parts: Iterable[str] = (part for part in name.split("/") if part not in ("", "."))
    return "/".join(parts)


def printable(text: str, limit: int = 256) -> str:
    """A short, single-line, control-character-free rendering of *text* for notes.

    Lone surrogates (which strict UTF-8 encoders reject) are escaped too.
    """
    out = []
    for char in text[:limit]:
        code = ord(char)
        if code < 0x20 or 0x7F <= code < 0xA0:
            out.append(f"\\x{code:02x}")
        elif 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    if len(text) > limit:
        out.append("...")
    return "".join(out)


#: Letters whose spoken name starts with a vowel sound ("an MSI", "an OLE2", "an X.509"); U is "you".
_VOWEL_SOUND_LETTERS = frozenset("AEFHILMNORSX")
#: Words that start with a vowel letter but a consonant sound ("a Unicode name", "a one-off").
_CONSONANT_SOUND_PREFIXES = ("uni", "use", "usu", "uti", "ure", "one", "eu")
#: Words with a silent h ("an hour").
_SILENT_H_PREFIXES = ("hour", "honest", "honor", "honour", "heir")


def with_article(phrase: str) -> str:
    """*phrase* with the indefinite article it takes in English: ``"an Android boot image"``.

    Acronyms (``UF2``, ``OLE2``, ``ISO 9660``) are judged by how their first
    letter is spoken, numbers by how they are read ("an 8-bit", "a 7-Zip").
    """
    word = phrase.split(" ", 1)[0] if phrase else ""
    if not word:
        return phrase
    head = word.split("-", 1)[0]
    if head[0].isdigit():
        digits = head[:len(head) - len(head.lstrip("0123456789"))]
        # "an 8", "an 80", "an 11", "an 18", "an 11000" (eleven thousand); "a 1100" is "a thousand one hundred"
        vowel = digits.startswith("8") or (digits[:2] in ("11", "18") and len(digits) % 3 == 2)
    elif len(head) > 1 and (head[1].isupper() or head[1].isdigit()) and head[0].isalpha():
        vowel = head[0].upper() in _VOWEL_SOUND_LETTERS  # spelt out letter by letter
    elif len(head) == 1 and head.isalpha():
        vowel = head.upper() in _VOWEL_SOUND_LETTERS
    else:
        lowered = head.lower()
        consonant = lowered.startswith(_CONSONANT_SOUND_PREFIXES)
        vowel = (lowered[0] in "aeiou" and not consonant) or lowered.startswith(_SILENT_H_PREFIXES)
    return ("an " if vowel else "a ") + phrase
