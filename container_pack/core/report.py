"""Markdown / plain-text reports and summaries of an analysis."""

from __future__ import annotations

import datetime
import hashlib
from types import MappingProxyType
from typing import Dict, List, Mapping, Optional, Tuple, Union

from .limits import size_text
from .model import Entry
from .names import printable, with_article
from .registry import Analysis

__all__ = ["MAX_ROWS", "md_escape", "render", "row_cap_note", "summary", "describe_entry", "human_size",
           "size_cell", "modified_text"]

#: Rows shown in a report before the remainder is summarised.
MAX_ROWS = 2000
#: The command that writes every entry of a container found at a file offset other than 0.
EMBEDDED_EXTRACT_ALL = "Scan for Embedded Containers > Extract all its entries..."
#: 1970-01-01 UTC: times are computed from it, which works for any year on every OS.
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)

_MD_ESCAPE = MappingProxyType({
    "\\": "\\\\", "`": "\\`", "*": "\\*", "_": "\\_", "[": "\\[", "]": "\\]", "|": "\\|",
    "<": "&lt;", ">": "&gt;", "&": "&amp;", "#": "\\#",
})


def md_escape(text: str, limit: int = 256) -> str:
    """Make arbitrary (untrusted) text safe inside a Markdown table cell."""
    return "".join(_MD_ESCAPE.get(char, char) for char in printable(text, limit))


def human_size(count: int) -> str:
    """``"256 MiB"``-style size (exact bytes below 1 KiB)."""
    text = size_text(count)
    return text[text.index("(") + 1:-1] if "(" in text else text


def size_cell(entry: Entry) -> str:
    """The Size column: the byte count, or for an unreadable entry its recorded size in parentheses or ``-``."""
    if entry.ok:
        return str(entry.size)
    return f"({entry.declared_size})" if entry.declared_size is not None else "-"


def _clock(moment: datetime.datetime) -> str:
    """``YYYY-MM-DD HH:MM:SS`` (formatted by hand: ``strftime`` years are platform-dependent)."""
    return (f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d} "
            f"{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}")


def modified_text(mtime: Optional[float]) -> str:
    """A modification time in the analysing machine's local time (``""`` when unknown).

    A time the platform cannot convert to local time (before 1970 or after
    3000 on Windows) is shown in UTC, with a `` UTC`` suffix.
    """
    if mtime is None:
        return ""
    try:
        utc = _EPOCH + datetime.timedelta(seconds=mtime)
    except (OverflowError, ValueError):
        return ""
    try:
        return _clock(utc.astimezone())
    except (OverflowError, OSError, ValueError):
        return _clock(utc) + " UTC"


def describe_entry(entry: Entry) -> str:
    """One-line status of an entry: its note, ``ok``, or why it cannot be read."""
    if entry.error:
        prefix = "not readable: "
        return prefix + entry.error + (f" ({entry.note})" if entry.note else "")
    return entry.note or "ok"


def _headline(analysis: Analysis) -> str:
    entries = analysis.entries
    readable = sum(1 for entry in entries if entry.ok)
    text = f"{len(entries)} entries"
    if len(entries) != readable:
        text += f" ({readable} readable, {len(entries) - readable} not readable)"
    return text + f", {size_text(analysis.total_size)} in readable entries"


def row_cap_note(count: int, max_rows: int = MAX_ROWS, *, embedded: bool = False) -> str:
    """What a report cut at *max_rows* of *count* entries says about the rest, and where to find all of them.

    For an *embedded* container (found by a scan, not at file offset 0) the
    command that writes every entry is the scan's own action, since the
    top-level Extract All Entries works only at file offset 0.
    """
    command = EMBEDDED_EXTRACT_ALL if embedded else "Extract All Entries"
    return (f"Showing the first {max_rows} of {count} entries (the report lists at most {max_rows}); "
            f"{command} writes every readable entry, and its manifest lists every entry.")


def render(source: str, analysis: Analysis, max_rows: int = MAX_ROWS, *, hint: str = "",
           nested: Optional[Mapping[int, str]] = None) -> Tuple[str, str]:
    """``(markdown, plaintext)`` describing *analysis* of the file called *source*.

    *hint* is an extra line shown under the problem (e.g. which setting to
    change); *nested* maps entry indices to the title of the container
    format detected inside that entry.
    """
    fmt = analysis.format
    entries = analysis.entries
    nested = nested or {}
    md: List[str] = [f"# Container Pack: {md_escape(source)}", ""]
    text: List[str] = [f"Container Pack: {printable(source)}"]
    md.append(f"**Format:** {md_escape(fmt.title)} (`{fmt.name}`)  ")
    text.append(f"Format: {fmt.title} ({fmt.name})")
    if analysis.base:
        md.append(f"**Embedded at file offset:** {analysis.base:#x}  ")
        text.append(f"Embedded at file offset: {analysis.base:#x}")
    if analysis.also:
        also = ", ".join(analysis.also)
        md.append(f"**Also matches:** {md_escape(also)}  ")
        text.append(f"Also matches: {also}")
    if analysis.problem:
        md.append(f"**Entries could not be listed:** {md_escape(analysis.problem, 1000)}  ")
        text.append(f"Entries could not be listed: {printable(analysis.problem, 1000)}")
    else:
        headline = _headline(analysis)
        md.append(f"**Entries:** {headline}  ")
        text.append(f"Entries: {headline}")
    if hint:
        md.append(f"**Hint:** {md_escape(hint, 1000)}  ")
        text.append(f"Hint: {printable(hint, 1000)}")
    md.append("")
    text.append("")
    if analysis.info:
        shown = analysis.info[:max_rows]
        md += ["| Property | Value |", "|---|---|"]
        md += [f"| {md_escape(key)} | {md_escape(value)} |" for key, value in shown]
        text += [f"{printable(key)}: {printable(value)}" for key, value in shown]
        if len(analysis.info) > max_rows:
            more = f"... {len(analysis.info) - max_rows} more properties not shown."
            md += ["", more]
            text.append(more)
        md.append("")
        text.append("")
    if not entries:
        return "\n".join(md) + "\n", "\n".join(text) + "\n"
    with_times = any(entry.mtime is not None for entry in entries)
    columns = ["#", "Name", "Size", "File offset"] + (["Modified"] if with_times else []) + ["SHA-256", "Status"]
    md.append("| " + " | ".join(columns) + " |")
    md.append("|" + "|".join("---:" if c in ("#", "Size", "File offset") else "---" for c in columns) + "|")
    header = f"{'#':>6}  {'Size':>12}  {'File offset':>12}  " + (f"{'Modified':19}  " if with_times else "") + \
        f"{'SHA-256':64}  Name  [Status]"
    text.append(header)
    for number, entry in enumerate(entries[:max_rows], 1):
        digest = hashlib.sha256(entry.data).hexdigest() if entry.ok else ""
        offset = f"{entry.offset:#x}" if entry.offset is not None else ""
        status = describe_entry(entry)
        if number - 1 in nested:
            status += f"; contains {with_article(nested[number - 1])}"
        when = modified_text(entry.mtime)
        cells = [str(number), md_escape(entry.name), size_cell(entry), offset] + ([when] if with_times else []) + \
            [digest, md_escape(status)]
        md.append("| " + " | ".join(cells) + " |")
        text.append(f"{number:>6}  {size_cell(entry):>12}  {offset:>12}  " + (f"{when:19}  " if with_times else "")
                    + f"{digest or '-':64}  {printable(entry.name)}  [{printable(status)}]")
    if len(entries) > max_rows:
        hidden = len(entries) - max_rows
        md += ["", f"... {hidden} more entries not shown.", "", row_cap_note(len(entries), max_rows, embedded=bool(analysis.base))]
        text += ["", f"... {hidden} more entries not shown.", row_cap_note(len(entries), max_rows, embedded=bool(analysis.base))]
    return "\n".join(md) + "\n", "\n".join(text) + "\n"


def summary(analysis: Analysis) -> Dict[str, Union[str, int]]:
    """A small, metadata-friendly summary (strings and integers only)."""
    result: Dict[str, Union[str, int]] = {
        "format": analysis.format.name,
        "entries": len(analysis.entries),
        "errors": analysis.errors,
        "bytes": analysis.total_size,
    }
    if analysis.base:
        result["offset"] = analysis.base
    if analysis.problem:
        result["problem"] = analysis.problem
    return result
