"""Binary Ninja side of Container Pack.

Converts a ``BinaryView`` into the bytes the core parsers consume and applies
their results back: a Markdown report, a metadata summary, comments and tags
at entry offsets, extracted files (with a manifest) on disk, and entries
opened in a new tab.  All parsing happens in :mod:`.core`.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import binaryninja

from .core import outpaths, registry, report
from .core.limits import size_text
from .core.model import Entry
from .core.names import printable

__all__ = [
    "AdapterError",
    "METADATA_KEY",
    "COMMENT_PREFIX",
    "TAG_TYPE",
    "MANIFEST_NAME",
    "source_view",
    "source_name",
    "source_directory",
    "read_file_bytes",
    "analyze_view",
    "offset_to_address",
    "AnnotateResult",
    "annotate",
    "store_summary",
    "show_report",
    "choice_label",
    "unique_directory",
    "WriteResult",
    "write_entries",
    "apply_directory_times",
    "write_entry",
    "open_entry",
]

METADATA_KEY = "container_pack.summary"
COMMENT_PREFIX = "[Container Pack] "
TAG_TYPE = "Container entry"
TAG_ICON = "\U0001F4E6"
MANIFEST_NAME = "_container_pack_manifest.json"
#: ``(done, total)`` progress callback for long writes; returning ``False`` stops the work.
Progress = Callable[[int, int], bool]


class AdapterError(Exception):
    """A problem outside the parsers that the user should see (size limit, I/O)."""


def source_view(bv: "binaryninja.BinaryView") -> "binaryninja.BinaryView":
    """The view holding the original file bytes (the Raw view when there is one)."""
    try:
        raw = bv.file.raw
    except Exception:  # pragma: no cover - defensive: closed file or API mismatch
        raw = None
    return raw if raw is not None else bv


def _source_path(bv: "binaryninja.BinaryView") -> str:
    try:
        metadata = bv.file
        path = getattr(metadata, "original_filename", "") or getattr(metadata, "filename", "")
    except Exception:  # pragma: no cover - defensive
        path = ""
    return str(path) if path else ""


def source_name(bv: "binaryninja.BinaryView") -> str:
    """Base name of the file behind *bv* (used for reports and the output folder)."""
    path = _source_path(bv)
    name = os.path.basename(path.replace("\\", "/")) if path else ""
    return name or "container"


def source_directory(bv: "binaryninja.BinaryView") -> str:
    """The folder of the file behind *bv* when it exists (the default extraction location), else ``""``."""
    path = _source_path(bv)
    directory = os.path.dirname(path) if path else ""
    return directory if directory and os.path.isdir(directory) else ""


def read_file_bytes(bv: "binaryninja.BinaryView", max_bytes: int) -> bytes:
    """All bytes of the file behind *bv*, refusing files larger than *max_bytes*."""
    view = source_view(bv)
    length = int(view.length)
    if length > max_bytes:
        raise AdapterError(f"the file is {size_text(length)}; the input size limit is "
                           f"{report.human_size(max_bytes)} (Settings > Container Pack > Input size limit (MiB))")
    data = view.read(view.start, length) if length else b""
    if len(data) != length:
        raise AdapterError(f"could only read {len(data)} of {length} bytes from the file")
    return bytes(data)


def analyze_view(
    bv: "binaryninja.BinaryView",
    max_input: int,
    max_decomp: int,
    enabled: Optional[Iterable[str]] = None,
    *,
    data: Optional[bytes] = None,
    fmt: Optional[registry.Format] = None,
    password: Optional[str] = None,
    tolerant: bool = False,
    base: int = 0,
) -> registry.Analysis:
    """Detect and extract the container formed by the file behind *bv* (or *data*, embedded at *base*)."""
    if data is None:
        data = read_file_bytes(bv, max_input)
    return registry.analyze(data[base:] if base else data, fmt, max_decomp, enabled, password=password,
                            tolerant=tolerant, base=base)


def offset_to_address(bv: "binaryninja.BinaryView", offset: int) -> Optional[int]:
    """Address in *bv* that shows file offset *offset*, or ``None`` when it is not mapped."""
    try:
        if getattr(bv, "view_type", "") == "Raw":
            return bv.start + offset if 0 <= offset < bv.length else None
        return bv.get_address_for_data_offset(offset)
    except Exception:  # pragma: no cover - defensive: API differences between versions
        return None


@dataclass
class AnnotateResult:
    placed: int = 0
    no_offset: int = 0  # readable entries that are compressed or not contiguous in the file
    unmapped: int = 0  # entries with a file offset this view does not map
    unreadable: int = 0
    view_type: str = ""


def _tag_type(bv: "binaryninja.BinaryView") -> bool:
    try:
        if bv.get_tag_type(TAG_TYPE) is None:
            bv.create_tag_type(TAG_TYPE, TAG_ICON)
        return True
    except Exception:  # pragma: no cover - defensive: views without tag support
        return False


def _remove_entry_tags(bv: "binaryninja.BinaryView", address: int) -> None:
    """Remove the ``Container entry`` user tags at *address* (``add_tag`` always adds a new one)."""
    try:
        bv.remove_user_data_tags_of_type(address, TAG_TYPE)
    except Exception:  # pragma: no cover - defensive: views without tag support
        pass


def annotate(bv: "binaryninja.BinaryView", analysis: registry.Analysis) -> AnnotateResult:
    """Comment and tag every mapped offset where a stored entry starts (one undo step).

    Running it again replaces what an earlier run placed at those offsets
    (its comment lines and its ``Container entry`` tags) instead of adding
    duplicates; the user's own comment lines and other tags are kept.
    Several entries starting at one offset all get their line and tag.
    """
    result = AnnotateResult(view_type=str(getattr(bv, "view_type", "") or "this"))
    title = analysis.format.title
    refreshed = set()  # addresses whose earlier annotations this run already removed
    with bv.undoable_transaction():
        tags = _tag_type(bv)
        for entry in analysis.entries:
            if not entry.ok:
                result.unreadable += 1
                continue
            if entry.offset is None:
                result.no_offset += 1
                continue
            address = offset_to_address(bv, entry.offset)
            if address is None:
                result.unmapped += 1
                continue
            label = f"{title} entry {printable(entry.name, 200)} ({report.human_size(entry.size)})"
            lines = [line for line in (bv.get_comment_at(address) or "").split("\n") if line]
            if address not in refreshed:
                refreshed.add(address)
                lines = [line for line in lines if not line.startswith(COMMENT_PREFIX)]  # the user's lines stay
                if tags:
                    _remove_entry_tags(bv, address)
            bv.set_comment_at(address, "\n".join(lines + [COMMENT_PREFIX + label]))
            if tags:
                bv.add_tag(address, TAG_TYPE, label, True)
            result.placed += 1
    return result


def store_summary(bv: "binaryninja.BinaryView", analysis: registry.Analysis) -> None:
    """Keep a summary under :data:`METADATA_KEY` without marking the database as modified."""
    summary = report.summary(analysis)
    try:
        bv.store_metadata(METADATA_KEY, summary, binaryninja.MetadataStoreFlag.MetadataStorePersistent)
    except (TypeError, AttributeError):  # pragma: no cover - Binary Ninja before MetadataStoreFlag
        bv.store_metadata(METADATA_KEY, summary, isAuto=True)


def show_report(bv: "binaryninja.BinaryView", source: str, analysis: registry.Analysis, hint: str = "",
                nested: Optional[dict] = None) -> None:
    markdown, plaintext = report.render(source, analysis, hint=hint, nested=nested)
    bv.show_markdown_report(f"Container Pack: {source}", markdown, plaintext)


def choice_label(entry: Entry, number: int = 0) -> str:
    """A list label for an entry (``#12 name (size)``); Binary Ninja encodes choices as Latin-1.

    Characters outside Latin-1 become ``\\uXXXX`` escapes so different names
    stay distinguishable.
    """
    name = entry.name.encode("latin-1", errors="backslashreplace").decode("latin-1")
    prefix = f"#{number} " if number else ""
    return f"{prefix}{printable(name, 200)} ({report.human_size(entry.size)})"


def unique_directory(parent: str, name: str) -> str:
    """Create and return a new directory ``parent/name`` (``name-2``, ``name-3``, ... if taken)."""
    base = os.path.join(parent, outpaths.sanitize_component(name))
    candidate = base
    for counter in range(2, 10_000):
        try:
            os.makedirs(candidate)
            return candidate
        except FileExistsError:
            candidate = f"{base}-{counter}"
    raise AdapterError(f"could not create a new folder next to {base}")


@dataclass
class WriteResult:
    directory: str
    written: int = 0
    skipped: List[Tuple[str, str]] = field(default_factory=list)  # (entry name, reason)
    renamed: List[Tuple[str, str]] = field(default_factory=list)  # (entry name, written relative path)
    manifest: str = ""
    cancelled: bool = False
    directories: int = 0  # distinct folders of the container created (empty ones included)
    paths: Dict[int, str] = field(default_factory=dict)  # id(entry) -> written relative path
    directory_times: List[Tuple[str, float]] = field(default_factory=list)  # (folder, mtime), deepest first


def _inside(root: str, path: str) -> bool:
    try:
        return os.path.commonpath([root, path]) == root
    except ValueError:  # different drives on Windows
        return False


def _apply_metadata(path: str, entry: Entry) -> None:
    try:
        if entry.mode is not None and entry.mode & 0o111 and os.name != "nt":
            os.chmod(path, os.stat(path).st_mode | (entry.mode & 0o111))
        if entry.mtime is not None:
            os.utime(path, (entry.mtime, entry.mtime))
    except (OSError, OverflowError, ValueError):
        pass  # metadata is best effort


def _make_directories(root: str, directories: Sequence[Tuple[str, Optional[float]]], result: WriteResult,
                      spellings: Dict[str, str]) -> None:
    """Create the container's directories (empty ones included) and apply their modification times.

    Every distinct folder is counted once (case-insensitively, spelled like
    its first occurrence -- see :func:`outpaths.respell`).  Times are applied
    after all folders exist, deepest first, so creating a subfolder cannot
    overwrite the time just set on its parent.
    """
    times = {}
    for name, mtime in directories:
        relative = outpaths.respell(outpaths.directory_path(name), spellings, directory=True)
        if not relative:
            continue
        destination = os.path.join(root, *relative.split("/"))
        key = relative.lower()
        try:
            os.makedirs(destination, exist_ok=True)
            if not _inside(root, os.path.realpath(destination)):
                continue
        except OSError:
            continue
        if key not in times:
            result.directories += 1
            times[key] = (destination, mtime)
        elif mtime is not None:
            times[key] = (destination, mtime)
    ordered = sorted(times, key=lambda k: k.count("/"), reverse=True)
    result.directory_times = [times[key] for key in ordered if times[key][1] is not None]
    apply_directory_times(result)


def apply_directory_times(result: WriteResult) -> None:
    """(Re)apply the containers' directory modification times, deepest folder first.

    Called by :func:`write_entries`, and again after more files were written
    into those folders (nested containers unpacked next to their file).
    """
    for destination, mtime in result.directory_times:
        try:
            os.utime(destination, (mtime, mtime))
        except (OSError, OverflowError, ValueError):
            continue  # metadata is best effort


def write_entries(entries: Sequence[Entry], parent: str, folder: str,
                  directories: Sequence[Tuple[str, Optional[float]]] = (), source: str = "", fmt: str = "",
                  progress: Optional[Progress] = None) -> WriteResult:
    """Write every extracted entry below a fresh ``parent/folder.extracted`` directory, plus a manifest.

    Empty directories recorded by the container are created, modification
    times (and executable bits on POSIX) are applied where the container
    records them, and ``_container_pack_manifest.json`` maps every entry to
    the file written for it.
    """
    target = unique_directory(parent, folder + ".extracted")
    root = os.path.realpath(target)
    result = WriteResult(target)
    good = [entry for entry in entries if entry.ok]
    # only files are planned: a directory is shared by the entries below it and never gets a "~N" twin
    planned = outpaths.plan([MANIFEST_NAME] + [entry.name for entry in good], [d for d, _t in directories])
    manifest_rel = planned[0]
    spellings: Dict[str, str] = {}  # one folder per case-insensitive path, also on case-sensitive file systems
    file_paths = [outpaths.respell(path, spellings) for path in planned[1:]]
    written_paths = result.paths
    for number, (entry, relative) in enumerate(zip(good, file_paths), 1):
        if progress is not None and not progress(number, len(good)):
            result.cancelled = True
            break
        destination = os.path.join(root, *relative.split("/"))
        directory = os.path.dirname(destination)
        try:
            os.makedirs(directory, exist_ok=True)
            if not _inside(root, os.path.realpath(directory)):
                result.skipped.append((entry.name, "output path escapes the extraction folder"))
                continue
            with open(destination, "xb") as handle:
                handle.write(entry.data)
            _apply_metadata(destination, entry)
            result.written += 1
            written_paths[id(entry)] = relative
            if relative != entry.name:
                result.renamed.append((entry.name, relative))
        except OSError as exc:
            result.skipped.append((entry.name, f"could not write: {exc}"))
    if not result.cancelled:
        _make_directories(root, directories, result, spellings)
    result.skipped.extend((entry.name, entry.error) for entry in entries if not entry.ok)
    records = []
    for number, entry in enumerate(entries, 1):
        relative = written_paths.get(id(entry))
        records.append({
            "index": number,
            "name": entry.name,
            "path": relative,
            "size": entry.size if entry.ok else entry.declared_size,
            "file_offset": entry.offset,
            "sha256": hashlib.sha256(entry.data).hexdigest() if relative is not None else None,
            "status": "written" if relative is not None else ("not readable" if not entry.ok else "not written"),
            "error": entry.error or None,
            "note": entry.note or None,
        })
    manifest = {"source": source, "format": fmt, "entries": records,
                "directories": [d for d, _t in directories], "cancelled": result.cancelled}
    manifest_path = os.path.join(root, *manifest_rel.split("/"))
    try:
        with open(manifest_path, "x", encoding="utf-8") as handle:
            json.dump(manifest, handle, indent=1, ensure_ascii=False)
        result.manifest = manifest_path
    except OSError as exc:
        result.skipped.append((MANIFEST_NAME, f"could not write the manifest: {exc}"))
    return result


def write_entry(entry: Entry, path: str) -> None:
    """Save one entry's bytes to *path* (chosen by the user in a save dialog)."""
    try:
        with open(path, "wb") as handle:
            handle.write(entry.data)
    except OSError as exc:
        raise AdapterError(f"could not write {path}: {exc}") from None
    _apply_metadata(path, entry)


def _temporary_copy(entry: Entry) -> str:
    folder = tempfile.mkdtemp(prefix="container-pack-")
    path = os.path.join(folder, outpaths.split_name(entry.name)[-1])
    write_entry(entry, path)
    return path


def open_entry(entry: Entry, with_options: bool = False) -> Tuple[str, bool]:
    """Write *entry* to a temporary file and open it in a new Binary Ninja tab.

    With *with_options* the "Open with Options" dialog is shown (to set an
    image base address, for example).  Returns ``(path, opened)``; *opened*
    is false when no user interface is available (headless), in which case
    the file is only written.
    """
    path = _temporary_copy(entry)
    try:
        from binaryninjaui import UIContext  # type: ignore[import-not-found]
    except ImportError:
        return path, False
    opened = []

    def on_main_thread() -> None:
        context = UIContext.activeContext()
        if context is not None:
            try:
                result = context.openFilename(path, with_options) if with_options else context.openFilename(path)
            except TypeError:  # pragma: no cover - user interfaces without the openOptions parameter
                result = context.openFilename(path)
            opened.append(bool(result))

    try:
        binaryninja.execute_on_main_thread_and_wait(on_main_thread)
    except Exception:  # pragma: no cover - defensive: UI shutting down
        return path, False
    return path, bool(opened and opened[0])
