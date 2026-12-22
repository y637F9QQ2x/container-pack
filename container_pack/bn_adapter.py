"""Binary Ninja side of Container Pack.

Converts a ``BinaryView`` into the bytes the core parsers consume and applies
their results back: a Markdown report, a metadata summary (the versioned
per-view state), comments and tags at entry offsets, extracted files (with a
manifest) on disk, and entries opened in a new tab.  All parsing happens in
:mod:`.core`.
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
from .core.limits import check_cancelled, size_text
from .core.model import Entry
from .core.names import printable

__all__ = [
    "AdapterError",
    "STATE_KEY",
    "STATE_FORMAT",
    "STATE_VERSION",
    "LEGACY_SUMMARY_KEY",
    "load_summary",
    "migrate_state",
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

#: Metadata key of the per-view state: a JSON text
#: ``{"format": STATE_FORMAT, "version": STATE_VERSION, "summary": {...}}``.
STATE_KEY = "container_pack.state"
STATE_FORMAT = "container-pack-state"
STATE_VERSION = 1
#: Release 1.0.0 kept the bare summary dictionary under this key; it is still read, moved to
#: :data:`STATE_KEY` by :func:`migrate_state` and removed when a new summary is stored.
LEGACY_SUMMARY_KEY = "container_pack.summary"
#: Summary fields and their types (anything else in stored data is dropped).
_SUMMARY_FIELDS = (("format", str), ("entries", int), ("errors", int), ("bytes", int), ("offset", int),
                   ("problem", str))
COMMENT_PREFIX = "[Container Pack] "
TAG_TYPE = "Container entry"
TAG_ICON = "\U0001F4E6"
MANIFEST_NAME = "_container_pack_manifest.json"
#: Whether files have POSIX permission bits here (Linux, macOS); Windows has no executable bit.
_POSIX = os.name != "nt"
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
    sliced: bool = False,
) -> registry.Analysis:
    """Detect and extract the container formed by the file behind *bv* (or *data*, embedded at *base*).

    With *sliced*, *data* already starts at *base* (the caller cut the
    embedded container out once), so it is not copied again; *base* still
    shifts the reported file offsets.
    """
    if data is None:
        data = read_file_bytes(bv, max_input)
        sliced = False
    view = data if sliced or not base else data[base:]
    return registry.analyze(view, fmt, max_decomp, enabled, password=password, tolerant=tolerant, base=base)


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
    Several entries starting at one offset all get their line and tag; each
    address's comment is written once.  Polls for cancellation (see
    :func:`.core.limits.cancellation`).
    """
    result = AnnotateResult(view_type=str(getattr(bv, "view_type", "") or "this"))
    title = analysis.format.title
    with bv.undoable_transaction():
        tags = _tag_type(bv)
        labels: Dict[int, List[str]] = {}  # address -> labels of the entries starting there, in order
        for index, entry in enumerate(analysis.entries):
            if not index & 0x3FF:  # every 1024 entries
                check_cancelled()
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
            labels.setdefault(address, []).append(
                f"{title} entry {printable(entry.name, 200)} ({report.human_size(entry.size)})")
            result.placed += 1
        for index, (address, placed) in enumerate(labels.items()):
            if not index & 0xFF:  # every 256 addresses
                check_cancelled()
            # the user's lines stay; what an earlier run placed here is replaced
            user = [line for line in (bv.get_comment_at(address) or "").split("\n")
                    if line and not line.startswith(COMMENT_PREFIX)]
            if tags:
                _remove_entry_tags(bv, address)
            bv.set_comment_at(address, "\n".join(user + [COMMENT_PREFIX + label for label in placed]))
            if tags:
                for label in placed:
                    bv.add_tag(address, TAG_TYPE, label, True)
    return result


def _clean_summary(value: object) -> Optional[Dict[str, object]]:
    """The known summary fields of *value* with the right types, or ``None`` when it is no summary."""
    if not isinstance(value, dict):
        return None
    clean: Dict[str, object] = {}
    for name, kind in _SUMMARY_FIELDS:
        item = value.get(name)
        if isinstance(item, kind) and not isinstance(item, bool):
            clean[name] = item
    return clean if "format" in clean else None


def _query(bv: "binaryninja.BinaryView", key: str) -> object:
    """The metadata under *key*, or ``None`` when it is absent or unreadable."""
    try:
        return bv.query_metadata(key)
    except Exception:  # KeyError when absent
        return None


def _read_state(raw: object) -> Tuple[Optional[Dict[str, object]], int]:
    """``(summary, format version)`` of a stored state.

    Missing, corrupt or foreign data gives ``(None, 0)``; a state written by
    a newer format version gives ``(None, version)`` (its layout is unknown).
    """
    if not isinstance(raw, str):
        return None, 0
    try:
        state = json.loads(raw)
    except (ValueError, RecursionError):
        return None, 0
    if not isinstance(state, dict) or state.get("format") != STATE_FORMAT:
        return None, 0
    version = state.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        return None, 0
    if version > STATE_VERSION:
        return None, version
    return _clean_summary(state.get("summary")), version


def _drop(bv: "binaryninja.BinaryView", key: str) -> None:
    try:
        bv.remove_metadata(key)
    except Exception:  # not stored
        pass


def _write_state(bv: "binaryninja.BinaryView", summary: Dict[str, object]) -> None:
    text = json.dumps({"format": STATE_FORMAT, "version": STATE_VERSION, "summary": summary},
                      separators=(",", ":"))
    try:
        bv.store_metadata(STATE_KEY, text, binaryninja.MetadataStoreFlag.MetadataStorePersistent)
    except (TypeError, AttributeError):  # pragma: no cover - Binary Ninja before MetadataStoreFlag
        bv.store_metadata(STATE_KEY, text, isAuto=True)


def load_summary(bv: "binaryninja.BinaryView") -> Optional[Dict[str, object]]:
    """The stored summary of *bv*: the current state, else what release 1.0.0 stored; ``None`` when there is none.

    Corrupt data and a state written by a newer version are ignored, never raised.
    """
    summary, version = _read_state(_query(bv, STATE_KEY))
    if summary is not None or version:
        return summary
    return _clean_summary(_query(bv, LEGACY_SUMMARY_KEY))


def migrate_state(bv: "binaryninja.BinaryView") -> bool:
    """Move a summary stored by release 1.0.0 (:data:`LEGACY_SUMMARY_KEY`) to the versioned :data:`STATE_KEY`.

    Runs before every command; it changes nothing when there is a current
    state already or no readable old summary (corrupt old data is left
    where it is).  Returns whether a summary was moved.
    """
    raw = _query(bv, STATE_KEY)
    if raw is not None:
        return False
    summary = _clean_summary(_query(bv, LEGACY_SUMMARY_KEY))
    if summary is None:
        return False
    _write_state(bv, summary)
    _drop(bv, LEGACY_SUMMARY_KEY)
    return True


def store_summary(bv: "binaryninja.BinaryView", analysis: registry.Analysis) -> bool:
    """Keep a summary under :data:`STATE_KEY` without marking the database as modified.

    A state written by a newer version of Container Pack is left alone (and
    ``False`` returned) so that version does not lose data it understands.
    """
    _summary, version = _read_state(_query(bv, STATE_KEY))
    if version > STATE_VERSION:
        binaryninja.log_warn(f"Container Pack: the stored state of this view has format version {version}, "
                             f"written by a newer version of Container Pack; it was not replaced")
        return False
    _write_state(bv, dict(report.summary(analysis)))
    _drop(bv, LEGACY_SUMMARY_KEY)
    return True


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


def _apply_metadata(path: str, entry: Entry, executable: bool = False) -> None:
    """Apply the entry's modification time and, only when *executable* is set (an opt-in setting), its
    executable permission bits (POSIX only: the containers are untrusted input)."""
    try:
        if executable and _POSIX and entry.mode is not None and entry.mode & 0o111:
            os.chmod(path, os.stat(path).st_mode | (entry.mode & 0o111))
        if entry.mtime is not None:
            os.utime(path, (entry.mtime, entry.mtime))
    except (OSError, OverflowError, ValueError):
        pass  # metadata is best effort


def _make_directories(root: str, directories: Sequence[Tuple[str, Optional[float]]], result: WriteResult,
                      spellings: Dict[str, str], progress: Optional[Progress] = None, files: int = 0) -> None:
    """Create the container's directories (empty ones included) and apply their modification times.

    Every distinct folder is counted once (case-insensitively, spelled like
    its first occurrence -- see :func:`outpaths.respell`).  Times are applied
    after all folders exist, deepest first, so creating a subfolder cannot
    overwrite the time just set on its parent.  *progress* is polled every
    256 folders (with the file count, as the files are done): a container
    may record a million of them.
    """
    times = {}
    for number, (name, mtime) in enumerate(directories, 1):
        if progress is not None and not number & 0xFF and not progress(files, files):
            result.cancelled = True
            break
        relative = outpaths.respell(outpaths.directory_path(name), spellings, directory=True)
        if not relative:
            continue
        destination = os.path.join(root, *relative.split("/"))
        key = outpaths.path_key(relative)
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
                  progress: Optional[Progress] = None, executable: bool = False) -> WriteResult:
    """Write every extracted entry below a fresh ``parent/folder.extracted`` directory, plus a manifest.

    Empty directories recorded by the container are created, modification
    times are applied where the container records them (executable bits too
    on POSIX, but only with *executable*), and ``_container_pack_manifest.json``
    maps every entry to the file written for it.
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
            _apply_metadata(destination, entry, executable)
            result.written += 1
            written_paths[id(entry)] = relative
            if relative != entry.name:
                result.renamed.append((entry.name, relative))
        except OSError as exc:
            result.skipped.append((entry.name, f"could not write: {exc}"))
    if not result.cancelled:
        _make_directories(root, directories, result, spellings, progress, len(good))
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
        # backslashreplace: a name holding a lone surrogate must not abort the manifest half-written
        with open(manifest_path, "x", encoding="utf-8", errors="backslashreplace") as handle:
            json.dump(manifest, handle, indent=1, ensure_ascii=False)
        result.manifest = manifest_path
    except OSError as exc:
        result.skipped.append((MANIFEST_NAME, f"could not write the manifest: {exc}"))
    return result


def write_entry(entry: Entry, path: str, executable: bool = False) -> None:
    """Save one entry's bytes to *path* (chosen by the user in a save dialog)."""
    try:
        with open(path, "wb") as handle:
            handle.write(entry.data)
    except OSError as exc:
        raise AdapterError(f"could not write {path}: {exc}") from None
    _apply_metadata(path, entry, executable)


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
    if not binaryninja.core_ui_enabled():  # headless: never load the Qt-backed UI module
        return path, False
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
