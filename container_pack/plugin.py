"""Container Pack registration: settings, menu commands and background tasks.

:func:`register` is idempotent; the package entry point calls it once when
Binary Ninja loads the plugin.  Every command does its parsing in a
cancellable ``BackgroundTaskThread`` and reports problems in the log and a
message box instead of raising into Binary Ninja.
"""

from __future__ import annotations

import dataclasses
import json
import math
import os
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import binaryninja
from binaryninja import BackgroundTaskThread, MessageBoxButtonSet, MessageBoxIcon, PluginCommand, Settings

from . import bn_adapter as adapter
from .core import installers, outpaths, registry, report
from .core.errors import Cancelled, LimitError, ParseError, PasswordRequired
from .core.limits import DEFAULT_MAX_DECOMP, Budget, cancellation, shared_budget
from .core.model import Entry
from .core.names import with_article

__all__ = [
    "register",
    "NestedResult",
    "read_config",
    "Config",
    "ContainerTask",
    "cmd_identify",
    "cmd_extract_all",
    "cmd_extract_one",
    "cmd_open_entry",
    "cmd_annotate",
    "cmd_scan",
    "COMMANDS",
    "SETTINGS",
    "GROUP",
    "LEGACY_GROUP",
    "legacy_key",
    "migrate_legacy_settings",
    "limit_hint",
]

_REGISTERED = False

GROUP = "container_pack"
#: Release 1.0.0 registered the same settings in the group "containerPack".  Each current key names
#: its old key under "aliases" (Binary Ninja's property for deprecated keys), so registering the
#: setting moves a value saved under the old key to the new one; :func:`migrate_legacy_settings`
#: copies any value still left under an old key, so no saved setting is lost on upgrade.
LEGACY_GROUP = "containerPack"
TITLE = "Container Pack"
MENU = "Container Pack\\"
MIB = 1024 * 1024
DEFAULT_MAX_INPUT_MIB = 2048
#: Above this many entries the chooser first asks for a filter (entry number or part of a path).
CHOOSER_LIMIT = 300
#: Nested containers are unpacked this deep at most.
MAX_NESTING = 3
_NOT_PERSISTED = ["SettingsProjectScope", "SettingsResourceScope"]
_LIMIT_TITLE = "Extraction limit (MiB)"
_INPUT_TITLE = "Input size limit (MiB)"
_EXEC_TITLE = "Restore executable bits"
KEY_MAX_EXTRACT = GROUP + ".maxExtractMiB"
KEY_MAX_INPUT = GROUP + ".maxInputMiB"
KEY_FORMATS = GROUP + ".formats"
KEY_RESTORE_EXEC = GROUP + ".restoreExecutableBits"
_MAX_MIB = 1048576


def legacy_key(key: str) -> str:
    """The key release 1.0.0 used for the current setting *key* (``containerPack.<name>``)."""
    return LEGACY_GROUP + key[len(GROUP):]
_SCAN_COMMAND = "Container Pack > Scan for Embedded Containers"


def _setting(title: str, kind: str, default: Any, description: str, **extra: Any) -> Dict[str, Any]:
    props = {"title": title, "type": kind, "default": default, "description": description, "ignore": _NOT_PERSISTED}
    props.update(extra)
    return props


SETTINGS: Tuple[Tuple[str, Dict[str, Any]], ...] = (
    (KEY_MAX_EXTRACT, _setting(
        _LIMIT_TITLE, "number", DEFAULT_MAX_DECOMP // MIB,
        "Upper bound, per command, on decompressed data and (separately) on extracted data. Containers that "
        "would exceed it are stopped instead of being expanded. Everything is held in memory, so allow for "
        "about twice this much RAM. Android sparse images usually expand to 1-8 GiB.",
        minValue=1, maxValue=_MAX_MIB, aliases=[legacy_key(KEY_MAX_EXTRACT)],
    )),
    (KEY_MAX_INPUT, _setting(
        _INPUT_TITLE, "number", DEFAULT_MAX_INPUT_MIB,
        "Files larger than this are not read (the whole file is read into memory).",
        minValue=1, maxValue=_MAX_MIB, aliases=[legacy_key(KEY_MAX_INPUT)],
    )),
    (KEY_FORMATS, _setting(
        "Formats", "array", list(registry.names()),
        "Container formats tried during detection, in a fixed order. An empty list enables all of them. "
        "Known formats: " + ", ".join(registry.names()) + ".",
        sorted=False, aliases=[legacy_key(KEY_FORMATS)],
    )),
    (KEY_RESTORE_EXEC, _setting(
        _EXEC_TITLE, "boolean", False,
        "On Linux and macOS, give extracted files the executable permission bits the container records. "
        "Off by default: containers are untrusted input, so extracted files are not made executable "
        "unless you ask for it. (Windows has no such bits.)",
    )),
)


@dataclass(frozen=True)
class Config:
    max_decomp: int = DEFAULT_MAX_DECOMP
    max_input: int = DEFAULT_MAX_INPUT_MIB * MIB
    formats: Tuple[str, ...] = registry.names()
    restore_executable: bool = False
    warnings: Tuple[str, ...] = ()


def read_config() -> Config:
    """The current settings, validated; problems become warnings, never exceptions."""
    settings = Settings()
    warnings: List[str] = []

    def get(key: str, getter: str, default: Any) -> Any:
        try:
            if not settings.contains(key):
                return default
            return getattr(settings, getter)(key)
        except Exception as exc:  # pragma: no cover - defensive: settings backend failure
            warnings.append(f"could not read {key}: {exc}")
            return default

    def mib(key: str, default: int) -> int:
        value = get(key, "get_integer", default)
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = default
        return max(1, min(value, _MAX_MIB)) * MIB

    known = registry.names()
    chosen = [name for name in get(KEY_FORMATS, "get_string_list", list(known)) if isinstance(name, str)]
    unknown = [name for name in chosen if name not in known]
    if unknown:
        warnings.append("unknown formats ignored: " + ", ".join(unknown))
    formats = tuple(name for name in known if name in chosen) or known
    return Config(
        max_decomp=mib(KEY_MAX_EXTRACT, DEFAULT_MAX_DECOMP // MIB),
        max_input=mib(KEY_MAX_INPUT, DEFAULT_MAX_INPUT_MIB),
        formats=formats,
        restore_executable=get(KEY_RESTORE_EXEC, "get_bool", False) is True,
        warnings=tuple(warnings),
    )


def _log_warnings(config: Config) -> None:
    for warning in config.warnings:
        binaryninja.log_warn(f"Container Pack: {warning}")


def _tell(title: str, text: str, error: bool = False) -> None:
    (binaryninja.log_error if error else binaryninja.log_info)(f"Container Pack: {text}")
    try:
        binaryninja.show_message_box(
            f"Container Pack: {title}", text, MessageBoxButtonSet.OKButtonSet,
            MessageBoxIcon.ErrorIcon if error else MessageBoxIcon.InformationIcon,
        )
    except Exception:  # pragma: no cover - defensive: headless or UI shutting down
        pass


def _ask_yes_no(title: str, text: str) -> bool:
    try:
        answer = binaryninja.show_message_box(f"Container Pack: {title}", text, MessageBoxButtonSet.YesNoButtonSet,
                                              MessageBoxIcon.QuestionIcon)
    except Exception:  # pragma: no cover - defensive
        return False
    return answer == binaryninja.MessageBoxButtonResult.YesButton


def _text(value: Any) -> Optional[str]:
    if value is None:
        return None
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)


def limit_hint(needed: Optional[int], config: Optional[Config] = None) -> str:
    """Advice for a limit problem: which setting to raise, and to what."""
    where = f"Settings > Container Pack > {_LIMIT_TITLE}"
    if needed:
        mib = -(-needed // MIB)
        current = f" (currently {(config.max_decomp // MIB)} MiB)" if config else ""
        return (f"it needs at least {report.human_size(needed)}; raise {where}{current} to at least {mib} "
                f"(the data is held in memory)")
    return f"raise {where} (the data is held in memory)"


class ContainerTask(BackgroundTaskThread):
    """Runs one command's work off the UI thread (cancellable) and turns failures into messages."""

    def __init__(self, title: str, work: Callable[["ContainerTask"], None]) -> None:
        super().__init__(f"Container Pack: {title}...", True)
        self.title = title
        self.work = work
        self.failure: Optional[str] = None
        self.config: Optional[Config] = None

    def run(self) -> None:
        try:
            with cancellation(lambda: bool(self.cancelled)):
                self.work(self)
        except Cancelled:
            self.failure = "cancelled"
            binaryninja.log_info(f"Container Pack: {self.title} cancelled")
        except LimitError as exc:
            self.failure = f"limit reached: {exc}"
            _tell(self.title, f"{self.title} stopped: {exc}. To continue, {limit_hint(exc.needed, self.config)}.",
                  True)
        except (ParseError, adapter.AdapterError) as exc:
            self.failure = str(exc)
            _tell(self.title, f"{self.title} failed: {exc}", True)
        except Exception as exc:  # last line of defence: never raise into Binary Ninja's task thread
            self.failure = f"unexpected error: {exc}"
            binaryninja.log_error(f"Container Pack: {self.title} failed:\n{traceback.format_exc()}")
            _tell(self.title, f"{self.title} failed unexpectedly: {exc}", True)
        # BackgroundTaskThread's own thread wrapper calls finish() once run() returns

    def cancelled_now(self) -> bool:
        return bool(self.cancelled)


def _start(title: str, work: Callable[[ContainerTask], None]) -> ContainerTask:
    task = ContainerTask(title, work)
    task.start()
    return task


def _choose_format(found: Sequence[registry.Format], source: str) -> Optional[registry.Format]:
    """The format to use: the only match, or the user's pick when several detectors accept the file.

    Cancelling the choice cancels the command (:class:`Cancelled`).
    """
    if len(found) <= 1:
        return found[0] if found else None
    index = binaryninja.get_choice_input("Format", f"{source} matches several container formats",
                                         [fmt.title for fmt in found])
    if index is None or not 0 <= int(index) < len(found):
        raise Cancelled("no container format was chosen")
    return found[int(index)]


def _installer_note(data: Optional[bytes]) -> str:
    """``". It looks like an NSIS installer, ..."`` for a recognised installer stub this plugin does not unpack."""
    kind = installers.identify(data) if data is not None else None
    if kind is None:
        return ""
    return f". It looks like {kind}, a format Container Pack recognises by its signature but does not unpack"


def _no_format_message(config: Config, data: Optional[bytes] = None) -> str:
    """Why nothing was detected, pointing at the scan for containers embedded in the file.

    When *data* is a Windows installer stub of a type this plugin does not
    unpack (NSIS, Inno Setup, WiX Burn), the message names it at the end.
    """
    return (registry.no_format_message(config.formats) + f". If a container is embedded in this file (a "
            f"self-extracting archive, a firmware image), run {_SCAN_COMMAND} to find it" + _installer_note(data))


def _analyze(bv: Any, task: ContainerTask, base: int = 0,
             data: Optional[bytes] = None) -> Tuple[str, registry.Analysis]:
    """Detect, describe and extract the container (tolerantly: a failure becomes ``Analysis.problem``).

    When the container is encrypted -- its entries, or its whole header so
    that nothing can be listed -- the password is asked for and the analysis
    repeated with it.  Commands that need the entries call
    :func:`_require_entries` on the result.
    """
    config = read_config()
    task.config = config
    _log_warnings(config)
    adapter.migrate_state(bv)  # a summary stored by release 1.0.0 moves to the versioned state
    source = adapter.source_name(bv)
    task.progress = f"Container Pack: reading {source}..."
    if data is None:
        data = adapter.read_file_bytes(bv, config.max_input)
    # the embedded container is cut out once here and reused for detection, parsing and the password retry
    view = data[base:] if base else data
    data = None  # nothing below needs the whole file again
    found = registry.detect(view, config.formats)
    fmt = _choose_format(found, source)
    if fmt is None:
        raise ParseError(_no_format_message(config, view))
    task.progress = f"Container Pack: parsing {source} ({fmt.title})..."
    analysis = _with_also(adapter.analyze_view(bv, config.max_input, config.max_decomp, config.formats, data=view,
                                               fmt=fmt, tolerant=True, base=base, sliced=True), found, fmt)
    if analysis.needs_password and fmt.accepts_password:
        what = ", including its list of entries" if analysis.password_required else ""
        password = _text(binaryninja.get_text_line_input(
            f"{source} is encrypted{what}. Password (leave empty to skip):", "Container Pack: password"))
        if password:
            task.progress = f"Container Pack: decrypting {source}..."
            analysis = _with_also(adapter.analyze_view(
                bv, config.max_input, config.max_decomp, config.formats, data=view, fmt=fmt, password=password,
                tolerant=True, base=base, sliced=True), found, fmt)
            if analysis.needs_password:
                binaryninja.log_warn(f"Container Pack: the password did not decrypt {source}")
    return source, analysis


def _with_also(analysis: registry.Analysis, found: Sequence[registry.Format],
               fmt: registry.Format) -> registry.Analysis:
    also = tuple(other.title for other in found if other.name != fmt.name)
    if also == analysis.also:
        return analysis
    return dataclasses.replace(analysis, also=also)


def _require_entries(source: str, analysis: registry.Analysis) -> None:
    """Raise the reason a tolerant analysis could not list entries (for commands that need them)."""
    if not analysis.problem:
        return
    if analysis.password_required:
        raise PasswordRequired(analysis.problem)
    if analysis.limit_hit:
        raise LimitError(analysis.problem, analysis.needed)
    raise ParseError(analysis.problem)


def _hint(analysis: registry.Analysis, config: Optional[Config]) -> str:
    if analysis.limit_hit:
        return "To list the entries, " + limit_hint(analysis.needed, config) + "."
    if analysis.password_required:
        return "Run the command again and enter the password when asked."
    if analysis.needs_password:
        return "Some entries are encrypted; run the command again and enter the password when asked."
    return ""


def _nested_titles(analysis: registry.Analysis, config: Config) -> Dict[int, str]:
    found = {id(entry): fmt.title for entry, fmt in registry.nested(analysis.entries, config.formats)}
    return {index: found[id(entry)] for index, entry in enumerate(analysis.entries) if id(entry) in found}


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def _identify_work(bv: Any, task: ContainerTask, base: int = 0, data: Optional[bytes] = None) -> None:
    source, analysis = _analyze(bv, task, base=base, data=data)
    config = task.config or read_config()
    if base == 0:
        adapter.store_summary(bv, analysis)
    task.progress = f"Container Pack: preparing the report for {source}..."
    adapter.show_report(bv, source, analysis, _hint(analysis, config), _nested_titles(analysis, config))
    where = f" at offset {base:#x}" if base else ""
    if len(analysis.entries) > report.MAX_ROWS:
        binaryninja.log_warn(f"Container Pack: the report of {source}{where} lists only the first "
                             f"{report.MAX_ROWS} of {len(analysis.entries)} entries; "
                             f"{report.EMBEDDED_EXTRACT_ALL if base else 'Extract All Entries'} writes "
                             f"every readable entry and its manifest lists every entry")
    if analysis.problem:
        binaryninja.log_warn(f"Container Pack: {source}{where} detected as {analysis.format.title}; "
                             f"its entries could not be listed: {analysis.problem}")
    else:
        binaryninja.log_info(f"Container Pack: {source}{where} detected as {analysis.format.title} "
                             f"with {len(analysis.entries)} entries")


def cmd_identify(bv: Any) -> ContainerTask:
    """Detect the container format and show a report of its header and entries (nothing is written)."""
    return _start("Identify container", lambda task: _identify_work(bv, task))


def _ask_folder(bv: Any, source: str) -> Optional[str]:
    default = adapter.source_directory(bv)
    parent = binaryninja.get_directory_name_input(f"Folder to extract {source} into", default)
    return _text(parent) or None


@dataclass
class NestedResult:
    """What unpacking the containers found among the extracted entries produced (all levels together).

    *budget* is the extraction limit shared by every level: the outer
    container's own decompressed and extracted bytes are charged first, so
    the nested containers only get what is left of the same limit.
    """

    budget: Budget
    containers: int = 0  # nested containers unpacked
    entries: int = 0  # entries they hold
    written: int = 0  # of which written
    skipped: List[Tuple[str, str]] = field(default_factory=list)  # entries of nested containers not written
    not_unpacked: List[Tuple[str, str]] = field(default_factory=list)  # nested containers left packed, and why
    limit_hit: bool = False
    needed: Optional[int] = None  # the most a nested container left packed by the limit asked for
    cancelled: bool = False


def _nested_budget(analysis: registry.Analysis, config: Config) -> Budget:
    budget = Budget(config.max_decomp, standalone=True,
                    scope=" (one limit for the whole extraction, nested containers included)")
    budget.charge_inflate(min(analysis.inflated, budget.limit), "the outer container")
    budget.charge_output(min(analysis.extracted, budget.limit), "the outer container")
    return budget


def _extract_all_work(bv: Any, task: ContainerTask, base: int = 0, data: Optional[bytes] = None) -> None:
    source, analysis = _analyze(bv, task, base=base, data=data)
    _require_entries(source, analysis)
    config = task.config or read_config()
    title = "Extract all entries"
    readable = [entry for entry in analysis.entries if entry.ok]
    if not readable and not analysis.directories:
        _tell(title, f"{source} ({analysis.format.title}) has no readable entries; nothing was "
                     f"written (run Identify Container to see why)")
        return
    parent = _ask_folder(bv, source)
    if not parent:
        return
    found = registry.nested(readable, config.formats)
    nested: Optional[NestedResult] = None
    if found and _ask_yes_no(title, f"{len(found)} of the entries are containers themselves (for example "
                                    f"{found[0][0].name}, {with_article(found[0][1].title)}). Unpack them too "
                                    f"(up to {MAX_NESTING} levels deep, within the same extraction limit)?"):
        nested = NestedResult(_nested_budget(analysis, config))
    folder = source if not base else f"{source}@{base:#x}"
    result = _write_all(task, analysis, parent, folder, source, config, nested)
    nested_skipped = nested.skipped if nested else []
    not_unpacked = nested.not_unpacked if nested else []
    for name, reason in result.skipped + nested_skipped:
        binaryninja.log_warn(f"Container Pack: not extracted: {name}: {reason}")
    for name, reason in not_unpacked:
        binaryninja.log_warn(f"Container Pack: nested container {name} not unpacked: {reason}")
    if result.cancelled or (nested is not None and nested.cancelled):
        done = result.written + (nested.written if nested else 0)
        _tell(title, f"Extraction of {source} cancelled after {done} entries; the partial result is in "
                     f"{result.directory}")
        return
    parts = [f"Extracted {result.written} of {len(analysis.entries)} entries from {source} "
             f"({analysis.format.title}) into {result.directory}"]
    if result.skipped:
        parts.append(f"{len(result.skipped)} not extracted (see the log and the manifest)")
    if result.renamed:
        parts.append(f"{len(result.renamed)} names were changed to be valid file names (see the manifest)")
    if nested is not None:
        if nested.containers:
            parts.append(f"{nested.containers} nested containers unpacked next to them: {nested.written} of their "
                         f"{nested.entries} entries extracted")
        if nested.skipped:
            parts.append(f"{len(nested.skipped)} entries of nested containers not extracted (see the log)")
        if nested.not_unpacked:
            text = f"{len(nested.not_unpacked)} nested containers not unpacked (see the log)"
            if nested.limit_hit:
                text += f"; to unpack them, {limit_hint(nested.needed, config)}"
            parts.append(text)
    _tell(title, "; ".join(parts))


def _write_all(task: ContainerTask, analysis: registry.Analysis, parent: str, folder: str, source: str,
               config: Config, nested: Optional[NestedResult], depth: int = 0) -> adapter.WriteResult:
    """Write *analysis* below *parent*; with *nested*, also unpack the containers among its entries.

    Each nested container is written next to its file (``name.extracted``),
    at most :data:`MAX_NESTING` levels deep.  Every level is charged to
    ``nested.budget``: a nested container that would exceed what is left of
    the limit (or cannot be parsed) stays packed and is listed in
    ``nested.not_unpacked`` instead of stopping the command.
    """
    def progress(done: int, count: int) -> bool:
        task.progress = f"Container Pack: writing {folder}: {done}/{count} entries..."
        return not task.cancelled_now()

    result = adapter.write_entries(analysis.entries, parent, folder, analysis.directories, source,
                                   analysis.format.name, progress, executable=config.restore_executable)
    if nested is None or result.cancelled or depth >= MAX_NESTING:
        return result
    for entry, fmt in registry.nested([e for e in analysis.entries if e.ok], config.formats):
        if task.cancelled_now():
            nested.cancelled = True
            break
        relative = result.paths.get(id(entry))
        if relative is None:
            continue  # the file itself was not written (already reported)
        label = f"{source}/{entry.name}" if depth else entry.name
        task.progress = f"Container Pack: unpacking {label} ({fmt.title})..."
        try:
            with shared_budget(nested.budget):
                inner = registry.analyze(entry.data, fmt, config.max_decomp, config.formats)
        except Cancelled:
            nested.cancelled = True
            break
        except LimitError as exc:
            nested.limit_hit = True
            if exc.needed:
                nested.needed = max(nested.needed or 0, exc.needed)
            nested.not_unpacked.append((label, str(exc)))
            continue
        except ParseError as exc:
            nested.not_unpacked.append((label, str(exc)))
            continue
        nested.containers += 1
        nested.entries += len(inner.entries)
        parts = relative.split("/")
        sub = _write_all(task, inner, os.path.join(result.directory, *parts[:-1]), parts[-1], label, config,
                         nested, depth + 1)
        nested.written += sub.written
        nested.skipped.extend((f"{label}/{name}", reason) for name, reason in sub.skipped)
        if sub.cancelled:
            nested.cancelled = True
            break
    adapter.apply_directory_times(result)  # the nested folders just created changed their parents' times
    return result


def cmd_extract_all(bv: Any) -> ContainerTask:
    """Parse the container, then ask for a folder and write every readable entry (plus a manifest) into it."""
    return _start("Extract all entries", lambda task: _extract_all_work(bv, task))


def _filter_entries(source: str, candidates: List[Tuple[int, Entry]],
                    verb: str) -> Optional[Tuple[List[Tuple[int, Entry]], int]]:
    """Narrow a long entry list by an entry number or part of a path, until it fits the chooser.

    Returns ``(entries to list, number of matches)``, or ``None`` when the
    user cancelled or nothing matched (after saying so).  When a filter
    matches more than :data:`CHOOSER_LIMIT` entries the user is asked to
    refine it; repeating the same text lists the first ones, and the chooser
    then says how many matches are not shown.
    """
    prompt = (f"{source} has {len(candidates)} readable entries. Type an entry number (as in the report, "
              f"e.g. #12) or part of its path:")
    previous = None
    while True:
        wanted = _text(binaryninja.get_text_line_input(prompt, f"Container Pack: {verb}"))
        if not wanted or not wanted.strip():
            return None
        wanted = wanted.strip()
        if wanted.lstrip("#").isdecimal():  # isdigit() also accepts digits int() rejects (superscripts)
            number = int(wanted.lstrip("#"))
            match = [item for item in candidates if item[0] == number]
            if not match:
                _tell(verb, f"there is no readable entry #{number}")
                return None
            return match, 1
        lowered = wanted.lower()
        matches = [item for item in candidates if lowered in item[1].name.lower()]
        if not matches:
            _tell(verb, f"no readable entry of {source} matches {wanted!r}")
            return None
        if len(matches) <= CHOOSER_LIMIT or wanted == previous:
            return matches[:CHOOSER_LIMIT], len(matches)
        previous = wanted
        prompt = (f"{len(matches)} entries of {source} match {wanted!r}, but at most {CHOOSER_LIMIT} can be "
                  f"listed. Type more of the path (or an entry number) to narrow it down, or the same text "
                  f"again to list the first {CHOOSER_LIMIT}:")


def _pick_entry(source: str, analysis: registry.Analysis, verb: str) -> Optional[Entry]:
    candidates = [(number, entry) for number, entry in enumerate(analysis.entries, 1) if entry.ok]
    if not candidates:
        _tell(verb, f"{source} ({analysis.format.title}) has no readable entries")
        return None
    label = "Entry"
    if len(candidates) > CHOOSER_LIMIT:
        filtered = _filter_entries(source, candidates, verb)
        if filtered is None:
            return None
        candidates, matches = filtered
        if len(candidates) == 1 and matches == 1:
            return candidates[0][1]
        if matches > len(candidates):
            label += f" (the first {len(candidates)} of {matches} matches; filter more to see the others)"
            binaryninja.log_info(f"Container Pack: listing the first {len(candidates)} of {matches} matching "
                                 f"entries of {source}")
    index = binaryninja.get_choice_input(label, f"{verb}: {source}",
                                         [adapter.choice_label(entry, number) for number, entry in candidates])
    if index is None or not 0 <= int(index) < len(candidates):
        return None
    return candidates[int(index)][1]


def _extract_one_work(bv: Any, task: ContainerTask, base: int = 0, data: Optional[bytes] = None) -> None:
    title = "Extract one entry"
    source, analysis = _analyze(bv, task, base=base, data=data)
    _require_entries(source, analysis)
    entry = _pick_entry(source, analysis, title)
    if entry is None:
        return
    default = outpaths.split_name(entry.name)[-1]
    path = _text(binaryninja.get_save_filename_input("Save entry as", "", default))
    if not path:
        return
    config = task.config or read_config()
    adapter.write_entry(entry, path, executable=config.restore_executable)
    _tell(title, f"Saved {entry.name} ({report.human_size(entry.size)}) to {os.path.abspath(path)}")


def cmd_extract_one(bv: Any) -> ContainerTask:
    """List the readable entries, ask which one to save and where."""
    return _start("Extract one entry", lambda task: _extract_one_work(bv, task))


def _open_entry_work(bv: Any, task: ContainerTask, base: int = 0, data: Optional[bytes] = None) -> None:
    title = "Open entry in new tab"
    source, analysis = _analyze(bv, task, base=base, data=data)
    _require_entries(source, analysis)
    entry = _pick_entry(source, analysis, title)
    if entry is None:
        return
    with_base = "base address 0x" in entry.note
    path, opened = adapter.open_entry(entry, with_options=with_base)
    if opened:
        extra = " (set the image base shown in the entry notes in the Open with Options dialog)" if with_base else ""
        binaryninja.log_info(f"Container Pack: opened {entry.name} from {path}{extra}")
    else:
        _tell(title, f"No user interface is available; {entry.name} was written to {path}")


def cmd_open_entry(bv: Any) -> ContainerTask:
    """Choose an entry and open it in a new Binary Ninja tab (written to a temporary file first)."""
    return _start("Open entry in new tab", lambda task: _open_entry_work(bv, task))


def _annotate_work(bv: Any, task: ContainerTask, base: int = 0, data: Optional[bytes] = None) -> None:
    source, analysis = _analyze(bv, task, base=base, data=data)
    _require_entries(source, analysis)
    result = adapter.annotate(bv, analysis)
    if base == 0:
        adapter.store_summary(bv, analysis)
    parts = [f"Placed {result.placed} comments and tags for {len(analysis.entries)} entries of {source}"]
    if result.no_offset:
        parts.append(f"{result.no_offset} entries are compressed or not contiguous in the file, so they have no "
                     f"file offset")
    if result.unreadable:
        parts.append(f"{result.unreadable} entries are not readable")
    if result.unmapped:
        parts.append(f"{result.unmapped} file offsets are not mapped in this {result.view_type} view")
    raw = adapter.source_view(bv)
    # BinaryView compares core handles: file.raw returns a new wrapper object on every access
    if result.unmapped and result.placed == 0 and raw != bv and _ask_yes_no(
            "Annotate entry offsets", "; ".join(parts) + ". Annotate the Raw view instead?"):
        raw_result = adapter.annotate(raw, analysis)
        _tell("Annotate entry offsets", f"Placed {raw_result.placed} comments and tags in the Raw view of {source} "
                                        f"(switch to the Raw view to see them)")
        return
    _tell("Annotate entry offsets", "; ".join(parts) + ".")


def cmd_annotate(bv: Any) -> ContainerTask:
    """Comment and tag the file offsets where stored (uncompressed, contiguous) entries begin."""
    return _start("Annotate entry offsets", lambda task: _annotate_work(bv, task))


#: What can be done with a container found by the scan, and the work function of each choice.
_SCAN_ACTIONS: Tuple[Tuple[str, Callable[..., None]], ...] = (
    ("Show its report", _identify_work),
    ("Extract all its entries...", _extract_all_work),
    ("Extract one of its entries...", _extract_one_work),
    ("Open one of its entries in a new tab...", _open_entry_work),
    ("Annotate its entry offsets", _annotate_work),
)


def cmd_scan(bv: Any) -> ContainerTask:
    """Find containers embedded anywhere in the file, then report, extract, open or annotate one of them."""

    def work(task: ContainerTask) -> None:
        config = read_config()
        task.config = config
        _log_warnings(config)
        source = adapter.source_name(bv)
        data = adapter.read_file_bytes(bv, config.max_input)
        task.progress = f"Container Pack: scanning {source} for embedded containers..."
        hits = registry.scan(data, config.formats)
        if not hits:
            _tell("Scan for embedded containers", f"No embedded container was found in {source} (searched for: "
                  + ", ".join(registry.get(name).title for name in config.formats) + ")" + _installer_note(data))
            return
        labels = [f"{hit.offset:#x}: {hit.format.title}" for hit in hits]
        if getattr(hits, "truncated", False):
            count = f"at least {len(hits)} containers"
            binaryninja.log_warn(f"Container Pack: {count} in {source} (scan stopped at the limit): "
                                 + "; ".join(labels))
            title = f"{count} found in {source} (scan stopped at the limit)"
        else:
            binaryninja.log_info(f"Container Pack: {len(hits)} containers in {source}: " + "; ".join(labels))
            title = f"{len(hits)} containers found in {source}"
        index = binaryninja.get_choice_input("Container", title, labels)
        if index is None or not 0 <= int(index) < len(hits):
            return
        hit = hits[int(index)]
        action = binaryninja.get_choice_input("Action", f"{hit.format.title} at {hit.offset:#x}",
                                              [label for label, _work in _SCAN_ACTIONS])
        if action is None or not 0 <= int(action) < len(_SCAN_ACTIONS):
            return
        _SCAN_ACTIONS[int(action)][1](bv, task, hit.offset, data)

    return _start("Scan for embedded containers", work)


def _is_valid(bv: Any) -> bool:
    try:
        return bv is not None and int(bv.length) > 0
    except Exception:  # pragma: no cover - defensive
        return False


COMMANDS: Tuple[Tuple[str, str, Callable[[Any], Any]], ...] = (
    (MENU + "Identify Container",
     f"Show the container format, its header and its entries (at most {report.MAX_ROWS} rows) with size, "
     "file offset and SHA-256 (nothing is written).",
     cmd_identify),
    (MENU + "Extract All Entries...",
     "Write every readable entry of the container, with a manifest, into a new folder.",
     cmd_extract_all),
    (MENU + "Extract One Entry...",
     "Choose one entry of the container and save it to a file.",
     cmd_extract_one),
    (MENU + "Open Entry in New Tab...",
     "Choose one entry of the container and open it in a new Binary Ninja tab.",
     cmd_open_entry),
    (MENU + "Annotate Entry Offsets",
     "Comment and tag the file offsets where entries stored uncompressed in this file begin.",
     cmd_annotate),
    (MENU + "Scan for Embedded Containers...",
     "Find containers embedded anywhere in the file (firmware, self-extracting archives) and work with one.",
     cmd_scan),
)


_SETTERS = {"boolean": "set_bool", "number": "set_integer", "array": "set_string_list"}


def _user_settings(settings: Any) -> Dict[str, Any]:
    """The values saved in the user scope (the user's settings file); empty when unreadable."""
    try:
        raw = settings.serialize_settings(scope=binaryninja.SettingsScope.SettingsUserScope)
        data = json.loads(raw) if raw else {}
    except Exception:  # an older or failing core: nothing to migrate
        return {}
    return data if isinstance(data, dict) else {}


def _stored(data: Dict[str, Any], key: str) -> Tuple[bool, Any]:
    """``(found, value)`` of *key* in a flat or a group-nested settings document."""
    if key in data:
        return True, data[key]
    node: Any = data
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            return False, None
        node = node[part]
    return True, node


def _migrated_value(props: Dict[str, Any], value: Any) -> Any:
    """*value* converted for a setting with *props*, or ``None`` when it does not fit."""
    kind = props["type"]
    if kind == "boolean":
        return value if isinstance(value, bool) else None
    if kind == "array":
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            return None
        return list(value)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return max(props["minValue"], min(props["maxValue"], int(value)))  # the clamping read_config applies


def migrate_legacy_settings(settings: Any = None) -> List[str]:
    """Carry user values saved under release 1.0.0's keys (``containerPack.<name>``) over to the current keys.

    Binary Ninja normally does this itself through the "aliases" property;
    this covers a value still left under an old key.  A value is copied
    only when the current key has no user value yet, so running this again
    changes nothing.  Values of the wrong type are skipped, numbers are
    clamped to the setting's range, and no old entry is deleted.  Returns
    the keys that were written.
    """
    if settings is None:
        settings = Settings()
    stored = _user_settings(settings)
    written: List[str] = []
    for key, props in SETTINGS:
        if "aliases" not in props or _stored(stored, key)[0]:
            continue  # a new setting, or the user already chose a value under the current key
        found, value = _stored(stored, legacy_key(key))
        if not found:
            continue
        value = _migrated_value(props, value)
        if value is None:
            binaryninja.log_warn(f"Container Pack: ignored the old setting {legacy_key(key)} (unexpected value)")
            continue
        try:
            setter = getattr(settings, _SETTERS[props["type"]])
            done = setter(key, value, scope=binaryninja.SettingsScope.SettingsUserScope)
        except Exception:  # defensive: a settings backend failure must not stop the registration
            done = False
        if done:
            written.append(key)
    if written:
        binaryninja.log_info(f"Container Pack: kept {len(written)} setting(s) saved by release 1.0.0 "
                             f"({', '.join(written)})")
    return written


def _register_settings() -> None:
    settings = Settings()
    settings.register_group(GROUP, TITLE)
    for key, props in SETTINGS:
        # Binary Ninja refuses a key that is already registered (a second copy of the plugin) without an
        # error; only a key that is still missing afterwards is a real failure
        if not settings.register_setting(key, json.dumps(props)) and not settings.contains(key):
            binaryninja.log_warn(f"Container Pack: could not register setting {key}")
    migrate_legacy_settings(settings)


def register() -> bool:
    """Register settings and commands once; later calls return ``False`` and do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _register_settings()
    for name, description, action in COMMANDS:
        PluginCommand.register(name, description, action, _is_valid)
    _REGISTERED = True
    return True
