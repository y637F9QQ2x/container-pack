"""Minimal stand-in for the Binary Ninja Python API, used only by the tests.

Only the names Container Pack touches (plus the generic pieces the test
harness expects) exist here.  Signatures and enum values follow the Binary
Ninja Python API; ``tests/test_api_conformance.py`` checks them against a
local installation when one is available.  State the tests inspect
(registered commands, settings, log lines, prompts, reports) is recorded on
module-level containers; call :func:`_reset` between tests.
"""

from __future__ import annotations

import contextlib
import enum
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

__version__ = "5.2.0-fake"

# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------

LOG: List[Tuple[str, str]] = []


def _log(level: str, text: Any) -> None:
    LOG.append((level, str(text)))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text)


# ---------------------------------------------------------------------------
# enums (values copied from binaryninja/enums.py)
# ---------------------------------------------------------------------------


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------

_SETTING_TYPES = {"array": list, "boolean": bool, "number": (int, float), "string": str, "object": dict}
_ALLOWED_PROPERTIES = {
    "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue",
    "precision", "default", "aliases", "description", "ignore", "message", "readOnly", "optional",
    "hidden", "requiresRestart", "uiSelectionAction", "quickSettingsGroup",
}
_SCOPES = {"SettingsUserScope", "SettingsProjectScope", "SettingsResourceScope", "SettingsDefaultScope"}


class Settings:
    """Dictionary-backed settings that validate registrations like the core schema."""

    groups: Dict[str, str] = {}
    schema: Dict[str, Dict[str, Any]] = {}
    values: Dict[str, Any] = {}
    rejected: List[Tuple[str, str]] = []

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self._instance_id = instance_id or "default"

    @property
    def instance_id(self) -> str:
        return self._instance_id

    def register_group(self, group: str, title: str) -> bool:
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        if key in Settings.schema:
            return False  # like Binary Ninja 6.0: a key that is already registered is refused without an error
        try:
            props = json.loads(properties)
        except ValueError:
            Settings.rejected.append((key, "invalid JSON"))
            return False
        problem = self._validate(key, props)
        if problem:
            Settings.rejected.append((key, problem))
            return False
        Settings.schema[key] = props
        if Settings.honour_aliases:
            self._move_aliases(key, props.get("aliases", []))
        return True

    #: False models a core that ignores the "aliases" property (only the plugin's own migration runs).
    honour_aliases = True

    @staticmethod
    def _move_aliases(key: str, aliases: List[str]) -> None:
        """Like the real core (checked with 6.0.10905 for anti-analysis-seeker): registering a setting moves a
        value saved under one of its "aliases" (deprecated keys) to the new key, replacing any value there."""
        for alias in aliases:
            if alias in Settings.values:
                Settings.values[key] = Settings.values.pop(alias)

    @staticmethod
    def _validate(key: str, props: Any) -> Optional[str]:
        if not isinstance(props, dict):
            return "properties must be an object"
        if "." not in key or key.split(".", 1)[0] not in Settings.groups:
            return "unknown group"
        for required in ("title", "type", "description"):
            if not isinstance(props.get(required), str):
                return f"missing {required}"
        if props["type"] not in _SETTING_TYPES:
            return "bad type"
        unknown = set(props) - _ALLOWED_PROPERTIES
        if unknown:
            return f"unknown properties {sorted(unknown)}"
        if "enum" in props and props["type"] != "string":
            return "enum requires type string"
        if ("minValue" in props or "maxValue" in props) and props["type"] != "number":
            return "minValue/maxValue require type number"
        if "sorted" in props and props["type"] != "array":
            return "sorted requires type array"
        default = props.get("default")
        if default is not None:
            expected = _SETTING_TYPES[props["type"]]
            if isinstance(default, bool) and props["type"] != "boolean":
                return "default has the wrong type"
            if not isinstance(default, expected):
                return "default has the wrong type"
            if props["type"] == "array" and not all(isinstance(item, str) for item in default):
                return "array defaults must be strings"
            if props["type"] == "number":
                if "minValue" in props and default < props["minValue"]:
                    return "default below minValue"
                if "maxValue" in props and default > props["maxValue"]:
                    return "default above maxValue"
        for scope in props.get("ignore", []):
            if scope not in _SCOPES:
                return f"bad ignore scope {scope}"
        return None

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str) -> Any:
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default")
        return None

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key) or False)

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key) or 0.0)

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key) or 0)

    def get_string(self, key: str, resource: Any = None) -> str:
        value = self._get(key)
        return "" if value is None else str(value)

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        value = self._get(key)
        return list(value) if isinstance(value, list) else []

    def _set(self, key: str, value: Any) -> bool:
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        return True

    def serialize_settings(self, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> str:
        """The stored values (the user's settings file), registered keys or not, as flat JSON."""
        return json.dumps(Settings.values)

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value))

    def set_integer(self, key: str, value: int, resource: Any = None,
                    scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value))

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value))

    def set_string_list(self, key: str, value: List[str], resource: Any = None,
                        scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, list(value))

    @classmethod
    def _reset(cls) -> None:
        cls.groups = {}
        cls.schema = {}
        cls.values = {}
        cls.rejected = []
        cls.honour_aliases = True


# ---------------------------------------------------------------------------
# plugin commands and background tasks
# ---------------------------------------------------------------------------


@dataclass
class RegisteredCommand:
    kind: str
    name: str
    description: str
    action: Callable[..., Any]
    is_valid: Optional[Callable[..., bool]]


class PluginCommand:
    """Records every registration (the spec's "record calls in list")."""

    registered: List[RegisteredCommand] = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        if not callable(action) or (is_valid is not None and not callable(is_valid)):
            raise TypeError("action and is_valid must be callable")
        cls.registered.append(RegisteredCommand(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any],
                 is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable[..., Any],
                             is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable[..., Any],
                              is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def _reset(cls) -> None:
        cls.registered = []


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self._progress = initial_progress_text
        self._can_cancel = can_cancel
        self._cancelled = False
        self._finished = False
        self.progress_history: List[str] = [initial_progress_text]

    @property
    def progress(self) -> str:
        return self._progress

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress = str(value)
        self.progress_history.append(self._progress)

    @property
    def can_cancel(self) -> bool:
        return self._can_cancel

    @property
    def finished(self) -> bool:
        return self._finished

    def finish(self) -> None:
        self._finished = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def cancel(self) -> None:
        self._cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests see the result immediately.

    Like the real thread wrapper, ``finish()`` is called once ``run()`` returns.
    """

    started: List["BackgroundTaskThread"] = []

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        pass


# ---------------------------------------------------------------------------
# interaction (scripted answers)
# ---------------------------------------------------------------------------

RESPONSES: Dict[str, List[Any]] = {}
PROMPTS: List[Tuple[str, str, Any]] = []
MESSAGES: List[Tuple[str, str, Any]] = []
REPORTS: List[Tuple[str, str, str]] = []


def queue_response(kind: str, value: Any) -> None:
    """Queue the answer the next prompt of *kind* returns (``None`` = cancelled)."""
    RESPONSES.setdefault(kind, []).append(value)


def _answer(kind: str, prompt: str, extra: Any = None) -> Any:
    PROMPTS.append((kind, prompt, extra))
    queue = RESPONSES.get(kind)
    return queue.pop(0) if queue else None


def get_text_line_input(prompt: str, title: str) -> Optional[bytes]:
    return _answer("text_line", prompt)


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    for choice in choices:
        str(choice).encode("charmap")  # the real API encodes choices like this and fails on other text
    return _answer("choice", prompt, list(choices))


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    return _answer("open_filename", prompt)


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("save_filename", prompt, default_name)


def get_directory_name_input(prompt: str, default_name: str = "") -> Optional[str]:
    return _answer("directory", prompt, default_name)


def show_message_box(title: str, text: str, buttons: Any = MessageBoxButtonSet.OKButtonSet,
                     icon: Any = MessageBoxIcon.InformationIcon) -> Any:
    MESSAGES.append((title, text, icon))
    if buttons == MessageBoxButtonSet.OKButtonSet:
        return MessageBoxButtonResult.OKButton
    queue = RESPONSES.get("message_box")
    return queue.pop(0) if queue else MessageBoxButtonResult.NoButton


def execute_on_main_thread_and_wait(func: Callable[[], Any]) -> None:
    """The tests have no UI thread: run the callable directly."""
    func()


#: What :func:`core_ui_enabled` answers (tests set it to ``False`` to model a headless process).
UI_ENABLED = True


def core_ui_enabled() -> bool:
    """True when the user interface is loaded (``UI_ENABLED``; reset to ``True`` between tests)."""
    return UI_ENABLED


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((title, contents, plaintext))


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append((title, contents, contents))


# ---------------------------------------------------------------------------
# symbols, segments, sections, functions, views
# ---------------------------------------------------------------------------


class CoreSymbol:
    def __init__(self, sym_type: SymbolType, address: int, name: str, raw_name: Optional[str] = None,
                 binding: SymbolBinding = SymbolBinding.GlobalBinding) -> None:
        self._type = sym_type
        self._address = address
        self._name = name
        self._raw_name = raw_name if raw_name is not None else name
        self._binding = binding

    @property
    def type(self) -> SymbolType:
        return self._type

    @property
    def binding(self) -> SymbolBinding:
        return self._binding

    @property
    def name(self) -> str:
        return self._name

    @property
    def full_name(self) -> str:
        return self._name

    @property
    def raw_name(self) -> str:
        return self._raw_name

    @property
    def address(self) -> int:
        return self._address


Symbol = CoreSymbol


class Segment:
    def __init__(self, start: int, length: int, data_offset: int = 0, data_length: Optional[int] = None,
                 flags: int = SegmentFlag.SegmentReadable) -> None:
        self._start = start
        self._length = length
        self._data_offset = data_offset
        self._data_length = length if data_length is None else data_length
        self._flags = int(flags)

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def data_offset(self) -> int:
        return self._data_offset

    @property
    def data_length(self) -> int:
        return self._data_length

    @property
    def readable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentReadable)

    @property
    def writable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentWritable)

    @property
    def executable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentExecutable)


class Section:
    def __init__(self, name: str, start: int, length: int,
                 semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics) -> None:
        self.name = name
        self.start = start
        self.length = length
        self.semantics = semantics

    @property
    def end(self) -> int:
        return self.start + self.length


class Function:
    def __init__(self, view: "BinaryView", start: int, name: str) -> None:
        self._view = view
        self._start = start
        self._name = name
        self.comments: Dict[int, str] = {}

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def name(self) -> str:
        return self._name

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)


@dataclass
class TagType:
    name: str
    icon: str


class FileMetadata:
    def __init__(self, filename: str = "sample.bin", original_filename: Optional[str] = None) -> None:
        self.filename = filename
        self.original_filename = original_filename if original_filename is not None else filename
        self._raw: Optional["BinaryView"] = None
        # like the real API: every access returns a new wrapper of the same view (equal, but not identical)
        self.fresh_wrappers = False

    @property
    def raw(self) -> Optional["BinaryView"]:
        """The "Raw" view of the file (``None`` when the test did not attach one)."""
        if self._raw is not None and self.fresh_wrappers:
            return _ViewWrapper(self._raw)
        return self._raw


class BinaryView:
    """``bytearray``-backed stand-in for Binary Ninja's ``BinaryView``."""

    def __init__(self, data: bytes = b"", start: int = 0, filename: str = "sample.bin",
                 view_type: str = "Raw", segments: Optional[List[Segment]] = None,
                 file: Optional[FileMetadata] = None) -> None:
        self._data = bytearray(data)
        self._start = start
        self._file = file or FileMetadata(filename)
        self._view_type = view_type
        self._segments = list(segments) if segments is not None else []
        self._sections: List[Section] = []
        self._functions: List[Function] = []
        self._symbols: List[CoreSymbol] = []
        self.comments: Dict[int, str] = {}
        self.metadata: Dict[str, Any] = {}
        self.metadata_flags: Dict[str, Any] = {}
        self.tag_types: Dict[str, "TagType"] = {}
        self.tags: List[Tuple[int, str, str, bool]] = []
        self.transactions = 0
        self.reports: List[Tuple[str, str, str]] = []
        if view_type == "Raw" and self._file._raw is None:
            self._file._raw = self

    # -- identity -------------------------------------------------------------
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, BinaryView):
            return NotImplemented
        return _core_view(self) is _core_view(other)  # the real API compares core handles

    def __hash__(self) -> int:
        return id(_core_view(self))

    @property
    def file(self) -> FileMetadata:
        return self._file

    @property
    def view_type(self) -> str:
        return self._view_type

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    # -- memory ---------------------------------------------------------------
    def read(self, addr: int, length: int) -> bytes:
        offset = addr - self._start
        if offset < 0 or offset >= len(self._data) or length <= 0:
            return b""
        return bytes(self._data[offset:offset + length])

    def write(self, addr: int, data: bytes) -> int:
        offset = addr - self._start
        if offset < 0 or offset > len(self._data):
            return 0
        self._data[offset:offset + len(data)] = data
        return len(data)

    @property
    def segments(self) -> List[Segment]:
        return list(self._segments)

    def add_segment(self, segment: Segment) -> None:
        self._segments.append(segment)

    @property
    def sections(self) -> Dict[str, Section]:
        return {section.name: section for section in self._sections}

    def add_section(self, section: Section) -> None:
        self._sections.append(section)

    def get_address_for_data_offset(self, offset: int) -> Optional[int]:
        for segment in self._segments:
            if segment.data_offset <= offset < segment.data_offset + segment.data_length:
                return segment.start + (offset - segment.data_offset)
        return None

    # -- functions and symbols ------------------------------------------------
    @property
    def functions(self) -> List[Function]:
        return list(self._functions)

    def add_function(self, start: int, name: str = "") -> Function:
        func = Function(self, start, name or f"sub_{start:x}")
        self._functions.append(func)
        return func

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        for func in self._functions:
            if func.start == addr:
                return func
        return None

    def define_user_symbol(self, sym: CoreSymbol) -> None:
        self._symbols.append(sym)

    def get_symbols_of_type(self, sym_type: SymbolType, start: Optional[int] = None,
                            length: Optional[int] = None, namespace: Any = None) -> List[CoreSymbol]:
        return [symbol for symbol in self._symbols if symbol.type == sym_type]

    # -- annotations ----------------------------------------------------------
    def create_tag_type(self, name: str, icon: str) -> "TagType":
        tag_type = TagType(name, icon)
        self.tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> Optional["TagType"]:
        return self.tag_types.get(name)

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        if tag_type_name in self.tag_types:
            self.tags.append((addr, tag_type_name, data, user))

    def remove_user_data_tags_of_type(self, addr: int, tag_type: str) -> None:
        """Like the real API: only user tags of that (existing) type at that address go."""
        if self.get_tag_type(tag_type) is not None:
            self.tags = [tag for tag in self.tags if not (tag[0] == addr and tag[1] == tag_type and tag[3])]

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:
        self.metadata[key] = md
        self.metadata_flags[key] = flags if isAuto is None else isAuto

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata:
            raise KeyError(key)
        return self.metadata[key]

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        self.transactions += 1
        yield

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))
        REPORTS.append((title, contents, plaintext))


class _ViewWrapper(BinaryView):
    """Another Python wrapper of an existing view: every read and write goes to the wrapped view."""

    def __init__(self, view: BinaryView) -> None:  # pylint: disable=super-init-not-called
        object.__setattr__(self, "_wrapped", _core_view(view))

    def __getattr__(self, name: str) -> Any:
        return getattr(object.__getattribute__(self, "_wrapped"), name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(object.__getattribute__(self, "_wrapped"), name, value)


def _core_view(view: BinaryView) -> BinaryView:
    return view.__dict__.get("_wrapped", view)


FakeBinaryView = BinaryView


# ---------------------------------------------------------------------------
# test helpers
# ---------------------------------------------------------------------------


def _reset() -> None:
    """Forget everything recorded so far (registrations, settings, logs, prompts)."""
    global UI_ENABLED
    UI_ENABLED = True
    LOG.clear()
    RESPONSES.clear()
    PROMPTS.clear()
    MESSAGES.clear()
    REPORTS.clear()
    Settings._reset()
    PluginCommand._reset()
    BackgroundTaskThread.started = []
