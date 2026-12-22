"""Check the Binary Ninja API surface Container Pack uses against a real installation.

The real ``binaryninja`` package cannot be imported without a licensed core,
so its Python sources are parsed with ``ast``.  The module is skipped when no
installation is found; set ``BN_INSTALL_DIR`` to point at one.
"""

from __future__ import annotations

import ast
import enum
import os

import pytest

import binaryninja as fake


def _candidates():
    env = os.environ.get("BN_INSTALL_DIR")
    if env:
        yield env
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja")
    yield r"C:\Program Files\Vector35\BinaryNinja"
    yield "/Applications/Binary Ninja.app/Contents/Resources"
    yield os.path.expanduser("~/binaryninja")
    yield "/opt/binaryninja"


def _api_dir():
    for base in _candidates():
        path = os.path.join(base, "python", "binaryninja")
        if os.path.isfile(os.path.join(path, "__init__.py")) and os.path.isfile(os.path.join(path, "binaryview.py")):
            return path
    return None


API = _api_dir()
if API is None:
    pytest.skip("no Binary Ninja installation found (set BN_INSTALL_DIR)", allow_module_level=True)

_TREES = {}


def tree(module):
    if module not in _TREES:
        with open(os.path.join(API, module), encoding="utf-8") as handle:
            _TREES[module] = ast.parse(handle.read())
    return _TREES[module]


def find_class(module, name):
    for node in tree(module).body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"{module}: class {name} not found")


def member(module, class_name, name):
    container = find_class(module, class_name).body if class_name else tree(module).body
    for node in container:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    raise AssertionError(f"{module}: {class_name or '<module>'}.{name} not found")


def parameters(function):
    args = function.args
    return [arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs if arg.arg not in ("self", "cls")]


# (module, class or None, member, expected leading parameters)
SIGNATURES = [
    ("plugin.py", "PluginCommand", "register", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "BackgroundTaskThread", "__init__", ["initial_progress_text", "can_cancel"]),
    ("plugin.py", "BackgroundTaskThread", "start", []),
    ("plugin.py", "BackgroundTaskThread", "run", []),
    ("plugin.py", "BackgroundTask", "progress", []),
    ("plugin.py", "BackgroundTask", "finish", []),
    ("settings.py", "Settings", "register_group", ["group", "title"]),
    ("settings.py", "Settings", "register_setting", ["key", "properties"]),
    ("settings.py", "Settings", "contains", ["key"]),
    ("settings.py", "Settings", "get_integer", ["key", "resource"]),
    ("settings.py", "Settings", "get_string_list", ["key", "resource"]),
    ("settings.py", "Settings", "get_bool", ["key", "resource"]),
    ("settings.py", "Settings", "set_integer", ["key", "value", "resource", "scope"]),
    ("settings.py", "Settings", "set_string_list", ["key", "value", "resource", "scope"]),
    ("settings.py", "Settings", "serialize_settings", ["resource", "scope"]),
    ("binaryview.py", "BinaryView", "remove_metadata", ["key"]),
    ("interaction.py", None, "get_directory_name_input", ["prompt", "default_name"]),
    ("interaction.py", None, "get_save_filename_input", ["prompt", "ext", "default_name"]),
    ("interaction.py", None, "get_choice_input", ["prompt", "title", "choices"]),
    ("interaction.py", None, "show_message_box", ["title", "text", "buttons", "icon"]),
    ("log.py", None, "log_info", ["text", "logger"]),
    ("log.py", None, "log_warn", ["text", "logger"]),
    ("log.py", None, "log_error", ["text", "logger"]),
    ("binaryview.py", "BinaryView", "read", ["addr", "length"]),
    ("binaryview.py", "BinaryView", "set_comment_at", ["addr", "comment"]),
    ("binaryview.py", "BinaryView", "store_metadata", ["key", "md"]),
    ("binaryview.py", "BinaryView", "query_metadata", ["key"]),
    ("binaryview.py", "BinaryView", "undoable_transaction", []),
    ("binaryview.py", "BinaryView", "show_markdown_report", ["title", "contents", "plaintext"]),
    ("binaryview.py", "BinaryView", "get_address_for_data_offset", ["offset"]),
    ("binaryview.py", "BinaryView", "view_type", []),
    ("binaryview.py", "BinaryView", "file", []),
    ("binaryview.py", "BinaryView", "length", []),
    ("binaryview.py", "BinaryView", "start", []),
    ("filemetadata.py", "FileMetadata", "raw", []),
    ("binaryview.py", "BinaryView", "__eq__", ["other"]),  # the plugin compares views with != (core handles)
    ("filemetadata.py", "FileMetadata", "filename", []),
    ("filemetadata.py", "FileMetadata", "original_filename", []),
    ("plugin.py", "BackgroundTask", "cancelled", []),
    ("interaction.py", None, "get_text_line_input", ["prompt", "title"]),
    ("binaryview.py", "BinaryView", "create_tag_type", ["name", "icon"]),
    ("binaryview.py", "BinaryView", "get_tag_type", ["name"]),
    ("binaryview.py", "BinaryView", "add_tag", ["addr", "tag_type_name", "data", "user"]),
    ("binaryview.py", "BinaryView", "get_comment_at", ["addr"]),
    ("binaryview.py", "BinaryView", "remove_user_data_tags_of_type", ["addr", "tag_type"]),
    ("binaryview.py", "BinaryView", "store_metadata", ["key", "md", "flags"]),
    ("mainthread.py", None, "execute_on_main_thread_and_wait", ["func"]),
    ("__init__.py", None, "core_ui_enabled", []),
]


@pytest.mark.parametrize("module, class_name, name, expected", SIGNATURES,
                         ids=[f"{c or m}.{n}" for m, c, n, _ in SIGNATURES])
def test_signature(module, class_name, name, expected):
    assert parameters(member(module, class_name, name))[:len(expected)] == expected


def test_top_level_exports():
    source = tree("__init__.py")
    star = {node.module for node in source.body if isinstance(node, ast.ImportFrom) and node.names[0].name == "*"}
    assert {"interaction", "plugin", "settings", "binaryview", "enums", "filemetadata"} <= star
    named = {alias.name for node in source.body if isinstance(node, ast.ImportFrom) and node.module == "log"
             for alias in node.names}
    assert {"log_info", "log_warn", "log_error"} <= named


@pytest.mark.parametrize("name", [
    "SymbolType", "HighlightStandardColor", "SectionSemantics", "SegmentFlag", "MessageBoxButtonSet",
    "MessageBoxIcon", "MessageBoxButtonResult", "SettingsScope", "MetadataStoreFlag",
])
def test_fake_enum_values_match(name):
    real = {}
    for node in find_class("enums.py", name).body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            real[node.targets[0].id] = node.value.value
    fake_enum = getattr(fake, name)
    assert issubclass(fake_enum, enum.Enum)
    for member_ in fake_enum:
        assert real.get(member_.name) == member_.value, f"{name}.{member_.name}"


def test_main_thread_helpers_are_exported():
    source = tree("__init__.py")
    star = {node.module for node in source.body if isinstance(node, ast.ImportFrom) and node.names[0].name == "*"}
    assert "mainthread" in star
    assert not any(isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "__all__" for t in node.targets)
                   for node in tree("mainthread.py").body)


def test_cancelled_is_a_property():
    node = member("plugin.py", "BackgroundTask", "cancelled")
    assert any(getattr(d, "id", "") == "property" for d in node.decorator_list)
