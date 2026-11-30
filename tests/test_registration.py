"""Load the plugin the way Binary Ninja does: the repository folder imported as a package.

The plugin manager picks the install folder name, so the entry point is
imported under a random package name; an absolute import of the inner package
would fail or load a second copy under its plain name, which is detected here.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import binaryninja as bn

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = next(
    entry.name
    for entry in os.scandir(ROOT)
    if entry.is_dir() and os.path.isfile(os.path.join(entry.path, "plugin.py"))
)


def _load_entry(name: str):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, "__init__.py"), submodule_search_locations=[ROOT]
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _unload(name: str) -> None:
    for module_name in [m for m in sys.modules if m == name or m.startswith(name + ".")]:
        del sys.modules[module_name]


def _plain_package_modules():
    return {m for m in sys.modules if m == PACKAGE_DIR or m.startswith(PACKAGE_DIR + ".")}


def test_entry_point_registers_under_a_random_package_name():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    before = _plain_package_modules()
    try:
        _load_entry(name)
        plugin = sys.modules[f"{name}.{PACKAGE_DIR}.plugin"]
        assert f"{name}.{PACKAGE_DIR}.bn_adapter" in sys.modules
        assert f"{name}.{PACKAGE_DIR}.core.registry" in sys.modules
        assert f"{name}.{PACKAGE_DIR}.core.sevenzip" in sys.modules
        assert _plain_package_modules() == before  # nothing was imported by its absolute name

        names = [command.name for command in bn.PluginCommand.registered]
        assert names == [entry[0] for entry in plugin.COMMANDS]
        assert names == ["Container Pack\\Identify Container", "Container Pack\\Extract All Entries...",
                         "Container Pack\\Extract One Entry...", "Container Pack\\Open Entry in New Tab...",
                         "Container Pack\\Annotate Entry Offsets", "Container Pack\\Scan for Embedded Containers..."]
        assert all(command.kind == "view" and command.description for command in bn.PluginCommand.registered)
        assert set(bn.Settings.schema) == {key for key, _props in plugin.SETTINGS}
        assert bn.Settings.rejected == []

        # a second call is a no-op
        assert plugin.register() is False
        assert len(bn.PluginCommand.registered) == len(names)
        assert len(bn.Settings.schema) == len(plugin.SETTINGS)
    finally:
        _unload(name)


def test_every_command_has_a_working_validity_check():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(name)
        view = bn.BinaryView(b"\x00" * 16)
        for command in bn.PluginCommand.registered:
            assert command.is_valid(view) is True
            assert command.is_valid(None) is False
            assert command.is_valid(bn.BinaryView(b"")) is False
    finally:
        _unload(name)


def test_entry_point_swallows_import_error_without_binary_ninja(monkeypatch):
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    try:
        module = _load_entry(name)
        assert module.__name__ == name
        assert bn.PluginCommand.registered == []
    finally:
        _unload(name)


def test_a_broken_install_is_logged_not_hidden(monkeypatch):
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    real_import = __builtins__["__import__"] if isinstance(__builtins__, dict) else __builtins__.__import__

    def failing_import(module, *args, **kwargs):
        if module.endswith("plugin") and args and args[2] and "register" in args[2]:
            raise ImportError("No module named 'container_pack.core.missing'")
        return real_import(module, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", failing_import)
    try:
        _load_entry(name)
    finally:
        monkeypatch.undo()
        _unload(name)
    errors = [text for level, text in bn.LOG if level == "error"]
    assert errors and errors[0].startswith("Container Pack failed to load:") and "container_pack.core.missing" in errors[0]
    assert bn.PluginCommand.registered == []


def test_core_imports_without_binary_ninja(monkeypatch):
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    monkeypatch.setitem(sys.modules, "binaryninja", None)
    try:
        package = importlib.util.spec_from_file_location(
            name, os.path.join(ROOT, PACKAGE_DIR, "__init__.py"),
            submodule_search_locations=[os.path.join(ROOT, PACKAGE_DIR)])
        module = importlib.util.module_from_spec(package)
        sys.modules[name] = module
        package.loader.exec_module(module)
        registry = importlib.import_module(f"{name}.core.registry")
        assert len(registry.FORMATS) == 11
    finally:
        _unload(name)
