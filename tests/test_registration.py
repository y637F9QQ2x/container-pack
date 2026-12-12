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
import pytest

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


def test_a_broken_install_is_not_hidden(monkeypatch):
    """A module of the plugin itself that fails to import propagates (only a missing Binary Ninja is swallowed)."""
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    real_import = __builtins__["__import__"] if isinstance(__builtins__, dict) else __builtins__.__import__

    def failing_import(module, *args, **kwargs):
        if module.endswith("plugin") and args and args[2] and "register" in args[2]:
            raise ImportError("No module named 'container_pack.core.missing'", name="container_pack.core.missing")
        return real_import(module, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", failing_import)
    try:
        with pytest.raises(ImportError, match="container_pack.core.missing") as caught:
            _load_entry(name)
    finally:
        monkeypatch.undo()
        _unload(name)
    assert caught.value.name == "container_pack.core.missing"
    assert bn.PluginCommand.registered == []


def test_a_second_copy_does_not_warn_about_its_settings():
    """Binary Ninja refuses a setting that is already registered; a second install must not log warnings."""
    first = "bnplugin_" + uuid.uuid4().hex[:12]
    second = "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(first)
        plugin = sys.modules[f"{first}.{PACKAGE_DIR}.plugin"]
        _load_entry(second)
        warnings = [text for level, text in bn.LOG if level == "warn"]
        assert not [text for text in warnings if "could not register setting" in text], warnings
        assert sorted(bn.Settings.schema) == sorted(key for key, _props in plugin.SETTINGS)
        assert bn.Settings.rejected == []
    finally:
        _unload(first)
        _unload(second)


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


OLD_VALUES = {"containerPack.maxExtractMiB": 512, "containerPack.maxInputMiB": 4096,
              "containerPack.formats": ["cab", "uf2"]}
NEW_VALUES = {"container_pack.maxExtractMiB": 512, "container_pack.maxInputMiB": 4096,
              "container_pack.formats": ["cab", "uf2"]}


@pytest.mark.parametrize("aliases", [True, False], ids=["core moves aliases", "plugin migration only"])
def test_settings_of_release_1_0_0_are_kept(aliases):
    bn.Settings.honour_aliases = aliases
    bn.Settings.values.update(OLD_VALUES)  # what the user's settings file holds after release 1.0.0
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(name)
        plugin = sys.modules[f"{name}.{PACKAGE_DIR}.plugin"]
        for key, value in NEW_VALUES.items():
            assert bn.Settings.values[key] == value
        config = plugin.read_config()
        assert config.max_decomp == 512 << 20 and config.max_input == 4096 << 20 and config.formats == ("uf2", "cab")
        assert plugin.migrate_legacy_settings() == []  # nothing left to carry over: running again changes nothing
        moved = any("kept 3 setting(s) saved by release 1.0.0" in text for level, text in bn.LOG if level == "info")
        assert moved is not aliases  # the plugin copies only what the core did not move
    finally:
        _unload(name)


def test_migration_never_overrides_a_current_value_and_checks_types():
    bn.Settings.honour_aliases = False
    bn.Settings.values.update({"containerPack.maxExtractMiB": 9999999, "containerPack.maxInputMiB": "big",
                               "containerPack.formats": ["cab", 3], "container_pack.formats": ["iso9660"]})
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(name)
        plugin = sys.modules[f"{name}.{PACKAGE_DIR}.plugin"]
        assert bn.Settings.values["container_pack.maxExtractMiB"] == 1048576  # clamped to the setting's range
        assert "container_pack.maxInputMiB" not in bn.Settings.values  # a string is no number
        assert bn.Settings.values["container_pack.formats"] == ["iso9660"]  # the current value wins
        warnings = [text for level, text in bn.LOG if level == "warn"]
        assert any("ignored the old setting containerPack.maxInputMiB" in text for text in warnings)
        assert plugin.legacy_key("container_pack.formats") == "containerPack.formats"
        assert plugin._migrated_value({"type": "number", "minValue": 1, "maxValue": 9}, float("nan")) is None
        assert plugin._migrated_value({"type": "number", "minValue": 1, "maxValue": 9}, True) is None
        assert plugin._migrated_value({"type": "boolean"}, 1) is None
        assert plugin._migrated_value({"type": "boolean"}, True) is True
        assert plugin._stored({"containerPack": {"formats": ["cab"]}}, "containerPack.formats") == (True, ["cab"])
        assert plugin._stored({"containerPack": 3}, "containerPack.formats") == (False, None)
    finally:
        _unload(name)


def test_migration_survives_an_unreadable_settings_file(monkeypatch):
    monkeypatch.setattr(bn.Settings, "serialize_settings", lambda self, resource=None, scope=None: "{not json")
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(name)
        plugin = sys.modules[f"{name}.{PACKAGE_DIR}.plugin"]
        assert plugin.migrate_legacy_settings() == []
        monkeypatch.setattr(bn.Settings, "serialize_settings", lambda self, resource=None, scope=None: "[1]")
        assert plugin.migrate_legacy_settings() == []
    finally:
        _unload(name)
