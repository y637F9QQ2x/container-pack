"""Static checks on the sources: purity of the core, relative imports, 3.10 syntax, no risky APIs."""

from __future__ import annotations

import ast
import importlib
import os
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "container_pack")
CORE = os.path.join(PACKAGE, "core")


def _sources(directory: str):
    for folder, _dirs, files in os.walk(directory):
        for name in sorted(files):
            if name.endswith(".py"):
                yield os.path.join(folder, name)


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), path)


ALL_SOURCES = sorted(_sources(PACKAGE)) + [os.path.join(ROOT, "__init__.py")]
CORE_SOURCES = sorted(_sources(CORE))


def _imports(tree: ast.Module):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield 0, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node.level, node.module or ""


@pytest.mark.parametrize("path", CORE_SOURCES, ids=os.path.basename)
def test_core_never_imports_binary_ninja(path):
    for _level, module in _imports(_tree(path)):
        assert not module.startswith("binaryninja"), module


@pytest.mark.parametrize("path", ALL_SOURCES, ids=lambda p: os.path.relpath(p, ROOT))
def test_package_imports_are_relative(path):
    for level, module in _imports(_tree(path)):
        if level == 0:
            assert not module.startswith("container_pack"), module


@pytest.mark.parametrize("path", ALL_SOURCES, ids=lambda p: os.path.relpath(p, ROOT))
def test_python_310_syntax(path):
    with open(path, encoding="utf-8") as handle:
        ast.parse(handle.read(), path, feature_version=(3, 10))


@pytest.mark.parametrize("path", ALL_SOURCES, ids=lambda p: os.path.relpath(p, ROOT))
def test_no_risky_or_too_new_apis(path):
    tree = _tree(path)
    banned_modules = {"subprocess", "socket", "urllib", "http", "requests", "pickle", "marshal", "tomllib", "ctypes"}
    for _level, module in _imports(tree):
        assert module.split(".")[0] not in banned_modules, module
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("eval", "exec", "compile", "__import__"), node.func.id
        if isinstance(node, ast.ImportFrom) and node.module == "typing":
            assert not {alias.name for alias in node.names} & {"Self", "override", "TypeAliasType"}


@pytest.mark.parametrize("path", ALL_SOURCES[:-1], ids=lambda p: os.path.relpath(p, ROOT))
def test_future_annotations(path):
    tree = _tree(path)
    if not tree.body or (len(tree.body) == 1 and isinstance(tree.body[0], ast.Expr)):
        return  # docstring-only package marker
    flags = [n for n in tree.body if isinstance(n, ast.ImportFrom) and n.module == "__future__"]
    if os.path.basename(path) == "__init__.py" and not flags:
        return
    assert flags and flags[0].names[0].name == "annotations"


@pytest.mark.parametrize("name", sorted(os.path.splitext(os.path.basename(p))[0] for p in CORE_SOURCES))
def test_core_has_no_mutable_module_state(name):
    module = importlib.import_module(f"container_pack.core.{name}" if name != "__init__" else "container_pack.core")
    for attribute, value in vars(module).items():
        if attribute == "__all__" or attribute.startswith("__"):
            continue
        assert not isinstance(value, (list, dict, set, bytearray)), f"{name}.{attribute} is mutable"
        if isinstance(value, types.MappingProxyType):
            continue


def test_every_format_module_has_the_common_interface():
    from container_pack.core import registry

    for fmt in registry.FORMATS:
        module = importlib.import_module(fmt.detect.__module__)
        assert callable(module.detect) and callable(module.extract) and callable(module.info)
        assert module.extract.__defaults__ == (256 * 1024 * 1024,)
        assert module.NAME == fmt.name and module.TITLE == fmt.title
