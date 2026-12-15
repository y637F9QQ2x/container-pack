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


BANNED_MODULES = {"subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "requests", "pickle", "marshal",
                  "shelve", "tomllib", "ctypes", "multiprocessing", "webbrowser", "asyncio"}
BANNED_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
BANNED_OS_CALLS = {"system", "popen", "startfile", "fork", "remove", "unlink"}


@pytest.mark.parametrize("path", ALL_SOURCES, ids=lambda p: os.path.relpath(p, ROOT))
def test_no_risky_or_too_new_apis(path):
    tree = _tree(path)
    for _level, module in _imports(tree):
        assert module.split(".")[0] not in BANNED_MODULES, module
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in BANNED_CALLS, node.func.id
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
            attr = node.func.attr
            assert attr not in BANNED_OS_CALLS and not attr.startswith(("spawn", "exec")), f"os.{attr}"
        if isinstance(node, ast.ImportFrom) and node.module == "typing":
            assert not {alias.name for alias in node.names} & {"Self", "override", "TypeAliasType"}


def _repo_text(*parts: str) -> str:
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as handle:
        return handle.read()


def test_gitattributes_forces_lf():
    assert _repo_text(".gitattributes") == "* text=auto eol=lf\n"


def test_ci_runs_the_full_matrix_with_coverage():
    ci = _repo_text(".github", "workflows", "ci.yml")
    for needle in ("ubuntu-latest", "windows-latest",'"3.10"', '"3.11"', '"3.12"', '"3.13"',
                   "fail-fast: false", "coverage run", "coverage report"):
        assert needle in ci, needle
    assert "macos" not in ci


def test_release_workflow_is_the_vector35_template():
    release = _repo_text(".github", "workflows", "release.yml")
    assert "Vector35/plugin_actions@v1" in release and "workflow_dispatch" in release


#: Attribution phrases that must never ship, hex-encoded so that this file does not contain them itself.
ATTRIBUTION_PHRASES = tuple(bytes.fromhex(phrase).decode("ascii") for phrase in (
    "636f2d617574686f7265642d6279", "67656e657261746564207769746820636c61756465", "616e7468726f706963",
    "636c617564652e6169"))


def test_no_ai_attribution_in_the_shipped_text():
    for name in ("README.md", "plugin.json", "pyproject.toml", "LICENSE"):
        lowered = _repo_text(name).lower()
        for phrase in ATTRIBUTION_PHRASES:
            assert phrase not in lowered, f"{name} mentions {phrase!r}"
    for path in ALL_SOURCES:
        with open(path, encoding="utf-8") as handle:
            lowered = handle.read().lower()
        for phrase in ATTRIBUTION_PHRASES:
            assert phrase not in lowered, f"{os.path.relpath(path, ROOT)} mentions {phrase!r}"


def test_no_author_byline_in_the_readme():
    """The author's name is only in LICENSE and plugin.json; the README ends with the short licence line."""
    readme = _repo_text("README.md")
    assert "Matsumoto" not in readme
    assert readme.endswith("MIT, see [LICENSE](LICENSE).\n")
    lowered = readme.lower()
    for byline in ("written by", "created by", "author:", "developed by", "maintained by"):
        assert byline not in lowered, byline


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
