"""Test bootstrap.

The fake ``binaryninja`` package must win over any real installation, so its
directory goes to the front of ``sys.path`` -- and any already-imported real
module is dropped from ``sys.modules`` -- before anything imports the plugin.
The repository root (holding the ``container_pack`` package) and this
directory (for the helper modules) follow.
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FAKE_BN = os.path.join(HERE, "fake_binaryninja")

for _name in [name for name in sys.modules if name == "binaryninja" or name.startswith("binaryninja.")]:
    del sys.modules[_name]
for _path in (HERE, ROOT, FAKE_BN):
    if _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)

import binaryninja  # noqa: E402  (must resolve to the fake package)
import pytest  # noqa: E402

assert os.path.dirname(os.path.dirname(os.path.abspath(binaryninja.__file__))) == FAKE_BN, (
    "tests must run against the fake binaryninja package"
)


@pytest.fixture(autouse=True)
def _fresh_fake_binaryninja():
    """Reset recorded fake-BN state around every test."""
    import binaryninjaui

    binaryninja._reset()
    binaryninjaui.OPENED.clear()
    binaryninjaui.UIContext.available = True
    yield
    binaryninja._reset()
    binaryninjaui.OPENED.clear()


@pytest.fixture
def bn():
    return binaryninja


@pytest.fixture
def plugin_env(monkeypatch):
    """The plugin module with a clean registration flag and its settings registered."""
    from container_pack import plugin

    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin._register_settings()
    return plugin
