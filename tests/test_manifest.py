from __future__ import annotations

import json
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}


@pytest.fixture(scope="module")
def manifest():
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, expected in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], expected), key
        assert not isinstance(manifest[key], bool), key
    assert manifest["pluginmetadataversion"] == 2


def test_name(manifest):
    name = manifest["name"]
    assert name == "Container Formats Pack"
    assert 0 < len(name) <= 64
    assert not any(word in name.lower() for word in FORBIDDEN_NAME_WORDS)


def test_type_api_and_platforms(manifest):
    assert manifest["type"] == ["helper"] and set(manifest["type"]) <= ALLOWED_TYPES
    assert manifest["api"] == ["python3"]
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == {"Darwin", "Linux", "Windows"}
    assert all(isinstance(text, str) and text for text in manifest["installinstructions"].values())


def test_descriptions(manifest):
    assert 0 < len(manifest["description"]) <= 80
    assert manifest["description"] == "Identifies and extracts entries from archive, firmware and installer containers"
    long = manifest["longdescription"]
    # shown by the Extension Manager instead of the README (whose relative links would break there)
    assert len(long) >= 100 and "## Features" in long and "## Usage" in long and "](" not in long
    assert "Plugins > Container Pack" in long and "Settings > Container Pack" in long
    for title in ("7-Zip", "Microsoft Cabinet", "SquashFS", "UDF", "PyInstaller", "vendor boot", "UF2"):
        assert title in long, title
    from container_pack import plugin

    for command, _description, _action in plugin.COMMANDS:
        assert command.split("\\", 1)[1] in long, command
    for _key, props in plugin.SETTINGS:
        assert props["title"] in long, props["title"]
    # only what is implemented: the methods that are not decoded are named as such
    assert "Quantum folders, PPMd, the ARM64 and RISC-V filters" in long and "not offered" in long


def test_version(manifest):
    from container_pack import __version__

    assert manifest["version"] == "1.0.4" == __version__
    assert VERSION_RE.match(manifest["version"])


def test_author_dependencies_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["dependencies"] == {}


def test_license_matches_file(manifest):
    text = _read("LICENSE")
    assert manifest["license"] == {"name": "MIT", "text": text}
    assert text.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\nPermission is hereby granted")
    assert 'THE SOFTWARE IS PROVIDED "AS IS"' in text
    assert text.endswith("SOFTWARE.\n")


def test_root_files_exist():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", "pyproject.toml", ".gitignore"):
        assert os.path.isfile(os.path.join(ROOT, name)), name


def test_entry_point_text():
    text = _read("__init__.py")
    assert "try:\n    from .container_pack.plugin import register as _r\n\n    _r()\n" in text
    assert "except ImportError as _exc:\n" in text
    assert 'if __package__ and (_exc.name or "").partition(".")[0] != "binaryninja":\n        raise\n' in text
    assert "except Exception" not in text and "import binaryninja" not in text


def test_gitignore_entries():
    entries = set(_read(".gitignore").split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage",
            "htmlcov/"} <= entries


def test_pytest_configuration():
    text = _read("pyproject.toml")
    assert text.startswith("# Container Formats Pack is a Binary Ninja plugin, not an installable Python distribution.\n")
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text


def test_core_coverage_gate_is_enforced():
    text = _read("pyproject.toml")
    run = text.split("[tool.coverage.run]", 1)[1].split("\n[", 1)[0]
    report = text.split("[tool.coverage.report]", 1)[1].split("\n[", 1)[0]
    assert 'source = ["container_pack/core"]' in run and "branch = true" in run
    assert 'include = ["container_pack/core/*"]' in report
    assert "fail_under = 90" in report and "show_missing = true" in report


def test_readme_sections_and_command_paths():
    from container_pack import plugin

    readme = _read("README.md")
    for section in ("## Installation", "## Usage", "## Limitations", "## Settings", "## Development", "## License"):
        assert section in readme, section
    assert "Plugins > Manage Extensions" in readme
    for command, _description, _action in plugin.COMMANDS:
        name = command.split("\\", 1)[1]
        assert "Plugins > Container Pack > " + name in readme, name


def test_readme_settings_metadata_and_limitations():
    from container_pack import bn_adapter, plugin

    readme = _read("README.md")
    for key, props in plugin.SETTINGS:
        assert f"`{key}`" in readme and props["title"] in readme, key
        for alias in props.get("aliases", []):
            assert f"`{alias}`" in readme, alias
    assert f"`{bn_adapter.STATE_KEY}`" in readme and f"`{bn_adapter.LEGACY_SUMMARY_KEY}`" in readme
    limitations = " ".join(readme.split("## Limitations", 1)[1].split("\n## ", 1)[0].split())
    for dropped in ("Quantum", "PPMd", "ARM64", "RISC-V", "LZO-RLE", "Windows Installer (MSI)"):
        assert dropped in limitations, dropped


#: Projects the README credits, and the licence named for each.
CREDITS = {
    "Binary Ninja": "Vector35",
    "7-Zip": "Igor Pavlov",
    "libmspack and cabextract": "Stuart Caie",
    "binwalk": "MIT",
    "unblob": "MIT",
    "PyInstaller": "GPL 2.0 or later",
    "pyinstxtractor": "GPL 3",
    "squashfs-tools": "Phillip Lougher",
    "LZ4": "BSD 2-Clause",
    "Zstandard": "BSD or GPL 2",
    "UF2": "MIT",
    "asar": "MIT",
}


def test_readme_credits_prior_art_humbly():
    readme = _read("README.md")
    prior = readme.split("## Prior art", 1)[1].split("\n## ", 1)[0]
    flat = " ".join(prior.split())
    for project, detail in CREDITS.items():
        assert project in flat and detail in flat, project
    assert "No code from these projects is used; this implementation follows the public format documentation" in flat
    assert "not affiliated with or endorsed by any of these projects or their authors" in flat
    assert "grateful" in flat
    lowered = " ".join(readme.lower().split())
    for claim in ("first plugin", "first tool", "only plugin", "only tool", "the best", "better than", "faster than",
                  "superior", "unlike other"):
        assert claim not in lowered, claim


def test_readme_license_section():
    readme = _read("README.md")
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n")
    license_section = readme.split("## License", 1)[1]
    assert "Copyright (c) Microsoft Corporation" in license_section  # the UF2 family table's notice
    assert "tests/vectors/PROVENANCE.md" in license_section
    uf2 = _read(os.path.join("container_pack", "core", "uf2.py"))
    assert "Copyright (c) Microsoft Corporation" in uf2 and "Permission is hereby granted" in uf2


def test_vector_provenance_lists_every_vector():
    folder = os.path.join(ROOT, "tests", "vectors")
    provenance = _read(os.path.join("tests", "vectors", "PROVENANCE.md"))
    assert "MIT licence" in provenance and "No third-party files" in provenance
    for name in sorted(os.listdir(folder)):
        if name == "PROVENANCE.md":
            continue
        assert os.path.getsize(os.path.join(folder, name)) <= 64 * 1024, name
        stem = name[:-3] if name.endswith(".xz") else name
        prefix = stem.split("_")[0]
        assert f"`{stem}`" in provenance or f"`{prefix}_" in provenance or f"`{stem.rsplit('.', 1)[0]}" in provenance, name


def test_no_personal_paths_in_shipped_text():
    import re

    pattern = re.compile(r"(?i)\b[a-z]:[\\/](?:users|tools)\b|/home/[a-z]|/Users/[a-z]")
    for folder, _dirs, files in os.walk(ROOT):
        if any(part in folder for part in (".git", "__pycache__", ".pytest_cache")):
            continue
        for name in files:
            if not name.endswith((".py", ".md", ".json", ".toml", ".yml", ".txt")) and name != "LICENSE":
                continue
            path = os.path.join(folder, name)
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            assert not pattern.search(text), os.path.relpath(path, ROOT)


def test_install_instructions_are_the_suite_text(manifest):
    expected = "Install via the Extension Manager (Plugins > Manage Extensions)."
    assert manifest["installinstructions"] == {"Darwin": expected, "Linux": expected, "Windows": expected}


def test_longdescription_agrees_with_the_readme_limitations(manifest):
    long = " ".join(manifest["longdescription"].split())
    readme = " ".join(_read("README.md").split("## Limitations", 1)[1].split("\n## ", 1)[0].split())
    for method in ("Quantum", "PPMd", "ARM64", "RISC-V", "LZO-RLE", "MSI"):
        assert method in long and method in readme, method
    assert "informal reverse-engineering notes" in long and "informal reverse-engineering notes" in readme
    assert "only reference source code defines them" not in long
