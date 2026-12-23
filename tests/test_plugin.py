"""The commands end to end against the fake Binary Ninja API."""

from __future__ import annotations

import json
import os

import pytest

import _vectors as v
import binaryninja as bn
import binaryninjaui
import builders as b
from container_pack import bn_adapter as adapter
from container_pack.core import registry

UF2 = b.uf2_image(bytes(range(256)) * 4, 0x10000000, 0xE48BFF56)
CAB = b.cab_image([(0, [("docs/readme.txt", b"read me"), ("bin/tool.exe", b"MZ" + bytes(30))])])


def _view(data: bytes, name: str = "/fw/sample.bin") -> bn.BinaryView:
    return bn.BinaryView(data, filename=name, view_type="Raw")


def _errors():
    return [text for level, text in bn.LOG if level == "error"]


def _infos():
    return [text for level, text in bn.LOG if level == "info"]


# -- settings ------------------------------------------------------------------------------


def test_settings_schema_is_valid(plugin_env):
    assert bn.Settings.rejected == []
    assert set(bn.Settings.schema) == {key for key, _props in plugin_env.SETTINGS}
    assert bn.Settings.groups == {"container_pack": "Container Pack"}
    for key, props in plugin_env.SETTINGS:
        assert json.loads(json.dumps(props)) == bn.Settings.schema[key]
        assert props["ignore"] == ["SettingsProjectScope", "SettingsResourceScope"]
        assert key.startswith("container_pack.")
    assert "held in memory" in bn.Settings.schema["container_pack.maxExtractMiB"]["description"]
    # every key of release 1.0.0 is named as the deprecated alias of its successor
    assert {key: props.get("aliases") for key, props in plugin_env.SETTINGS} == {
        "container_pack.maxExtractMiB": ["containerPack.maxExtractMiB"],
        "container_pack.maxInputMiB": ["containerPack.maxInputMiB"],
        "container_pack.formats": ["containerPack.formats"],
        "container_pack.restoreExecutableBits": None,
    }
    restore = bn.Settings.schema["container_pack.restoreExecutableBits"]
    assert restore["type"] == "boolean" and restore["default"] is False and "untrusted" in restore["description"]


def test_read_config_defaults_and_overrides(plugin_env):
    config = plugin_env.read_config()
    assert config.max_decomp == 256 * 1024 * 1024 and config.max_input == 2048 * 1024 * 1024
    assert config.formats == registry.names() and config.warnings == ()
    settings = bn.Settings()
    settings.set_integer("container_pack.maxExtractMiB", 0)
    settings.set_integer("container_pack.maxInputMiB", 5)
    settings.set_string_list("container_pack.formats", ["cab", "zip", "uf2"])
    config = plugin_env.read_config()
    assert config.max_decomp == 1024 * 1024 and config.max_input == 5 * 1024 * 1024
    assert config.formats == ("uf2", "cab") and config.warnings == ("unknown formats ignored: zip",)
    settings.set_string_list("container_pack.formats", [])
    assert plugin_env.read_config().formats == registry.names()
    assert plugin_env.read_config().restore_executable is False
    settings.set_bool("container_pack.restoreExecutableBits", True)
    assert plugin_env.read_config().restore_executable is True


def test_executable_bits_follow_the_setting(plugin_env, tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(adapter, "_apply_metadata", lambda path, entry, executable=False: seen.append(executable))
    data = b.cab_image([(0, [("tool.exe", b"MZ")])])
    bn.queue_response("directory", str(tmp_path))
    plugin_env.cmd_extract_all(_view(data))
    bn.Settings().set_bool("container_pack.restoreExecutableBits", True)
    bn.queue_response("directory", str(tmp_path))
    plugin_env.cmd_extract_all(_view(data))
    bn.queue_response("choice", 0)
    bn.queue_response("save_filename", str(tmp_path / "one.exe"))
    plugin_env.cmd_extract_one(_view(data))
    assert seen == [False, True, True]


def test_a_summary_stored_by_release_1_0_0_moves_to_the_versioned_state(plugin_env):
    view = _view(UF2)
    old = {"format": "uf2", "entries": 1, "errors": 0, "bytes": 1024}
    view.store_metadata(adapter.LEGACY_SUMMARY_KEY, old)
    task = plugin_env.cmd_extract_all(view)  # cancelled at the folder prompt, after the migration
    assert task.failure is None
    assert adapter.LEGACY_SUMMARY_KEY not in view.metadata
    assert json.loads(view.query_metadata(adapter.STATE_KEY)) == {"format": "container-pack-state", "version": 1,
                                                                   "summary": old}


def test_read_config_without_registered_settings(monkeypatch):
    from container_pack import plugin

    assert plugin.read_config() == plugin.Config()


def test_limit_hint():
    from container_pack import plugin

    config = plugin.Config(max_decomp=256 << 20)
    assert plugin.limit_hint(3 << 30, config) == (
        "it needs at least 3 GiB; raise Settings > Container Pack > Extraction limit (MiB) (currently 256 MiB) "
        "to at least 3072 (the data is held in memory)")
    assert plugin.limit_hint(None) == "raise Settings > Container Pack > Extraction limit (MiB) (the data is held in memory)"


# -- Identify -------------------------------------------------------------------------------


def test_identify_reports_and_stores_a_summary(plugin_env):
    view = _view(UF2)
    task = plugin_env.cmd_identify(view)
    assert task.finished and task.failure is None and task.can_cancel
    (title, markdown, plain), = view.reports
    assert title == "Container Pack: sample.bin"
    assert "rp2040\\_10000000.bin" in markdown and "UF2 firmware image" in markdown
    assert "File offset" in plain
    assert adapter.load_summary(view) == {"format": "uf2", "entries": 1, "errors": 0, "bytes": 1024}
    assert any("sample.bin detected as UF2 firmware image with 1 entries" in text for text in _infos())


def test_identify_rejects_unknown_data(plugin_env):
    task = plugin_env.cmd_identify(_view(b"just some bytes"))
    assert task.finished and task.failure.startswith("no supported container format detected (tried: UF2")
    (title, text, icon), = bn.MESSAGES
    assert title == "Container Pack: Identify container" and icon == bn.MessageBoxIcon.ErrorIcon
    assert "Identify container failed: no supported container format detected" in text


def test_identify_shows_the_header_when_a_limit_stops_the_entries(plugin_env):
    bn.Settings().set_integer("container_pack.maxExtractMiB", 1)
    sparse, _ = b.sparse_image([("fill", b"abcd", 600)])  # 2.3 MiB when expanded
    view = _view(sparse)
    task = plugin_env.cmd_identify(view)
    assert task.failure is None and bn.MESSAGES == []
    (_title, markdown, plain), = view.reports
    assert "Entries could not be listed" in markdown and "Expanded size" in markdown
    assert "Hint: To list the entries, it needs at least 2.3 MiB; raise Settings > Container Pack > " \
           "Extraction limit (MiB) (currently 1 MiB) to at least 3" in plain
    assert adapter.load_summary(view)["problem"]
    assert any("its entries could not be listed" in text for level, text in bn.LOG if level == "warn")


def test_input_limit_is_reported(plugin_env):
    bn.Settings().set_integer("container_pack.maxInputMiB", 1)
    task = plugin_env.cmd_identify(_view(bytes(2 * 1024 * 1024)))
    assert "input size limit is 1 MiB" in task.failure


def test_limits_stop_extraction_with_advice(plugin_env, tmp_path):
    bn.Settings().set_integer("container_pack.maxExtractMiB", 1)
    sparse, _ = b.sparse_image([("fill", b"abcd", 600)])
    task = plugin_env.cmd_extract_all(_view(sparse))
    assert task.failure.startswith("limit reached:")
    assert "raise Settings > Container Pack > Extraction limit (MiB) (currently 1 MiB) to at least 3" in bn.MESSAGES[0][1]


def test_disabled_format_is_not_detected(plugin_env):
    bn.Settings().set_string_list("container_pack.formats", ["cab"])
    task = plugin_env.cmd_identify(_view(UF2))
    assert task.failure == ("no supported container format detected (tried: Microsoft Cabinet archive); "
                            "some formats are disabled in the Container Pack > Formats setting. If a container "
                            "is embedded in this file (a self-extracting archive, a firmware image), run "
                            "Container Pack > Scan for Embedded Containers to find it")
    bn.Settings().set_string_list("container_pack.formats", ["bogus"])
    plugin_env.cmd_identify(_view(UF2))
    assert ("warn", "Container Pack: unknown formats ignored: bogus") in bn.LOG


def test_several_matching_formats_ask_which_one(plugin_env):
    polyglot = CAB + b.pyinstaller_image([("a.txt", b"inner", "x", False)], prefix=b"")
    view = _view(polyglot)
    bn.queue_response("choice", 1)
    plugin_env.cmd_identify(view)
    kind, _prompt, choices = bn.PROMPTS[0]
    assert kind == "choice" and choices == ["Microsoft Cabinet archive", "PyInstaller archive"]
    (_title, markdown, _plain), = view.reports
    assert "PyInstaller archive" in markdown and "**Also matches:** Microsoft Cabinet archive" in markdown
    view = _view(polyglot)
    task = plugin_env.cmd_identify(view)  # cancelling the choice cancels the command
    assert task.failure == "cancelled" and view.reports == [] and bn.MESSAGES == []
    assert any("Identify container cancelled" in text for text in _infos())
    bn.queue_response("choice", 5)  # out of range: treated as cancelled, never as the first format
    task = plugin_env.cmd_extract_all(_view(polyglot))
    assert task.failure == "cancelled" and [kind for kind, _p, _c in bn.PROMPTS].count("directory") == 0


def test_password_prompt_for_encrypted_7z(plugin_env):
    view = _view(v.load("7z_aes.7z"))
    bn.queue_response("text_line", b"Secret")
    plugin_env.cmd_identify(view)
    assert bn.PROMPTS[0] == ("text_line", "sample.bin is encrypted. Password (leave empty to skip):", None)
    markdown = view.reports[0][1]
    assert "not readable" not in markdown and "hello.txt" in markdown
    view = _view(v.load("7z_aes.7z"))
    bn.queue_response("text_line", "wrong")
    plugin_env.cmd_identify(view)
    assert any("did not decrypt" in text for level, text in bn.LOG if level == "warn")
    assert "enter the password when asked" in view.reports[0][2]


def test_encrypted_header_needs_the_password(plugin_env):
    view = _view(v.load("7z_aes_hdr.7z"))
    plugin_env.cmd_identify(view)  # no password given: the header rows and the reason are shown
    plain = view.reports[0][2]
    assert "Entries could not be listed: the archive header is encrypted" in plain
    assert "Hint: Run the command again and enter the password" in plain
    view = _view(v.load("7z_aes_hdr.7z"))
    bn.queue_response("text_line", "Secret")
    plugin_env.cmd_identify(view)
    assert "code.bin" in view.reports[0][1]


def test_nested_containers_are_pointed_out(plugin_env):
    inner = b.cab_image([(0, [("x", b"x")])])
    view = _view(b.cab_image([(0, [("inner.cab", inner), ("plain", b"p")])]))
    plugin_env.cmd_identify(view)
    assert "contains a Microsoft Cabinet archive" in view.reports[0][1]


# -- Extract all ----------------------------------------------------------------------------


def test_extract_all(plugin_env, tmp_path):
    source = tmp_path / "setup.cab"
    source.write_bytes(CAB)
    view = _view(CAB, str(source))
    plugin_env.cmd_extract_all(view)  # folder prompt cancelled: nothing is written
    assert bn.PROMPTS[0] == ("directory", "Folder to extract setup.cab into", str(tmp_path))
    assert os.listdir(tmp_path) == ["setup.cab"]
    bn.queue_response("directory", str(tmp_path))
    task = plugin_env.cmd_extract_all(view)
    assert task.finished and task.failure is None
    root = tmp_path / "setup.cab.extracted"
    assert (root / "docs" / "readme.txt").read_bytes() == b"read me"
    assert (root / "bin" / "tool.exe").read_bytes() == b"MZ" + bytes(30)
    manifest = json.loads((root / adapter.MANIFEST_NAME).read_text(encoding="utf-8"))
    assert manifest["format"] == "cab" and [r["path"] for r in manifest["entries"]] == ["docs/readme.txt",
                                                                                          "bin/tool.exe"]
    (title, text, _icon), = bn.MESSAGES
    assert title == "Container Pack: Extract all entries" and "Extracted 2 of 2 entries" in text


def test_extract_all_reports_skipped_and_renamed_entries(plugin_env, tmp_path):
    cab = b.cab_image([(0, [("good", b"g"), ("prev", b"p"), ("con", b"device")])], folder_ids=[0, 0xFFFD, 0])
    bn.queue_response("directory", str(tmp_path).encode())  # some front ends hand back bytes
    plugin_env.cmd_extract_all(_view(cab))
    text = bn.MESSAGES[0][1]
    assert "1 not extracted (see the log and the manifest)" in text
    assert "1 names were changed to be valid file names (see the manifest)" in text
    assert any("not extracted: prev: file is continued in another cabinet" in t for _l, t in bn.LOG)


def test_extract_all_without_readable_entries_asks_nothing(plugin_env, tmp_path):
    cab = b.cab_image([(0, [("a", b"a")])], folder_ids=[0xFFFD])
    plugin_env.cmd_extract_all(_view(cab))
    assert bn.PROMPTS == [] and "has no readable entries; nothing was written" in bn.MESSAGES[0][1]


def test_extract_all_can_unpack_nested_containers(plugin_env, tmp_path):
    inner = b.cab_image([(0, [("deep/x.txt", b"inner file")])])
    outer = b.cab_image([(0, [("pack/inner.cab", inner), ("plain", b"p")])])
    bn.queue_response("directory", str(tmp_path))
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    plugin_env.cmd_extract_all(_view(outer, "/x/outer.cab"))
    nested = tmp_path / "outer.cab.extracted" / "pack" / "inner.cab.extracted" / "deep" / "x.txt"
    assert nested.read_bytes() == b"inner file"
    assert "(for example pack/inner.cab, a Microsoft Cabinet archive). Unpack them too" in bn.MESSAGES[0][1]
    # the outer and the nested counts are reported separately
    done = bn.MESSAGES[1][1]
    assert "Extracted 2 of 2 entries from outer.cab" in done
    assert "1 nested containers unpacked next to them: 1 of their 1 entries extracted" in done


def test_extract_all_can_be_cancelled(plugin_env, tmp_path, monkeypatch):
    monkeypatch.setattr(plugin_env.ContainerTask, "cancelled_now", lambda self: True)
    bn.queue_response("directory", str(tmp_path))
    task = plugin_env.cmd_extract_all(_view(CAB))
    assert task.failure is None and "cancelled after 0 entries" in bn.MESSAGES[0][1]


def test_cancelling_stops_parsing(plugin_env, monkeypatch):
    monkeypatch.setattr(bn.BackgroundTask, "cancelled", property(lambda self: True))
    task = plugin_env.cmd_identify(_view(CAB))
    assert task.failure == "cancelled" and bn.MESSAGES == []
    assert any("Identify container cancelled" in text for text in _infos())


# -- Extract one / open entry -----------------------------------------------------------------


def test_extract_one(plugin_env, tmp_path):
    view = _view(CAB)
    target = tmp_path / "picked.bin"
    bn.queue_response("choice", 1)
    bn.queue_response("save_filename", str(target))
    task = plugin_env.cmd_extract_one(view)
    assert task.failure is None and target.read_bytes() == b"MZ" + bytes(30)
    kind, _prompt, choices = bn.PROMPTS[0]
    assert kind == "choice" and choices == ["#1 docs/readme.txt (7 bytes)", "#2 bin/tool.exe (32 bytes)"]
    assert bn.PROMPTS[1] == ("save_filename", "Save entry as", "tool.exe")
    assert "Saved bin/tool.exe (32 bytes)" in bn.MESSAGES[0][1]


def test_extract_one_cancellations(plugin_env, tmp_path):
    view = _view(CAB)
    plugin_env.cmd_extract_one(view)  # choice cancelled
    bn.queue_response("choice", 7)  # out of range
    plugin_env.cmd_extract_one(view)
    bn.queue_response("choice", 0)  # save dialog cancelled
    plugin_env.cmd_extract_one(view)
    assert bn.MESSAGES == [] and os.listdir(tmp_path) == []
    bn.queue_response("choice", 0)
    bn.queue_response("save_filename", str(tmp_path / "no" / "such" / "dir" / "f").encode())
    task = plugin_env.cmd_extract_one(view)
    assert "could not write" in task.failure


def test_extract_one_without_readable_entries(plugin_env):
    cab = b.cab_image([(0, [("a", b"a")])], folder_ids=[0xFFFD])
    plugin_env.cmd_extract_one(_view(cab))
    assert "has no readable entries" in bn.MESSAGES[0][1]
    assert bn.PROMPTS == []


def test_large_archives_ask_for_a_number_or_filter(plugin_env, tmp_path):
    files = {f"dir{i % 3}/file{i:04d}.txt": bytes([i % 256]) for i in range(400)}
    view = _view(b.cfb_image(files))
    target = tmp_path / "one"
    bn.queue_response("text_line", "#7")
    bn.queue_response("save_filename", str(target))
    plugin_env.cmd_extract_one(view)
    assert bn.PROMPTS[0][0] == "text_line" and "400 readable entries" in bn.PROMPTS[0][1]
    assert bn.PROMPTS[1][0] == "save_filename" and target.exists()
    bn.PROMPTS.clear()
    bn.queue_response("text_line", "file039")
    plugin_env.cmd_extract_one(view)
    assert bn.PROMPTS[1][0] == "choice" and len(bn.PROMPTS[1][2]) == 10
    bn.queue_response("text_line", "#9999")
    plugin_env.cmd_extract_one(view)
    assert "there is no readable entry #9999" in bn.MESSAGES[-1][1]
    bn.queue_response("text_line", "nothing-like-this")
    plugin_env.cmd_extract_one(view)
    assert "matches 'nothing-like-this'" in bn.MESSAGES[-1][1]
    count = len(bn.MESSAGES)
    plugin_env.cmd_extract_one(view)  # filter prompt cancelled
    assert len(bn.MESSAGES) == count


def test_entry_number_filter_accepts_only_decimal_digits(plugin_env, tmp_path):
    files = {f"dir{i % 3}/file{i:04d}.txt": bytes([i % 256]) for i in range(400)}
    view = _view(b.cfb_image(files))
    bn.queue_response("text_line", "#\u00b2")  # isdigit() is true for it, int() rejects it
    task = plugin_env.cmd_extract_one(view)
    assert task.failure is None and not _errors()
    assert "matches '#\u00b2'" in bn.MESSAGES[-1][1]  # treated as text to search for
    target = tmp_path / "twelve"
    bn.queue_response("text_line", "#12")
    bn.queue_response("save_filename", str(target))
    task = plugin_env.cmd_extract_one(view)
    assert task.failure is None and target.exists()
    assert bn.PROMPTS[-1][0] == "save_filename" and "Saved " in bn.MESSAGES[-1][1]


def test_open_entry_in_a_new_tab(plugin_env):
    bn.queue_response("choice", 0)
    plugin_env.cmd_open_entry(_view(UF2))
    (path, with_options), = binaryninjaui.OPENED
    assert with_options is True and os.path.basename(path) == "rp2040_10000000.bin"  # base address to set
    assert any("set the image base" in text for text in _infos())
    binaryninjaui.UIContext.available = False
    bn.queue_response("choice", 1)
    plugin_env.cmd_open_entry(_view(CAB))
    assert "No user interface is available; bin/tool.exe was written to" in bn.MESSAGES[0][1]


# -- Annotate ---------------------------------------------------------------------------------


def test_annotate(plugin_env):
    view = _view(CAB)
    task = plugin_env.cmd_annotate(view)
    assert task.failure is None and len(view.comments) == 2 and len(view.tags) == 2
    assert all(text.startswith("[Container Pack] Microsoft Cabinet archive entry ") for text in view.comments.values())
    assert adapter.load_summary(view)["entries"] == 2
    assert bn.MESSAGES[0][1] == "Placed 2 comments and tags for 2 entries of sample.bin."


def test_annotate_in_the_raw_view_does_not_offer_the_raw_view(plugin_env, monkeypatch):
    raw = _view(CAB)
    raw.file.fresh_wrappers = True  # the real file.raw returns a new wrapper object on every access
    assert raw.file.raw is not raw and raw.file.raw == raw and raw.file.raw != _view(CAB)
    calls = []

    def nothing_placed(view, analysis):  # every offset out of range (e.g. zero-length entries at the end)
        calls.append(view)
        return adapter.AnnotateResult(unmapped=len(analysis.entries), view_type=view.view_type)

    monkeypatch.setattr(adapter, "annotate", nothing_placed)
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    plugin_env.cmd_annotate(raw)
    assert calls == [raw]  # annotated once, not again in the "Raw view" it already is
    (message,) = [text for _title, text, _icon in bn.MESSAGES]
    assert "not mapped in this Raw view" in message and "Annotate the Raw view instead?" not in message
    mapped = bn.BinaryView(CAB, start=0x400000, view_type="PE", segments=[], file=raw.file)
    bn.MESSAGES.clear()
    plugin_env.cmd_annotate(mapped)  # a mapped view still gets the offer, and the Raw view is annotated
    assert "Annotate the Raw view instead?" in bn.MESSAGES[0][1] and calls[1:] == [mapped, raw]


def test_annotate_explains_missing_offsets(plugin_env):
    view = _view(b.sevenzip_image([("a", b"a" * 100)], method="lzma2"))
    plugin_env.cmd_annotate(view)
    assert "1 entries are compressed or not contiguous in the file, so they have no file offset" in bn.MESSAGES[0][1]


def test_annotate_offers_the_raw_view(plugin_env):
    raw = _view(CAB)
    mapped = bn.BinaryView(CAB, start=0x400000, view_type="PE", segments=[], file=raw.file)
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    plugin_env.cmd_annotate(mapped)
    assert "not mapped in this PE view" in bn.MESSAGES[0][1] and "Annotate the Raw view instead?" in bn.MESSAGES[0][1]
    assert len(raw.comments) == 2 and mapped.comments == {}
    assert "Placed 2 comments and tags in the Raw view" in bn.MESSAGES[1][1]
    bn.MESSAGES.clear()
    plugin_env.cmd_annotate(mapped)  # answered "No"
    assert len(bn.MESSAGES) == 2 and bn.MESSAGES[1][1].startswith("Placed 0 comments")


# -- Scan for embedded containers --------------------------------------------------------------


def test_scan_for_embedded_containers(plugin_env, tmp_path):
    firmware = b"\x00" * 300 + CAB + b"\xff" * 100 + UF2
    view = _view(firmware, "/fw/blob.bin")
    bn.queue_response("choice", 0)
    bn.queue_response("choice", 0)
    plugin_env.cmd_scan(view)
    assert bn.PROMPTS[0][2] == ["0x12c: Microsoft Cabinet archive", f"{0x12c + len(CAB) + 100:#x}: UF2 firmware image"]
    (_title, markdown, _plain), = view.reports
    assert "**Embedded at file offset:** 0x12c" in markdown
    readme = next(line for line in markdown.splitlines() if "readme.txt" in line)
    assert "| 0x" in readme
    assert adapter.STATE_KEY not in view.metadata  # only the whole-file analysis is stored
    bn.queue_response("choice", 0)
    bn.queue_response("choice", 1)
    bn.queue_response("directory", str(tmp_path))
    plugin_env.cmd_scan(view)
    assert (tmp_path / "blob.bin@0x12c.extracted" / "docs" / "readme.txt").read_bytes() == b"read me"
    bn.queue_response("choice", 0)
    bn.queue_response("choice", 4)
    plugin_env.cmd_scan(view)
    offset = 0x12c + registry.analyze(CAB).entries[0].offset
    assert view.comments[offset].startswith("[Container Pack] Microsoft Cabinet archive entry docs/readme.txt")


def test_a_capped_scan_says_at_least_n_and_warns(plugin_env, monkeypatch):
    firmware = b"\x00" * 300 + CAB + b"\xff" * 100 + UF2
    real = registry.scan
    monkeypatch.setattr(registry, "scan", lambda data, enabled=None: real(data, enabled, limit=1))
    plugin_env.cmd_scan(_view(firmware, "/fw/blob.bin"))  # the choice is cancelled
    warnings = [text for level, text in bn.LOG if level == "warn"]
    assert any(text.startswith("Container Pack: at least 1 containers in blob.bin (scan stopped at the limit)")
               for text in warnings)
    bn.LOG.clear()
    monkeypatch.setattr(registry, "scan", real)
    plugin_env.cmd_scan(_view(firmware, "/fw/blob.bin"))
    assert not [text for level, text in bn.LOG if level == "warn"]
    assert any(text.startswith("Container Pack: 2 containers in blob.bin") for text in _infos())


def test_scan_cancellations_and_nothing_found(plugin_env):
    plugin_env.cmd_scan(_view(b"\x00" * 1000))
    assert bn.MESSAGES[0][1].startswith("No embedded container was found in sample.bin (searched for: UF2")
    view = _view(b"\x00" * 10 + CAB)
    plugin_env.cmd_scan(view)  # container choice cancelled
    bn.queue_response("choice", 0)
    plugin_env.cmd_scan(view)  # action choice cancelled
    assert view.reports == [] and len(bn.MESSAGES) == 1


# -- robustness ----------------------------------------------------------------------------------


def test_unexpected_errors_are_contained(plugin_env, monkeypatch):
    def explode(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(adapter, "analyze_view", explode)
    task = plugin_env.cmd_identify(_view(UF2))
    assert task.finished and task.failure == "unexpected error: boom"
    assert any("Traceback" in text and "RuntimeError: boom" in text for text in _errors())


def test_is_valid():
    from container_pack import plugin

    assert plugin._is_valid(_view(b"x")) is True
    assert plugin._is_valid(_view(b"")) is False
    assert plugin._is_valid(None) is False


def test_progress_text_is_updated(plugin_env):
    task = plugin_env.cmd_identify(_view(UF2))
    assert task.progress_history[0] == "Container Pack: Identify container..."
    assert "Container Pack: parsing sample.bin (UF2 firmware image)..." in task.progress_history
    assert task.progress_history[-1] == "Container Pack: preparing the report for sample.bin..."


def test_bad_setting_values_and_registration_failures(plugin_env, monkeypatch):
    monkeypatch.setattr(bn.Settings, "get_integer", lambda self, key, resource=None: "not a number")
    assert plugin_env.read_config().max_decomp == 256 * 1024 * 1024
    # a real failure: the registration is refused and the key is not registered afterwards
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    monkeypatch.setattr(bn.Settings, "contains", lambda self, key: False)
    plugin_env._register_settings()
    warnings = [text for level, text in bn.LOG if level == "warn"]
    assert warnings == [f"Container Pack: could not register setting {key}" for key, _props in plugin_env.SETTINGS]


def test_refused_registration_of_an_existing_setting_is_not_a_failure(plugin_env):
    """Binary Ninja refuses a key that is already registered (a second install) without raising."""
    plugin_env._register_settings()  # every key is registered already
    assert not [text for level, text in bn.LOG if level == "warn"]
    assert set(bn.Settings.schema) == {key for key, _props in plugin_env.SETTINGS}


@pytest.mark.parametrize("command", ["cmd_extract_one", "cmd_open_entry", "cmd_annotate"])
def test_commands_explain_why_entries_are_missing(plugin_env, command):
    task = getattr(plugin_env, command)(_view(v.load("7z_aes_hdr.7z")))
    assert "the archive header is encrypted" in task.failure


# -- passwords for encrypted headers in every command ----------------------------------------------


def test_extract_all_asks_for_the_password_of_an_encrypted_header(plugin_env, tmp_path):
    bn.queue_response("text_line", "Secret")
    bn.queue_response("directory", str(tmp_path))
    task = plugin_env.cmd_extract_all(_view(v.load("7z_aes_hdr.7z"), "/x/locked.7z"))
    assert task.failure is None
    assert bn.PROMPTS[0][0] == "text_line"
    assert "locked.7z is encrypted, including its list of entries." in bn.PROMPTS[0][1]
    root = tmp_path / "locked.7z.extracted"
    assert (root / "hello.txt").read_bytes() == v.HELLO and (root / "code.bin").read_bytes() == v.CODE


@pytest.mark.parametrize("command, answers", [
    ("cmd_extract_one", [("choice", 0), ("save_filename", "SAVE")]),
    ("cmd_open_entry", [("choice", 0)]),
    ("cmd_annotate", []),
])
def test_entry_commands_ask_for_the_password_of_an_encrypted_header(plugin_env, tmp_path, command, answers):
    bn.queue_response("text_line", "Secret")
    for kind, value in answers:
        bn.queue_response(kind, str(tmp_path / "saved.bin") if value == "SAVE" else value)
    task = getattr(plugin_env, command)(_view(v.load("7z_aes_hdr.7z")))
    assert task.failure is None and bn.PROMPTS[0][0] == "text_line" and "Password" in bn.PROMPTS[0][1]
    if command == "cmd_extract_one":
        assert (tmp_path / "saved.bin").exists() and "Saved" in bn.MESSAGES[-1][1]
    elif command == "cmd_open_entry":
        assert len(binaryninjaui.OPENED) == 1
    else:
        assert "entries are compressed or not contiguous" in bn.MESSAGES[-1][1]


def test_a_wrong_or_skipped_password_explains_the_encrypted_header(plugin_env):
    bn.queue_response("text_line", "wrong")
    task = plugin_env.cmd_extract_one(_view(v.load("7z_aes_hdr.7z")))
    assert "password" in task.failure and bn.PROMPTS[0][0] == "text_line"
    assert any("did not decrypt" in text for level, text in bn.LOG if level == "warn")
    bn.PROMPTS.clear()
    task = plugin_env.cmd_annotate(_view(v.load("7z_aes_hdr.7z")))  # prompt left empty: skipped
    assert "the archive header is encrypted" in task.failure and len(bn.PROMPTS) == 1


# -- nested containers share one limit ---------------------------------------------------------------


def _nested_bomb(count: int, size: int) -> bytes:
    """A small CAB of *count* 7z archives, each holding a 7z archive that expands to *size* bytes."""
    innermost = b.sevenzip_image([("big.bin", bytes(size))], method="lzma2")
    middle = [b.sevenzip_image([(f"inner{i}.7z", innermost + bytes([i]))], method="copy") for i in range(count)]
    return b.cab_image([(0, [(f"m{i}.7z", m) for i, m in enumerate(middle)])])


def _written_bytes(folder) -> int:
    return sum(os.path.getsize(os.path.join(path, name)) for path, _dirs, files in os.walk(folder) for name in files
               if name != adapter.MANIFEST_NAME)


def test_nested_unpacking_stays_within_the_one_extraction_limit(plugin_env, tmp_path):
    bn.Settings().set_integer("container_pack.maxExtractMiB", 4)
    bomb = _nested_bomb(6, 3 << 20)
    assert len(bomb) < 8192
    bn.queue_response("directory", str(tmp_path))
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    task = plugin_env.cmd_extract_all(_view(bomb, "/x/bomb.cab"))
    assert task.failure is None
    assert _written_bytes(tmp_path) <= 4 << 20  # was 6 x 3 MiB: the budget restarted at every level
    done = bn.MESSAGES[-1][1]
    assert "Extracted 6 of 6 entries from bomb.cab" in done
    assert "5 nested containers not unpacked (see the log); to unpack them, it needs at least" in done
    assert "(currently 4 MiB)" in done
    left = [text for level, text in bn.LOG if level == "warn" and "not unpacked" in text]
    assert len(left) == 5 and all("one limit for the whole extraction" in text for text in left)
    assert (tmp_path / "bomb.cab.extracted" / "m0.7z.extracted" / "inner0.7z.extracted" / "big.bin").exists()


def test_an_oversized_nested_container_is_skipped_not_fatal(plugin_env, tmp_path):
    bn.Settings().set_integer("container_pack.maxExtractMiB", 1)
    big = b.sevenzip_image([("huge.bin", bytes(2 << 20))], method="lzma2")
    small = b.cab_image([(0, [("ok.txt", b"fine")])])
    outer = b.cab_image([(0, [("big.7z", big), ("small.cab", small), ("plain.txt", b"p")])])
    bn.queue_response("directory", str(tmp_path))
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    task = plugin_env.cmd_extract_all(_view(outer, "/x/outer.cab"))
    assert task.failure is None  # the outer files are written and the command completes
    root = tmp_path / "outer.cab.extracted"
    assert (root / "big.7z").read_bytes() == big and (root / "plain.txt").read_bytes() == b"p"
    assert (root / "small.cab.extracted" / "ok.txt").read_bytes() == b"fine"
    assert not (root / "big.7z.extracted").exists()
    done = bn.MESSAGES[-1][1]
    assert "Extracted 3 of 3 entries" in done and "1 nested containers unpacked next to them" in done
    assert "1 nested containers not unpacked" in done and "raise Settings > Container Pack" in done


def test_nested_containers_that_cannot_be_parsed_or_are_cancelled(plugin_env, tmp_path, monkeypatch):
    broken = b.cab_image([(0, [("x", b"x" * 50)])])[:60]  # detected as a cabinet, but truncated
    outer = b.cab_image([(0, [("broken.cab", broken), ("ok.cab", b.cab_image([(0, [("y", b"y")])]))])])
    assert len(registry.nested(registry.analyze(outer).entries)) == 2
    bn.queue_response("directory", str(tmp_path))
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    plugin_env.cmd_extract_all(_view(outer, "/x/o.cab"))
    done = bn.MESSAGES[-1][1]
    assert "1 nested containers not unpacked (see the log)" in done and "raise Settings" not in done
    assert any("nested container broken.cab not unpacked" in text for level, text in bn.LOG if level == "warn")
    calls = []

    def cancel_on_nested(self):
        calls.append(1)
        return len(calls) > 2  # the outer entries are written, then the first nested container is cancelled

    monkeypatch.setattr(plugin_env.ContainerTask, "cancelled_now", cancel_on_nested)
    bn.queue_response("directory", str(tmp_path))
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    plugin_env.cmd_extract_all(_view(outer, "/x/o.cab"))
    assert "Extraction of o.cab cancelled after 2 entries" in bn.MESSAGES[-1][1]


def test_nested_counts_cover_every_level(plugin_env, tmp_path):
    level3 = b.cab_image([(0, [("leaf.txt", b"leaf")])])
    level2 = b.cab_image([(0, [("l3.cab", level3), ("two.txt", b"2")])])
    level1 = b.cab_image([(0, [("l2.cab", level2), ("one.txt", b"1"), ("gone", b"g")])],
                         folder_ids=[0, 0, 0xFFFD])
    bn.queue_response("directory", str(tmp_path))
    bn.queue_response("message_box", bn.MessageBoxButtonResult.YesButton)
    plugin_env.cmd_extract_all(_view(level1, "/x/top.cab"))
    leaf = tmp_path / "top.cab.extracted" / "l2.cab.extracted" / "l3.cab.extracted" / "leaf.txt"
    assert leaf.read_bytes() == b"leaf"
    done = bn.MESSAGES[-1][1]
    assert "Extracted 2 of 3 entries from top.cab" in done and "1 not extracted" in done
    assert "2 nested containers unpacked next to them: 3 of their 3 entries extracted" in done


# -- wording, pointers and choosers -------------------------------------------------------------------


def test_nested_prompt_and_report_use_the_right_article(plugin_env, tmp_path):
    inner = b.cfb_image({"a": b"a"})
    view = _view(b.cab_image([(0, [("doc.bin", inner)])]))
    plugin_env.cmd_identify(view)
    assert "contains an OLE2 compound file" in view.reports[0][1]
    bn.queue_response("directory", str(tmp_path))
    plugin_env.cmd_extract_all(view)  # "No" to unpacking
    assert "(for example doc.bin, an OLE2 compound file)" in bn.MESSAGES[0][1]
    assert not (tmp_path / "sample.bin.extracted" / "doc.bin.extracted").exists()


@pytest.mark.parametrize("command", ["cmd_identify", "cmd_extract_all", "cmd_extract_one", "cmd_open_entry",
                                     "cmd_annotate"])
def test_undetected_files_point_at_the_scan(plugin_env, command):
    sfx = b"MZ" + bytes(500) + CAB  # a container behind a stub, as in a self-extracting archive
    task = getattr(plugin_env, command)(_view(sfx))
    assert task.failure.startswith("no supported container format detected (tried: UF2")
    assert "run Container Pack > Scan for Embedded Containers to find it" in task.failure
    assert "Scan for Embedded Containers" in bn.MESSAGES[0][1]


def test_scan_can_extract_or_open_one_entry_of_an_embedded_container(plugin_env, tmp_path):
    view = _view(b"MZ" + bytes(500) + CAB, "/fw/setup.exe")
    target = tmp_path / "tool.exe"
    bn.queue_response("choice", 0)  # the cabinet
    bn.queue_response("choice", 2)  # "Extract one of its entries..."
    bn.queue_response("choice", 1)  # bin/tool.exe
    bn.queue_response("save_filename", str(target))
    task = plugin_env.cmd_scan(view)
    assert task.failure is None and target.read_bytes() == b"MZ" + bytes(30)
    assert bn.PROMPTS[1][2] == ["Show its report", "Extract all its entries...", "Extract one of its entries...",
                                "Open one of its entries in a new tab...", "Annotate its entry offsets"]
    bn.queue_response("choice", 0)
    bn.queue_response("choice", 3)  # "Open one of its entries in a new tab..."
    bn.queue_response("choice", 0)  # docs/readme.txt
    plugin_env.cmd_scan(view)
    (path, _options), = binaryninjaui.OPENED
    assert open(path, "rb").read() == b"read me"
    bn.queue_response("choice", 0)
    bn.queue_response("choice", 9)  # out of range: nothing happens
    assert plugin_env.cmd_scan(view).failure is None


def test_a_broad_filter_on_a_large_archive_asks_to_narrow_it(plugin_env, tmp_path):
    files = {f"dir{i % 2}/file{i:04d}.txt": bytes([i % 256]) for i in range(700)}
    view = _view(b.cfb_image(files))
    target = tmp_path / "picked"
    bn.queue_response("text_line", "file")  # matches all 700
    bn.queue_response("text_line", "dir1/file00")  # narrowed to 50
    bn.queue_response("choice", 0)
    bn.queue_response("save_filename", str(target))
    plugin_env.cmd_extract_one(view)
    assert "700 entries of sample.bin match 'file', but at most 300 can be listed" in bn.PROMPTS[1][1]
    assert bn.PROMPTS[2][0] == "choice" and len(bn.PROMPTS[2][2]) == 50 and target.exists()
    bn.PROMPTS.clear()
    bn.queue_response("text_line", "dir0")  # 350 matches
    bn.queue_response("text_line", "dir0")  # the same text again: list the first 300 and say so
    plugin_env.cmd_extract_one(view)
    kind, prompt, choices = bn.PROMPTS[2]
    assert kind == "choice" and len(choices) == 300
    assert "(the first 300 of 350 matches; filter more to see the others)" in prompt
    assert any("listing the first 300 of 350 matching entries" in text for text in _infos())
    bn.PROMPTS.clear()
    bn.queue_response("text_line", "dir1")
    plugin_env.cmd_extract_one(view)  # the second prompt is cancelled
    assert [kind for kind, _p, _c in bn.PROMPTS] == ["text_line", "text_line"]
    bn.PROMPTS.clear()
    bn.queue_response("text_line", "dir1/file0013.txt")  # a single match needs no chooser
    bn.queue_response("save_filename", str(tmp_path / "single"))
    plugin_env.cmd_extract_one(view)
    assert [kind for kind, _p, _c in bn.PROMPTS] == ["text_line", "save_filename"]
    assert (tmp_path / "single").read_bytes() == bytes([13])


def test_unpacking_nested_containers_keeps_the_directory_times(plugin_env, tmp_path):
    from container_pack.core.limits import Budget
    from container_pack.core.model import Entry

    inner = b.cab_image([(0, [("x.txt", b"x")])])
    analysis = registry.Analysis(registry.get("cab"), (Entry("pack/inner.cab", inner),), (),
                                 directories=(("pack", 1500000000),))
    config = plugin_env.Config()
    nested = plugin_env.NestedResult(Budget(config.max_decomp, standalone=True))
    task = plugin_env.ContainerTask("t", lambda _task: None)
    result = plugin_env._write_all(task, analysis, str(tmp_path), "o", "o", config, nested)
    pack = tmp_path / "o.extracted" / "pack"
    assert (pack / "inner.cab.extracted" / "x.txt").read_bytes() == b"x"
    assert os.path.getmtime(pack) == 1500000000 and result.directories == 1 and nested.containers == 1


# -- reviewed improvements: one copy of an embedded container, report row cap, installer names -------------


def test_an_embedded_container_is_cut_out_once_and_reused_for_the_password_retry(plugin_env, monkeypatch):
    payload = v.load("7z_aes.7z")
    firmware = b"\x00" * 0x100 + payload
    detected, analyzed = [], []
    real_detect, real_analyze = registry.detect, registry.analyze
    monkeypatch.setattr(registry, "detect", lambda data, *a, **k: detected.append(data) or real_detect(data, *a, **k))
    monkeypatch.setattr(registry, "analyze",
                        lambda data, *a, **k: analyzed.append(data) or real_analyze(data, *a, **k))
    view = _view(firmware, "/fw/blob.bin")
    bn.queue_response("choice", 0)  # the 7-Zip archive at 0x100
    bn.queue_response("choice", 0)  # show its report
    bn.queue_response("text_line", "Secret")
    plugin_env.cmd_scan(view)
    markdown = view.reports[0][1]
    assert "**Embedded at file offset:** 0x100" in markdown and "hello.txt" in markdown
    assert "not readable" not in markdown
    assert len(analyzed) == 2  # the first pass and the retry with the password
    (tail,) = [data for data in detected if data == payload]  # later calls look at the entries (nesting)
    assert all(data is tail for data in analyzed)


def test_a_report_cut_at_the_row_limit_warns_and_says_where_every_entry_is(plugin_env, monkeypatch):
    from container_pack.core import report

    monkeypatch.setattr(report, "MAX_ROWS", 1)
    monkeypatch.setattr(report.render, "__defaults__", (1,))
    view = _view(CAB)
    plugin_env.cmd_identify(view)
    plain = view.reports[0][2]
    assert "... 1 more entries not shown." in plain and report.row_cap_note(2, 1) in plain
    warnings = [text for level, text in bn.LOG if level == "warn"]
    assert warnings == ["Container Pack: the report of sample.bin lists only the first 1 of 2 entries; Extract All "
                        "Entries writes every readable entry and its manifest lists every entry"]
    bn.LOG.clear()
    monkeypatch.setattr(report, "MAX_ROWS", 2000)
    monkeypatch.setattr(report.render, "__defaults__", (2000,))
    plugin_env.cmd_identify(_view(CAB))
    assert not [text for level, text in bn.LOG if level == "warn"]



def test_a_cut_report_of_an_embedded_container_names_the_scan_action_that_extracts_it(plugin_env, monkeypatch):
    from container_pack.core import report

    monkeypatch.setattr(report, "MAX_ROWS", 1)
    monkeypatch.setattr(report.render, "__defaults__", (1,))
    view = _view(b"\x00" * 0x100 + CAB, "/fw/blob.bin")
    bn.queue_response("choice", 0)  # the cabinet at 0x100
    bn.queue_response("choice", 0)  # show its report
    plugin_env.cmd_scan(view)
    plain = view.reports[0][2]
    assert "Embedded at file offset: 0x100" in plain
    assert report.row_cap_note(2, 1, embedded=True) in plain
    assert "Scan for Embedded Containers > Extract all its entries... writes every readable entry" in plain
    assert "Extract All Entries" not in plain  # that command works only at file offset 0
    warnings = [text for level, text in bn.LOG if level == "warn"]
    assert warnings == ["Container Pack: the report of blob.bin at offset 0x100 lists only the first 1 of 2 "
                        "entries; Scan for Embedded Containers > Extract all its entries... writes every readable "
                        "entry and its manifest lists every entry"]


def test_the_identify_description_states_the_report_row_limit(plugin_env):
    from container_pack.core import report

    (description,) = [text for name, text, _action in plugin_env.COMMANDS if name.endswith("Identify Container")]
    assert "every entry" not in description
    assert f"at most {report.MAX_ROWS} rows" in description and "nothing is written" in description

def test_unsupported_installers_are_named_when_nothing_is_detected(plugin_env):
    import test_core_installers as installers_test

    task = plugin_env.cmd_identify(_view(installers_test.NSIS, "/dl/setup.exe"))
    assert task.failure.startswith("no supported container format detected (tried: UF2")
    assert "run Container Pack > Scan for Embedded Containers to find it. It looks like an NSIS installer, a " \
           "format Container Pack recognises by its signature but does not unpack" in task.failure
    plugin_env.cmd_scan(_view(installers_test.WIX, "/dl/bundle.exe"))
    message = bn.MESSAGES[-1][1]
    assert message.startswith("No embedded container was found in bundle.exe (searched for: UF2")
    assert message.endswith(". It looks like a WiX Burn bundle, a format Container Pack recognises by its "
                            "signature but does not unpack")
    # an executable without such markers keeps the message exactly as before
    task = plugin_env.cmd_identify(_view(installers_test.pe_image(), "/dl/plain.exe"))
    assert task.failure.endswith("run Container Pack > Scan for Embedded Containers to find it")
