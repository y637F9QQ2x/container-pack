from __future__ import annotations

import hashlib
import json
import os

import pytest

import binaryninja as bn
import builders as b
from container_pack import bn_adapter as adapter
from container_pack.core import registry
from container_pack.core.errors import ParseError
from container_pack.core.model import Entry


def _raw(data: bytes, filename: str = "C:\\firmware\\image.bin") -> bn.BinaryView:
    return bn.BinaryView(data, filename=filename, view_type="Raw")


def _mapped(raw: bn.BinaryView, base: int = 0x400000) -> bn.BinaryView:
    """A PE-like view over the same file: file offset 0x100.. mapped at base + 0x1000.."""
    segment = bn.Segment(base + 0x1000, raw.length - 0x100, data_offset=0x100)
    return bn.BinaryView(raw.read(0, raw.length), start=base, view_type="PE", segments=[segment], file=raw.file)


def test_source_view_prefers_the_raw_view():
    raw = _raw(b"data")
    mapped = _mapped(_raw(bytes(0x200)))
    assert adapter.source_view(raw) is raw
    assert adapter.source_view(mapped) is mapped.file.raw
    orphan = bn.BinaryView(b"x", view_type="ELF")
    assert orphan.file.raw is None and adapter.source_view(orphan) is orphan


def test_source_name():
    assert adapter.source_name(_raw(b"x")) == "image.bin"
    view = bn.BinaryView(b"x", file=bn.FileMetadata("/tmp/db.bndb", original_filename="/data/firmware/fw.uf2"))
    assert adapter.source_name(view) == "fw.uf2"
    assert adapter.source_name(bn.BinaryView(b"x", filename="")) == "container"


def test_read_file_bytes():
    assert adapter.read_file_bytes(_raw(b"abc"), 3) == b"abc"
    assert adapter.read_file_bytes(_raw(b""), 0) == b""
    with pytest.raises(adapter.AdapterError, match="input size limit is 3 bytes .Settings > Container Pack > Input"):
        adapter.read_file_bytes(_raw(b"abcd"), 3)

    class ShortView(bn.BinaryView):
        def read(self, addr, length):
            return b"ab"

    with pytest.raises(adapter.AdapterError, match="could only read 2 of 4"):
        adapter.read_file_bytes(ShortView(b"abcd"), 10)


def test_analyze_view():
    view = _raw(b.uf2_image(b"x" * 600, 0x1000, None))
    analysis = adapter.analyze_view(view, 1 << 20, 1 << 20)
    assert analysis.format.name == "uf2" and analysis.entries[0].data == b"x" * 600
    with pytest.raises(ParseError):
        adapter.analyze_view(view, 1 << 20, 1 << 20, enabled=["cab"])


def test_offset_to_address():
    raw = bn.BinaryView(bytes(0x200), start=0x10, view_type="Raw")
    assert adapter.offset_to_address(raw, 0) == 0x10
    assert adapter.offset_to_address(raw, 0x1FF) == 0x20F
    assert adapter.offset_to_address(raw, 0x200) is None
    assert adapter.offset_to_address(raw, -1) is None
    mapped = _mapped(_raw(bytes(0x200)))
    assert adapter.offset_to_address(mapped, 0x100) == 0x401000
    assert adapter.offset_to_address(mapped, 0x50) is None


def test_annotate_places_comments_and_tags_in_a_transaction():
    data = b.cab_image([(0, [("a.bin", b"A" * 10), ("b.bin", b"B" * 5)])])
    raw = _raw(data)
    analysis = registry.analyze(data)
    result = adapter.annotate(raw, analysis)
    assert result == adapter.AnnotateResult(placed=2, view_type="Raw")
    assert raw.transactions == 1
    first = analysis.entries[0]
    assert raw.comments[first.offset] == "[Container Pack] Microsoft Cabinet archive entry a.bin (10 bytes)"
    assert raw.tag_types["Container entry"].name == "Container entry"
    assert raw.tags[0] == (first.offset, "Container entry", "Microsoft Cabinet archive entry a.bin (10 bytes)", True)
    mixed = registry.Analysis(registry.get("cab"), (Entry("x\x01", b"z", 3), Entry("gone", error="e"),
                                                      Entry("nooffset", b"q")), ())
    view = _raw(bytes(16))
    result = adapter.annotate(view, mixed)
    assert (result.placed, result.unreadable, result.no_offset) == (1, 1, 1)
    assert view.comments == {3: "[Container Pack] Microsoft Cabinet archive entry x\\x01 (1 bytes)"}


def test_annotate_keeps_the_users_own_comments():
    data = b.cab_image([(0, [("a.bin", b"A" * 10)])])
    raw = _raw(data)
    analysis = registry.analyze(data)
    offset = analysis.entries[0].offset
    raw.set_comment_at(offset, "my note")
    adapter.annotate(raw, analysis)
    assert raw.comments[offset] == "my note\n[Container Pack] Microsoft Cabinet archive entry a.bin (10 bytes)"
    adapter.annotate(raw, analysis)  # a second run replaces only its own comment
    assert raw.comments[offset] == "my note\n[Container Pack] Microsoft Cabinet archive entry a.bin (10 bytes)"


def test_annotate_maps_offsets_through_segments():
    raw = _raw(bytes(0x400))
    mapped = _mapped(raw)  # file offsets 0x100-0x3ff appear at 0x401000-0x4012ff
    entries = (Entry("inside", b"x", 0x180), Entry("header", b"y", 0x10))
    analysis = registry.Analysis(registry.get("cab"), entries, ())
    result = adapter.annotate(mapped, analysis)
    assert (result.placed, result.unmapped, result.view_type) == (1, 1, "PE")
    assert list(mapped.comments) == [0x401080]


SUMMARY = {"format": "cab", "entries": 1, "errors": 0, "bytes": 3}


def test_store_summary_and_show_report():
    data = b.cab_image([(0, [("a", b"abc")])])
    view = _raw(data)
    analysis = registry.analyze(data)
    view.store_metadata(adapter.LEGACY_SUMMARY_KEY, {"format": "uf2", "entries": 9})  # left by release 1.0.0
    assert adapter.store_summary(view, analysis) is True
    assert json.loads(view.query_metadata(adapter.STATE_KEY)) == {
        "format": "container-pack-state", "version": 1, "summary": SUMMARY}
    assert adapter.load_summary(view) == SUMMARY and adapter.LEGACY_SUMMARY_KEY not in view.metadata
    # persistent, but not marked as a change to the database
    assert view.metadata_flags[adapter.STATE_KEY] == bn.MetadataStoreFlag.MetadataStorePersistent
    adapter.show_report(view, "x.cab", analysis)
    (title, markdown, plaintext), = view.reports
    assert title == "Container Pack: x.cab" and "| 1 | a | 3 |" in markdown and "Format:" in plaintext


def test_summary_of_release_1_0_0_is_read_and_migrated():
    view = _raw(b"x")
    old = {"format": "uf2", "entries": 1, "errors": 0, "bytes": 1024, "junk": [1], "offset": True}
    view.store_metadata(adapter.LEGACY_SUMMARY_KEY, old)
    clean = {"format": "uf2", "entries": 1, "errors": 0, "bytes": 1024}
    assert adapter.load_summary(view) == clean
    assert adapter.migrate_state(view) is True
    assert adapter.LEGACY_SUMMARY_KEY not in view.metadata and adapter.load_summary(view) == clean
    assert adapter.migrate_state(view) is False  # nothing left to move
    assert adapter.migrate_state(_raw(b"y")) is False  # nothing stored at all


@pytest.mark.parametrize("raw", [
    "not json", "[1]", '{"format": "other", "version": 1}', '{"format": "container-pack-state", "version": "1"}',
    '{"format": "container-pack-state", "version": 0}', '{"format": "container-pack-state", "version": true}',
    '{"format": "container-pack-state", "version": 1, "summary": [1]}', "[" * 100000, 7, {"format": "cab"},
])
def test_corrupt_state_is_ignored_and_replaced(raw):
    data = b.cab_image([(0, [("a", b"abc")])])
    view = _raw(data)
    view.store_metadata(adapter.STATE_KEY, raw)
    assert adapter.load_summary(view) is None
    assert adapter.migrate_state(view) is False  # a stored state, even a broken one, is never overwritten by it
    assert adapter.store_summary(view, registry.analyze(data)) is True
    assert adapter.load_summary(view) == SUMMARY


def test_state_of_a_newer_version_is_left_alone():
    data = b.cab_image([(0, [("a", b"abc")])])
    view = _raw(data)
    newer = json.dumps({"format": "container-pack-state", "version": 2, "summary": {"format": "cab"}, "more": 1})
    view.store_metadata(adapter.STATE_KEY, newer)
    view.store_metadata(adapter.LEGACY_SUMMARY_KEY, {"format": "uf2"})
    assert adapter.load_summary(view) is None
    assert adapter.migrate_state(view) is False
    assert adapter.store_summary(view, registry.analyze(data)) is False
    assert view.query_metadata(adapter.STATE_KEY) == newer
    assert any("written by a newer version" in text for level, text in bn.LOG if level == "warn")


def test_corrupt_summary_of_release_1_0_0_stays_where_it_is():
    view = _raw(b"x")
    view.store_metadata(adapter.LEGACY_SUMMARY_KEY, "garbage")
    assert adapter.load_summary(view) is None and adapter.migrate_state(view) is False
    assert view.query_metadata(adapter.LEGACY_SUMMARY_KEY) == "garbage"


def test_choice_labels_are_latin1_safe_and_distinct():
    label = adapter.choice_label(Entry("\u65e5\u672c/caf\u00e9", b"12"))
    assert label == "\\u65e5\\u672c/caf\u00e9 (2 bytes)"
    label.encode("charmap")
    other = adapter.choice_label(Entry("\u6708\u672c/caf\u00e9", b"12"))
    assert other != label
    assert adapter.choice_label(Entry("big", bytes(3 << 20)), 12) == "#12 big (3 MiB)"


def test_unique_directory(tmp_path):
    first = adapter.unique_directory(str(tmp_path), "out")
    second = adapter.unique_directory(str(tmp_path), "out")
    assert os.path.basename(first) == "out" and os.path.basename(second) == "out-2"
    assert adapter.unique_directory(str(tmp_path), "con") == os.path.join(str(tmp_path), "_con")


def test_unique_directory_gives_up(tmp_path, monkeypatch):
    def always_exists(path):
        raise FileExistsError(path)

    monkeypatch.setattr(adapter.os, "makedirs", always_exists)
    with pytest.raises(adapter.AdapterError, match="could not create"):
        adapter.unique_directory(str(tmp_path), "x")


def test_write_entries_sanitises_and_never_escapes(tmp_path):
    entries = [
        Entry("../../evil.txt", b"e"),
        Entry("/abs/file", b"a"),
        Entry("dir", b"file-and-directory"),
        Entry("dir/inner", b"i"),
        Entry("Dir/INNER", b"clash"),
        Entry("con", b"device name"),
        Entry("broken", error="LZX compression is not supported"),
        Entry("", b"nameless"),
    ]
    result = adapter.write_entries(entries, str(tmp_path), "fw.cab")
    root = result.directory
    assert os.path.basename(root) == "fw.cab.extracted"
    written = {}
    for folder, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(folder, name)
            with open(path, "rb") as handle:  # lower-cased: "Dir" and "dir" are one folder on Windows/macOS
                written[os.path.relpath(path, root).replace(os.sep, "/").lower()] = handle.read()
    manifest = json.loads(written.pop(adapter.MANIFEST_NAME))
    assert written == {"evil.txt": b"e", "abs/file": b"a", "dir~1": b"file-and-directory", "dir/inner": b"i",
                       "dir/inner~1": b"clash", "_con": b"device name", "entry": b"nameless"}
    assert result.written == 7 and result.skipped == [("broken", "LZX compression is not supported")]
    assert ("../../evil.txt", "evil.txt") in result.renamed and ("dir/inner", "dir/inner") not in result.renamed
    records = {record["name"]: record for record in manifest["entries"]}
    assert records["con"]["path"] == "_con" and records["con"]["status"] == "written"
    assert records["con"]["sha256"] == hashlib.sha256(b"device name").hexdigest()
    assert records["broken"]["path"] is None and records["broken"]["error"] == "LZX compression is not supported"
    assert manifest["cancelled"] is False
    assert not os.path.exists(os.path.join(str(tmp_path), "evil.txt"))
    again = adapter.write_entries(entries[:1], str(tmp_path), "fw.cab")
    assert os.path.basename(again.directory) == "fw.cab.extracted-2"


def test_write_entries_reports_io_errors(tmp_path, monkeypatch):
    real_open = open

    def failing_open(path, mode="r", *args, **kwargs):
        if "x" in mode and path.endswith("bad"):
            raise OSError("disk full")
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr("builtins.open", failing_open)
    result = adapter.write_entries([Entry("bad", b"1"), Entry("good", b"2")], str(tmp_path), "x")
    assert result.written == 1 and result.skipped[0][0] == "bad" and "disk full" in result.skipped[0][1]


def test_write_entries_refuses_paths_that_resolve_outside(tmp_path, monkeypatch):
    outside = str(tmp_path / "elsewhere")
    real = os.path.realpath

    def fake_realpath(path, *args, **kwargs):
        resolved = real(path, *args, **kwargs)
        return outside if resolved.endswith("trap") else resolved

    monkeypatch.setattr(adapter.os.path, "realpath", fake_realpath)
    result = adapter.write_entries([Entry("trap/x", b"1")], str(tmp_path), "y")
    assert result.written == 0 and result.skipped == [("trap/x", "output path escapes the extraction folder")]


def test_inside_helper():
    root = os.path.abspath("root")
    assert adapter._inside(root, os.path.join(root, "a"))
    assert not adapter._inside(root, os.path.abspath("other"))
    if os.name == "nt":
        assert not adapter._inside("C:\\root", "D:\\root")


def test_write_entry(tmp_path):
    target = tmp_path / "one.bin"
    adapter.write_entry(Entry("one", b"payload"), str(target))
    assert target.read_bytes() == b"payload"
    with pytest.raises(adapter.AdapterError, match="could not write"):
        adapter.write_entry(Entry("one", b"payload"), str(tmp_path / "missing" / "dir" / "x"))


def test_write_entries_creates_directories_and_applies_times(tmp_path):
    entries = [Entry("bin/tool", b"#!", mtime=1700000000, mode=0o755), Entry("plain", b"p")]
    result = adapter.write_entries(entries, str(tmp_path), "x", directories=[("empty", 1600000000), ("bin", None)])
    root = result.directory
    assert os.path.isdir(os.path.join(root, "empty")) and result.directories == 2
    assert os.path.getmtime(os.path.join(root, "bin", "tool")) == 1700000000
    assert os.path.getmtime(os.path.join(root, "empty")) == 1600000000
    if os.name != "nt":  # executable bits are only restored when asked for
        assert not os.stat(os.path.join(root, "bin", "tool")).st_mode & 0o111
        again = adapter.write_entries(entries, str(tmp_path), "y", executable=True)
        assert os.stat(os.path.join(again.directory, "bin", "tool")).st_mode & 0o111


def test_executable_bits_are_restored_only_when_asked(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(adapter, "_POSIX", True)  # what Linux and macOS do, on any test host
    monkeypatch.setattr(adapter.os, "chmod", lambda path, mode: calls.append((os.path.basename(path), mode & 0o111)))
    entries = [Entry("tool", b"#!", mode=0o755), Entry("plain", b"p", mode=0o644), Entry("unknown", b"u")]
    adapter.write_entries(entries, str(tmp_path), "off")
    adapter.write_entry(entries[0], str(tmp_path / "one"))
    assert calls == []
    adapter.write_entries(entries, str(tmp_path), "on", executable=True)
    adapter.write_entry(entries[0], str(tmp_path / "two"), executable=True)
    assert calls == [("tool", 0o111), ("two", 0o111)]
    monkeypatch.setattr(adapter, "_POSIX", False)  # Windows: nothing to restore
    calls.clear()
    adapter.write_entries(entries, str(tmp_path), "windows", executable=True)
    assert calls == []


def test_write_entries_progress_can_cancel(tmp_path):
    entries = [Entry(f"f{i}", b"x") for i in range(5)]
    calls = []

    def progress(done, total):
        calls.append((done, total))
        return done < 3

    result = adapter.write_entries(entries, str(tmp_path), "c", progress=progress)
    assert result.cancelled and result.written == 2 and calls[-1] == (3, 5)
    with open(result.manifest, encoding="utf-8") as handle:
        assert json.load(handle)["cancelled"] is True


def test_write_entries_reports_an_unwritable_manifest(tmp_path, monkeypatch):
    real_open = open

    def failing_open(path, mode="r", *args, **kwargs):
        if str(path).endswith(adapter.MANIFEST_NAME):
            raise OSError("read-only")
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr("builtins.open", failing_open)
    result = adapter.write_entries([Entry("a", b"1")], str(tmp_path), "m")
    assert result.manifest == "" and result.skipped[-1][0] == adapter.MANIFEST_NAME


def test_source_directory(tmp_path):
    path = tmp_path / "fw.bin"
    path.write_bytes(b"x")
    assert adapter.source_directory(bn.BinaryView(b"x", filename=str(path))) == str(tmp_path)
    assert adapter.source_directory(bn.BinaryView(b"x", filename="/no/such/dir/fw.bin")) == ""
    assert adapter.source_directory(bn.BinaryView(b"x", filename="")) == ""


def test_open_entry_with_and_without_a_user_interface(monkeypatch):
    import binaryninjaui
    path, opened = adapter.open_entry(Entry("dir/kernel.bin", b"KERNEL"))
    assert opened and binaryninjaui.OPENED == [(path, False)]
    assert os.path.basename(path) == "kernel.bin" and open(path, "rb").read() == b"KERNEL"
    adapter.open_entry(Entry("fw.bin", b"FW"), with_options=True)
    assert binaryninjaui.OPENED[-1][1] is True
    binaryninjaui.UIContext.available = False
    assert adapter.open_entry(Entry("x", b"1"))[1] is False
    monkeypatch.setitem(__import__("sys").modules, "binaryninjaui", None)
    path, opened = adapter.open_entry(Entry("y", b"2"))
    assert not opened and open(path, "rb").read() == b"2"


def test_analyze_view_with_embedded_offsets():
    payload = b.cab_image([(0, [("a.txt", b"hello")])])
    data = b"\x00" * 100 + payload
    view = _raw(data)
    analysis = adapter.analyze_view(view, 1 << 20, 1 << 20, base=100)
    (entry,) = analysis.entries
    assert analysis.base == 100 and data[entry.offset:entry.offset + 5] == b"hello"


# -- directories that hold files (regression: each got an empty "<dir>~1" twin) ---------------------------


def _folders(root):
    return sorted(os.path.relpath(os.path.join(folder, name), root).replace(os.sep, "/")
                  for folder, dirs, _files in os.walk(root) for name in dirs)


def test_write_entries_puts_files_into_the_containers_own_directories(tmp_path):
    entries = [Entry("bin/tool", b"t"), Entry("bin/sub/x", b"x"), Entry("readme", b"r")]
    directories = [("bin", 1500000000), ("bin/sub", 1400000000), ("BIN/sub", None), ("empty", 1300000000),
                   ("", 1200000000), ("/", None)]
    result = adapter.write_entries(entries, str(tmp_path), "x", directories=directories)
    root = result.directory
    assert _folders(root) == ["bin", "bin/sub", "empty"]  # no "bin~1", "bin/sub~1" or "entry" twins
    assert result.written == 3 and result.directories == 3 and result.renamed == []
    # each time goes to its own folder, and setting a parent's time is not undone by its subfolders
    assert os.path.getmtime(os.path.join(root, "bin")) == 1500000000
    assert os.path.getmtime(os.path.join(root, "bin", "sub")) == 1400000000
    assert os.path.getmtime(os.path.join(root, "empty")) == 1300000000
    assert result.paths == {id(entries[0]): "bin/tool", id(entries[1]): "bin/sub/x", id(entries[2]): "readme"}


def test_case_twin_folders_are_one_folder_on_every_file_system(tmp_path):
    # Linux is case-sensitive: without respelling "BIN/b" and "Bin/Deep" would be sibling folders of "bin"
    entries = [Entry("bin/a", b"a"), Entry("BIN/b", b"b"), Entry("Bin/DEEP/c", b"c")]
    result = adapter.write_entries(entries, str(tmp_path), "z", directories=[("BIN/deep/more", 1300000000)])
    root = result.directory
    assert _folders(root) == ["bin", "bin/DEEP", "bin/DEEP/more"]
    assert result.paths == {id(entries[0]): "bin/a", id(entries[1]): "bin/b", id(entries[2]): "bin/DEEP/c"}
    assert result.renamed == [("BIN/b", "bin/b"), ("Bin/DEEP/c", "bin/DEEP/c")]
    assert result.directories == 1 and os.path.getmtime(os.path.join(root, "bin", "DEEP", "more")) == 1300000000
    with open(os.path.join(root, "bin", "b"), "rb") as handle:
        assert handle.read() == b"b"


def test_a_file_named_like_a_directory_is_renamed_not_the_directory(tmp_path):
    entries = [Entry("logs", b"file called logs")]
    result = adapter.write_entries(entries, str(tmp_path), "y", directories=[("logs", None)])
    root = result.directory
    assert os.path.isdir(os.path.join(root, "logs"))
    with open(os.path.join(root, "logs~1"), "rb") as handle:
        assert handle.read() == b"file called logs"
    assert result.renamed == [("logs", "logs~1")]


@pytest.mark.parametrize("name, expected", [
    ("sq_gzip.sqfs", ["d1"] + ["d1/" + "/".join(f"d{i}" for i in range(2, n + 1)) for n in range(2, 11)]
     + ["emptydir", "sub", "sub/deeper"]),
    ("7z_lzma.7z", ["emptydir", "sub", "sub/deeper"]),
])
def test_real_containers_extract_without_twin_folders(tmp_path, name, expected):
    import _vectors as v

    analysis = registry.analyze(v.load(name))
    assert analysis.directories
    result = adapter.write_entries(analysis.entries, str(tmp_path), name, analysis.directories)
    assert _folders(result.directory) == sorted(expected)
    assert not any("~" in folder for folder in _folders(result.directory))
    with open(os.path.join(result.directory, "sub", "deeper", "text.txt"), "rb") as handle:
        assert handle.read() == v.TEXT


def test_unsafe_directories_are_not_created(tmp_path, monkeypatch):
    outside = str(tmp_path / "elsewhere")
    real = os.path.realpath

    def fake_realpath(path, *args, **kwargs):
        resolved = real(path, *args, **kwargs)
        return outside if resolved.endswith("trap") else resolved

    monkeypatch.setattr(adapter.os.path, "realpath", fake_realpath)
    result = adapter.write_entries([], str(tmp_path), "z", directories=[("trap", 1), ("fine", None)])
    assert result.directories == 1


def test_directory_errors_are_best_effort(tmp_path, monkeypatch):
    def no_utime(*_args, **_kwargs):
        raise OSError("read-only file system")

    monkeypatch.setattr(adapter.os, "utime", no_utime)
    result = adapter.write_entries([], str(tmp_path), "t", directories=[("d", 1)])
    assert result.directories == 1 and os.path.isdir(os.path.join(result.directory, "d"))
    real_makedirs = os.makedirs

    def failing_makedirs(path, *args, **kwargs):
        if path.endswith("bad"):
            raise OSError("no space")
        return real_makedirs(path, *args, **kwargs)

    monkeypatch.setattr(adapter.os, "makedirs", failing_makedirs)
    result = adapter.write_entries([], str(tmp_path), "u", directories=[("bad", None), ("good", None)])
    assert result.directories == 1


# -- annotating again ----------------------------------------------------------------------------------


def test_annotating_again_replaces_its_own_tags(tmp_path):
    data = b.cab_image([(0, [("a.bin", b"A" * 10), ("b.bin", b"B" * 5)])])
    raw = _raw(data)
    analysis = registry.analyze(data)
    offset = analysis.entries[0].offset
    raw.create_tag_type("Bookmarks", "B")
    raw.add_tag(offset, "Bookmarks", "the user's own tag", True)
    raw.create_tag_type(adapter.TAG_TYPE, adapter.TAG_ICON)
    raw.add_tag(offset, adapter.TAG_TYPE, "an automatic tag of the type", False)
    for _run in range(3):
        adapter.annotate(raw, analysis)
    ours = [tag for tag in raw.tags if tag[1] == adapter.TAG_TYPE and tag[3]]
    assert len(ours) == 2 and len(raw.comments) == 2  # one per entry, however often it runs
    assert (offset, "Bookmarks", "the user's own tag", True) in raw.tags
    assert (offset, adapter.TAG_TYPE, "an automatic tag of the type", False) in raw.tags


def test_entries_sharing_an_offset_each_keep_their_annotation():
    entries = (Entry("kernel", b"KK", 8), Entry("kernel.payload", b"K", 8), Entry("other", b"o", 12))
    analysis = registry.Analysis(registry.get("android-boot"), entries, ())
    view = _raw(bytes(32))
    view.set_comment_at(8, "mine")
    for _run in range(2):
        result = adapter.annotate(view, analysis)
    assert result.placed == 3
    assert view.comments[8] == ("mine\n[Container Pack] Android boot image entry kernel (2 bytes)\n"
                                "[Container Pack] Android boot image entry kernel.payload (1 bytes)")
    assert sorted(tag[2] for tag in view.tags if tag[0] == 8) == [
        "Android boot image entry kernel (2 bytes)", "Android boot image entry kernel.payload (1 bytes)"]


def test_directory_times_can_be_reapplied_after_more_files_arrive(tmp_path):
    result = adapter.write_entries([Entry("pack/a", b"a")], str(tmp_path), "r", directories=[("pack", 1500000000)])
    folder = os.path.join(result.directory, "pack")
    assert result.directory_times == [(folder, 1500000000)]
    os.makedirs(os.path.join(folder, "later"))
    os.utime(folder, (1700000000, 1700000000))  # what adding the subfolder does on most file systems
    adapter.apply_directory_times(result)
    assert os.path.getmtime(folder) == 1500000000


# -- many entries at one offset; cancellation ------------------------------------------------------------


def test_annotate_writes_each_address_once_however_many_entries_share_it(monkeypatch):
    entries = tuple(Entry(f"e{i}", b"x", 4) for i in range(5000)) + (Entry("other", b"y", 8),)
    analysis = registry.Analysis(registry.get("cab"), entries, ())
    view = _raw(bytes(16))
    view.set_comment_at(4, "mine\n[Container Pack] from an earlier run")
    calls = []
    real = view.set_comment_at

    def recording(address, comment):
        calls.append(address)
        real(address, comment)

    monkeypatch.setattr(view, "set_comment_at", recording)
    result = adapter.annotate(view, analysis)
    assert result.placed == 5001 and sorted(calls) == [4, 8]  # one write per address
    expected = "\n".join(["mine"] + [f"[Container Pack] Microsoft Cabinet archive entry e{i} (1 bytes)"
                                     for i in range(5000)])
    assert view.comments[4] == expected
    assert [tag[2] for tag in view.tags if tag[0] == 4] == [f"Microsoft Cabinet archive entry e{i} (1 bytes)"
                                                           for i in range(5000)]
    assert view.transactions == 1


def test_annotate_can_be_cancelled():
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    analysis = registry.Analysis(registry.get("cab"), (Entry("a", b"x", 4),), ())
    view = _raw(bytes(16))
    with cancellation(lambda: True):
        with pytest.raises(Cancelled):
            adapter.annotate(view, analysis)
    assert view.comments == {}


# -- names the strict UTF-8 encoder rejects; headless processes -----------------------------------------


def test_a_name_with_a_lone_surrogate_does_not_break_the_manifest_or_the_report(tmp_path):
    entries = [Entry("x\udcff", b"data"), Entry("plain", b"p")]
    result = adapter.write_entries(entries, str(tmp_path), "s")
    assert result.manifest
    with open(result.manifest, encoding="utf-8") as handle:
        manifest = json.load(handle)
    assert [record["status"] for record in manifest["entries"]][1] == "written"
    with open(result.manifest, "rb") as handle:
        assert b'"x\\udcff"' in handle.read()  # written as a JSON escape...
    assert manifest["entries"][0]["name"] == "x\udcff"  # ...which reads back as the original name
    analysis = registry.Analysis(registry.get("cab"), tuple(entries), ())
    from container_pack.core import report

    markdown, plaintext = report.render("in\udcffput", analysis)
    markdown.encode("utf-8")
    plaintext.encode("utf-8")
    assert "x\\udcff" in plaintext and "\udcff" not in plaintext


def test_open_entry_never_loads_the_ui_module_when_headless(monkeypatch):
    import binaryninjaui

    monkeypatch.setattr(bn, "UI_ENABLED", False)  # the UI module itself is still importable here
    path, opened = adapter.open_entry(Entry("dir/k.bin", b"K"))
    assert opened is False and binaryninjaui.OPENED == []
    with open(path, "rb") as handle:
        assert handle.read() == b"K"


def test_directories_differing_only_in_unicode_form_are_one_folder(tmp_path):
    result = adapter.write_entries([], str(tmp_path), "n", directories=[("caf\u00e9", 1300000000),
                                                                       ("cafe\u0301", None), ("\u03c3x", None),
                                                                       ("\u03c2X", None)])
    assert result.directories == 2


def test_directory_creation_polls_progress(tmp_path):
    directories = [(f"d{i:04d}", None) for i in range(1000)]
    polled = []
    result = adapter.write_entries([], str(tmp_path), "box", directories,
                                   progress=lambda done, total: polled.append((done, total)) or False)
    assert polled == [(0, 0)] and result.cancelled
    assert result.directories == 255  # all 1,000 folders were created without a single poll before


def test_analyze_view_with_an_already_sliced_container(monkeypatch):
    payload = b.cab_image([(0, [("a.txt", b"hello")])])
    data = b"\x00" * 100 + payload
    view = _raw(data)
    expected = adapter.analyze_view(view, 1 << 20, 1 << 20, base=100)
    seen = []
    real = adapter.registry.analyze
    monkeypatch.setattr(adapter.registry, "analyze", lambda d, *a, **k: seen.append(d) or real(d, *a, **k))
    tail = data[100:]
    analysis = adapter.analyze_view(view, 1 << 20, 1 << 20, data=tail, base=100, sliced=True)
    assert seen[-1] is tail  # not copied a second time
    assert [(e.name, e.offset) for e in analysis.entries] == [(e.name, e.offset) for e in expected.entries]
    assert analysis.base == 100
    # without data the file is read and sliced as before, whatever *sliced* says
    analysis = adapter.analyze_view(view, 1 << 20, 1 << 20, base=100, sliced=True)
    assert seen[-1] == payload and [(e.name, e.offset) for e in analysis.entries] == \
        [(e.name, e.offset) for e in expected.entries]
