"""names, outpaths, report and registry."""

from __future__ import annotations

import hashlib
import os
import random
import time

import pytest

import _vectors as v
import builders as b
from container_pack.core import names, outpaths, registry, report
from container_pack.core.errors import ParseError
from container_pack.core.model import Entry

# -- names --------------------------------------------------------------------------


def test_names_helpers():
    assert names.join("", "a") == "a" and names.join("d", "a") == "d/a"
    assert names.normalize("/a//b/./c/") == "a/b/c"
    assert names.normalize("..\\x\\..\\y", backslash=True) == "../x/../y"  # ".." kept for reporting
    assert names.normalize("a\\b") == "a\\b"
    assert names.utf16le("A".encode("utf-16-le") + b"\x00") == "A\ufffd"
    assert names.printable("a\x00b\x7f\x85c") == "a\\x00b\\x7f\\x85c"
    assert names.printable("x" * 10, limit=4) == "xxxx..."


# -- output paths --------------------------------------------------------------------


@pytest.mark.parametrize("raw, safe", [
    ("normal.txt", "normal.txt"), ("a<b>c:d\"e|f?g*h", "a_b_c_d_e_f_g_h"), ("tab\there", "tab_here"),
    ("trailing. . ", "trailing"), ("...", "_"), ("", "_"), ("CON", "_CON"), ("con.txt", "_con.txt"),
    ("LPT9.log", "_LPT9.log"), ("COM1", "_COM1"), ("conin$", "_conin$"), ("console", "console"),
    ("nul .txt", "_nul .txt"),
])
def test_sanitize_component(raw, safe):
    assert outpaths.sanitize_component(raw) == safe


def test_long_components_keep_their_extension():
    name = outpaths.sanitize_component("x" * 300 + ".bin")
    assert len(name) == outpaths.MAX_COMPONENT and name.endswith(".bin")
    odd = outpaths.sanitize_component("y" * 200 + "." + "z" * 40)
    assert len(odd) == outpaths.MAX_COMPONENT


@pytest.mark.parametrize("raw, parts", [
    ("../../etc/passwd", ["etc", "passwd"]), ("/abs/path", ["abs", "path"]), ("C:\\Windows\\x", ["C_", "Windows", "x"]),
    ("", ["entry"]), ("..", ["entry"]), ("a/./b", ["a", "b"]),
])
def test_split_name(raw, parts):
    assert outpaths.split_name(raw) == parts


def test_split_name_limits_depth():
    parts = outpaths.split_name("/".join(f"d{i}" for i in range(100)))
    assert len(parts) == outpaths.MAX_COMPONENTS and parts[-1].startswith("d31_d32")


def test_plan_resolves_clashes():
    plan = outpaths.plan(["a.txt", "A.TXT", "a.txt", "dir", "dir/x", "DIR/y", "a~1.txt"])
    assert plan == ["a.txt", "A~1.TXT", "a~2.txt", "dir~1", "dir/x", "DIR/y", "a~1~1.txt"]


def test_plan_long_names_stay_unique():
    long = "n" * 200 + ".txt"
    plan = outpaths.plan([long, long, long])
    assert len(set(plan)) == 3 and all(len(p) <= outpaths.MAX_COMPONENT for p in plan)


def test_plan_properties_on_hostile_names():
    rng = random.Random(42)
    alphabet = ["a", "A", "..", ".", "/", "\\", "con", "x.txt", " ", ":", "\x00", "dir", "D"]
    for _ in range(300):
        entries = ["".join(rng.choice(alphabet) for _ in range(rng.randint(0, 8))) for _ in range(rng.randint(1, 20))]
        plan = outpaths.plan(entries)
        lowered = [p.lower() for p in plan]
        assert len(set(lowered)) == len(plan)
        directories = {"/".join(p.split("/")[:i]) for p in lowered for i in range(1, p.count("/") + 1)}
        assert not directories & set(lowered)
        for path in plan:
            for part in path.split("/"):
                assert part not in ("", ".", "..")
                assert part == outpaths.sanitize_component(part) or "~" in part


# -- report ----------------------------------------------------------------------------


def _analysis(entries, info=()):
    return registry.Analysis(registry.get("cab"), tuple(entries), tuple(info))


def test_md_escape():
    assert report.md_escape("a|b*c_d`e<f>&[g]#\\") == "a\\|b\\*c\\_d\\`e&lt;f&gt;&amp;\\[g\\]\\#\\\\"
    assert report.md_escape("line\nbreak") == "line\\\\x0abreak"


def test_render_report():
    entries = [Entry("ok|file", b"abc", 0x40, "note"), Entry("bad", error="LZX compression is not supported"),
               Entry("plain", b"")]
    markdown, plaintext = report.render("in|put.cab", _analysis(entries, [("Files", "3")]))
    assert markdown.startswith("# Container Pack: in\\|put.cab\n")
    assert "**Format:** Microsoft Cabinet archive (`cab`)" in markdown
    assert "3 entries (2 readable, 1 not readable), 3 bytes in readable entries" in markdown
    assert "| Files | 3 |" in markdown
    assert "| # | Name | Size | File offset | SHA-256 | Status |" in markdown
    assert f"| 1 | ok\\|file | 3 | 0x40 | {hashlib.sha256(b'abc').hexdigest()} | note |" in markdown
    assert "| 2 | bad | - |  |  | not readable: LZX compression is not supported |" in markdown
    assert "| 3 | plain | 0 |  | " + hashlib.sha256(b"").hexdigest() + " | ok |" in markdown
    assert "Format: Microsoft Cabinet archive (cab)" in plaintext and "[not readable:" in plaintext
    assert "     #          Size   File offset  SHA-256" in plaintext


def test_render_truncates_long_listings():
    entries = [Entry(f"e{i}", b"") for i in range(5)]
    markdown, plaintext = report.render("x", _analysis(entries), max_rows=2)
    assert "| 2 | e1 |" in markdown and "| 3 | e2 |" not in markdown
    assert "... 3 more entries not shown." in markdown and "... 3 more entries not shown." in plaintext


def test_summary():
    entries = [Entry("a", b"12"), Entry("b", error="x")]
    assert report.summary(_analysis(entries)) == {"format": "cab", "entries": 2, "errors": 1, "bytes": 2}


# -- registry ---------------------------------------------------------------------------

SAMPLES = {
    "uf2": lambda: b.uf2_image(b"x" * 600, 0x1000, None),
    "android-sparse": lambda: b.sparse_image([("raw", b"r" * 4096)])[0],
    "android-boot": lambda: b.boot_image(0, b"kernel"),
    "7z": lambda: b.sevenzip_image([("a", b"a")]),
    "cab": lambda: b.cab_image([(1, [("a", b"a")])]),
    "cfb": lambda: b.cfb_image({"a": b"a"}),
    "asar": lambda: b.asar_image({"a": b"a"}),
    "squashfs": lambda: b.squashfs_image({"a": b"a"}),
    "iso9660": lambda: b.iso_image({"A.TXT": b"a"}),
    "pyinstaller": lambda: b.pyinstaller_image([("a", b"a", "x", False)]),
    "android-vendor-boot": lambda: v.load("vendor_boot_v3.img"),
}


def test_registry_table():
    assert registry.names() == ("uf2", "android-sparse", "android-boot", "android-vendor-boot", "7z", "cab", "cfb",
                                "asar", "squashfs", "iso9660", "pyinstaller")
    assert set(SAMPLES) == set(registry.names())
    assert registry.get("cfb").title == "OLE2 compound file"
    with pytest.raises(KeyError):
        registry.get("zip")


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_each_sample_is_detected_as_its_own_format_only(name):
    data = SAMPLES[name]()
    assert [fmt.name for fmt in registry.detect(data)] == [name]
    analysis = registry.analyze(data)
    assert analysis.format.name == name and analysis.entries and analysis.info


def test_detection_filters_and_failures():
    data = SAMPLES["cab"]()
    assert registry.detect(data, enabled=["7z"]) == []
    with pytest.raises(ParseError, match="no supported container format"):
        registry.analyze(data, enabled=["7z"])
    with pytest.raises(ParseError):
        registry.analyze(b"plain bytes")
    forced = registry.analyze(data, registry.get("cab"))
    assert forced.entries[0].data == b"a"
    with pytest.raises(ParseError):
        registry.analyze(data, registry.get("7z"))


def test_info_failures_do_not_hide_the_entries():
    def broken_info(_data):
        raise ParseError("no info")

    fmt = registry.Format("demo", "Demo", lambda data: True, lambda data, limit: [Entry("x", b"1")], broken_info)
    analysis = registry.analyze(b"", fmt)
    assert analysis.info == () and analysis.total_size == 1 and analysis.errors == 0


def test_plan_with_overlong_extensions():
    name = "a." + "x" * 20
    assert outpaths.plan([name, name]) == [name, name + "~1"]


# -- directories next to files (regression: directories were planned like files) ---------------


def test_plan_reserves_the_containers_directories_without_renaming_them():
    files = ["d1/d2/deep.txt", "sub/random.bin", "sub/deeper/text.txt", "hello.txt", "emptydir"]
    directories = ["d1", "d1/d2", "sub", "SUB/deeper", "emptydir", "other/empty"]
    plan = outpaths.plan(files, directories)
    # files keep their names; a file may not take a path the container records as a directory (even empty)
    assert plan == ["d1/d2/deep.txt", "sub/random.bin", "sub/deeper/text.txt", "hello.txt", "emptydir~1"]
    assert outpaths.plan(["other"], directories) == ["other~1"]  # a parent of a recorded directory
    assert outpaths.plan(["x"], ["", "/", ".."]) == ["x"]  # component-less names are the extraction folder
    assert outpaths.plan(["entry"], [""]) == ["entry"]


@pytest.mark.parametrize("raw, path", [
    ("d1/d2", "d1/d2"), ("/abs//dir/", "abs/dir"), ("..\\up\\con", "up/_con"), ("", ""), ("/", ""),
    ("../..", ""), ("a:b", "a_b"),
])
def test_directory_path(raw, path):
    assert outpaths.directory_path(raw) == path


def test_directory_paths_match_the_parents_planned_for_files():
    rng = random.Random(7)
    alphabet = ["a", "B", "..", ".", "/", "\\", "con", "x.txt", " ", ":", "d"]
    for _ in range(200):
        names_ = ["".join(rng.choice(alphabet) for _ in range(rng.randint(1, 6))) for _ in range(rng.randint(1, 12))]
        directories = names_[: len(names_) // 2]
        plan = outpaths.plan(names_, directories)
        folders = {outpaths.directory_path(d).lower() for d in directories} - {""}
        assert not folders & {p.lower() for p in plan}  # no file takes a directory's path
        for name, path in zip(names_, plan):
            assert path.split("/")[:-1] == outpaths.split_name(name)[:-1]  # parent folders are never renamed


def test_respell_puts_case_twins_into_the_first_spelled_folder():
    spellings = {}
    assert outpaths.respell("bin/tool", spellings) == "bin/tool"
    assert outpaths.respell("BIN/Sub/x", spellings) == "bin/Sub/x"  # the file name itself is kept
    assert outpaths.respell("bin/SUB/y", spellings) == "bin/Sub/y"
    assert outpaths.respell("BIN/sub", spellings, directory=True) == "bin/Sub"
    assert outpaths.respell("Bin", spellings) == "Bin"  # a top-level file has no folder to respell
    assert outpaths.respell("", spellings, directory=True) == ""
    assert outpaths.respell("New/Dir", spellings, directory=True) == "New/Dir"
    assert outpaths.respell("new/dir/f", spellings) == "New/Dir/f"
    assert spellings == {"bin": "bin", "bin/sub": "Sub", "new": "New", "new/dir": "Dir"}


def test_respelled_plans_have_one_spelling_per_folder():
    rng = random.Random(11)
    alphabet = ["a", "A", "/", "b", "B", "x.txt"]
    for _ in range(200):
        names_ = ["".join(rng.choice(alphabet) for _ in range(rng.randint(1, 7))) for _ in range(rng.randint(1, 12))]
        spellings = {}
        paths = [outpaths.respell(p, spellings) for p in outpaths.plan(names_, names_[:3])]
        assert len({p.lower() for p in paths}) == len(paths)  # still unique
        folders = {}
        for path in paths:
            parts = path.split("/")
            for depth in range(1, len(parts)):
                prefix = "/".join(parts[:depth])
                assert folders.setdefault(prefix.lower(), prefix) == prefix


# -- articles ---------------------------------------------------------------------------------


@pytest.mark.parametrize("phrase, expected", [
    ("UF2 firmware image", "a UF2 firmware image"), ("Android boot image", "an Android boot image"),
    ("7-Zip archive", "a 7-Zip archive"), ("Microsoft Cabinet archive", "a Microsoft Cabinet archive"),
    ("OLE2 compound file", "an OLE2 compound file"), ("Electron ASAR archive", "an Electron ASAR archive"),
    ("SquashFS image", "a SquashFS image"), ("ISO 9660 / UDF disc image", "an ISO 9660 / UDF disc image"),
    ("PyInstaller archive", "a PyInstaller archive"), ("MSI package", "an MSI package"), ("X", "an X"),
    ("Y", "a Y"), ("8-bit image", "an 8-bit image"), ("11 files", "an 11 files"), ("1100 files", "a 1100 files"),
    ("18000 bytes", "an 18000 bytes"), ("unicode name", "a unicode name"), ("one-off", "a one-off"),
    ("umbrella", "an umbrella"), ("hour", "an hour"), ("house", "a house"), ("", ""),
])
def test_with_article(phrase, expected):
    assert names.with_article(phrase) == expected


def test_every_format_title_takes_the_right_article_in_the_report():
    expected = {"uf2": "a", "android-sparse": "an", "android-boot": "an", "android-vendor-boot": "an", "7z": "a",
                "cab": "a", "cfb": "an", "asar": "an", "squashfs": "a", "iso9660": "an", "pyinstaller": "a"}
    assert set(expected) == set(registry.names())
    for fmt in registry.FORMATS:
        markdown, plain = report.render("x", _analysis([Entry("inner", b"data")]), nested={0: fmt.title})
        assert f"contains {expected[fmt.name]} {fmt.title}" in plain
        assert "contains a OLE2" not in markdown and "contains a Android" not in markdown


def test_analysis_reports_what_the_extraction_used():
    data = b.cab_image([(1, [("a", b"a" * 3000), ("b", b"b" * 1000)])])
    analysis = registry.analyze(data)
    assert analysis.extracted == 4000 and analysis.inflated >= 4000
    failed = registry.analyze(b.cab_image([(1, [("a", b"a" * 3000)])]), max_decomp=100, tolerant=True)
    assert failed.limit_hit and (failed.inflated, failed.extracted) == (0, 0)


def test_analysis_inside_a_shared_budget_charges_it():
    from container_pack.core.errors import LimitError
    from container_pack.core.limits import Budget, shared_budget

    data = b.cab_image([(1, [("a", b"a" * 3000)])])
    shared = Budget(5000, standalone=True)
    with shared_budget(shared):
        registry.analyze(data, max_decomp=1 << 20)
        assert shared.extracted == 3000
        with pytest.raises(LimitError):  # 3000 more would exceed what is left of the shared 5000
            registry.analyze(data, max_decomp=1 << 20)
        assert registry.analyze(data, max_decomp=1 << 20, tolerant=True).limit_hit


# -- plan(): linear in repeated names, identical to the original algorithm -----------------------------


def _reference_plan(names_, directories=()):
    """The original plan(): every clash probes ~1, ~2, ... from the start (quadratic in repeated names)."""
    import posixpath

    split = [outpaths.split_name(name) for name in names_]
    folders = [path for path in (outpaths.directory_path(name) for name in directories) if path]
    needed = set()
    for parts in split:
        for depth in range(1, len(parts)):
            needed.add("/".join(parts[:depth]).lower())
    for path in folders:
        parts = path.split("/")
        for depth in range(1, len(parts) + 1):
            needed.add("/".join(parts[:depth]).lower())
    taken = set()
    result = []
    for parts in split:
        candidate = "/".join(parts)
        if candidate.lower() in taken or candidate.lower() in needed:
            stem, ext = posixpath.splitext(parts[-1])
            if len(ext) > 16:
                stem, ext = parts[-1], ""
            counter = 1
            while True:
                suffix = f"~{counter}"
                leaf = stem[:outpaths.MAX_COMPONENT - len(ext) - len(suffix)] + suffix + ext
                candidate = "/".join(parts[:-1] + [leaf])
                if candidate.lower() not in taken and candidate.lower() not in needed:
                    break
                counter += 1
        taken.add(candidate.lower())
        result.append(candidate)
    return result


def test_plan_equals_the_original_algorithm():
    rng = random.Random(1234)
    long_stem = "n" * (outpaths.MAX_COMPONENT - 4)
    tokens = ["a", "A", "a~1", "a~2", "A~1", "a~1~1", "x.txt", "X.TXT", "x~1.txt", "x~2.TXT", "d", "D",
              long_stem + ".txt", long_stem + "nn.txt", long_stem + "nnnn", "n" * outpaths.MAX_COMPONENT,
              "n" * (outpaths.MAX_COMPONENT + 3), "y." + "z" * 20, "y." + "z" * 20 + "~1"]
    for _ in range(600):
        names_ = []
        for _ in range(rng.randint(1, 30)):
            depth = rng.choice([1, 1, 1, 2, 3])
            names_.append("/".join(rng.choice(tokens) for _ in range(depth)))
        directories = [rng.choice(tokens) for _ in range(rng.randint(0, 3))]
        assert outpaths.plan(names_, directories) == _reference_plan(names_, directories), (names_, directories)


def test_plan_is_linear_in_repeated_names():
    started = time.monotonic()
    plan = outpaths.plan(["a"] * 100_000)
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 30  # the original probing needed over an hour
    assert plan[0] == "a" and plan[1] == "a~1" and plan[-1] == "a~99999"
    mixed = outpaths.plan(["a.txt", "a~1.txt", "a.txt", "A.TXT", "a.txt"])
    assert mixed == ["a.txt", "a~1.txt", "a~2.txt", "A~3.TXT", "a~4.txt"] == _reference_plan(
        ["a.txt", "a~1.txt", "a.txt", "A.TXT", "a.txt"])


# -- name lengths in bytes, trailing dots, case and normalization twins -------------------------------------


def test_long_cjk_names_fit_the_255_byte_name_limit():
    component = outpaths.sanitize_component("\u65e5" * 200)
    assert len(component.encode("utf-8")) <= outpaths.MAX_COMPONENT_BYTES == 240
    assert component == "\u65e5" * 80
    with_ext = outpaths.sanitize_component("\u65e5" * 200 + ".txt")
    assert with_ext.endswith(".txt") and len(with_ext.encode("utf-8")) <= 240
    for path in outpaths.plan(["\u65e5" * 200, "\u65e5" * 200, "d/" + "\u00e9" * 300]):
        for part in path.split("/"):
            assert len(part.encode("utf-8")) <= 255, part
    assert outpaths.sanitize_component("\ud800" * 200)  # lone surrogates are measured, not encoded


def test_no_planned_component_ends_in_a_dot_or_space():
    rng = random.Random(77)
    alphabet = ["a", "b", ".", " ", "x" * 60, "\u65e5" * 30, ". ", "y.", "z "]
    assert outpaths.sanitize_component("x" * 119 + "." + "y" * 20) == "x" * 119  # cut at the dot
    for _ in range(300):
        parts = ["".join(rng.choice(alphabet) for _ in range(rng.randint(1, 8))) for _ in range(rng.randint(1, 40))]
        for path in outpaths.plan(["/".join(parts), "/".join(parts)]):
            for part in path.split("/"):
                assert part and not part.endswith((".", " ")), repr(part)
                assert len(part.encode("utf-8")) <= 255


def test_case_and_normalization_twins_get_a_suffix():
    assert outpaths.plan(["\u03c3", "\u03c2"]) == ["\u03c3", "\u03c2~1"]  # sigma and final sigma
    assert outpaths.plan(["\u00e9", "e\u0301"]) == ["\u00e9", "e\u0301~1"]  # NFC and NFD
    assert outpaths.plan(["STRASSE", "stra\u00dfe"]) == ["STRASSE", "stra\u00dfe~1"]
    assert outpaths.path_key("Caf\u00e9") == outpaths.path_key("CAFE\u0301")
    spellings = {}
    assert outpaths.respell("\u00e9/a", spellings) == "\u00e9/a"
    assert outpaths.respell("E\u0301/b", spellings) == "\u00e9/b"


# -- times outside 1970-3000 ---------------------------------------------------------------------------


def test_times_before_1970_are_shown_on_every_os():
    import datetime

    from container_pack.core import cfb

    text = report.modified_text(-31536000.0)  # 1969-01-01 UTC
    assert text[:4] in ("1968", "1969") and len(text) >= 19
    assert report.modified_text(None) == "" and report.modified_text(1e20) == ""
    stamp = 1714979289.0
    assert report.modified_text(stamp) == datetime.datetime.fromtimestamp(stamp).strftime("%Y-%m-%d %H:%M:%S")
    epoch = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
    nineteen_fifty = int((datetime.datetime(1950, 6, 1, 12, 30, tzinfo=datetime.timezone.utc) - epoch)
                         .total_seconds()) * 10_000_000
    assert cfb._filetime(nineteen_fifty) == "1950-06-01 12:30:00 UTC"
    assert cfb._filetime(1) == "1601-01-01 00:00:00 UTC"
    assert cfb._filetime(0) is None and cfb._filetime(2 ** 64 - 1) is None


# -- embedded-container scan: windowed searches, skipped spans, cancellation --------------------------------


def _scan_fixture() -> bytes:
    parts = [b"\x01" * 3, SAMPLES["cab"](), b"\x02" * 5, SAMPLES["7z"](), b"\x03" * 7, SAMPLES["uf2"](),
             b"\x04" * 2, SAMPLES["android-boot"](), b"\x05", SAMPLES["squashfs"](), b"\x06" * 11,
             SAMPLES["cfb"]()]
    return b"".join(parts)


@pytest.mark.parametrize("window", [3, 7, 4096])
def test_scan_is_identical_with_any_search_window(monkeypatch, window):
    from container_pack.core import iso9660, pyinstaller, reader

    data = _scan_fixture()
    pyi = b"MZ" + bytes(5) + SAMPLES["pyinstaller"]()
    tricky_pyi = pyi + b"junk" + pyinstaller.MAGIC + b"x" * 30  # a bad cookie after the real one
    disc = v.load("multisession.iso")
    expected = (registry.scan(data), registry.scan(pyi), pyinstaller.find_archive(tricky_pyi),
                [s.sector for s in iso9660._sessions(disc)])
    assert [hit.format.name for hit in expected[0]] == ["cab", "7z", "uf2", "android-boot", "squashfs", "cfb"]
    monkeypatch.setattr(reader, "FIND_WINDOW", window)
    assert registry.scan(data) == expected[0]
    assert registry.scan(pyi) == expected[1]
    assert pyinstaller.find_archive(tricky_pyi) == expected[2]
    assert [s.sector for s in iso9660._sessions(disc)] == expected[3]


def test_sessions_skip_unaligned_markers():
    from container_pack.core import iso9660

    disc = bytearray(v.load("multisession.iso"))
    sessions = [s.sector for s in iso9660._sessions(bytes(disc))]
    marker = bytes([iso9660.VD_PRIMARY]) + iso9660.STANDARD_ID + b"\x01"
    for sector in range(17, 40):  # unaligned copies of the descriptor marker in early sectors
        position = sector * iso9660.SECTOR + 100 + sector
        if not any(disc[position:position + 8]):
            disc[position:position + 7] = marker
    assert [s.sector for s in iso9660._sessions(bytes(disc))] == sessions


def test_a_huge_span_skips_every_hit_inside_it_at_once():
    import struct as struct_

    image = bytearray(SAMPLES["squashfs"]())
    struct_.pack_into("<Q", image, 40, 1 << 40)  # bytes_used: the image claims a terabyte
    data = bytes(image) + b"hsqs" * 1_000_000
    started = time.monotonic()
    hits = registry.scan(data)
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 30
    assert [(hit.offset, hit.format.name) for hit in hits] == [(0, "squashfs")]


def test_scan_and_detect_propagate_cancellation(monkeypatch):
    from container_pack.core import reader
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    monkeypatch.setattr(reader, "FIND_WINDOW", 7)  # several windows, so the searches poll
    data = _scan_fixture()
    with cancellation(lambda: True):
        with pytest.raises(Cancelled):
            registry.scan(data)
        with pytest.raises(Cancelled):  # PyInstaller's cookie search polls; the cancel is not swallowed
            registry.detect(b"plain data that is no container" * 10)
    assert registry.detect(b"plain data that is no container" * 10) == []


def test_scan_ignores_a_stray_7z_signature_constant():
    # the LZMA SDK keeps the 7z signature as a constant: in a self-extractor's .rdata it precedes the archive
    import struct

    archive = b.sevenzip_image([("a.txt", b"hello")])
    stray = b.SEVENZIP_SIGNATURE + b"\x00\x00" + struct.pack("<IQQ", 0x12345678, 0x7FF600001000, 0x40)
    data = b"MZ" + b"\xcc" * 1000 + stray + b"\xcc" * 4500 + archive
    hits = registry.scan(data)
    # the stray constant was reported, and its garbage extent hid the real archive
    assert [(hit.offset, hit.format.name) for hit in hits] == [(len(data) - len(archive), "7z")]


def test_scan_reports_when_a_cap_stopped_it():
    data = _scan_fixture()
    full = registry.scan(data)
    assert len(full) == 6 and not full.truncated
    capped = registry.scan(data, limit=2)  # the hit cap: later containers are not searched
    assert len(capped) == 2 and capped.truncated
    # the candidate cap: 4 * limit rejected magic hits stop that magic's search before a real image
    noise = b"hsqs" * 100 + SAMPLES["squashfs"]()
    stopped = registry.scan(noise, ["squashfs"], limit=4)
    assert stopped == [] and stopped.truncated
    assert not registry.scan(b"no container here" * 10).truncated


def test_plan_memory_grows_with_the_name_text_only():
    import tracemalloc

    names_ = ["/".join(f"{i:06d}" + "x" * 114 for _ in range(31)) + "/f" for i in range(400)]
    text = sum(len(name) for name in names_)
    tracemalloc.start()
    try:
        planned = outpaths.plan(names_)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert planned == names_
    assert peak < 6 * text  # every full directory prefix was stored (about 20 times the text) before


def test_a_cut_report_says_how_many_of_how_many_and_where_the_rest_is():
    entries = [Entry(f"e{i}", b"") for i in range(5)]
    markdown, plaintext = report.render("x", _analysis(entries), max_rows=2)
    note = report.row_cap_note(5, 2)
    assert note.startswith("Showing the first 2 of 5 entries") and "manifest lists every entry" in note
    assert note in markdown and note in plaintext
    # the existing line stays as it was, the note follows it
    lines = plaintext.splitlines()
    assert lines[lines.index("... 3 more entries not shown.") + 1] == note
    assert "Showing the first" not in report.render("x", _analysis(entries), max_rows=5)[0]


def test_a_cut_report_of_an_embedded_container_names_the_scan_action():
    import dataclasses

    entries = [Entry(f"e{i}", b"") for i in range(5)]
    embedded = dataclasses.replace(_analysis(entries), base=0x100)
    markdown, plaintext = report.render("x", embedded, max_rows=2)
    note = report.row_cap_note(5, 2, embedded=True)
    assert note == ("Showing the first 2 of 5 entries (the report lists at most 2); Scan for Embedded Containers > "
                    "Extract all its entries... writes every readable entry, and its manifest lists every entry.")
    assert note in markdown and note in plaintext and "Extract All Entries" not in plaintext
    # at file offset 0 the top-level command is named, as before
    assert report.row_cap_note(5, 2) == report.row_cap_note(5, 2, embedded=False)
    assert "Extract All Entries writes" in report.render("x", _analysis(entries), max_rows=2)[1]
