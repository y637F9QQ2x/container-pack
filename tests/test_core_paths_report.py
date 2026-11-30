"""names, outpaths, report and registry."""

from __future__ import annotations

import hashlib
import random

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
