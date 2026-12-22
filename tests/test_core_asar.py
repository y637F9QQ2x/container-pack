from __future__ import annotations

import hashlib
import json
import os
import time
import types

import pytest

import _fuzz
import _vectors as v
import builders as b
from container_pack.core import asar
from container_pack.core.errors import LimitError, ParseError
from container_pack.core.limits import MAX_DEPTH

# Layout from electron/asar lib/disk.js: an 8-byte size pickle (payload size 4,
# header size 56), then the header pickle (payload size 52, string length 48,
# the JSON), then the file data at 8 + 56 = 64.
KAT_JSON = b'{"files":{"hello.txt":{"size":13,"offset":"0"}}}'
KAT = (bytes.fromhex("04000000 38000000 34000000 30000000") + KAT_JSON + v.HELLO)


def test_known_answer_layout():
    assert len(KAT_JSON) == 48
    assert asar.detect(KAT)
    header, base = asar.read_header(KAT)
    assert base == 64 and header == {"files": {"hello.txt": {"size": 13, "offset": "0"}}}
    (entry,) = asar.extract(KAT)
    assert (entry.name, entry.data, entry.offset) == ("hello.txt", v.HELLO, 64)
    assert KAT == b.asar_pack(json.loads(KAT_JSON), v.HELLO)


def test_readme_example_tree():
    """The directory tree shown in the electron/asar README (without integrity blocks)."""
    header = {"files": {
        "tmp": {"files": {}},
        "usr": {"files": {"bin": {"files": {
            "ls": {"offset": "0", "size": 100, "executable": True},
            "cd": {"offset": "100", "size": 100, "executable": True},
        }}}},
        "etc": {"files": {"hosts": {"offset": "200", "size": 32}}},
    }}
    data = bytes(range(232))
    entries = asar.extract(b.asar_pack(header, data))
    assert [(e.name, e.data, e.note) for e in entries] == [
        ("usr/bin/ls", data[0:100], "executable"),
        ("usr/bin/cd", data[100:200], "executable"),
        ("etc/hosts", data[200:232], ""),
    ]
    rows = dict(asar.info(b.asar_pack(header, data)))
    assert rows["Files"] == "3" and rows["Directories"] == "4"


def test_round_trip_with_integrity_links_and_unpacked_files():
    tree = {
        "a.txt": b"hello",
        "dir": {"b.bin": bytes(range(256)), "nested": {"c": b"c" * 1000}, "link": ("link", "../a.txt")},
        "native.node": ("unpacked", 4096),
        "run.sh": ("exec", b"#!/bin/sh\n"),
        "empty": b"",
    }
    entries = {e.name: e for e in asar.extract(b.asar_image(tree))}
    assert entries["a.txt"].data == b"hello" and entries["a.txt"].note == ""
    assert entries["dir/b.bin"].data == bytes(range(256))
    assert entries["dir/nested/c"].data == b"c" * 1000
    assert entries["dir/link"].error == "symbolic link to ../a.txt"
    assert entries["native.node"].error.startswith("stored outside the archive")
    assert entries["run.sh"].note == "executable" and entries["empty"].data == b""
    rows = dict(asar.info(b.asar_image(tree)))
    assert rows["Symbolic links"] == "1" and rows["Unpacked files"] == "1"


def test_integrity_mismatch_is_noted():
    header = {"files": {"x": {"size": 3, "offset": "0",
                              "integrity": {"algorithm": "SHA256", "hash": hashlib.sha256(b"abc").hexdigest()}},
                        "y": {"size": 3, "offset": "3",
                              "integrity": {"algorithm": "SHA256", "hash": "00" * 32}}}}
    entries = asar.extract(b.asar_pack(header, b"abcdef"))
    assert [(e.name, e.note) for e in entries] == [("x", ""), ("y", "integrity SHA-256 mismatch")]


@pytest.mark.parametrize("node, message", [
    ({"size": 3, "offset": 0}, None),
    ({"size": 3, "offset": "-1"}, "invalid number"),
    ({"size": 3, "offset": "0x10"}, "invalid number"),
    ({"size": True, "offset": "0"}, "boolean"),
    ({"size": -1, "offset": "0"}, "negative"),
    ({"size": 3.5, "offset": "0"}, "invalid number"),
    ({"size": 3, "offset": "99"}, "runs past the end"),
    ({"size": 10 ** 30, "offset": "0"}, "runs past the end"),
])
def test_size_and_offset_validation(node, message):
    (entry,) = asar.extract(b.asar_pack({"files": {"f": node}}, b"abc"))
    if message is None:
        assert entry.data == b"abc"
    else:
        assert message in entry.error


def test_malformed_nodes():
    header = {"files": {"bad": "string", "dir": {"files": []}, "ok": {"size": 1, "offset": "0"}}}
    entries = {e.name: e for e in asar.extract(b.asar_pack(header, b"z"))}
    assert entries["bad"].error == "malformed header node"
    assert entries["dir/"].error == "malformed directory node"
    assert entries["ok"].data == b"z"


@pytest.mark.parametrize("raw", [
    b"",
    b"\x05\x00\x00\x00" + bytes(12),                              # size pickle payload is not 4
    bytes.fromhex("04000000 00100000") + bytes(8),                 # header larger than the file
    bytes.fromhex("04000000 08000000 10000000 00000000"),          # payload larger than the header
    bytes.fromhex("04000000 0c000000 08000000 ffffffff") + bytes(4),  # negative string length
])
def test_bad_pickles(raw):
    assert not asar.detect(raw)
    with pytest.raises(ParseError):
        asar.extract(raw)


@pytest.mark.parametrize("payload", [b"{not json", b"\xff\xfe", b"[1, 2]", b'{"files": []}', b'{"other": {}}'])
def test_bad_headers(payload):
    with pytest.raises(ParseError):
        asar.extract(b.asar_pack(payload, b""))


def test_nesting_limits():
    deep_json = b'{"files":' + b'{"d":{"files":' * 300 + b"{}" + b"}}" * 300 + b"}"
    with pytest.raises(ParseError, match="nests deeper"):
        asar.extract(b.asar_pack(deep_json, b""))
    with pytest.raises(ParseError):  # brackets inside strings do not count, but this is still invalid JSON
        asar.extract(b.asar_pack(b'{"files":{"[[[[":' + b"[" * 50 + b"}}", b""))
    tree = node = {}
    for _ in range(MAX_DEPTH + 2):
        node["d"] = {}
        node = node["d"]
    node["leaf"] = b"x"
    entries = asar.extract(b.asar_image(tree))
    assert any("deeper than" in e.error for e in entries) and not any(e.ok for e in entries)


def test_strings_with_brackets_are_not_nesting():
    header = {"files": {"[{weird}]": {"size": 1, "offset": "0"}, "q\"[": {"size": 1, "offset": "0"}}}
    assert [e.name for e in asar.extract(b.asar_pack(header, b"x"))] == ["[{weird}]", 'q"[']


def test_unterminated_escaped_quotes_are_rejected_in_linear_time():
    raw = b'{"files":{"a":"' + b'\\"' * 200_000
    started = time.monotonic()
    with pytest.raises(ParseError):
        asar.extract(b.asar_pack(raw, b""))
    with pytest.raises(ParseError):
        asar.info(b.asar_pack(raw, b""))
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 10  # the old pre-scan regex needed hours for this header


def test_oversized_header_is_rejected_before_decoding(monkeypatch):
    def boom(_text):
        raise AssertionError("json.loads must not run for an oversized header")

    monkeypatch.setattr(asar, "MAX_JSON_LENGTH", len(KAT_JSON) - 1)
    monkeypatch.setattr(asar, "json", types.SimpleNamespace(loads=boom))
    with pytest.raises(ParseError, match="larger than"):
        asar.read_header(KAT)
    with pytest.raises(ParseError, match="larger than"):
        asar.extract(KAT)


def test_header_at_the_length_limit_is_accepted(monkeypatch):
    monkeypatch.setattr(asar, "MAX_JSON_LENGTH", len(KAT_JSON))
    (entry,) = asar.extract(KAT)
    assert entry.data == v.HELLO


def test_container_spam_is_rejected(monkeypatch):
    monkeypatch.setattr(asar, "MAX_JSON_CONTAINERS", 10)
    spam = b'{"files":{"a":[' + b"{}," * 20 + b"{}]}}"
    with pytest.raises(ParseError, match="objects and arrays"):
        asar.extract(b.asar_pack(spam, b""))
    few = b'{"files":{"a":[' + b"{}," * 3 + b"{}]}}"  # 7 containers: under the cap, so it decodes
    header, _base = asar.read_header(b.asar_pack(few, b""))
    assert header == {"files": {"a": [{}, {}, {}, {}]}}


def test_escaped_backslash_before_a_quote_ends_the_string():
    # "a\\" is the key a + backslash: the quote after the escaped backslash closes the string,
    # so the brackets that follow count towards the nesting limit.
    deep = b'{"files":{"a\\\\":' + b"[" * 200 + b"]" * 200 + b"}}"
    with pytest.raises(ParseError, match="nests deeper"):
        asar.extract(b.asar_pack(deep, b""))
    header = {"files": {"a\\": {"size": 1, "offset": "0"}, "b\\\"[[[": {"size": 1, "offset": "0"}}}
    assert [e.name for e in asar.extract(b.asar_pack(header, b"x"))] == ["a\\", 'b\\"[[[']


def test_overlapping_files_are_bounded_by_the_output_limit():
    header = {"files": {f"f{i}": {"size": 100_000, "offset": "0"} for i in range(40)}}
    data = b.asar_pack(header, bytes(100_000))
    with pytest.raises(LimitError):
        asar.extract(data, max_decomp=1_000_000)
    assert len(asar.extract(data, max_decomp=4_000_000)) == 40


def test_truncated_inputs():
    data = b.asar_image({"a": b"a" * 10, "d": {"b": b"b"}}, integrity=False)
    assert _fuzz.truncations(asar, data) == len(data)


def test_fuzz():
    seeds = [KAT, b.asar_image({"a": b"aa", "d": {"b": b"b", "l": ("link", "a")}, "u": ("unpacked", 3)}),
             b.asar_image({"x": b"x" * 300}, integrity=False)]
    assert _fuzz.run(asar, seeds) == _fuzz.ITERATIONS


def test_info_skips_malformed_nodes():
    header = {"files": {"bad": "x", "ok": {"size": 1, "offset": "0"}}}
    rows = dict(asar.info(b.asar_pack(header, b"z")))
    assert rows["Files"] == "1" and rows["Directories"] == "0"


def test_header_scan_polls_for_cancellation():
    from container_pack.core.limits import cancellation

    image = b.asar_pack({"files": {"a": {"size": 0, "offset": "0", "x": "\\" * 300_000}}}, b"")
    calls = []
    with cancellation(lambda: calls.append(1) is not None):
        asar.read_header(image)
    assert len(calls) >= 8  # once per 65,536 quotes, backslashes and brackets
