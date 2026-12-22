from __future__ import annotations

import marshal
import os
import struct
import time
import tracemalloc
import zlib

import pytest

import _fuzz
import builders as b
from container_pack.core import pyinstaller as pyi
from container_pack.core import registry
from container_pack.core.errors import LimitError, ParseError

# A package laid out exactly as PyInstaller's CArchiveWriter writes it: entry
# data, then the TOC ("!IIIIBc" + NUL-padded name, entries 16-byte aligned),
# then the 88-byte "!8sIIii64s" cookie.
KAT_PACKAGE = (
    b"hello"                                              # entry data at package offset 0
    + bytes.fromhex("00000020 00000000 00000005 00000005 00 78") + b"a.txt" + bytes(9)  # TOC entry (32 bytes)
    + b"MEI\x0c\x0b\x0a\x0b\x0e"                          # cookie magic
    + bytes.fromhex("0000007d 00000005 00000020 00000137")  # length 125, TOC at 5, TOC length 32, Python 3.11
    + b"python311.dll".ljust(64, b"\x00")
)
KAT = b"MZ-bootloader-stub" + KAT_PACKAGE


def test_known_answer_package():
    assert len(KAT_PACKAGE) == 125
    assert pyi.detect(KAT)
    archive = pyi.find_archive(KAT)
    assert archive.package_offset == 18 and archive.package_length == 125
    assert archive.python_text == "3.11" and archive.python_library == "python311.dll"
    (entry,) = pyi.extract(KAT)
    assert (entry.name, entry.data, entry.offset, entry.note) == ("a.txt", b"hello", 18, "data")
    assert KAT == b.pyinstaller_image([("a.txt", b"hello", "x", False)], prefix=b"MZ-bootloader-stub")
    rows = dict(pyi.info(KAT))
    assert rows["Cookie"] == "PyInstaller 2.1+" and rows["Python version"] == "3.11" and rows["TOC entries"] == "1"


def test_round_trip_compressed_and_stored_entries():
    module = b"\xe3" + bytes(range(256)) * 20
    entries = [
        ("pyiboot01_bootstrap", module, "s", True),
        ("struct", module[::-1], "m", True),
        ("PYZ-00.pyz", b"PYZ\x00" + b"z" * 500, "z", False),
        ("python311.dll", b"MZ" + bytes(3000), "b", True),
        ("pyi-runtime-tmpdir /tmp", b"", "o", False),
        ("lib/data.json", b"{}", "x", False),
    ]
    data = b.pyinstaller_image(entries)
    result = pyi.extract(data)
    header = (3495).to_bytes(2, "little") + b"\r\n" + bytes(12)  # Python 3.11 pyc header (no PYZ magic to copy)
    assert [(e.name, e.data, e.note, e.error) for e in result] == [
        ("pyiboot01_bootstrap.pyc", header + module, "Python script; pyc header added", ""),
        ("struct.pyc", header + module[::-1], "Python module; pyc header added", ""),
        ("PYZ-00.pyz", b"PYZ\x00" + b"z" * 500, "PYZ archive", ""),
        ("PYZ-00.pyz_extracted/", b"", "", "PYZ archive not unpacked: PYZ table of contents lies outside the archive"),
        ("python311.dll", b"MZ" + bytes(3000), "binary", ""),
        ("pyi-runtime-tmpdir /tmp", b"", "runtime option", "runtime option (not a file)"),
        ("lib/data.json", b"{}", "data", ""),
    ]
    assert result[0].offset is None and result[2].offset is not None
    assert data[result[2].offset:result[2].offset + result[2].size] == result[2].data


@pytest.mark.parametrize("pyvers, text", [(311, "3.11"), (310, "3.10"), (38, "3.8"), (27, "2.7")])
def test_python_version_encodings(pyvers, text):
    assert pyi.find_archive(b.pyinstaller_image([("a", b"a", "x", False)], pyvers=pyvers)).python_text == text


def test_pyinstaller_2_0_cookie():
    data = b.pyinstaller_image([("a", b"old", "x", False), ("b", b"zz" * 100, "x", True)], cookie=20)
    archive = pyi.find_archive(data)
    assert archive.cookie_size == 24 and archive.python_library == ""
    assert [(e.name, e.data) for e in pyi.extract(data)] == [("a", b"old"), ("b", b"zz" * 100)]
    assert dict(pyi.info(data))["Cookie"] == "PyInstaller 2.0"


def test_magic_inside_the_bootloader_and_trailing_data():
    prefix = b"MZ" + b"\x00" * 50 + pyi.MAGIC + b"\x00" * 50  # the bootloader embeds the magic it searches for
    trailer = b"signature blob " + pyi.MAGIC + b"\xff" * 100  # e.g. an Authenticode blob after the cookie
    data = b.pyinstaller_image([("x", b"payload", "x", False)], prefix=prefix, trailer=trailer)
    (entry,) = pyi.extract(data)
    assert entry.data == b"payload"
    assert pyi.find_archive(data).package_offset == len(prefix)


def test_no_valid_cookie():
    for data in (b"", b"no magic here", pyi.MAGIC + bytes(80), b"x" * 100 + pyi.MAGIC + b"\xff" * 88):
        assert not pyi.detect(data)
        with pytest.raises(ParseError):
            pyi.extract(data)
    assert not pyi.detect(42)  # type: ignore[arg-type]


@pytest.mark.parametrize("field, value", [(8, 0xFFFFFFF0), (12, 0xFFFFFF00), (16, 0x7FFFFFFF), (16, 0xFFFFFFFF)])
def test_inconsistent_cookies_are_rejected(field, value):
    data = bytearray(KAT)
    struct.pack_into(">I", data, len(KAT) - 88 + field, value)
    assert not pyi.detect(bytes(data))


def test_bad_toc_entries_reject_the_candidate():
    data = bytearray(KAT)
    struct.pack_into(">I", data, 18 + 5, 10)  # entry length shorter than the fixed part
    with pytest.raises(ParseError, match="no PyInstaller archive cookie"):
        pyi.find_archive(bytes(data))


def test_per_entry_problems_become_error_entries():
    data = bytearray(b.pyinstaller_image([
        ("outside", b"o" * 10, "x", False),
        ("flag", b"f" * 10, "x", False),
        ("corrupt", b"c" * 100, "x", True),
        ("short", b"s" * 100, "x", True),
        ("", b"nameless", "x", False),
    ], prefix=b""))
    archive = pyi.find_archive(bytes(data))
    toc = archive.package_offset + struct.unpack_from(">I", data, len(data) - 88 + 12)[0]
    offsets = []
    pos = toc
    for _ in archive.entries:
        offsets.append(pos)
        pos += struct.unpack_from(">I", data, pos)[0]
    struct.pack_into(">I", data, offsets[0] + 4, 0x7FFFFF00)                # data offset outside the package
    data[offsets[1] + 16] = 7                                               # unknown compression flag
    corrupt = archive.entries[2]
    data[corrupt.offset + 2:corrupt.offset + 6] = b"\xff\xff\xff\xff"       # break the zlib stream
    struct.pack_into(">I", data, offsets[3] + 12, 500)                     # wrong uncompressed size
    entries = {e.name: e for e in pyi.extract(bytes(data))}
    assert "lies outside the package" in entries["outside"].error
    assert entries["flag"].error == "unknown compression flag 7"
    assert entries["corrupt"].error
    assert "decompressed to 100 of 500 bytes" in entries["short"].error
    assert entries["unnamed"].data == b"nameless"


def test_unknown_type_code_note():
    (entry,) = pyi.extract(b.pyinstaller_image([("q", b"q", "Q", False)]))
    assert entry.note == "type 'Q'"


def test_zlib_bomb_is_stopped():
    bomb = zlib.compress(bytes(8 << 20), 9)  # 8 MiB of zeros in about 8 KiB
    toc_entry = struct.pack("!IIIIBc", 32, 0, len(bomb), 8 << 20, 1, b"x") + b"bomb\x00" + bytes(9)
    package = bomb + toc_entry
    cookie = struct.pack("!8sIIii64s", pyi.MAGIC, len(package) + 88, len(bomb), len(toc_entry), 311, b"python311.dll")
    with pytest.raises(LimitError):
        pyi.extract(package + cookie, max_decomp=1 << 20)
    assert len(pyi.extract(package + cookie, max_decomp=16 << 20)[0].data) == 8 << 20


def test_truncated_inputs():
    data = b.pyinstaller_image([("a", b"a" * 50, "x", True), ("b", b"b", "m", False)], prefix=b"MZ")
    assert _fuzz.truncations(pyi, data) == len(data)


def test_fuzz():
    seeds = [KAT, b.pyinstaller_image([("a", b"a" * 300, "s", True), ("PYZ", b"P" * 64, "z", False)]),
             b.pyinstaller_image([("old", b"o", "x", False)], cookie=20, trailer=b"\x00" * 32)]
    assert _fuzz.run(pyi, seeds) == _fuzz.ITERATIONS


# -- --key handling is bounded ------------------------------------------------------------------------------


def test_key_candidates_are_capped_and_deduplicated_in_linear_time():
    module = b"".join(b"\x5a\x10" + f"{i:016d}".encode() for i in range(100_000))
    started = time.monotonic()
    found = pyi._key_candidates(module)
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 10  # a list membership test per candidate was quadratic
    assert found == [f"{i:016d}".encode() for i in range(pyi.MAX_KEY_CANDIDATES)] and len(found) == 64
    repeated = (b"\x5a\x10" + b"A" * 16) * 1000 + b"\x7a\x10" + b"B" * 16
    assert pyi._key_candidates(repeated) == [b"A" * 16, b"B" * 16]


def _encrypted_pyz(sizes) -> bytes:
    body = bytearray()
    toc = []
    for index, size in enumerate(sizes):
        toc.append((f"mod{index:03d}", (0, 13 + len(body), size)))
        body += bytes((index + j) & 0xFF for j in range(min(size, 64))) + bytes(max(0, size - 64))
    toc_offset = 13 + len(body)
    return b"PYZ\x00" + b"\x42\x0d\x0d\x0a" + struct.pack("!i", toc_offset) + b"\x01" + bytes(body) + marshal.dumps(toc)


def test_an_encrypted_pyz_without_a_working_key_fails_fast():
    pyz = _encrypted_pyz([1 << 20] + [300] * 199)
    key_module = b"\xe3" + b"\x5a\x10" + b"0000000WrongKey!" + b"\x5a\x10" + b"1111111WrongKey?"
    data = b.pyinstaller_image([("PYZ-00.pyz", pyz, "z", False), (pyi.CRYPTO_KEY_MODULE, key_module, "m", False)])
    started = time.monotonic()
    entries = [e for e in pyi.extract(data) if e.name.startswith("PYZ-00.pyz_extracted/")]
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 30  # each entry was decrypted in full with every key
    assert len(entries) == 200
    assert all("no working key was found in pyimod00_crypto_key" in e.error for e in entries)


def test_key_test_decrypts_only_a_prefix(monkeypatch):
    from container_pack.core import aes

    lengths = []
    real = aes.ctr_xcrypt

    def recording(key, counter, blob):
        lengths.append(len(blob))
        return real(key, counter, blob)

    monkeypatch.setattr(aes, "ctr_xcrypt", recording)
    assert not pyi._decrypts(bytes(16) + bytes(1 << 20), b"0000000WrongKey!")
    assert lengths == [1024]
    assert not pyi._decrypts(bytes(17), b"0000000WrongKey!")  # too short to hold anything


def test_invalid_utf8_names_are_replaced_not_smuggled_as_surrogates():
    assert pyi.unmarshal(b"u" + (2).to_bytes(4, "little") + b"a\xff") == "a\ufffd"
    assert pyi.unmarshal(b"t" + (3).to_bytes(4, "little") + b"\xed\xb3\xbf") == "\ufffd\ufffd\ufffd"
    pyz = b"PYZ\x00" + b"\x42\x0d\x0d\x0a" + struct.pack("!i", 13) + b"\x00" + marshal.dumps([])
    _magic, _encrypted, toc = pyi.read_pyz(pyz[:13] + b"[\x01\x00\x00\x00(\x02\x00\x00\x00u\x02\x00\x00\x00a\xff"
                                           + b"(\x03\x00\x00\x00i\x00\x00\x00\x00i\x00\x00\x00\x00i\x00\x00\x00\x00")
    assert toc[0].name == "a\ufffd"
    "".join(entry.name for entry in toc).encode("utf-8")  # encodable strictly


# -- restricted marshal reader: shared references ------------------------------------------------------------


def _u32(value: int) -> bytes:
    return struct.pack("<I", value)


def _pyz(toc: bytes, body: bytes = b"", encrypted: bool = False) -> bytes:
    """A PYZ archive: header, *body* (the entries' data) and the marshalled table of contents *toc*."""
    flag = b"\x01" if encrypted else b"\x00"
    return b"PYZ\x00" + b"\x42\x0d\x0d\x0a" + struct.pack("!i", 13 + len(body)) + flag + body + toc


def _ints(*values: int) -> bytes:
    return b"".join(b"i" + _u32(value) for value in values)


def _shared_tuples(levels: int, fan_out: int) -> bytes:
    """Flagged tuples t0 = () and t_k = (r(t_k-1),) * fan_out: a chain (1) or a DAG doubling per level (2)."""
    out = bytearray(b"\xa9\x00")  # ')' | FLAG_REF, no items: reference slot 0
    for k in range(1, levels + 1):
        out += b"\xa9" + bytes([fan_out]) + (b"r" + _u32(k - 1)) * fan_out  # reference slot k
    return bytes(out)


def _dict_toc_keyed_by(levels: int, fan_out: int) -> bytes:
    """``{'a': [t0..tN], r(tN): None}``: hashing the key walks the whole shared structure."""
    return b"{z\x01a[" + _u32(levels + 1) + _shared_tuples(levels, fan_out) + b"r" + _u32(levels) + b"N0"


def _list_toc_named_by(levels: int, fan_out: int) -> bytes:
    """``[t0..tN, (r(tN), (0, 13, 0))]``: str() of the entry name walks the whole shared structure."""
    entry = b")\x02r" + _u32(levels) + b")\x03" + _ints(0, 13, 0)
    return b"[" + _u32(levels + 2) + _shared_tuples(levels, fan_out) + entry


@pytest.mark.parametrize("toc", [
    _dict_toc_keyed_by(200_000, 1),  # a 200,000-deep chain: tuple hashing overflowed the C stack
    _dict_toc_keyed_by(64, 2),  # a DAG of 2**64 paths: hours of hashing that holds the GIL
    _list_toc_named_by(64, 2),  # the same DAG as an entry name: str() built gigabytes
], ids=["chain-key", "dag-key", "dag-name"])
def test_shared_container_back_references_are_refused(toc):
    pyz = _pyz(toc)
    image = b.pyinstaller_image([("PYZ-00.pyz", pyz, "z", True)])
    started = time.process_time()
    with pytest.raises(ParseError, match="back-reference to a container"):
        pyi.read_pyz(pyz)
    entries = pyi.extract(image)
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.process_time() - started < 5
    failure = entries[-1]
    assert failure.name == "PYZ-00.pyz_extracted/" and failure.error.startswith("PYZ archive not unpacked")
    assert "back-reference to a container" in failure.error


def test_string_back_references_are_charged():
    name = b"\xf5" + _u32(1 << 20) + b"n" * (1 << 20)  # 'u' | FLAG_REF: a 1 MiB name in reference slot 0
    numbers = b")\x03" + _ints(0, 13, 0)
    toc = b"[" + _u32(200) + b")\x02" + name + numbers + (b")\x02r" + _u32(0) + numbers) * 199
    pyz = _pyz(toc)
    with pytest.raises(ParseError, match="repeat more data than the PYZ table of contents holds"):
        pyi.read_pyz(pyz)
    image = b.pyinstaller_image([("PYZ-00.pyz", pyz, "z", True)])
    tracemalloc.start()
    try:
        entries = pyi.extract(image)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 16 << 20  # 200 entries named by one shared 1 MiB string made 200 MiB of entry names
    assert "repeat more data" in entries[-1].error and entries[-1].name == "PYZ-00.pyz_extracted/"
    once = b"[" + _u32(2) + b")\x02" + name + numbers + b")\x02z\x01b" + numbers  # one name, used once: fine
    assert [entry.name for entry in pyi.read_pyz(_pyz(once))[2]] == ["n" * (1 << 20), "b"]


@pytest.mark.parametrize("toc", [[((1, 2), (0, 13, 0))], [(7, (0, 13, 0))], {7: (0, 13, 0)}, [(None, (0, 13, 0))]])
def test_entry_names_must_be_strings(toc):
    with pytest.raises(ParseError, match="name is not a string"):
        pyi.read_pyz(_pyz(marshal.dumps(toc)))


def _legitimate_toc():
    toc = {f"pkg.mod{index:03d}": (index % 4, 13 + 7 * index, index % 9) for index in range(300)}
    toc["pkg"] = (pyi.PYZ_PACKAGE, 13, 0)
    toc[b"bytes_name"] = (pyi.PYZ_MODULE, 13, 0)  # PyInstaller < 4 wrote byte-string names
    return toc


@pytest.mark.parametrize("version", range(2, marshal.version + 1))
def test_real_marshal_tocs_still_parse(version):
    toc = _legitimate_toc()
    expected = [(name.decode() if isinstance(name, bytes) else name, *numbers) for name, numbers in toc.items()]
    shapes = (
        toc,  # dict TOC (PyInstaller 6): small ints are flagged and back-referenced
        [(name, numbers) for name, numbers in toc.items()],  # list TOC (PyInstaller < 6)
        list(toc.items()),  # every value tuple is flagged: marshal flags each object referenced twice
    )
    for shape in shapes:
        raw = marshal.dumps(shape, version)
        if version >= 3:
            assert any(byte & 0x80 for byte in raw) and b"r" in raw  # FLAG_REF and back-references are present
        _magic, _encrypted, entries = pyi.read_pyz(_pyz(raw))
        assert [(e.name, e.typecode, e.offset, e.length) for e in entries] == expected


def test_fuzz_a_table_of_contents_with_references():
    blobs = [zlib.compress(b"\xe3" + bytes([index]) * 40) for index in range(6)]
    toc = {}
    position = 13
    for index, blob in enumerate(blobs):
        toc[f"m{index}"] = (index % 3, position, len(blob))
        position += len(blob)
    raw = marshal.dumps(list(toc.items()))
    assert any(byte & 0x80 for byte in raw) and b"r" in raw
    pyz = _pyz(raw, b"".join(blobs))
    image = b.pyinstaller_image([("PYZ-00.pyz", pyz, "z", False)])
    names = {e.name for e in pyi.extract(image) if e.ok}
    assert {"PYZ-00.pyz_extracted/m0.pyc", "PYZ-00.pyz_extracted/m1/__init__.pyc"} <= names
    start = image.index(pyz) + len(pyz) - len(raw)
    assert _fuzz.run(pyi, [image], focus=(start, start + len(raw))) == _fuzz.ITERATIONS


# -- entries that overlap in the package or in a PYZ archive -----------------------------------------------


def _overlapping_package(count: int, region: bytes, flag: int = 0, size: int = None) -> bytes:
    """*count* 18-byte TOC records (no names) that all name the one *region* of the package."""
    size = len(region) if size is None else size
    toc = struct.pack("!IIIIBc", 18, 0, len(region), size, flag, b"x") * count
    package = region + toc
    cookie = struct.pack("!8sIIii64s", pyi.MAGIC, len(package) + 88, len(region), len(toc), 311, b"python311.dll")
    return b"MZ" + bytes(126) + package + cookie


def test_overlapping_stored_entries_do_not_amplify_memory():
    region = bytes(range(256)) * 4096  # 1 MiB
    data = _overlapping_package(300, region)
    tracemalloc.start()
    try:
        entries = pyi.extract(data, max_decomp=64 << 20)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 8 << 20  # every record copied the region before anything was charged: 300 MiB
    assert len(entries) == 300 and [e.data for e in entries if e.ok] == [region]
    errors = [e.error for e in entries if not e.ok]
    assert len(errors) == 299 and all("overlaps other entries" in error for error in errors)
    analysis = registry.analyze(data, registry.get("pyinstaller"), max_decomp=64 << 20, tolerant=True)
    assert analysis.problem == "" and len(analysis.entries) == 300


def test_overlapping_compressed_entries_are_inflated_once():
    region = b"\x78\x01" + b"\x00\x00\x00\xff\xff" * (200 << 10)  # 1 MiB of empty, never-final stored blocks
    data = _overlapping_package(2000, region, flag=1, size=100)
    started = time.process_time()
    entries = pyi.extract(data)
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.process_time() - started < 30  # each record inflated the whole region again
    assert "decompressed to 0 of 100 bytes" in entries[0].error
    assert len(entries) == 2000 and all("overlaps other entries" in e.error for e in entries[1:])


def test_stored_entries_are_checked_against_the_limit_before_copying():
    data = b.pyinstaller_image([(f"part{index}", bytes([index]) * (1 << 20), "x", False) for index in range(3)])
    tracemalloc.start()
    try:
        with pytest.raises(LimitError):
            pyi.extract(data, max_decomp=2 << 20)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < (5 << 20) // 2  # the third 1 MiB copy is no longer made before the limit is checked
    assert [len(e.data) for e in pyi.extract(data, max_decomp=3 << 20)] == [1 << 20] * 3


def _repeated_pyz_toc(count: int, length: int) -> bytes:
    """*count* entries ``(name, (0, 13, length))``; every entry after the first back-references the two ints."""
    first = b")\x02z\x05m0000)\x03" + _ints(0) + b"\xe9" + _u32(13) + b"\xe9" + _u32(length)  # 'i' | FLAG_REF
    rest = b"".join(b")\x02z\x05" + f"m{index:04d}".encode() + b")\x03" + _ints(0) + b"r" + _u32(0) + b"r" + _u32(1)
                    for index in range(1, count))
    return b"[" + _u32(count) + first + rest


def test_overlapping_pyz_entries_are_processed_once():
    region = b"\x78\x01" + b"\x00\x00\x00\xff\xff" * (100 << 10)  # 512 KiB of zlib data that never completes
    pyz = _pyz(_repeated_pyz_toc(2000, len(region)), region)
    started = time.process_time()
    entries = [e for e in pyi.extract(b.pyinstaller_image([("PYZ-00.pyz", pyz, "z", False)]))
               if e.name.startswith("PYZ-00.pyz_extracted/")]
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.process_time() - started < 30  # each entry inflated the whole region again
    assert len(entries) == 2000 and entries[0].error == "truncated zlib data"
    assert all("overlaps other entries" in e.error for e in entries[1:])


def test_overlapping_encrypted_pyz_entries_are_decrypted_once(monkeypatch):
    import random

    from container_pack.core import aes

    keys = [b"0000000WrongKey!", b"00000MySecretKey"]
    module = zlib.compress(b"\xe3" + random.Random(7).randbytes(48 << 10))
    counter = bytes(range(16))
    region = counter + aes.ctr_xcrypt(keys[1], counter, module)  # what PyInstaller --key writes
    pyz = _pyz(_repeated_pyz_toc(300, len(region)), region, encrypted=True)
    key_module = b"\xe3" + b"".join(b"\x5a\x10" + key for key in keys)
    data = b.pyinstaller_image([("PYZ-00.pyz", pyz, "z", False), (pyi.CRYPTO_KEY_MODULE, key_module, "m", False)])
    lengths = []
    real = aes.ctr_xcrypt

    def recording(key, counter, blob):
        lengths.append(len(blob))
        return real(key, counter, blob)

    monkeypatch.setattr(aes, "ctr_xcrypt", recording)
    entries = [e for e in pyi.extract(data) if e.name.startswith("PYZ-00.pyz_extracted/")]
    assert entries[0].ok and entries[0].note == "encrypted with --key; decrypted"
    assert len(entries) == 300 and all("overlaps other entries" in e.error for e in entries[1:])
    # every entry was decrypted in full with the working key: 300 x 48 KiB of pure-Python AES
    assert sum(lengths) <= len(pyz) + pyi.MAX_KEY_SEARCHES * len(keys) * pyi.KEY_TEST_BYTES


@pytest.mark.parametrize("short", [0, 1, 15])
def test_a_short_encrypted_pyz_entry_fails_alone(short):
    key = b"00000MySecretKey"
    counter = bytes(range(16))
    first = counter + aes_ctr(key, counter, zlib.compress(b"print('hi')"))
    tiny = bytes(range(short))
    third = counter + aes_ctr(key, counter, zlib.compress(b"x = 1"))
    body = first + tiny + third
    toc = [("good", (0, 13, len(first))), ("tiny", (0, 13 + len(first), short)),
           ("after", (0, 13 + len(first) + short, len(third)))]
    pyz = (b"PYZ\x00" + b"\x42\x0d\x0d\x0a" + struct.pack("!i", 13 + len(body)) + b"\x01" + body
           + marshal.dumps(toc))
    key_module = b"\xe3" + b"\x5a\x10" + key
    data = b.pyinstaller_image([("member.txt", b"carchive member", "x", False), ("PYZ-00.pyz", pyz, "z", False),
                                (pyi.CRYPTO_KEY_MODULE, key_module, "m", False)])
    entries = {e.name: e for e in pyi.extract(data)}
    assert entries["member.txt"].ok and entries["member.txt"].data == b"carchive member"
    assert entries["PYZ-00.pyz_extracted/good.pyc"].ok
    assert entries["PYZ-00.pyz_extracted/after.pyc"].ok
    bad = entries["PYZ-00.pyz_extracted/tiny.pyc"]
    assert not bad.ok and "shorter than its 16-byte IV" in bad.error


def aes_ctr(key, counter, blob):
    from container_pack.core import aes

    return aes.ctr_xcrypt(key, counter, blob)


def test_fuzz_overlapping_entries():
    module = zlib.compress(b"\xe3abc" * 10)
    pyz = _pyz(_repeated_pyz_toc(20, len(module)), module)
    seeds = [_overlapping_package(40, b"r" * 300), _overlapping_package(40, zlib.compress(b"z" * 900), 1, 900),
             b.pyinstaller_image([("PYZ-00.pyz", pyz, "z", False), ("tail", b"t" * 40, "x", True)])]
    assert _fuzz.run(pyi, seeds) == _fuzz.ITERATIONS


# -- work bounds: many cookies, large TOCs, oversized PYZ entries -------------------------------------------


def _bad_toc_cookies(entries: int, cookies: int, shift: bool) -> bytes:
    """*entries* valid TOC entries and a truncated one, then *cookies* 2.0 cookies whose TOCs all end in it.

    With *shift* each cookie's TOC starts one entry later than the previous one; otherwise all share one TOC.
    """
    toc = struct.pack("!IIIIBc", 18, 0, 0, 0, 0, b"x") * entries + bytes(17)
    out = bytearray(toc)
    for index in range(cookies):
        start = 18 * index if shift else 0
        out += struct.pack("!8sIIii", pyi.MAGIC, len(out) + 24, start, len(toc) - start, 310)  # package at 0
    return bytes(out)


def _record_toc_lengths(monkeypatch):
    parsed = []
    real = pyi._toc
    monkeypatch.setattr(pyi, "_toc", lambda data, start, length, package:
                        parsed.append(length) or real(data, start, length, package))
    return parsed


def test_cookies_sharing_one_bad_toc_parse_it_once(monkeypatch):
    parsed = _record_toc_lengths(monkeypatch)
    assert not pyi.detect(_bad_toc_cookies(1000, 32, shift=False))
    assert len(parsed) == 1  # once per cookie (32 times) before


def test_toc_bytes_parsed_across_cookies_are_bounded(monkeypatch):
    data = _bad_toc_cookies(100_000, 32, shift=True)
    parsed = _record_toc_lengths(monkeypatch)
    assert not pyi.detect(data)
    assert sum(parsed) <= 2 * len(data) + (1 << 20)  # 32 TOCs of 1.8 MB before


def test_toc_parsing_polls_for_cancellation():
    from container_pack.core.limits import cancellation

    toc = struct.pack("!IIIIBc", 18, 0, 0, 0, 0, b"x") * 20_000
    calls = []
    with cancellation(lambda: calls.append(1) is not None):
        assert len(pyi._toc(toc, 0, len(toc), 0)) == 20_000
    assert len(calls) >= 4


def test_pyz_entry_larger_than_the_limit_is_a_limit_hit():
    bomb = zlib.compress(bytes(8 << 20))
    toc = marshal.dumps([(f"m{i}", (0, 13 + i * len(bomb), len(bomb))) for i in range(3)])
    image = b.pyinstaller_image([("PYZ-00.pyz", _pyz(toc, bomb * 3), "z", False)])
    # each entry was reported as corrupt ("decompresses to more than the expected ...") instead
    with pytest.raises(LimitError, match="exceed the limit"):
        pyi.extract(image, 4 << 20)
