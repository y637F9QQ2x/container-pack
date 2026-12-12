from __future__ import annotations

import marshal
import struct
import time
import zlib

import pytest

import _fuzz
import builders as b
from container_pack.core import pyinstaller as pyi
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
