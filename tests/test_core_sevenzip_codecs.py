"""7z coders added on top of the basic set: filters anywhere, BCJ2, Deflate64, AES, metadata."""

from __future__ import annotations

import hashlib
import struct
import zlib

import pytest

import _vectors as v
import builders as b
from container_pack.core import sevenzip as sz
from container_pack.core.errors import LimitError, ParseError, PasswordRequired

CODE_VECTORS = [
    "7z_bcj2_code.7z", "7z_bcj2_lzma.7z", "7z_deflate64.7z", "7z_bcj_copy.7z", "7z_bcj_deflate.7z", "7z_armt_bzip2.7z",
    "7z_swap2.7z", "7z_swap4.7z", "7z_ppc_lzma.7z", "7z_sparc_lzma.7z", "7z_ia64_lzma.7z", "7z_armt_lzma.7z",
    "7z_delta_lzma.7z", "7z_times.7z",
]


@pytest.mark.parametrize("name", CODE_VECTORS)
def test_7zip_vectors_with_code(name):
    data = v.load(name)
    entries = sz.extract(data)
    assert {e.name: e.data for e in entries} == v.CODE_FILES
    assert all(e.ok and e.note == "" for e in entries)


def test_coder_names_in_info():
    assert dict(sz.info(v.load("7z_arm64.7z")))["Coders"] == "LZMA2+ARM64"
    assert dict(sz.info(v.load("7z_bcj2_code.7z")))["Coders"] == "LZMA+LZMA+LZMA2+BCJ2"
    assert dict(sz.info(v.load("7z_swap2.7z")))["Coders"] == "Copy+SWAP2"
    assert sz.method_name(sz.M_DEFLATE64) == "Deflate64" and sz.method_name(b"\x04\xf7\x11\x01") == "ZSTD"


def test_filtered_lzma_folder_is_charged_once():
    # 9613 bytes of content: a filter pass over the LZMA output must not be charged a second time
    for name in ("7z_bcj_lzma.7z", "7z_arm_lzma.7z", "7z_lzma.7z"):
        assert {e.name: e.data for e in sz.extract(v.load(name), max_decomp=14419)} == v.SOURCE_FILES
    with pytest.raises(LimitError):
        sz.extract(v.load("7z_bcj_lzma.7z"), max_decomp=9000)


def test_encrypted_header_needs_the_password():
    data = v.load("7z_aes_hdr.7z")
    with pytest.raises(PasswordRequired, match="header is encrypted"):
        sz.extract(data)
    with pytest.raises(PasswordRequired, match="wrong password"):
        sz.extract(data, password="nope")
    assert {e.name: e.data for e in sz.extract(data, password="Secret")} == v.CODE_FILES
    rows = dict(sz.info(data))
    assert rows["Encrypted header"].startswith("yes")
    rows = dict(sz.info(data, password="Secret"))
    assert rows["Encryption"] == "AES-256 (header and data)" and rows["Files"] == "8"


def test_unicode_password():
    data = v.load("7z_aes_unicode.7z")
    assert {e.name: e.data for e in sz.extract(data, password="\u00e9t\u00e9")} == v.CODE_FILES
    wrong = [e for e in sz.extract(data, password="ete") if not e.ok]
    assert wrong and all(e.needs_password for e in wrong)


def test_derive_key_known_answers():
    # NumCyclesPower 0x3F: salt + password, zero-padded to 32 bytes, no hashing
    assert sz.derive_key("ab", b"\x01\x02", 0x3F) == b"\x01\x02a\x00b\x00" + bytes(26)
    reference = hashlib.sha256()
    for counter in range(1 << 4):
        reference.update(b"salt" + "pw".encode("utf-16-le") + counter.to_bytes(8, "little"))
    assert sz.derive_key("pw", b"salt", 4) == reference.digest()
    with pytest.raises(ParseError, match="2\\^25 rounds"):
        sz.derive_key("pw", b"", 25)


def test_aes_properties():
    assert sz._aes_props(b"\x13") == (0x13, b"", bytes(16))
    cycles, salt, iv = sz._aes_props(bytes([0x40 | 0x13, 0x0F]) + bytes(range(16)))
    assert cycles == 0x13 and salt == b"" and iv == bytes(range(16))
    cycles, salt, iv = sz._aes_props(bytes([0xC0 | 0x13, 0x10]) + b"SALT" + b"IV")
    assert salt == b"SA" and iv == b"L" + bytes(15)  # 2-byte salt, 1-byte IV (zero-padded)
    for bad in (b"", b"\xc0", bytes([0xC0, 0xFF]) + b"x"):
        with pytest.raises(ParseError):
            sz._aes_props(bad)


def test_windows_times_and_attributes():
    entries = {e.name: e for e in sz.extract(v.load("7z_times.7z"))}
    assert entries["hello.txt"].mtime == 1700000000
    assert all(e.mtime is not None for e in entries.values())


def test_directory_junction_is_listed_not_extracted():
    entries = sz.extract(v.load("7z_reparse.7z"))
    by_name = {e.name: e for e in entries}
    assert by_name["target.txt"].ok
    assert "reparse point" in by_name["jdir/"].error


# -- hand-built headers -----------------------------------------------------------------------


def _patch_attribute(data: bytes, name_index: int, value: int) -> bytes:
    raw = bytearray(data)
    offset, size = struct.unpack_from("<QQ", raw, 12)
    header = bytearray(raw[32 + offset:32 + offset + size])
    position = header.index(b"\x15")  # kWinAttributes: size, all-defined flag, external flag, then u32s
    count_size = header[position + 1]
    assert header[position + 2] == 1 and header[position + 3] == 0 and count_size
    struct.pack_into("<I", header, position + 4 + 4 * name_index, value)
    raw[32 + offset:32 + offset + size] = header
    from test_core_sevenzip import fix_crcs
    return fix_crcs(bytes(raw))


def test_unix_special_files_and_modes():
    data = b.sevenzip_image([("fifo", b"x"), ("tool", b"#!/bin/sh"), ("plain", b"p")], method="copy")
    data = _patch_attribute(data, 0, 0x8000 | (0o010644 << 16))
    data = _patch_attribute(data, 1, 0x8000 | (0o100755 << 16))
    data = _patch_attribute(data, 2, 0x01)  # read-only (Windows attribute)
    entries = {e.name: e for e in sz.extract(data)}
    assert entries["fifo"].error == "FIFO"
    assert entries["tool"].mode == 0o755 and entries["plain"].mode == 0o444


def _reparse_buffer(target: str) -> bytes:
    path = target.encode("utf-16-le")
    body = struct.pack("<HHHHI", 0, len(path), len(path), len(path), 0) + path + path
    return struct.pack("<IHH", 0xA000000C, len(body), 0) + body


def test_windows_symbolic_link_reparse_point():
    data = b.sevenzip_image([("link", _reparse_buffer("C:\\target.exe")), ("odd", b"x" * 20)], method="copy")
    data = _patch_attribute(data, 0, 0x400 | 0x20)
    data = _patch_attribute(data, 1, 0x400)
    entries = {e.name: e for e in sz.extract(data)}
    assert entries["link"].error == "Windows reparse point (symbolic link or junction) to C:\\target.exe"
    assert entries["odd"].error == "Windows reparse point (symbolic link or junction)"


def _files_info(names):
    raw = b"\x00" + b"".join(name.encode("utf-16-le") + b"\x00\x00" for name in names)
    return b"\x05" + b.sz_number(len(names)) + b"\x11" + b.sz_number(len(raw)) + raw + b"\x00"


def _archive(folder: bytes, unpack_sizes, pack_sizes, body, pack_crcs=None, names=("f",)):
    from test_core_sevenzip import _with_header
    pack = b"\x06\x00" + b.sz_number(len(pack_sizes)) + b"\x09" + b"".join(b.sz_number(s) for s in pack_sizes)
    if pack_crcs is not None:
        pack += b"\x0a\x01" + b"".join(struct.pack("<I", c) for c in pack_crcs)
    pack += b"\x00"
    header = (b"\x01\x04" + pack + b"\x07\x0b\x01\x00" + folder + b"\x0c"
              + b"".join(b.sz_number(s) for s in unpack_sizes) + b"\x00\x00" + _files_info(names) + b"\x00")
    return _with_header(header, body)


COPY = b"\x01\x00"


def test_packed_stream_crc_is_verified():
    good = _archive(b"\x01" + COPY, [5], [5], b"hello", pack_crcs=[zlib.crc32(b"hello")])
    assert sz.extract(good)[0].note == ""
    bad = _archive(b"\x01" + COPY, [5], [5], b"hello", pack_crcs=[zlib.crc32(b"hello") ^ 1])
    (entry,) = sz.extract(bad)
    assert entry.data == b"hello" and entry.note == "packed stream CRC32 mismatch"


@pytest.mark.parametrize("folder, packs, message", [
    (b"\x01\x14\x03\x03\x01\x1b\x02\x01\x00\x01", [5, 5], "BCJ2 coder with 2 inputs is not supported"),
    (b"\x01\x11\x00\x02\x01\x00\x01", [5, 5], "Copy coder with 2 inputs is not supported"),
    (b"\x01\x21\x0a\x02\x00\x00", [5], "method ARM64 is not supported"),
    (b"\x01\x23\x03\x04\x01\x05\x01\x00\x00\x00\x00", [5], "method PPMd is not supported"),
    (b"\x01\x21\x0b\x02\x00\x00", [5], "method RISCV is not supported"),
    (b"\x01\x24\x03\x03\x01\x03\x01\x00", [5], "invalid BCJ properties"),
    (b"\x01\x04\x06\xf1\x07\x01", [5], "7zAES coder has no properties"),
])
def test_coder_validation(folder, packs, message):
    (entry,) = sz.extract(_archive(folder, [5], packs, b"hellohello"))
    assert message in entry.error


def test_unconnected_coder_input():
    # BCJ2 (inputs 0-3) fed by Copy (input 4) and three packed streams, but the packed-stream list
    # names input 3 twice, so the Copy coder's input 4 is connected to nothing
    folder = b"\x02\x14\x03\x03\x01\x1b\x04\x01" + COPY + b"\x00\x01" + b"\x01\x02\x03\x03"
    (entry,) = sz.extract(_archive(folder, [20, 5], [5, 5, 5, 5], b"x" * 20))
    assert "coder input 4 is not connected" in entry.error


def test_coder_loops_are_detected():
    # n bonds for n coders cannot come out of the header parser; the check still guards the evaluator
    copy = sz._Coder(sz.M_COPY, 1, b"")
    folder = sz._Folder([copy, copy, copy], [(0, 1), (1, 2), (2, 1)], [], [5, 5, 5])
    with pytest.raises(ParseError, match="loop"):
        sz._check_graph(folder, [0, 1, 2], dict(folder.bonds), {})


@pytest.mark.parametrize("name, password", [("7z_bcj2.7z", None), ("7z_aes.7z", "Secret")])
def test_first_bcj2_and_aes_vectors_decode_and_are_documented(name, password):
    entries = sz.extract(v.load(name), password=password)
    assert {e.name: e.data for e in entries} == v.SOURCE_FILES and all(e.ok for e in entries)
    import os

    with open(os.path.join(v.VECTOR_DIR, "PROVENANCE.md"), encoding="utf-8") as handle:
        provenance = handle.read()
    key = name[3:-3]  # "bcj2", "aes"
    assert f" {key} `" in provenance or f" {key}, " in provenance
    for kept in ("7z_ppmd.7z", "7z_arm64.7z", "7z_riscv.7z"):  # documented as kept to test "not supported"
        assert f"`{kept}`" in provenance
    assert "not supported" in provenance


# -- cancellation reaches through the pure-Python coders --------------------------------------------------


def _cancel_once_inside(monkeypatch, module, function):
    """A cancellation check that turns true as soon as ``module.function`` has been entered."""
    inside = []
    real = getattr(module, function)

    def wrapped(*args, **kwargs):
        inside.append(True)
        return real(*args, **kwargs)

    monkeypatch.setattr(module, function, wrapped)
    return lambda: bool(inside)


def test_cancelling_inside_deflate64_stops_the_extraction(monkeypatch):
    from container_pack.core import inflate
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    with cancellation(_cancel_once_inside(monkeypatch, inflate, "inflate")):
        with pytest.raises(Cancelled):
            sz.extract(v.load("7z_deflate64.7z"))


def test_cancelling_inside_lzx_stops_the_cabinet(monkeypatch):
    from container_pack.core import cab, lzx
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    with cancellation(_cancel_once_inside(monkeypatch, lzx, "_decompress")):
        with pytest.raises(Cancelled):
            cab.extract(v.load("cab_lzx.cab"))


def test_aes_decrypts_only_the_blocks_the_unpack_size_needs(monkeypatch):
    from container_pack.core import aes

    lengths = []
    real = aes.cbc_decrypt

    def recording(key, iv, data):
        lengths.append(len(data))
        return real(key, iv, data)

    monkeypatch.setattr(aes, "cbc_decrypt", recording)
    coder = sz._Coder(sz.M_AES, 1, bytes([0x3F]))  # 0x3F rounds: the key is the padded password, no hashing
    keys = sz._Keys("pw")
    source = bytes(range(256)) * 4 + bytes(64 << 10)  # 1 KiB of ciphertext, then 64 KiB of junk
    out = sz._run_coder(coder, [source], 20, sz.Budget(1 << 20), keys, "folder 0")
    assert lengths == [32]  # ceil(20 / 16) * 16, not the whole packed stream
    assert out == real(keys.key(0x3F, b""), bytes(16), source[:256])[:20]
    lengths.clear()
    assert sz._run_coder(coder, [source], 0, sz.Budget(1 << 20), keys, "folder 0") == b""
    with pytest.raises(ParseError, match="shorter than 40 bytes"):
        sz._run_coder(coder, [source[:32]], 40, sz.Budget(1 << 20), keys, "folder 0")
    assert sz.extract(v.load("7z_aes.7z"), password="Secret")  # real archives still decrypt


@pytest.mark.parametrize("window", [1, 2, 3, 7, 4096])
def test_bcj2_windowed_search_matches_the_whole_stream_search(monkeypatch, window):
    from container_pack.core import filters, reader

    expected = {e.name: e.data for e in sz.extract(v.load("7z_bcj2_code.7z"))}
    # a 0F 8x (Jcc) pair and E8 calls at every position relative to the window edges
    main = (b"\x90\x0f\x85" + b"\x90" * 5 + b"\xe8\x0f\x80\xe9") * 40
    rc = b"\x00" + bytes(4) + bytes(4096)  # code 0: every candidate decodes as "not converted"
    whole = filters.bcj2_decode(main, bytes(4096), bytes(4096), rc, len(main))
    assert whole == main
    monkeypatch.setattr(reader, "FIND_WINDOW", window)
    assert filters.bcj2_decode(main, bytes(4096), bytes(4096), rc, len(main)) == whole
    assert {e.name: e.data for e in sz.extract(v.load("7z_bcj2_code.7z"))} == expected == v.CODE_FILES
