from __future__ import annotations

import struct

import pytest

from container_pack.core.errors import LimitError, ParseError
from container_pack.core.limits import (
    DEFAULT_MAX_DECOMP,
    MAX_ENTRIES,
    Budget,
    Collector,
    check_max_decomp,
    entry_cap,
)
from container_pack.core.model import Entry
from container_pack.core.reader import ByteReader, as_bytes, check_span, take, unpack_at


def test_as_bytes():
    assert as_bytes(b"ab") == b"ab"
    assert as_bytes(bytearray(b"ab")) == b"ab" and type(as_bytes(bytearray(b"ab"))) is bytes
    assert as_bytes(memoryview(b"ab")) == b"ab"
    with pytest.raises(TypeError):
        as_bytes("text")


@pytest.mark.parametrize("offset, length, total, ok", [
    (0, 0, 0, True), (0, 4, 4, True), (4, 0, 4, True), (3, 2, 4, False), (5, 0, 4, False),
    (-1, 1, 4, False), (0, -1, 4, False), (2 ** 64, 1, 4, False),
])
def test_check_span(offset, length, total, ok):
    if ok:
        check_span(offset, length, total)
    else:
        with pytest.raises(ParseError):
            check_span(offset, length, total)


def test_take_and_unpack_at():
    assert take(b"abcdef", 2, 3) == b"cde"
    with pytest.raises(ParseError, match="hdr"):
        take(b"abc", 2, 5, "hdr")
    assert unpack_at("<HH", b"\x01\x00\x02\x00", 0) == (1, 2)
    with pytest.raises(ParseError):
        unpack_at("<I", b"\x00\x00\x00", 0)


def test_reader_window_and_position():
    data = bytes(range(16))
    reader = ByteReader(data, 4, 8)
    assert (reader.base, reader.size, reader.tell(), reader.remaining) == (4, 8, 0, 8)
    assert reader.read(2) == b"\x04\x05"
    assert reader.peek(1) == b"\x06" and reader.tell() == 2
    reader.skip(1)
    assert reader.u8() == 7
    reader.seek(8)
    assert reader.remaining == 0
    with pytest.raises(ParseError):
        reader.seek(9)
    with pytest.raises(ParseError):
        reader.read(1)
    with pytest.raises(ParseError):
        reader.skip(-1)
    reader.seek(0)
    assert reader.rest() == bytes(range(4, 12))
    with pytest.raises(ParseError):
        ByteReader(data, 10, 10)
    assert ByteReader(data, 16).size == 0
    with pytest.raises(ParseError):
        ByteReader(data, 17)


def test_reader_integers():
    data = struct.pack("<BHIQhi", 1, 2, 3, 4, -5, -6) + struct.pack(">HIQi", 7, 8, 9, -10)
    reader = ByteReader(data)
    assert [reader.u8(), reader.u16(), reader.u32(), reader.u64(), reader.i16(), reader.i32()] == [1, 2, 3, 4, -5, -6]
    assert [reader.u16be(), reader.u32be(), reader.u64be(), reader.i32be()] == [7, 8, 9, -10]
    assert reader.remaining == 0
    with pytest.raises(ParseError):
        reader.u8()
    with pytest.raises(ParseError):
        ByteReader(b"\x00\x00\x00").u32()


def test_reader_unpack_read_at_and_sub():
    reader = ByteReader(b"\x01\x00\x02\x00\x03\x00")
    assert reader.unpack("<HH") == (1, 2) and reader.tell() == 4
    assert reader.unpack_at(4, "<H") == (3,)
    with pytest.raises(ParseError):
        reader.unpack_at(5, "<H")
    assert reader.read_at(1, 2) == b"\x00\x02"
    with pytest.raises(ParseError):
        reader.read_at(5, 2)
    sub = reader.sub(2, 4)
    assert isinstance(sub, ByteReader) and sub.base == 2 and sub.read(4) == b"\x02\x00\x03\x00"
    with pytest.raises(ParseError):
        reader.sub(4, 4)


def test_reader_cstring_and_align():
    reader = ByteReader(b"abc\x00def\x00\x00\x00ghi")
    assert reader.cstring(10) == b"abc" and reader.tell() == 4
    assert reader.cstring(3) == b"def"
    reader.align(4)
    assert reader.tell() == 8
    with pytest.raises(ParseError, match="unterminated"):
        ByteReader(b"abcdef").cstring(3)
    with pytest.raises(ParseError, match="unterminated"):
        ByteReader(b"abcdef\x00").cstring(3)  # terminator beyond the length limit
    with pytest.raises(ParseError):
        ByteReader(b"ab").align(0)
    short = ByteReader(b"abc")
    short.skip(1)
    with pytest.raises(ParseError):  # padding to 8 would run past the window
        short.align(8)


# -- limits ----------------------------------------------------------------------


def test_check_max_decomp():
    assert check_max_decomp(0) == 0 and check_max_decomp(5) == 5
    assert check_max_decomp(1 << 80) == 1 << 62
    for bad in (True, 1.0, "1", None):
        with pytest.raises(TypeError):
            check_max_decomp(bad)
    with pytest.raises(ValueError):
        check_max_decomp(-1)
    assert DEFAULT_MAX_DECOMP == 256 * 1024 * 1024


def test_entry_cap():
    assert entry_cap(0, 10) == 1
    assert entry_cap(100, 10) == 11
    assert entry_cap(100, 0) == 101
    assert entry_cap(1 << 60, 1) == MAX_ENTRIES


def test_budget():
    budget = Budget(100)
    budget.charge_inflate(60, "a")
    assert budget.inflate_room == 40
    with pytest.raises(LimitError, match="decompressed data"):
        budget.charge_inflate(41, "a")
    budget.require_output(100)
    budget.charge_output(100)
    assert budget.output_room == 0
    with pytest.raises(LimitError, match="extracted data"):
        budget.charge_output(1)


def test_collector():
    sink = Collector(Budget(10), max_entries=2)
    entry = sink.add("a", b"0123456789", 5, "n")
    assert (entry.name, entry.size, entry.offset, entry.note, entry.ok) == ("a", 10, 5, "n", True)
    failed = sink.fail("b", "")
    assert failed.error == "unreadable" and not failed.ok and failed.data == b""
    with pytest.raises(LimitError, match="more than 2 entries"):
        sink.add("c", b"")
    assert Collector(Budget(1), max_entries=0).max_entries == 1
    assert Collector(Budget(1), max_entries=10 ** 9).max_entries == MAX_ENTRIES
    assert Collector(Budget(5)).add("e", b"", 99).offset is None  # empty data has no location
    with pytest.raises(LimitError):
        Collector(Budget(5)).add("big", b"123456")


def test_entry_model():
    entry = Entry("n", b"abc", 16, "note", "")
    assert entry.size == 3 and entry.ok
    assert repr(entry) == "Entry(name='n', size=3, offset=0x10, note='note')"
    assert repr(Entry("x", error="bad")) == "Entry(name='x', size=0, error='bad')"
    assert Entry("n", b"abc") == Entry("n", b"abc")
    with pytest.raises(AttributeError):
        entry.name = "other"  # type: ignore[misc]
    assert hash(Entry("n", b"abc")) == hash(Entry("n", b"abc"))


def test_shared_budget_charges_every_level():
    from container_pack.core.limits import shared_budget

    command = Budget(100, standalone=True, scope=" (shared)")
    with shared_budget(command) as installed:
        assert installed is command
        first = Budget(80)
        assert first.parent is command
        first.charge_inflate(30, "a")
        first.charge_output(20, "a")
        second = Budget(80)  # its own limit allows 80, but only 70 / 80 are left of the shared one
        assert (second.inflate_room, second.output_room) == (70, 80)
        with pytest.raises(LimitError, match=r"limit of 100 bytes \(shared\)") as caught:
            second.charge_inflate(71, "b")
        assert caught.value.needed == 101 and second.inflated == 0  # nothing charged when refused
        second.charge_inflate(70, "b")
        assert command.inflate_room == 0 and second.inflate_room == 0
        with pytest.raises(LimitError, match="extracted data"):
            second.charge_output(81, "b")  # its own limit binds first
        with pytest.raises(LimitError, match=r"\(shared\)"):
            Budget(1000).require_output(81, "c")  # the shared one binds
        private = Budget(50, standalone=True)  # a dry-run counter: never charges the shared budget
        private.charge_inflate(50)
        assert private.parent is None and command.inflated == 100
        with shared_budget(None):
            assert Budget(5).parent is None
        nested = Budget(100)
        with shared_budget(nested):
            innermost = Budget(100)
            innermost.charge_output(10)
        assert (innermost.extracted, nested.extracted, command.extracted) == (10, 10, 30)
    assert Budget(1).parent is None


def test_decompressor_overflow_reports_the_shared_limit():
    import zlib

    from container_pack.core import decompress
    from container_pack.core.limits import shared_budget

    blob = zlib.compress(bytes(5000))
    shared = Budget(1000, standalone=True, scope=" (shared)")
    with shared_budget(shared):
        with pytest.raises(LimitError, match=r"blob: decompressed data would exceed the limit of 1000 bytes \(sha"):
            decompress.inflate(blob, 5000, Budget(1 << 20), "blob", wbits=15)
        # the private limit is still reported when it is the one that is short
        with pytest.raises(LimitError, match=r"limit of 100 bytes$"):
            decompress.inflate(blob, 5000, Budget(100), "blob", wbits=15)
        out, done = decompress.inflate(zlib.compress(b"x" * 900), 900, Budget(1 << 20), "small", wbits=15)
        assert out == b"x" * 900 and done and shared.inflated == 900


# -- windowed searches -------------------------------------------------------------------------------


@pytest.mark.parametrize("window", [1, 2, 3, 5, 8, 64, 1 << 20])
def test_windowed_find_and_rfind_equal_the_whole_buffer_search(monkeypatch, window):
    import random

    from container_pack.core import reader

    monkeypatch.setattr(reader, "FIND_WINDOW", window)
    rng = random.Random(window)
    for _ in range(400):
        data = bytes(rng.choice(b"ab") for _ in range(rng.randint(0, 40)))
        needle = bytes(rng.choice(b"ab") for _ in range(rng.randint(0, 6)))
        start = rng.choice([0, None, rng.randint(-50, 50)])
        end = rng.choice([None, rng.randint(-50, 50)])
        args = (start or 0, end) if start is not None else ()
        assert reader.find(data, needle, *args) == data.find(needle, *args), (data, needle, args)
        assert reader.rfind(data, needle, *args) == data.rfind(needle, *args), (data, needle, args)


def test_windowed_find_polls_between_windows(monkeypatch):
    from container_pack.core import reader
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    data = bytes(100) + b"MAGIC"
    assert reader.find(data, b"MAGIC") == 100 and reader.rfind(data, b"\x00\x00") == 98
    monkeypatch.setattr(reader, "FIND_WINDOW", 10)
    with cancellation(lambda: True):
        assert reader.find(data, b"\x00") == 0  # found in the first window: no poll needed
        with pytest.raises(Cancelled):
            reader.find(data, b"MAGIC")
        with pytest.raises(Cancelled):
            reader.rfind(data, b"\xff")
