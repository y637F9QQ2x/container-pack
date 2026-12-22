from __future__ import annotations

import hashlib
import os
import random
import struct
import time

import pytest

import _fuzz
import builders as b
from container_pack.core import uf2
from container_pack.core.errors import LimitError, ParseError

RP2040 = 0xE48BFF56

# One block assembled by hand from the field table in Microsoft's UF2 README.
KAT_PAYLOAD = bytes(range(256))
KAT_BLOCK = (
    bytes.fromhex("55 46 32 0A")      # magicStart0 0x0A324655 ("UF2\n")
    + bytes.fromhex("57 51 5D 9E")    # magicStart1 0x9E5D5157
    + bytes.fromhex("00 20 00 00")    # flags: familyID present (0x2000)
    + bytes.fromhex("00 00 00 10")    # targetAddr 0x10000000
    + bytes.fromhex("00 01 00 00")    # payloadSize 256
    + bytes.fromhex("00 00 00 00")    # blockNo 0
    + bytes.fromhex("01 00 00 00")    # numBlocks 1
    + bytes.fromhex("56 FF 8B E4")    # familyID 0xE48BFF56 (RP2040 datasheet)
    + KAT_PAYLOAD + bytes(476 - 256)
    + bytes.fromhex("30 6F B1 0A")    # magicEnd 0x0AB16F30
)


def test_known_answer_block():
    assert len(KAT_BLOCK) == 512 and KAT_BLOCK[:4] == b"UF2\n"
    assert uf2.detect(KAT_BLOCK)
    (entry,) = uf2.extract(KAT_BLOCK)
    assert entry.name == "rp2040_10000000.bin"
    assert entry.data == KAT_PAYLOAD
    assert entry.offset is None
    assert "family 0xe48bff56 (RP2040)" in entry.note and "base address 0x10000000" in entry.note
    assert KAT_BLOCK == b.uf2_image(KAT_PAYLOAD, 0x10000000, RP2040)


def test_known_family_labels():
    assert uf2.FAMILIES[0xE48BFF56] == "RP2040"
    assert uf2.FAMILIES[0x68ED2B88] == "SAMD21"
    assert uf2.FAMILIES[0xADA52840] == "NRF52840"
    assert uf2.family_label(None) == "flash"
    assert uf2.family_label(0x12345678) == "family_12345678"


@pytest.mark.parametrize("size", [1, 255, 256, 257, 476, 4096, 10000])
@pytest.mark.parametrize("payload", [256, 476])
def test_round_trip_flat_image(size, payload):
    data = random.Random(size).randbytes(size)
    image = b.uf2_image(data, 0x2000, 0x68ED2B88, payload)
    (entry,) = uf2.extract(image)
    assert entry.data == data
    assert entry.name == "samd21_00002000.bin"


def test_round_trip_without_family_and_shuffled_blocks():
    data = bytes(range(256)) * 9
    blocks = [b.uf2_image(data, 0x0, None)[i:i + 512] for i in range(0, 9 * 512, 512)]
    random.Random(3).shuffle(blocks)
    (entry,) = uf2.extract(b"".join(blocks))
    assert entry.name == "flash_00000000.bin"
    assert entry.data == data
    assert "no family ID" in entry.note


def test_families_are_separated():
    image = b.uf2_image(b"A" * 512, 0x10000000, RP2040) + b.uf2_image(b"B" * 300, 0x10000000, 0xE48BFF59)
    entries = uf2.extract(image)
    assert [(e.name, e.data) for e in entries] == [
        ("rp2040_10000000.bin", b"A" * 512),
        ("rp2350_arm_s_10000000.bin", b"B" * 300),
    ]


def test_small_gap_is_zero_filled_and_large_gap_splits():
    small = b.uf2_block(0x1000, b"\x11" * 16) + b.uf2_block(0x1100, b"\x22" * 16)
    (entry,) = uf2.extract(small)
    assert entry.data == b"\x11" * 16 + bytes(0x100 - 16) + b"\x22" * 16
    assert "gaps zero-filled" in entry.note
    large = b.uf2_block(0x0, b"\x11" * 16) + b.uf2_block(uf2.MAX_GAP + 0x1000, b"\x22" * 16)
    entries = uf2.extract(large)
    assert [e.name for e in entries] == ["flash_00000000.bin", f"flash_{uf2.MAX_GAP + 0x1000:08x}.bin"]


def test_duplicates_and_conflicts():
    same = b.uf2_block(0, b"x" * 8) + b.uf2_block(0, b"x" * 8)
    (entry,) = uf2.extract(same)
    assert entry.data == b"x" * 8 and "conflicting" not in entry.note
    conflict = b.uf2_block(0, b"x" * 8) + b.uf2_block(0, b"y" * 8)
    (entry,) = uf2.extract(conflict)
    assert entry.data == b"x" * 8 and "1 conflicting duplicate blocks ignored" in entry.note


def test_partially_overlapping_blocks_with_different_data_are_noted():
    differ = b.uf2_block(0x100, b"a" * 256) + b.uf2_block(0x180, b"b" * 256)
    (entry,) = uf2.extract(differ)
    assert entry.data == b"a" * 128 + b"b" * 256
    assert "1 blocks overlap earlier blocks with different data (later block kept)" in entry.note
    agree = b.uf2_block(0x100, b"a" * 256) + b.uf2_block(0x180, b"a" * 128 + b"c" * 128)
    (entry,) = uf2.extract(agree)  # the shared bytes match: nothing was changed
    assert entry.data == b"a" * 256 + b"c" * 128 and "overlap" not in entry.note
    inside = b.uf2_block(0x100, b"a" * 256) + b.uf2_block(0x110, b"z" * 16)
    (entry,) = uf2.extract(inside)  # a block wholly inside an earlier one
    assert entry.data == b"a" * 16 + b"z" * 16 + b"a" * 224 and "1 blocks overlap" in entry.note


def test_overlapping_blocks_extend_the_region():
    image = b.uf2_block(0, b"a" * 32) + b.uf2_block(16, b"b" * 32)
    (entry,) = uf2.extract(image)
    assert entry.data == b"a" * 16 + b"b" * 32


def test_not_main_flash_blocks_are_skipped():
    image = b.uf2_block(0, b"keep") + b.uf2_block(0x100, b"skip", flags=0x1)
    (entry,) = uf2.extract(image)
    assert entry.data == b"keep"
    assert dict(uf2.info(image))["Not-main-flash blocks"] == "1"


def test_only_skipped_blocks_yield_no_entries():
    assert uf2.extract(b.uf2_block(0, b"skip", flags=0x1)) == []
    assert uf2.extract(b.uf2_block(0, b"")) == []


def test_file_containers():
    image = b.uf2_file("CURRENT.UF2", b"abc" * 300) + b.uf2_file("INFO.TXT", b"info")
    entries = uf2.extract(image)
    assert [(e.name, e.data) for e in entries] == [("CURRENT.UF2", b"abc" * 300), ("INFO.TXT", b"info")]
    assert all("file container" in e.note for e in entries)


def test_file_container_problems_are_noted():
    tail = b"F.BIN\x00"
    missing = b.uf2_block(0, b"x" * 100, 0x1000, 0, 2, 300, tail)
    (entry,) = uf2.extract(missing)  # a missing tail is not invented
    assert entry.data == b"x" * 100 and "incomplete: 200 of 300 bytes missing" in entry.note
    assert entry.note.endswith("1 of 2 numbered blocks missing")
    hole = b.uf2_block(0, b"x" * 10, 0x1000, 0, 2, 30, tail) + b.uf2_block(20, b"y" * 10, 0x1000, 1, 2, 30, tail)
    (entry,) = uf2.extract(hole)
    assert entry.data == b"x" * 10 + bytes(10) + b"y" * 10
    assert "incomplete: 10 of 30 bytes missing (holes zero-filled)" in entry.note
    outside = b.uf2_block(0, b"x" * 10, 0x1000, 0, 2, 10, tail) + b.uf2_block(10, b"y" * 10, 0x1000, 1, 2, 10, tail)
    (entry,) = uf2.extract(outside)
    assert entry.data == b"x" * 10 and "1 blocks outside the declared file size ignored" in entry.note
    disagree = b.uf2_block(0, b"x" * 10, 0x1000, 0, 2, 20, tail) + b.uf2_block(10, b"y" * 10, 0x1000, 1, 2, 30, tail)
    (entry,) = uf2.extract(disagree)
    assert "disagree" in entry.note and entry.data[:20] == b"x" * 10 + b"y" * 10
    unnamed = b.uf2_block(0, b"z", 0x1000, 0, 1, 1, b"\x00")
    assert uf2.extract(unnamed)[0].name == "unnamed"
    unterminated = b.uf2_block(0, b"z", 0x1000, 0, 1, 1, b"N" * 475)
    assert uf2.extract(unterminated)[0].name == "N" * 475


def test_invalid_blocks_are_skipped_and_counted():
    good = b.uf2_block(0, b"good")
    bad_magic = bytearray(b.uf2_block(0x100, b"bad"))
    bad_magic[0] ^= 0xFF
    bad_end = b.uf2_block(0x100, b"bad", magic_end=0)
    oversized = bytearray(b.uf2_block(0x100, b"bad"))
    oversized[16:20] = (477).to_bytes(4, "little")
    image = good + bytes(bad_magic) + bad_end + bytes(oversized) + b"tail"
    (entry,) = uf2.extract(image)
    assert entry.data == b"good"
    blocks, skipped = uf2.parse_blocks(image)
    assert len(blocks) == 1 and skipped == 3
    rows = dict(uf2.info(image))
    assert rows["Invalid blocks skipped"] == "3" and rows["Trailing bytes"] == "4 bytes"


def test_detect_rejects_other_data():
    assert not uf2.detect(b"")
    assert not uf2.detect(KAT_BLOCK[:511])
    assert not uf2.detect(b"\x00" * 512)
    assert not uf2.detect("not bytes")  # type: ignore[arg-type]
    assert uf2.detect(bytearray(KAT_BLOCK)) and uf2.detect(memoryview(KAT_BLOCK))
    with pytest.raises(ParseError):
        uf2.extract(b"\x00" * 1024)
    with pytest.raises(ParseError):
        uf2.info(b"junk")


def test_info_lists_families():
    rows = dict(uf2.info(KAT_BLOCK + b.uf2_image(b"z", 0, None)))
    assert rows["Blocks"] == "2"
    assert rows["Families"] == "family 0xe48bff56 (RP2040)"


def test_limits():
    (entry,) = uf2.extract(b.uf2_block(0, b"x", 0x1000, 0, 1, 0xFFFFFFFF, b"BOMB\x00"))
    assert entry.data == b"x"  # a forged declared size alone does not expand anything
    with pytest.raises(LimitError):  # but blocks 2 GiB apart would
        uf2.extract(b.uf2_block(0, b"x", 0x1000, 0, 2, 0xFFFFFFFF, b"BOMB\x00")
                    + b.uf2_block(0x7FFFFFF0, b"y", 0x1000, 1, 2, 0xFFFFFFFF, b"BOMB\x00"))
    with pytest.raises(LimitError):  # two tiny blocks, a 1 MiB zero-filled hole
        uf2.extract(b.uf2_block(0, b"a") + b.uf2_block(uf2.MAX_GAP, b"b"), max_decomp=1000)
    image = b.uf2_image(b"x" * 1000, 0, None)
    assert uf2.extract(image, max_decomp=1000)[0].data == b"x" * 1000
    with pytest.raises(LimitError):
        uf2.extract(image, max_decomp=999)
    with pytest.raises(TypeError):
        uf2.extract(image, max_decomp="1")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        uf2.extract(image, max_decomp=-1)


def test_deterministic():
    image = b.uf2_image(random.Random(5).randbytes(3000), 0x8000, RP2040) + b.uf2_file("a", b"b")
    assert uf2.extract(image) == uf2.extract(image)


def test_truncated_inputs():
    image = b.uf2_image(bytes(range(256)) * 3, 0x10000000, RP2040)
    assert _fuzz.truncations(uf2, image, step=7) > 200


def _md5_block(address: int, payload: bytes, md5_range, block_no: int = 0, num_blocks: int = 1) -> bytes:
    start, length, digest = md5_range
    area = payload.ljust(476 - 24, b"\x00") + struct.pack("<II", start, length) + digest
    return b.uf2_block(address, payload, 0x4000, block_no, num_blocks, 0, area[len(payload):])


def test_md5_ranges_that_cover_the_region_again_and_again_are_bounded():
    payload = b"p" * 256
    spread = b"".join(b.uf2_block(i << 20, payload, 0, i, 16) for i in range(16))  # one 15 MiB region
    region = (15 << 20) + 256
    repeats = b"".join(_md5_block(0, payload, (0, region, i.to_bytes(16, "little")), 0, 16) for i in range(2000))
    started = time.monotonic()
    (entry,) = uf2.extract(spread + repeats)
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 60  # hashing the region 2000 times took a quarter of an hour
    assert len(entry.data) == region and "conflicting" not in entry.note
    assert "MD5 mismatch in 2 of 2 ranges" in entry.note
    assert "MD5 of 1998 further ranges not checked (they cover the image repeatedly)" in entry.note


def test_md5_of_valid_files_is_still_checked_completely():
    data = bytes(range(256)) * 64
    blocks = b"".join(_md5_block(0x2000 + i * 256, data[i * 256:(i + 1) * 256],
                                 (0x2000 + i * 256, 256, hashlib.md5(data[i * 256:(i + 1) * 256]).digest()), i, 64)
                      for i in range(64))
    (entry,) = uf2.extract(blocks)
    assert entry.data == data and "MD5 verified (64 ranges)" in entry.note and "not checked" not in entry.note


def test_md5_verification_polls_for_cancellation():
    from container_pack.core.errors import Cancelled
    from container_pack.core.limits import cancellation

    payload = bytes(range(64))
    block = uf2.Block(0, uf2.FLAG_MD5, 0x1000, payload, 0, 1, 0, md5=(0x1000, 64, hashlib.md5(payload).digest()))
    assert uf2._md5_notes([block], 0x1000, bytearray(payload)) == ["MD5 verified (1 ranges)"]
    with cancellation(lambda: True):
        with pytest.raises(Cancelled):
            uf2._md5_notes([block], 0x1000, bytearray(payload))


def test_many_families_with_huge_block_counts_are_fast():
    image = b"".join(b.uf2_block(0, b"x", 0x2000, 0, 0xFFFFFFFF, family) for family in range(1, 2001))
    started = time.monotonic()
    entries = uf2.extract(image)
    if os.environ.get("CONTAINER_PACK_PERF"):
        assert time.monotonic() - started < 60  # counting 2^20 numbers per family took hours
    assert len(entries) == 2000
    assert all("1048575 of 4294967295 numbered blocks missing" in e.note for e in entries)


def _reference_numbering(group):
    """The original block-numbering check (one membership test per possible number)."""
    totals = {block.num_blocks for block in group}
    if len(totals) != 1:
        return ["blocks disagree on the total block count"]
    (total,) = totals
    numbers = [block.block_no for block in group]
    unique = set(numbers)
    notes = []
    missing = sum(1 for number in range(min(total, 1 << 20)) if number not in unique)
    if missing:
        notes.append(f"{missing} of {total} numbered blocks missing")
    repeated = len(numbers) - len(unique)
    if repeated:
        notes.append(f"{repeated} blocks repeat a block number")
    beyond = sum(1 for number in unique if number >= total)
    if beyond:
        notes.append(f"{beyond} block numbers beyond numBlocks {total}")
    return notes


def test_numbering_notes_match_the_reference():
    rng = random.Random(29)
    cases = []
    for _ in range(400):
        total = rng.choice([0, 1, 2, 3, 5, 8, 17, 40])
        numbers = [rng.randrange(0, 48) for _ in range(rng.randint(1, 12))]
        cases.append([uf2.Block(i, 0, 0, b"x", n, total, 0) for i, n in enumerate(numbers)])
    edge = (1 << 20) - 2
    cases.append([uf2.Block(i, 0, 0, b"x", n, (1 << 20) + 3, 0) for i, n in enumerate([edge, edge + 1, edge + 2, 5])])
    cases.append([uf2.Block(0, 0, 0, b"x", 1, 2, 0), uf2.Block(1, 0, 0, b"x", 1, 3, 0)])
    for group in cases:
        assert uf2._numbering_notes(group) == _reference_numbering(group)


def test_fuzz():
    seeds = [
        KAT_BLOCK,
        b.uf2_image(random.Random(1).randbytes(2000), 0x10000000, RP2040),
        b.uf2_file("CURRENT.UF2", b"q" * 900) + b.uf2_block(0x200, b"r" * 64, flags=0x1),
        b.uf2_block(0, b"a") + b.uf2_block(0x8000, b"b" * 476),
    ]
    assert _fuzz.run(uf2, seeds) == _fuzz.ITERATIONS


def test_block_parsing_polls_for_cancellation():
    from container_pack.core.limits import cancellation

    data = b.uf2_image(bytes(256 * 10_000), 0x1000)
    calls = []
    with cancellation(lambda: calls.append(1) is not None):
        blocks, skipped = uf2.parse_blocks(data)
    assert len(blocks) == 10_000 and skipped == 0
    assert len(calls) >= 2  # once per 4096 blocks
