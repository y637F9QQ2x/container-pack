"""Mutation fuzzing of the format variants and codecs added on top of the base parsers.

The base fuzz tests seed each parser with its simplest images; these seed it
with the reference-tool vectors that drive the newer code paths (legacy and
big-endian SquashFS, LZO/LZ4 blocks, BCJ2/Deflate64/AES 7-Zip folders and
folders whose method is only listed, LZX cabinets with every block type), so
hostile variations of those structures are also shown to end in entries or a
``ParseError``.
"""

from __future__ import annotations

import time

import _fuzz
import _vectors as v
import builders as b
from container_pack.core import cab, sevenzip as sz, squashfs


def _timed(module, seeds, iterations, **kwargs):
    started = time.perf_counter()
    assert _fuzz.run(module, seeds, iterations=iterations, **kwargs) == iterations
    return time.perf_counter() - started


def test_fuzz_legacy_and_big_endian_squashfs():
    seeds = [v.load(name) for name in ("sq2_le.sqfs", "sq2_be.sqfs", "sq3_le.sqfs", "sq3_be.sqfs", "sq20_be.sqfs")]
    _timed(squashfs, seeds, _fuzz.ITERATIONS)


def test_fuzz_squashfs_lzo_lz4():
    seeds = [v.load(name) for name in ("sq_lzo.sqfs", "sq_lz4.sqfs", "sq_lz4hc.sqfs")]
    _timed(squashfs, seeds, _fuzz.ITERATIONS)


def test_fuzz_sevenzip_codec_folders():
    seeds = [v.load(name) for name in ("7z_bcj2.7z", "7z_bcj2_lzma.7z", "7z_deflate64.7z", "7z_arm64.7z",
                                       "7z_riscv.7z", "7z_swap4.7z", "7z_delta_lzma2.7z", "7z_ppmd.7z",
                                       "7z_aes.7z", "7z_reparse.7z", "7z_times.7z")]
    _timed(sz, seeds, _fuzz.ITERATIONS)


def test_fuzz_cab_lzx_blocks_and_mixed_folders():
    mixed = b.cab_image([(1, [("m", v.TEXT[:3000])]), (3 | 15 << 8, [("x", v.CODE[:1500] + v.TEXT[:1500])]),
                         (2 | 16 << 8, [("q", b"never decoded")])],
                        lzx_blocks=[(2, 1000), (3, 801), (1, 1199)], lzx_translation=1 << 20)
    seeds = [v.load("cab_lzx.cab"), mixed]
    _timed(cab, seeds, _fuzz.ITERATIONS)

