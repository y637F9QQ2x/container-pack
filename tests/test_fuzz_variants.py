"""Mutation fuzzing of the format variants and codecs added on top of the base parsers.

The base fuzz tests seed each parser with its simplest images; these seed it
with the reference-tool vectors that drive the newer code paths (legacy and
big-endian SquashFS, LZO/LZ4 blocks, BCJ2/PPMd/Deflate64/ARM64 7-Zip folders,
LZX/Quantum cabinets), so hostile variations of
those structures are also shown to end in entries or a ``ParseError``.
"""

from __future__ import annotations

import time

import _fuzz
import _vectors as v
from container_pack.core import cab, sevenzip as sz, squashfs


def _timed(module, seeds, iterations, **kwargs):
    started = time.perf_counter()
    assert _fuzz.run(module, seeds, iterations=iterations, **kwargs) == iterations
    return time.perf_counter() - started


def test_fuzz_legacy_and_big_endian_squashfs():
    seeds = [v.load(name) for name in ("sq2_le.sqfs", "sq2_be.sqfs", "sq3_le.sqfs", "sq3_be.sqfs", "sq20_be.sqfs")]
    _timed(squashfs, seeds, 1500)


def test_fuzz_squashfs_lzo_lz4():
    seeds = [v.load(name) for name in ("sq_lzo.sqfs", "sq_lz4.sqfs", "sq_lz4hc.sqfs")]
    _timed(squashfs, seeds, 800)


def test_fuzz_sevenzip_codec_folders():
    seeds = [v.load(name) for name in ("7z_bcj2.7z", "7z_bcj2_lzma.7z", "7z_deflate64.7z", "7z_arm64.7z",
                                       "7z_riscv.7z", "7z_swap4.7z", "7z_delta_lzma2.7z", "7z_ppmd_o2.7z",
                                       "7z_aes.7z", "7z_reparse.7z", "7z_times.7z")]
    _timed(sz, seeds, 1200)


def test_fuzz_cab_lzx_and_quantum():
    seeds = [v.load("cab_lzx.cab"), v.load("mszip_lzx_qtm.cab")]
    _timed(cab, seeds, 1200)

