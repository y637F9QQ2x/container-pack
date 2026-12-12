"""Write the Zstandard test vectors ``tests/vectors/zstd_*.zst`` (needs Python 3.14+ for ``compression.zstd``).

The frames are made by the reference library (libzstd, through the standard
library) from the deterministic content of ``tests/_vectors.py``, so the
pure-Python decoder that Python 3.10-3.13 use is checked against real encoder
output on every Python.  Run from the repository root:

    python tools/make_zstd_vectors.py

This script is a development tool; the plugin never imports it.
"""

from __future__ import annotations

import os
import sys

from compression import zstd  # type: ignore[import-not-found]

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))

import _vectors as v  # noqa: E402

#: name -> (content, compression level, content checksum, frames)
VECTORS = {
    "zstd_big_l19": (v.BIG, 19, True, 1),
    "zstd_code_l1": (v.CODE * 4 + v.RANDOM_BIN + v.TEXT, 1, True, 1),
    "zstd_text_fast": (v.TEXT + v.BIG[:20000], -5, False, 1),
    "zstd_two_frames": (v.HELLO + v.TEXT, 3, True, 2),
}


def frames(content: bytes, level: int, checksum: bool, count: int) -> bytes:
    options = {zstd.CompressionParameter.compression_level: level,
               zstd.CompressionParameter.checksum_flag: int(checksum)}
    if count == 1:
        return zstd.compress(content, options=options)
    half = len(content) // 2
    skippable = (0x184D2A50).to_bytes(4, "little") + (4).to_bytes(4, "little") + b"skip"
    return (zstd.compress(content[:half], options=options) + skippable
            + zstd.compress(content[half:], options=options))


def main() -> None:
    folder = os.path.join(ROOT, "tests", "vectors")
    for name, (content, level, checksum, count) in VECTORS.items():
        blob = frames(content, level, checksum, count)
        assert zstd.decompress(blob) == content
        assert len(blob) <= 64 * 1024, name
        with open(os.path.join(folder, name + ".zst"), "wb") as handle:
            handle.write(blob)
        print(f"{name}.zst: {len(content)} -> {len(blob)} bytes")


if __name__ == "__main__":
    main()
