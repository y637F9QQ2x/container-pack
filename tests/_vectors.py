"""Known-answer vectors produced by authoritative tools (see ``vectors/SOURCES.txt``).

``load(name)`` returns the vector bytes (transparently decompressing the
``.xz`` copies used for large, mostly-empty images).  ``SOURCE_FILES`` is the
content that was archived when the vectors were made; it is regenerated here
from the same deterministic recipe.
"""

from __future__ import annotations

import lzma
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
VECTOR_DIR = os.path.join(HERE, "vectors")


def load(name: str) -> bytes:
    path = os.path.join(VECTOR_DIR, name)
    if os.path.exists(path):
        with open(path, "rb") as handle:
            return handle.read()
    with open(path + ".xz", "rb") as handle:
        return lzma.decompress(handle.read())


def _random_bin() -> bytes:
    rng = random.Random(1234)
    return bytes(rng.getrandbits(8) for _ in range(600))


def _big_text() -> bytes:
    lines = "".join("line %05d: %s\n" % (i, "abcdefghijklmnopqrstuvwxyz"[i % 26] * (i % 37)) for i in range(4000))
    return lines.encode("ascii")


HELLO = b"hello, world\n"
RANDOM_BIN = _random_bin()
TEXT = b"The quick brown fox jumps over the lazy dog. " * 200
BIG = _big_text()
DEEP = b"deep file\n"
UNICODE_NAME = "café 日本.txt"
UNICODE_BODY = b"unicode name\n"

#: The tree archived into the 7z vectors (``emptydir/`` is a directory).
SOURCE_FILES = {
    "hello.txt": HELLO,
    "empty.dat": b"",
    "sub/random.bin": RANDOM_BIN,
    "sub/deeper/text.txt": TEXT,
}

#: The tree imaged by mksquashfs / xorriso (plus a symlink and a FIFO).
POSIX_FILES = dict(SOURCE_FILES, **{
    "d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/deep.txt": DEEP,
    UNICODE_NAME: UNICODE_BODY,
})


# -- content of the vectors added for the extended codecs and formats ----------------------

from _code_sample import code_sample  # noqa: E402  (deterministic machine-code-like sample)

#: code.bin in the 7z vectors made with branch filters, BCJ2, PPMd and AES (plus the tree above).
CODE = code_sample()
CODE_FILES = dict(SOURCE_FILES, **{"code.bin": CODE})


def _stress_words() -> bytes:
    rng = random.Random(7)
    "".join("line %05d: %s\n" % (i, "abcdefghijklmnopqrstuvwxyz"[i % 26] * (i % 37)) for i in range(4000))
    bytes(rng.getrandbits(8) for _ in range(30000))
    words = ["".join(rng.choice("etaoinshrdlu") for _ in range(rng.randint(1, 9))) for _ in range(500)]
    return " ".join(rng.choice(words) for _ in range(40000)).encode("ascii")


#: words60k.txt in 7z_ppmd_restart.7z (PPMd order 32 with 64 KiB of model memory: many restarts).
PPMD_WORDS = _stress_words()[:60000]
#: rand.bin in the cab_lzx15 / cab_lzx21 vectors.
def _cab_rand() -> bytes:
    rng = random.Random(99)
    return bytes(rng.getrandbits(8) for _ in range(2000))


CAB_RAND = _cab_rand()
CAB_LZX_FILES = {"hello.txt": HELLO, "big.txt": BIG, "code.bin": CODE, "rand.bin": CAB_RAND}


def _boot_parts() -> dict:
    rng = random.Random(5)
    return {
        "kernel": b"\x1f\x8b" + bytes(rng.getrandbits(8) for _ in range(5000)),
        "ramdisk": b"070701" + bytes(rng.getrandbits(8) for _ in range(3000)),
        "second": b"SECOND" * 100,
        "dtb": b"\xd0\x0d\xfe\xed" + bytes(1000),
        "recovery_dtbo": b"\xd7\xb7\xab\x1e" + bytes(700),
        "vr1": b"070701" + b"platform" * 300,
        "vr2": b"070701" + b"recovery" * 200,
        "vr3": b"070701" + b"dlkm" * 500,
        "bootconfig": b"androidboot.hardware=test\r\nandroidboot.serialno=1234\r\n",  # written in text mode on Windows
    }


#: The sections mkbootimg.py packed into boot_v0/boot_v2/vendor_boot_v3/vendor_boot_v4.
BOOT_PARTS = _boot_parts()


def _lzo_triples() -> bytes:
    """Repeated short "words", each followed by a random byte three times.

    lzo1x_999 codes the second and third copy of the byte as a 2-byte M1
    match at distance 1 (the copy overlaps itself).
    """
    rng = random.Random(3)
    words = [bytes(rng.getrandbits(8) for _ in range(rng.randint(3, 8))) for _ in range(40)]
    out = bytearray()
    while len(out) < 150000:
        out += rng.choice(words)
        out += bytes([rng.getrandbits(8)]) * 3
    return bytes(out[:150000])


#: triples.bin in sq_lzo_128k.sqfs: one full 128 KiB block plus a tail packed into a fragment.
LZO_TRIPLES = _lzo_triples()
