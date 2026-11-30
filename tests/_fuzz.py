"""Deterministic mutation fuzzing shared by the parser tests.

Every parser must, for any input, either return a list of :class:`Entry`
objects or raise :class:`ParseError` (``LimitError`` included) -- never
``IndexError``, ``struct.error``, ``RecursionError``, ``MemoryError``, ... --
and ``detect`` must always return a ``bool``.
"""

from __future__ import annotations

import random
import struct
from typing import Callable, Iterator, List, Optional, Sequence, Tuple

from container_pack.core.errors import ParseError
from container_pack.core.model import Entry

ITERATIONS = 2000
FUZZ_LIMIT = 1 << 20  # keep fuzzing fast: 1 MiB of output per call

_INTERESTING_U32 = (0, 1, 2, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000,
                    0xFFFFFFFE, 0xFFFFFFFF)
_INTERESTING_U8 = (0, 1, 0x7F, 0x80, 0xFE, 0xFF)


def mutate(seed: bytes, rng: random.Random) -> bytes:
    data = bytearray(seed)
    for _ in range(rng.randint(1, 4)):
        choice = rng.randrange(9)
        if not data:
            data.extend(rng.randbytes(rng.randint(1, 64)))
            continue
        pos = rng.randrange(len(data))
        if choice == 0:  # flip a bit
            data[pos] ^= 1 << rng.randrange(8)
        elif choice == 1:  # interesting byte
            data[pos] = rng.choice(_INTERESTING_U8)
        elif choice == 2:  # random byte
            data[pos] = rng.randrange(256)
        elif choice == 3 and pos + 4 <= len(data):  # interesting 32-bit value, either endianness
            value = rng.choice(_INTERESTING_U32 + (len(data), len(data) + 1, rng.getrandbits(32)))
            data[pos:pos + 4] = struct.pack(rng.choice("<>") + "I", value)
        elif choice == 4:  # truncate
            del data[pos:]
        elif choice == 5:  # delete a span
            del data[pos:pos + rng.randint(1, 64)]
        elif choice == 6:  # insert random bytes
            data[pos:pos] = rng.randbytes(rng.randint(1, 64))
        elif choice == 7 and len(data) > 1:  # duplicate a span elsewhere
            start = rng.randrange(len(data))
            span = data[start:start + rng.randint(1, 128)]
            data[pos:pos + len(span)] = span
        else:  # zero a span
            length = rng.randint(1, 32)
            data[pos:pos + length] = bytes(min(length, len(data) - pos))
    return bytes(data)


def inputs(seeds: Sequence[bytes], iterations: int = ITERATIONS, seed: int = 42,
           focus: Optional[Tuple[int, int]] = None) -> Iterator[bytes]:
    """*iterations* inputs: mostly mutations of *seeds*, some raw noise.

    With *focus* ``(start, end)`` the mutations are applied to that slice of
    the seed only (for formats whose metadata sits in a small region of a
    large, mostly empty image).
    """
    rng = random.Random(seed)
    for index in range(iterations):
        if index % 50 == 49:
            yield rng.randbytes(rng.randint(0, 2048))
            continue
        chosen = rng.choice(seeds)
        if focus is None:
            yield mutate(chosen, rng)
        else:
            start, end = focus
            yield chosen[:start] + mutate(chosen[start:end], rng) + chosen[end:]


def check(extract: Callable[..., List[Entry]], detect: Callable[[bytes], bool], data: bytes,
          info: Callable[[bytes], object] = None, limit: int = FUZZ_LIMIT) -> None:
    detected = detect(data)
    assert isinstance(detected, bool)
    try:
        entries = extract(data, limit)
    except ParseError:
        entries = None
    if entries is not None:
        assert isinstance(entries, list)
        for entry in entries:
            assert isinstance(entry, Entry)
            assert isinstance(entry.name, str) and isinstance(entry.data, bytes)
            assert not (entry.error and entry.data)
        assert sum(len(entry.data) for entry in entries) <= limit
    if info is not None:
        try:
            rows = info(data)
        except ParseError:
            rows = None
        if rows is not None:
            assert all(isinstance(k, str) and isinstance(v, str) for k, v in rows)


def run(module, seeds: Sequence[bytes], iterations: int = ITERATIONS, seed: int = 42,
        focus: Optional[Tuple[int, int]] = None) -> int:
    """Fuzz ``module.extract``/``detect``/``info``; returns the number of inputs tried."""
    count = 0
    for data in inputs(seeds, iterations, seed, focus):
        try:
            check(module.extract, module.detect, data, module.info)
        except AssertionError:
            raise
        except Exception as exc:  # pragma: no cover - reported with the reproducer
            raise AssertionError(f"{module.NAME}: {type(exc).__name__}: {exc} for input {data[:64].hex()}...") from exc
        count += 1
    return count


def truncations(module, data: bytes, step: int = 1) -> int:
    """Every prefix of *data* must parse or raise ParseError."""
    count = 0
    for end in range(0, len(data), step):
        check(module.extract, module.detect, data[:end], module.info)
        count += 1
    return count
