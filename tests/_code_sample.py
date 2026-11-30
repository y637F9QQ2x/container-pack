"""Deterministic 'machine code' sample that exercises every branch converter."""
import random, struct

def code_sample() -> bytes:
    rng = random.Random(4321)
    out = bytearray()
    for i in range(400):
        kind = i % 8
        if kind == 0:   # x86 call/jmp rel32
            out += bytes([0xE8 if rng.random() < 0.7 else 0xE9]) + struct.pack("<i", rng.randint(-60000, 60000))
            out += bytes([0x90, 0x90, 0x90])
        elif kind == 1:  # x86 jcc rel32
            out += bytes([0x0F, 0x80 + rng.randint(0, 15)]) + struct.pack("<i", rng.randint(-5000, 5000)) + b"\xc3\x90"
        elif kind == 2:  # ARM BL (little endian, cond AL)
            out += struct.pack("<I", 0xEB000000 | rng.getrandbits(24))
            out += struct.pack("<I", 0xE1A00000)
        elif kind == 3:  # ARM64 BL and ADRP
            out += struct.pack("<I", 0x94000000 | rng.getrandbits(26))
            out += struct.pack("<I", 0x90000000 | (rng.getrandbits(2) << 29) | (rng.getrandbits(19) << 5) | rng.getrandbits(5))
        elif kind == 4:  # RISC-V JAL (rd=ra) and AUIPC+JALR / AUIPC+ADDI pairs
            imm = rng.getrandbits(20)
            out += struct.pack("<I", 0x000000EF | (imm << 12))
            hi = rng.getrandbits(20)
            rd = rng.randint(1, 31)
            out += struct.pack("<I", 0x17 | (rd << 7) | (hi << 12))
            out += struct.pack("<I", 0x67 | (1 << 7) | (rd << 15) | (rng.getrandbits(12) << 20))
        elif kind == 5:  # PowerPC bl (big endian)
            out += struct.pack(">I", 0x48000001 | (rng.getrandbits(24) << 2))
            out += struct.pack(">I", 0x60000000)
        elif kind == 6:  # SPARC call
            out += struct.pack(">I", 0x40000000 | (rng.getrandbits(22) if rng.random() < .5 else (0x3FFFFFFF - rng.getrandbits(22))))
            out += struct.pack(">I", 0x01000000)
        else:  # Thumb BL pair and filler
            off = rng.getrandbits(22)
            out += struct.pack("<HH", 0xF000 | (off >> 11), 0xF800 | (off & 0x7FF))
            out += bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 6)))
    while len(out) % 16:
        out.append(0)
    return bytes(out)
