"""AES (FIPS-197) in pure Python: CBC decryption and CTR mode.

Used for 7-Zip's ``7zAES`` coder (AES-256-CBC) and PyInstaller's encrypted
PYZ entries (AES-128-CTR with a big-endian 128-bit counter, the mode
PyInstaller uses through the ``tinyaes`` package).  Written from FIPS-197
and NIST SP 800-38A; the tables are computed at import.  Table-driven; about a
megabyte per second, which is ample for the encrypted streams these formats
hold.  Keys must be 16, 24 or 32 bytes.
"""

from __future__ import annotations

from typing import List, Tuple

from .errors import ParseError
from .limits import check_cancelled

__all__ = ["BLOCK", "AES", "cbc_decrypt", "ctr_xcrypt"]

BLOCK = 16


def _xtime(value: int) -> int:
    value <<= 1
    return (value ^ 0x11B) & 0xFF if value & 0x100 else value


def _mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _build() -> Tuple[Tuple[int, ...], ...]:
    # S-box from the multiplicative inverse in GF(2^8) followed by the affine map
    inverse = [0] * 256
    for value in range(1, 256):
        for candidate in range(1, 256):
            if _mul(value, candidate) == 1:
                inverse[value] = candidate
                break
    sbox = []
    for value in range(256):
        x = inverse[value]
        y = x
        for _ in range(4):
            x = ((x << 1) | (x >> 7)) & 0xFF
            y ^= x
        sbox.append(y ^ 0x63)
    inv_sbox = [0] * 256
    for index, value in enumerate(sbox):
        inv_sbox[value] = index
    te = ([], [], [], [])
    td = ([], [], [], [])
    for value in range(256):
        s = sbox[value]
        word = (_mul(s, 2) << 24) | (s << 16) | (s << 8) | _mul(s, 3)
        si = inv_sbox[value]
        dword = (_mul(si, 14) << 24) | (_mul(si, 9) << 16) | (_mul(si, 13) << 8) | _mul(si, 11)
        for table, w in ((te, word), (td, dword)):
            for rot in range(4):
                table[rot].append(((w >> (8 * rot)) | (w << (32 - 8 * rot))) & 0xFFFFFFFF)
    return (tuple(sbox), tuple(inv_sbox)) + tuple(tuple(t) for t in te) + tuple(tuple(t) for t in td)


(_SBOX, _INV_SBOX, _TE0, _TE1, _TE2, _TE3, _TD0, _TD1, _TD2, _TD3) = _build()
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


class AES:
    """One expanded AES key (encryption and decryption round keys)."""

    __slots__ = ("rounds", "_enc", "_dec")

    def __init__(self, key: bytes) -> None:
        if len(key) not in (16, 24, 32):
            raise ParseError(f"invalid AES key length {len(key)}")
        nk = len(key) // 4
        self.rounds = nk + 6
        words: List[int] = [int.from_bytes(key[4 * i:4 * i + 4], "big") for i in range(nk)]
        for i in range(nk, 4 * (self.rounds + 1)):
            temp = words[i - 1]
            if i % nk == 0:
                temp = ((temp << 8) | (temp >> 24)) & 0xFFFFFFFF
                temp = ((_SBOX[temp >> 24] << 24) | (_SBOX[(temp >> 16) & 0xFF] << 16)
                        | (_SBOX[(temp >> 8) & 0xFF] << 8) | _SBOX[temp & 0xFF])
                temp ^= _RCON[i // nk - 1] << 24
            elif nk > 6 and i % nk == 4:
                temp = ((_SBOX[temp >> 24] << 24) | (_SBOX[(temp >> 16) & 0xFF] << 16)
                        | (_SBOX[(temp >> 8) & 0xFF] << 8) | _SBOX[temp & 0xFF])
            words.append(words[i - nk] ^ temp)
        self._enc = tuple(tuple(words[4 * r:4 * r + 4]) for r in range(self.rounds + 1))
        # equivalent inverse cipher: InvMixColumns applied to the middle round keys
        dec = [self._enc[self.rounds]]
        for r in range(self.rounds - 1, 0, -1):
            row = []
            for word in self._enc[r]:
                row.append(_TD0[_SBOX[word >> 24]] ^ _TD1[_SBOX[(word >> 16) & 0xFF]]
                           ^ _TD2[_SBOX[(word >> 8) & 0xFF]] ^ _TD3[_SBOX[word & 0xFF]])
            dec.append(tuple(row))
        dec.append(self._enc[0])
        self._dec = tuple(dec)

    def encrypt_block(self, block: bytes) -> bytes:
        keys = self._enc
        s0, s1, s2, s3 = (int.from_bytes(block[i:i + 4], "big") ^ keys[0][i // 4] for i in range(0, 16, 4))
        te0, te1, te2, te3 = _TE0, _TE1, _TE2, _TE3
        for r in range(1, self.rounds):
            k = keys[r]
            t0 = te0[s0 >> 24] ^ te1[(s1 >> 16) & 0xFF] ^ te2[(s2 >> 8) & 0xFF] ^ te3[s3 & 0xFF] ^ k[0]
            t1 = te0[s1 >> 24] ^ te1[(s2 >> 16) & 0xFF] ^ te2[(s3 >> 8) & 0xFF] ^ te3[s0 & 0xFF] ^ k[1]
            t2 = te0[s2 >> 24] ^ te1[(s3 >> 16) & 0xFF] ^ te2[(s0 >> 8) & 0xFF] ^ te3[s1 & 0xFF] ^ k[2]
            t3 = te0[s3 >> 24] ^ te1[(s0 >> 16) & 0xFF] ^ te2[(s1 >> 8) & 0xFF] ^ te3[s2 & 0xFF] ^ k[3]
            s0, s1, s2, s3 = t0, t1, t2, t3
        k = keys[self.rounds]
        sb = _SBOX
        out = bytearray()
        for word, (a, b, c, d) in zip(k, ((s0, s1, s2, s3), (s1, s2, s3, s0), (s2, s3, s0, s1), (s3, s0, s1, s2))):
            value = (sb[a >> 24] << 24) | (sb[(b >> 16) & 0xFF] << 16) | (sb[(c >> 8) & 0xFF] << 8) | sb[d & 0xFF]
            out += (value ^ word).to_bytes(4, "big")
        return bytes(out)

    def decrypt_block(self, block: bytes) -> bytes:
        keys = self._dec
        s0, s1, s2, s3 = (int.from_bytes(block[i:i + 4], "big") ^ keys[0][i // 4] for i in range(0, 16, 4))
        td0, td1, td2, td3 = _TD0, _TD1, _TD2, _TD3
        for r in range(1, self.rounds):
            k = keys[r]
            t0 = td0[s0 >> 24] ^ td1[(s3 >> 16) & 0xFF] ^ td2[(s2 >> 8) & 0xFF] ^ td3[s1 & 0xFF] ^ k[0]
            t1 = td0[s1 >> 24] ^ td1[(s0 >> 16) & 0xFF] ^ td2[(s3 >> 8) & 0xFF] ^ td3[s2 & 0xFF] ^ k[1]
            t2 = td0[s2 >> 24] ^ td1[(s1 >> 16) & 0xFF] ^ td2[(s0 >> 8) & 0xFF] ^ td3[s3 & 0xFF] ^ k[2]
            t3 = td0[s3 >> 24] ^ td1[(s2 >> 16) & 0xFF] ^ td2[(s1 >> 8) & 0xFF] ^ td3[s0 & 0xFF] ^ k[3]
            s0, s1, s2, s3 = t0, t1, t2, t3
        k = keys[self.rounds]
        ib = _INV_SBOX
        out = bytearray()
        for word, (a, b, c, d) in zip(k, ((s0, s3, s2, s1), (s1, s0, s3, s2), (s2, s1, s0, s3), (s3, s2, s1, s0))):
            value = (ib[a >> 24] << 24) | (ib[(b >> 16) & 0xFF] << 16) | (ib[(c >> 8) & 0xFF] << 8) | ib[d & 0xFF]
            out += (value ^ word).to_bytes(4, "big")
        return bytes(out)


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES-CBC decryption of whole blocks (a trailing partial block is ignored)."""
    if len(iv) != BLOCK:
        raise ParseError("AES-CBC needs a 16-byte IV")
    cipher = AES(key)
    out = bytearray()
    previous = int.from_bytes(iv, "big")
    decrypt = cipher.decrypt_block
    for start in range(0, len(data) - len(data) % BLOCK, BLOCK):
        if not start & 0xFFFF:  # every 4096 blocks
            check_cancelled()
        block = data[start:start + BLOCK]
        plain = int.from_bytes(decrypt(block), "big") ^ previous
        out += plain.to_bytes(BLOCK, "big")
        previous = int.from_bytes(block, "big")
    return bytes(out)


def ctr_xcrypt(key: bytes, counter: bytes, data: bytes) -> bytes:
    """AES-CTR with a 128-bit big-endian counter (``tinyaes`` ``CTR_xcrypt_buffer``)."""
    if len(counter) != BLOCK:
        raise ParseError("AES-CTR needs a 16-byte counter block")
    cipher = AES(key)
    value = int.from_bytes(counter, "big")
    out = bytearray()
    for start in range(0, len(data), BLOCK):
        if not start & 0xFFFF:  # every 4096 blocks
            check_cancelled()
        stream = cipher.encrypt_block(value.to_bytes(BLOCK, "big"))
        chunk = data[start:start + BLOCK]
        out += (int.from_bytes(chunk, "big") ^ int.from_bytes(stream[:len(chunk)], "big")).to_bytes(len(chunk), "big")
        value = (value + 1) & ((1 << 128) - 1)
    return bytes(out)
