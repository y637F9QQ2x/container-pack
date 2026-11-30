"""PPMd variant H decoder with 7-Zip's range coder (7z method ``03 04 01``).

A line-by-line port of Igor Pavlov's public-domain ``Ppmd7.c`` /
``Ppmd7Dec.c`` (itself based on Dmitry Shkarin's PPMd var.H).  The model
lives in one memory arena laid out exactly as the C code lays it out --
12-byte contexts (``NumStats``, ``SummFreq``, ``Stats``, ``Suffix``), 6-byte
states (``Symbol``, ``Freq``, ``Successor``) and the text area -- because
the decoder's behaviour depends on offsets inside that arena (memory
exhaustion, model restarts, successor comparisons).  Every 16- and 32-bit
field sits at an even offset, so the arena is accessed as an array of
16-bit words.

The arena is as large as the encoder's memory size (which is in the coder
properties); it is allocated lazily (an anonymous ``mmap`` for large sizes),
so untouched memory costs nothing.  The caller limits the size.
"""

from __future__ import annotations

import mmap
from typing import List, Tuple

from .errors import ParseError

__all__ = ["MIN_ORDER", "MAX_ORDER", "MIN_MEM", "MAX_MEM", "parse_props", "decode"]

MIN_ORDER = 2
MAX_ORDER = 64
MIN_MEM = 1 << 11
MAX_MEM = 0xFFFFFFFF - 12 * 3

_UNIT = 12
_MAX_FREQ = 124
_INT_BITS = 7
_PERIOD_BITS = 7
_BIN_SCALE = 1 << (_INT_BITS + _PERIOD_BITS)
_NUM_INDEXES = 4 + 4 + 4 + (128 + 3 - 1 * 4 - 2 * 4 - 3 * 4) // 4
_TOP = 1 << 24
_MASK32 = 0xFFFFFFFF
_EXP_ESCAPE = (25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2)
_INIT_BIN_ESC = (0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051)
#: Arenas at least this large are backed by an anonymous memory map.
_MMAP_THRESHOLD = 16 << 20


def _tables() -> Tuple[Tuple[int, ...], Tuple[int, ...], Tuple[int, ...], Tuple[int, ...], Tuple[int, ...]]:
    indx2units: List[int] = []
    units2indx: List[int] = []
    k = 0
    for i in range(_NUM_INDEXES):
        step = 4 if i >= 12 else (i >> 2) + 1
        for _ in range(step):
            units2indx.append(i)
            k += 1
        indx2units.append(k)
    ns2bs = [0, 2] + [4] * 9 + [6] * (256 - 11)
    ns2indx = [0, 1, 2]
    m, k = 3, 1
    for _ in range(3, 256):
        ns2indx.append(m)
        k -= 1
        if k == 0:
            m += 1
            k = m - 2
    hb2flag = [0] * 0x40 + [8] * (0x100 - 0x40)
    return tuple(indx2units), tuple(units2indx), tuple(ns2bs), tuple(ns2indx), tuple(hb2flag)


_I2U, _U2I, _NS2BS, _NS2INDX, _HB2FLAG = _tables()
_DUMMY_SEE = 25 * 16


def parse_props(props: bytes) -> Tuple[int, int]:
    """``(order, memory size)`` from the 5-byte 7z PPMd properties."""
    if len(props) < 5:
        raise ParseError("PPMd properties are shorter than 5 bytes")
    order = props[0]
    mem = int.from_bytes(props[1:5], "little")
    if not MIN_ORDER <= order <= MAX_ORDER or not MIN_MEM <= mem <= MAX_MEM:
        raise ParseError(f"invalid PPMd properties (order {order}, memory {mem})")
    return order, mem


class _Decoder:
    """Model state plus the 7z range decoder (attribute names follow ``CPpmd7``)."""

    def __init__(self, order: int, size: int, source: bytes) -> None:
        self.size = size
        self.align = 4 - (size & 3)
        total = self.align + size + _UNIT
        total += total & 1
        self.arena = mmap.mmap(-1, total) if total >= _MMAP_THRESHOLD else bytearray(total)
        self.m = memoryview(self.arena)
        self.w = self.m.cast("H")
        self.max_order = order
        self.free = [0] * _NUM_INDEXES
        self.see_summ = [0] * (_DUMMY_SEE + 1)
        self.see_shift = [0] * (_DUMMY_SEE + 1)
        self.see_count = [0] * (_DUMMY_SEE + 1)
        self.bin_summ = [0] * (128 * 64)
        self.text = self.hi = self.lo = self.units_start = 0
        self.glue = 0
        self.order_fall = self.init_esc = self.prev_success = self.hi_bits = 0
        self.run_length = self.init_rl = 0
        self.min_ctx = self.max_ctx = self.found = 0
        self._restart()
        self.see_shift[_DUMMY_SEE] = _PERIOD_BITS
        self.see_count[_DUMMY_SEE] = 64
        # range decoder
        self.src = source
        self.pos = 5
        self.overrun = 0
        if len(source) < 5 or source[0] != 0:
            raise ParseError("invalid PPMd range coder header")
        self.code = int.from_bytes(source[1:5], "big")
        self.range = _MASK32
        if self.code == _MASK32:
            raise ParseError("invalid PPMd range coder header")

    def close(self) -> None:
        self.w.release()
        self.m.release()
        if isinstance(self.arena, mmap.mmap):
            self.arena.close()

    # -- arena words ----------------------------------------------------------------

    def g32(self, off: int) -> int:
        w = self.w
        half = off >> 1
        return w[half] | (w[half + 1] << 16)

    def s32(self, off: int, value: int) -> None:
        w = self.w
        half = off >> 1
        w[half] = value & 0xFFFF
        w[half + 1] = (value >> 16) & 0xFFFF

    # -- memory allocator ------------------------------------------------------------

    def _insert(self, node: int, index: int) -> None:
        self.s32(node, self.free[index])
        self.free[index] = node

    def _remove(self, index: int) -> int:
        node = self.free[index]
        self.free[index] = self.g32(node)
        return node

    def _split(self, ptr: int, old_index: int, new_index: int) -> None:
        nu = _I2U[old_index] - _I2U[new_index]
        ptr += _UNIT * _I2U[new_index]
        i = _U2I[nu - 1]
        if _I2U[i] != nu:
            i -= 1
            k = _I2U[i]
            self._insert(ptr + _UNIT * k, nu - k - 1)
        self._insert(ptr, i)

    def _glue(self) -> None:
        w = self.w
        self.glue = 255
        if self.lo != self.hi:
            w[self.lo >> 1] = 1  # guard stamp
        n = 0
        for i in range(_NUM_INDEXES):
            nu = _I2U[i]
            nxt = self.free[i]
            self.free[i] = 0
            while nxt:
                node = nxt
                nxt = self.g32(node)
                w[node >> 1] = 0  # stamp: free
                w[(node >> 1) + 1] = nu
                self.s32(node + 4, n)
                n = node
        head = n
        # glue adjacent free blocks
        prev_link = -1  # -1: the head variable, otherwise the node whose Next field links on
        while n:
            nu = w[(n >> 1) + 1]
            nxt = self.g32(n + 4)
            if nu == 0:
                if prev_link < 0:
                    head = nxt
                else:
                    self.s32(prev_link + 4, nxt)
                n = nxt
                continue
            prev_link = n
            while True:
                node2 = n + nu * _UNIT
                nu += w[(node2 >> 1) + 1]
                if w[node2 >> 1] != 0 or nu >= 0x10000:
                    break
                w[(n >> 1) + 1] = nu
                w[(node2 >> 1) + 1] = 0
            n = nxt
        # refill the free lists
        n = head
        while n:
            node = n
            nu = w[(node >> 1) + 1]
            n = self.g32(node + 4)
            if nu == 0:
                continue
            while nu > 128:
                self._insert(node, _NUM_INDEXES - 1)
                nu -= 128
                node += 128 * _UNIT
            i = _U2I[nu - 1]
            if _I2U[i] != nu:
                i -= 1
                k = _I2U[i]
                self._insert(node + k * _UNIT, nu - k - 1)
            self._insert(node, i)

    def _alloc_rare(self, index: int) -> int:
        if self.glue == 0:
            self._glue()
            if self.free[index]:
                return self._remove(index)
        i = index
        while True:
            i += 1
            if i == _NUM_INDEXES:
                num_bytes = _UNIT * _I2U[index]
                self.glue -= 1
                if self.units_start - self.text > num_bytes:
                    self.units_start -= num_bytes
                    return self.units_start
                return 0
            if self.free[i]:
                break
        block = self._remove(i)
        self._split(block, i, index)
        return block

    def _alloc(self, index: int) -> int:
        if self.free[index]:
            return self._remove(index)
        num_bytes = _UNIT * _I2U[index]
        if num_bytes <= self.hi - self.lo:
            block = self.lo
            self.lo += num_bytes
            return block
        return self._alloc_rare(index)

    def _shrink(self, old: int, old_nu: int, new_nu: int) -> int:
        i0 = _U2I[old_nu - 1]
        i1 = _U2I[new_nu - 1]
        if i0 == i1:
            return old
        if self.free[i1]:
            ptr = self._remove(i1)
            self.m[ptr:ptr + _UNIT * new_nu] = self.m[old:old + _UNIT * new_nu]
            self._insert(old, i0)
            return ptr
        self._split(old, i0, i1)
        return old

    # -- model --------------------------------------------------------------------------

    def _restart(self) -> None:
        m = self.m
        w = self.w
        self.free = [0] * _NUM_INDEXES
        self.text = self.align
        self.hi = self.text + self.size
        self.lo = self.units_start = self.hi - self.size // 8 // _UNIT * 7 * _UNIT
        self.glue = 0
        self.order_fall = self.max_order
        self.run_length = self.init_rl = -(self.max_order if self.max_order < 12 else 12) - 1
        self.prev_success = 0
        self.hi -= _UNIT
        ctx = self.hi
        self.min_ctx = self.max_ctx = ctx
        self.s32(ctx + 8, 0)
        w[ctx >> 1] = 256
        w[(ctx >> 1) + 1] = 257
        stats = self.lo
        self.found = stats
        self.lo += _UNIT * (256 // 2)
        self.s32(ctx + 4, stats)
        for symbol in range(256):
            s = stats + 6 * symbol
            m[s] = symbol
            m[s + 1] = 1
            w[(s >> 1) + 1] = 0
            w[(s >> 1) + 2] = 0
        bin_summ = self.bin_summ
        for i in range(128):
            for k in range(8):
                value = _BIN_SCALE - _INIT_BIN_ESC[k] // (i + 2)
                for step in range(0, 64, 8):
                    bin_summ[i * 64 + k + step] = value
        for i in range(25):
            for k in range(16):
                self.see_summ[i * 16 + k] = (5 * i + 10) << (_PERIOD_BITS - 4)
                self.see_shift[i * 16 + k] = _PERIOD_BITS - 4
                self.see_count[i * 16 + k] = 4

    def _create_successors(self, skip: bool) -> int:
        m = self.m
        w = self.w
        c = self.min_ctx
        found = self.found
        up_branch = w[(found >> 1) + 1] | (w[(found >> 1) + 2] << 16)
        symbol = m[found]
        ps: List[int] = [] if skip else [found]
        while True:
            suffix = self.g32(c + 8)
            if not suffix:
                break
            c = suffix
            if w[c >> 1] != 1:
                s = self.g32(c + 4)
                while m[s] != symbol:
                    s += 6
            else:
                s = c + 2
            successor = w[(s >> 1) + 1] | (w[(s >> 1) + 2] << 16)
            if successor != up_branch:
                c = successor
                if not ps:
                    return c
                break
            ps.append(s)
        if not ps:
            raise ParseError("corrupt PPMd model state")
        up_symbol = m[up_branch]
        up_successor = up_branch + 1
        if w[c >> 1] == 1:
            up_freq = m[c + 3]
        else:
            s = self.g32(c + 4)
            while m[s] != up_symbol:
                s += 6
            cf = m[s + 1] - 1
            s0 = w[(c >> 1) + 1] - w[c >> 1] - cf
            if 2 * cf <= s0:
                up_freq = 1 + (1 if 5 * cf > s0 else 0)
            else:
                up_freq = (1 + (2 * cf + 3 * s0 - 1) // (2 * s0)) & 0xFF
        while ps:
            if self.hi != self.lo:
                self.hi -= _UNIT
                c1 = self.hi
            elif self.free[0]:
                c1 = self._remove(0)
            else:
                c1 = self._alloc_rare(0)
                if not c1:
                    return 0
            w[c1 >> 1] = 1
            m[c1 + 2] = up_symbol
            m[c1 + 3] = up_freq
            self.s32(c1 + 4, up_successor)
            self.s32(c1 + 8, c)
            target = ps.pop()
            w[(target >> 1) + 1] = c1 & 0xFFFF
            w[(target >> 1) + 2] = c1 >> 16
            c = c1
        return c

    def _update_model(self) -> None:
        m = self.m
        w = self.w
        found = self.found
        symbol = m[found]
        freq = m[found + 1]
        f_successor = w[(found >> 1) + 1] | (w[(found >> 1) + 2] << 16)
        min_ctx = self.min_ctx
        if freq < _MAX_FREQ // 4 and self.g32(min_ctx + 8):
            c = self.g32(min_ctx + 8)
            if w[c >> 1] == 1:
                s = c + 2
                if m[s + 1] < 32:
                    m[s + 1] += 1
            else:
                s = self.g32(c + 4)
                if m[s] != symbol:
                    s += 6
                    while m[s] != symbol:
                        s += 6
                    if m[s + 1] >= m[s - 5]:
                        tmp = bytes(m[s:s + 6])
                        m[s:s + 6] = m[s - 6:s]
                        m[s - 6:s] = tmp
                        s -= 6
                if m[s + 1] < _MAX_FREQ - 9:
                    m[s + 1] += 2
                    w[(c >> 1) + 1] = (w[(c >> 1) + 1] + 2) & 0xFFFF
        if self.order_fall == 0:
            ctx = self._create_successors(True)
            self.min_ctx = self.max_ctx = ctx
            if not ctx:
                self._restart()
                return
            w[(self.found >> 1) + 1] = ctx & 0xFFFF
            w[(self.found >> 1) + 2] = ctx >> 16
            return
        m[self.text] = symbol
        self.text += 1
        successor = self.text
        if self.text >= self.units_start:
            self._restart()
            return
        if f_successor:
            if f_successor <= successor:
                cs = self._create_successors(False)
                if not cs:
                    self._restart()
                    return
                f_successor = cs
            self.order_fall -= 1
            if self.order_fall == 0:
                successor = f_successor
                if self.max_ctx != self.min_ctx:
                    self.text -= 1
        else:
            w[(found >> 1) + 1] = successor & 0xFFFF
            w[(found >> 1) + 2] = successor >> 16
            f_successor = self.min_ctx
        min_ctx = self.min_ctx
        ns = w[min_ctx >> 1]
        s0 = w[(min_ctx >> 1) + 1] - ns - (m[found + 1] - 1)
        c = self.max_ctx
        while c != min_ctx:
            ns1 = w[c >> 1]
            if ns1 != 1:
                if (ns1 & 1) == 0:
                    old_nu = ns1 >> 1
                    i = _U2I[old_nu - 1]
                    if i != _U2I[old_nu]:
                        ptr = self._alloc(i + 1)
                        if not ptr:
                            self._restart()
                            return
                        old = self.g32(c + 4)
                        m[ptr:ptr + _UNIT * old_nu] = m[old:old + _UNIT * old_nu]
                        self._insert(old, i)
                        self.s32(c + 4, ptr)
                summ = w[(c >> 1) + 1]
                summ += (2 * ns1 < ns) + 2 * ((4 * ns1 <= ns) & (summ <= 8 * ns1))
                w[(c >> 1) + 1] = summ & 0xFFFF
            else:
                s = self._alloc(0)
                if not s:
                    self._restart()
                    return
                m[s:s + 6] = m[c + 2:c + 8]
                self.s32(c + 4, s)
                f = m[s + 1]
                f = f << 1 if f < _MAX_FREQ // 4 - 1 else _MAX_FREQ - 4
                m[s + 1] = f
                w[(c >> 1) + 1] = (f + self.init_esc + (ns > 3)) & 0xFFFF
            summ = w[(c >> 1) + 1]
            cf = 2 * m[found + 1] * (summ + 6)
            sf = s0 + summ
            if cf < 6 * sf:
                cf = 1 + (cf > sf) + (cf >= 4 * sf)
                summ += 3
            else:
                cf = 4 + (cf >= 9 * sf) + (cf >= 12 * sf) + (cf >= 15 * sf)
                summ += cf
            w[(c >> 1) + 1] = summ & 0xFFFF
            s = self.g32(c + 4) + ns1 * 6
            w[(s >> 1) + 1] = successor & 0xFFFF
            w[(s >> 1) + 2] = successor >> 16
            m[s] = symbol
            m[s + 1] = cf
            w[c >> 1] = ns1 + 1
            c = self.g32(c + 8)
        self.max_ctx = self.min_ctx = f_successor

    def _rescale(self) -> None:
        m = self.m
        w = self.w
        mc = self.min_ctx
        stats = self.g32(mc + 4)
        s = self.found
        tmp = bytes(m[s:s + 6])
        while s != stats:
            m[s:s + 6] = m[s - 6:s]
            s -= 6
        m[s:s + 6] = tmp
        esc_freq = w[(mc >> 1) + 1] - m[s + 1]
        adder = 1 if self.order_fall else 0
        m[s + 1] = (((m[s + 1] + 4) & 0xFF) + adder) >> 1
        sum_freq = m[s + 1]
        for _ in range(w[mc >> 1] - 1):
            s += 6
            esc_freq -= m[s + 1]
            m[s + 1] = (m[s + 1] + adder) >> 1
            sum_freq += m[s + 1]
            if m[s + 1] > m[s - 5]:
                s1 = s
                tmp = bytes(m[s1:s1 + 6])
                while True:
                    m[s1:s1 + 6] = m[s1 - 6:s1]
                    s1 -= 6
                    if s1 == stats or tmp[1] <= m[s1 - 5]:
                        break
                m[s1:s1 + 6] = tmp
        if m[s + 1] == 0:
            num_stats = w[mc >> 1]
            i = 0
            while True:
                i += 1
                s -= 6
                if m[s + 1] != 0:
                    break
            esc_freq += i
            w[mc >> 1] = num_stats - i
            if num_stats - i == 1:
                tmp = bytearray(m[stats:stats + 6])
                while True:
                    tmp[1] = tmp[1] - (tmp[1] >> 1)
                    esc_freq >>= 1
                    if esc_freq <= 1:
                        break
                self._insert(stats, _U2I[((num_stats + 1) >> 1) - 1])
                self.found = mc + 2
                m[mc + 2:mc + 8] = tmp
                return
            n0 = (num_stats + 1) >> 1
            n1 = (num_stats - i + 1) >> 1
            if n0 != n1:
                self.s32(mc + 4, self._shrink(stats, n0, n1))
        w[(mc >> 1) + 1] = (sum_freq + esc_freq - (esc_freq >> 1)) & 0xFFFF
        self.found = self.g32(mc + 4)

    def _next_context(self) -> None:
        found = self.found
        w = self.w
        c = w[(found >> 1) + 1] | (w[(found >> 1) + 2] << 16)
        if self.order_fall == 0 and c > self.text:
            self.min_ctx = self.max_ctx = c
        else:
            self._update_model()

    # -- range decoder --------------------------------------------------------------------

    def _byte(self) -> int:
        pos = self.pos
        if pos < len(self.src):
            self.pos = pos + 1
            return self.src[pos]
        self.overrun += 1
        return 0

    def _decode(self, start: int, size: int) -> None:
        self.code = (self.code - start * self.range) & _MASK32
        self.range = (self.range * size) & _MASK32
        if self.range < _TOP:
            self.code = ((self.code << 8) | self._byte()) & _MASK32
            self.range = (self.range << 8) & _MASK32
            if self.range < _TOP:
                self.code = ((self.code << 8) | self._byte()) & _MASK32
                self.range = (self.range << 8) & _MASK32

    def _threshold(self, total: int) -> int:
        if total == 0:
            raise ParseError("corrupt PPMd data")
        self.range //= total
        if self.range == 0:
            raise ParseError("corrupt PPMd data")
        return self.code // self.range

    # -- symbol decoding --------------------------------------------------------------------

    def symbol(self) -> int:  # noqa: C901 - mirrors Ppmd7_DecodeSymbol
        m = self.m
        w = self.w
        mc = self.min_ctx
        masked = bytearray(256)
        if w[mc >> 1] != 1:
            s = self.g32(mc + 4)
            summ = w[(mc >> 1) + 1]
            count = self._threshold(summ)
            hi_cnt = m[s + 1]
            if count < hi_cnt:
                self._decode(0, hi_cnt)
                self.found = s
                symbol = m[s]
                # Ppmd7_Update1_0
                self.prev_success = 1 if 2 * m[s + 1] > summ else 0
                self.run_length += self.prev_success
                w[(mc >> 1) + 1] = (summ + 4) & 0xFFFF
                m[s + 1] = (m[s + 1] + 4) & 0xFF
                if m[s + 1] > _MAX_FREQ:
                    self._rescale()
                self._next_context()
                return symbol
            self.prev_success = 0
            for _ in range(w[mc >> 1] - 1):
                s += 6
                hi_cnt += m[s + 1]
                if hi_cnt > count:
                    freq = m[s + 1]
                    self._decode(hi_cnt - freq, freq)
                    self.found = s
                    symbol = m[s]
                    # Ppmd7_Update1
                    m[s + 1] = (freq + 4) & 0xFF
                    w[(mc >> 1) + 1] = (w[(mc >> 1) + 1] + 4) & 0xFFFF
                    if m[s + 1] > m[s - 5]:
                        tmp = bytes(m[s:s + 6])
                        m[s:s + 6] = m[s - 6:s]
                        m[s - 6:s] = tmp
                        s -= 6
                        self.found = s
                        if m[s + 1] > _MAX_FREQ:
                            self._rescale()
                    self._next_context()
                    return symbol
            if count >= summ:
                raise ParseError("corrupt PPMd data")
            self.hi_bits = _HB2FLAG[m[self.found]]
            self._decode(hi_cnt, summ - hi_cnt)
            stats = self.g32(mc + 4)
            for index in range(w[mc >> 1]):
                masked[m[stats + 6 * index]] = 1
        else:
            suffix = self.g32(mc + 8)
            self.hi_bits = _HB2FLAG[m[self.found]]
            index = ((m[mc + 3] - 1) * 64 + self.prev_success + _NS2BS[w[suffix >> 1] - 1] + self.hi_bits
                     + 2 * _HB2FLAG[m[mc + 2]] + ((self.run_length >> 26) & 0x20))
            prob = self.bin_summ[index]
            bound = (self.range >> 14) * prob
            if self.code < bound:
                self.range = bound
                bit = 0
            else:
                self.code -= bound
                self.range -= bound
                bit = 1
            if self.range < _TOP:
                self.code = ((self.code << 8) | self._byte()) & _MASK32
                self.range = (self.range << 8) & _MASK32
                if self.range < _TOP:
                    self.code = ((self.code << 8) | self._byte()) & _MASK32
                    self.range = (self.range << 8) & _MASK32
            mean = (prob + (1 << (_PERIOD_BITS - 2))) >> _PERIOD_BITS
            if bit == 0:
                self.bin_summ[index] = (prob + (1 << _INT_BITS) - mean) & 0xFFFF
                self.found = mc + 2
                symbol = m[mc + 2]
                # Ppmd7_UpdateBin
                freq = m[mc + 3]
                m[mc + 3] = freq + (1 if freq < 128 else 0)
                self.prev_success = 1
                self.run_length += 1
                self._next_context()
                return symbol
            self.bin_summ[index] = (prob - mean) & 0xFFFF
            self.init_esc = _EXP_ESCAPE[self.bin_summ[index] >> 10]
            masked[m[mc + 2]] = 1
            self.prev_success = 0
        while True:
            num_masked = w[mc >> 1]
            while True:
                self.order_fall += 1
                suffix = self.g32(mc + 8)
                if not suffix:
                    return -1
                mc = suffix
                self.min_ctx = mc
                if w[mc >> 1] != num_masked:
                    break
            ns = w[mc >> 1]
            s = self.g32(mc + 4)
            ps: List[int] = []
            hi_cnt = 0
            wanted = ns - num_masked
            while len(ps) != wanted:
                if not masked[m[s]]:
                    hi_cnt += m[s + 1]
                    ps.append(s)
                s += 6
            # Ppmd7_MakeEscFreq
            if ns != 256:
                non_masked = ns - num_masked
                suffix_ns = w[self.g32(mc + 8) >> 1]
                see = (_NS2INDX[non_masked - 1] * 16
                       + (1 if non_masked < ((suffix_ns - ns) & _MASK32) else 0)
                       + 2 * (1 if w[(mc >> 1) + 1] < 11 * ns else 0)
                       + 4 * (1 if num_masked > non_masked else 0)
                       + self.hi_bits)
                r = self.see_summ[see] >> self.see_shift[see]
                self.see_summ[see] = (self.see_summ[see] - r) & 0xFFFF
                freq_sum = r + (r == 0)
            else:
                see = _DUMMY_SEE
                freq_sum = 1
            freq_sum += hi_cnt
            count = self._threshold(freq_sum)
            if count < hi_cnt:
                acc = 0
                for s in ps:
                    acc += m[s + 1]
                    if acc > count:
                        break
                freq = m[s + 1]
                self._decode(acc - freq, freq)
                if self.see_shift[see] < _PERIOD_BITS:
                    self.see_count[see] -= 1
                    if self.see_count[see] == 0:
                        self.see_summ[see] = (self.see_summ[see] << 1) & 0xFFFF
                        self.see_count[see] = (3 << self.see_shift[see]) & 0xFF
                        self.see_shift[see] += 1
                self.found = s
                symbol = m[s]
                # Ppmd7_Update2
                w[(mc >> 1) + 1] = (w[(mc >> 1) + 1] + 4) & 0xFFFF
                m[s + 1] = (freq + 4) & 0xFF
                if m[s + 1] > _MAX_FREQ:
                    self._rescale()
                self.run_length = self.init_rl
                self._update_model()
                return symbol
            if count >= freq_sum:
                raise ParseError("corrupt PPMd data")
            self._decode(hi_cnt, freq_sum - hi_cnt)
            self.see_summ[see] = (self.see_summ[see] + freq_sum) & 0xFFFF
            for s in ps:
                masked[m[s]] = 1


def decode(packed: bytes, props: bytes, out_size: int, max_mem: int, what: str = "PPMd stream") -> bytes:
    """Decode *out_size* bytes of a 7z PPMd stream.

    *max_mem* bounds the model memory the properties may ask for
    (:class:`ParseError` when exceeded, so a forged header cannot make the
    decoder reserve gigabytes).
    """
    order, mem = parse_props(props)
    if mem > max_mem:
        raise ParseError(f"{what}: the PPMd model needs {mem} bytes of memory, more than the "
                         f"extraction limit allows ({max_mem} bytes)")
    decoder = _Decoder(order, mem, packed)
    out = bytearray()
    try:
        for _ in range(out_size):
            symbol = decoder.symbol()
            if symbol < 0:
                raise ParseError(f"{what}: data ends after {len(out)} of {out_size} bytes")
            out.append(symbol)
            if decoder.overrun > 4:
                break
    except ParseError:
        raise
    except (IndexError, ValueError, ZeroDivisionError, OverflowError) as exc:
        raise ParseError(f"{what}: corrupt PPMd data ({type(exc).__name__})") from None
    finally:
        decoder.close()
    if decoder.overrun:
        raise ParseError(f"{what}: compressed data is truncated")
    return bytes(out)
