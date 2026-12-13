"""
sierra_res.py - Unpack a Sierra setup archive (RESOURCE.000, header "DISK01").

Used by Outpost (1994) and other Sierra CD setups of that era (SIERRA.INF
[Archives] / [Files]). Layout, all little-endian:

    "DISK01"                                   6 bytes
    entries, 26 bytes each, until name "THE_END":
        "DH91"                                 4
        name, NUL-padded                       13
        method (0x13 = PKWARE DCL implode)     1
        compressed size                        4
        DOS time, DOS date                     2 + 2
    data: each entry's stream, in directory order, right after the directory

Each stream is a PKWARE Data Compression Library "implode" stream; its
decoded size matches SIERRA.INF's [Files] size column (except Outpost 1.51's OUTPOST.EXE,
+256: the INF kept 1.5's size). Decoder follows Mark
Adler's blast.c (zlib license), as in johnny-recomp's kd_expand.py.

    python sierra_res.py RESOURCE.000 <out dir> [--inf SIERRA.INF]
    python sierra_res.py --list RESOURCE.000
    python sierra_res.py --selftest
"""
import os
import struct
import sys

LITLEN = [11, 124, 8, 7, 28, 7, 188, 13, 76, 4, 10, 8, 12, 10, 12, 10, 8, 23, 8, 9, 7, 6, 7, 8, 7, 6,
          55, 8, 23, 24, 12, 11, 7, 9, 11, 12, 6, 7, 22, 5, 7, 24, 6, 11, 9, 6, 7, 22, 7, 11, 38, 7, 9,
          8, 25, 11, 8, 11, 9, 12, 8, 12, 5, 38, 5, 38, 5, 11, 7, 5, 6, 21, 6, 10, 53, 8, 7, 24, 10, 27,
          44, 253, 253, 253, 252, 252, 252, 13, 12, 45, 12, 45, 12, 61, 12, 45, 44, 173]
LENLEN = [2, 35, 36, 53, 38, 23]
DISTLEN = [2, 20, 53, 230, 247, 151, 248]
BASE = [3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264]
EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]


def _table(rep, n):
    lens = []
    for b in rep:
        lens += [b & 15] * ((b >> 4) + 1)
    lens = lens[:n]
    count = [0] * 14
    for ln in lens:
        count[ln] += 1
    offs = [0] * 14
    for i in range(1, 13):
        offs[i + 1] = offs[i] + count[i]
    sym = [0] * n
    for s, ln in enumerate(lens):
        if ln:
            sym[offs[ln]] = s
            offs[ln] += 1
    return count, sym


LIT, LEN, DIST = _table(LITLEN, 256), _table(LENLEN, 16), _table(DISTLEN, 64)


class _Bits:
    def __init__(self, data, pos):
        self.d, self.p, self.buf, self.cnt = data, pos, 0, 0

    def get(self, n):
        v = self.buf
        while self.cnt < n:
            v |= self.d[self.p] << self.cnt
            self.p += 1
            self.cnt += 8
        self.buf, self.cnt = v >> n, self.cnt - n
        return v & ((1 << n) - 1)

    def decode(self, h):
        count, sym = h
        code = first = index = 0
        for ln in range(1, 14):
            code |= self.get(1) ^ 1
            c = count[ln]
            if code < first + c:
                return sym[index + code - first]
            index += c
            first = (first + c) << 1
            code <<= 1
        raise ValueError('bad DCL code')


def explode(data, pos=0):
    s = _Bits(data, pos)
    coded, dict_bits = s.get(8), s.get(8)
    if coded > 1 or not 4 <= dict_bits <= 6:
        raise ValueError('not a DCL stream')
    out = bytearray()
    while True:
        if s.get(1):
            sym = s.decode(LEN)
            length = BASE[sym] + s.get(EXTRA[sym])
            if length == 519:
                return bytes(out)
            low = 2 if length == 2 else dict_bits
            dist = (s.decode(DIST) << low) + s.get(low) + 1
            if dist > len(out):
                raise ValueError('distance too far back')
            for _ in range(length):
                out.append(out[-dist])
        else:
            out.append(s.decode(LIT) if coded else s.get(8))


def entries(d):
    """-> [(name, method, offset, csize)] of one DISK01 archive."""
    if d[:6] != b'DISK01':
        raise ValueError('not a Sierra DISK01 archive')
    ents, p = [], 6
    while True:
        if d[p:p + 4] != b'DH91':
            raise ValueError(f'bad entry at {p:#x}')
        name = d[p + 4:p + 17].split(b'\0')[0].decode('ascii')
        method, csize = d[p + 17], struct.unpack_from('<I', d, p + 18)[0]
        p += 26
        if name == 'THE_END':
            break
        ents.append([name, method, 0, csize])
    for e in ents:
        e[2], p = p, p + e[3]
    if p != len(d):
        raise ValueError(f'archive is {len(d)} bytes, directory says {p}')
    return ents


def unpack(d, e):
    name, method, off, csize = e
    if method != 0x13:
        raise ValueError(f'{name}: unknown method {method:#x}')
    return explode(d[off:off + csize])


def inf_sizes(path):
    """SIERRA.INF [Files]: bare name -> size."""
    sizes, sect = {}, None
    for line in open(path, encoding='latin-1'):
        line = line.strip()
        if line.startswith('['):
            sect = line.lower()
        elif sect == '[files]' and ',' in line:
            f = line.split(',')
            sizes[f[0].split('\\')[-1].upper()] = int(f[2])
    return sizes


def _selftest():
    bits = nbits = 0
    def put(v, n):
        nonlocal bits, nbits
        bits |= v << nbits; nbits += n
    for ch in b'Outpost':
        put(0, 1); put(ch, 8)
    put(1, 1); put(0, 7); put(0xFF, 8)
    stream = bytes([0, 6]) + bits.to_bytes((nbits + 7) // 8, 'little')
    def ent(n, c):
        return b'DH91' + n.ljust(13, b'\0') + bytes([0x13]) + struct.pack('<IHH', c, 0, 0)
    arc = b'DISK01' + ent(b'A.TXT', len(stream)) + ent(b'THE_END', 0) + stream
    es = entries(arc)
    assert [e[0] for e in es] == ['A.TXT'] and unpack(arc, es[0]) == b'Outpost'
    print('sierra_res selftest: ok')


def main(a):
    if a == ['--selftest']:
        _selftest(); return 0
    if len(a) == 2 and a[0] == '--list':
        for e in entries(open(a[1], 'rb').read()):
            print(f'{e[0]:13} method {e[1]:#x} @ {e[2]:#9x} {e[3]:8}')
        return 0
    inf = None
    if '--inf' in a:
        i = a.index('--inf'); inf = inf_sizes(a[i + 1]); del a[i:i + 2]
    if len(a) != 2:
        print(__doc__); return 2
    d = open(a[0], 'rb').read()
    os.makedirs(a[1], exist_ok=True)
    for e in entries(d):
        out = unpack(d, e)
        if inf and e[0].upper() in inf and inf[e[0].upper()] != len(out):
            # Outpost 1.51's OUTPOST.EXE is 256 bytes over its SIERRA.INF line (stale 1.5 value).
            print(f'note: {e[0]}: {len(out)} bytes, SIERRA.INF says {inf[e[0].upper()]}')
        open(os.path.join(a[1], e[0]), 'wb').write(out)
        print(f'{e[0]} ({len(out)} bytes)')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
