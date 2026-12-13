#!/usr/bin/env python3
"""Cavedog HPI archives (Total Annihilation, 1997): list and extract.

Written from the format's public description, no code from other tools:

  header   'HAPI', marker (0x00010000; 'BANK' is a saved game), directory
           size, header key, directory start. Everything from the directory
           start on is XOR-scrambled by file position when the key is nonzero:
           k = ~((key << 2) | (key >> 6)) & 0xFF;  plain = (pos ^ k) ^ ~byte.
  dir      at an offset: count, offset of `count` 9-byte entries
           (name offset, data offset, is_dir byte). A file's data offset
           points at (contents offset, size, method byte).
  contents method 0: stored. Otherwise ceil(size / 64K) chunk sizes (u32),
           then that many 'SQSH' chunks: version, method (1 LZ77, 2 zlib),
           scrambled flag, packed size, unpacked size, byte-sum checksum
           (19 bytes), then the packed bytes; a scrambled chunk's byte i is
           ((b - i) & 0xFF) ^ i.

    py -3 hpi.py list ARCHIVE.hpi
    py -3 hpi.py extract ARCHIVE.hpi OUTDIR [--only PREFIX]
    py -3 hpi.py selftest
"""
import os
import struct
import sys
import zlib


def lz77(src, size):
    """Cavedog's LZ77: a flag byte per 8 items, a 4 KB window that starts
    writing at 1; a set flag is a u16 (window pos << 4 | len - 2), pos 0 ends."""
    out = bytearray()
    win = bytearray(4096)
    w = 1
    i = 0
    while len(out) < size:
        flags = src[i]
        i += 1
        for bit in range(8):
            if not flags & (1 << bit):
                c = src[i]
                i += 1
                out.append(c)
                win[w] = c
                w = (w + 1) & 0xFFF
            else:
                v = src[i] | src[i + 1] << 8
                i += 2
                p = v >> 4
                if p == 0:
                    return bytes(out)
                for _ in range((v & 15) + 2):
                    c = win[p]
                    out.append(c)
                    win[w] = c
                    p = (p + 1) & 0xFFF
                    w = (w + 1) & 0xFFF
    return bytes(out)


class Hpi:
    def __init__(self, path):
        self.f = open(path, 'rb')
        mark, _save, dsize, hkey, start = struct.unpack('<4sIIII', self.f.read(20))
        if mark != b'HAPI':
            raise ValueError('%s: not an HPI archive' % path)
        self.key = (~((hkey << 2) | (hkey >> 6))) & 0xFF if hkey else 0
        self.dir = b'\0' * start + self.read(start, dsize - start)
        self.start = start

    def read(self, pos, n):
        self.f.seek(pos)
        b = self.f.read(n)
        if not self.key:
            return b
        # (pos ^ k) ^ ~b == b ^ ~(pos ^ k): one XOR mask with a 256-byte period
        k = self.key
        ring = bytes(~(p ^ k) & 0xFF for p in range(256))
        o = pos & 0xFF
        mask = (ring[o:] + ring[:o]) * (len(b) // 256 + 1)
        n = len(b)
        return (int.from_bytes(b, 'little') ^ int.from_bytes(mask[:n], 'little')).to_bytes(n, 'little')

    def files(self, off=None, path=''):
        """Yield (path, size, contents offset, method)."""
        d = self.dir
        n, eo = struct.unpack_from('<II', d, self.start if off is None else off)
        for i in range(n):
            no, do, isdir = struct.unpack_from('<IIB', d, eo + i * 9)
            name = d[no:d.index(b'\0', no)].decode('latin1')
            if isdir:
                yield from self.files(do, path + name + '/')
            else:
                coff, size, method = struct.unpack_from('<IIB', d, do)
                yield path + name, size, coff, method

    def get(self, size, coff, method):
        if method == 0:
            return self.read(coff, size)
        n = (size + 65535) // 65536
        sizes = struct.unpack('<%dI' % n, self.read(coff, 4 * n))
        pos = coff + 4 * n
        out = bytearray()
        for cs in sizes:
            ch = self.read(pos, cs)
            pos += cs
            if ch[:4] != b'SQSH':
                raise ValueError('bad chunk at %#x' % (pos - cs))
            _ver, meth, scr, psize, usize, csum = struct.unpack_from('<BBBIII', ch, 4)
            body = bytearray(ch[19:19 + psize])
            if sum(body) & 0xFFFFFFFF != csum:
                raise ValueError('chunk checksum at %#x' % (pos - cs))
            if scr:
                for i in range(len(body)):
                    body[i] = ((body[i] - i) & 0xFF) ^ (i & 0xFF)
            if meth == 1:
                part = lz77(body, usize)
            elif meth == 2:
                part = zlib.decompress(bytes(body))
            elif meth == 0:
                part = bytes(body)
            else:
                raise ValueError('chunk method %d' % meth)
            if len(part) != usize:
                raise ValueError('chunk unpacked to %d, expected %d' % (len(part), usize))
            out += part
        return bytes(out[:size])

    def extract(self, outdir, only=''):
        n = 0
        for path, size, coff, method in self.files():
            if not path.lower().startswith(only.lower()):
                continue
            dst = os.path.join(outdir, *path.split('/'))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, 'wb') as f:
                f.write(self.get(size, coff, method))
            n += 1
        return n


def _build(entries, hkey):
    """A tiny archive for the selftest: entries = [(name, method, payload)]
    with payload already the packed chunk body for method 1."""
    start = 20
    # directory: root header, 9-byte entries, names, file records
    nfile = len(entries)
    eo = start + 8
    names_at = eo + 9 * nfile
    names = b''.join(n.encode() + b'\0' for n, _, _, _ in entries)
    rec_at = names_at + len(names)
    data_at = rec_at + 9 * nfile
    d = struct.pack('<II', nfile, eo)
    ents, recs, blobs = b'', b'', b''
    no = names_at
    for i, (name, method, packed, plain) in enumerate(entries):
        ents += struct.pack('<IIB', no, rec_at + 9 * i, 0)
        no += len(name) + 1
        coff = data_at + len(blobs)
        if method == 0:
            blob = plain
        else:
            body = bytearray(packed)
            for j in range(len(body)):   # scramble so the unscramble is tested
                body[j] = ((body[j] ^ (j & 0xFF)) + j) & 0xFF
            ch = b'SQSH' + struct.pack('<BBBIII', 2, method, 1, len(body), len(plain), sum(packed) & 0xFFFFFFFF)
            # the checksum is over the bytes as stored (scrambled)
            ch = ch[:15] + struct.pack('<I', sum(body) & 0xFFFFFFFF) + bytes(body)
            blob = struct.pack('<I', len(ch)) + ch
        recs += struct.pack('<IIB', coff, len(plain), method)
        blobs += blob
    body = d + ents + names + recs + blobs
    dsize = start + len(body)
    raw = bytearray(struct.pack('<4sIIII', b'HAPI', 0x10000, dsize, hkey, start) + body)
    k = (~((hkey << 2) | (hkey >> 6))) & 0xFF
    for pos in range(start, len(raw)):
        raw[pos] = ~(raw[pos] ^ ((pos ^ k) & 0xFF)) & 0xFF
    return bytes(raw)


def selftest():
    import tempfile
    # LZ77 by hand: "abc" literal x3, then a match of 6 from window pos 1 ("abcabc"), then end.
    lz = bytes([0b00011000, ord('a'), ord('b'), ord('c')]) + struct.pack('<H', (1 << 4) | 4) + struct.pack('<H', 0)
    assert lz77(lz, 9) == b'abcabcabc', lz77(lz, 9)
    big = bytes(range(256)) * 40
    arc = _build([('a.txt', 0, None, b'stored'), ('b.bin', 2, zlib.compress(big), big),
                  ('c.txt', 1, lz, b'abcabcabc')], hkey=0x7D)
    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, 'x.hpi')
        open(p, 'wb').write(arc)
        h = Hpi(p)
        got = {path: h.get(s, o, m) for path, s, o, m in h.files()}
        assert got == {'a.txt': b'stored', 'b.bin': big, 'c.txt': b'abcabcabc'}, got.keys()
        assert h.extract(os.path.join(t, 'out')) == 3
        h.f.close()
    print('hpi selftest: ok')


def main(argv):
    if argv[:1] == ['selftest']:
        return selftest()
    if len(argv) >= 2 and argv[0] == 'list':
        for path, size, _, m in Hpi(argv[1]).files():
            print('%10d %d %s' % (size, m, path))
        return
    if len(argv) >= 3 and argv[0] == 'extract':
        only = argv[argv.index('--only') + 1] if '--only' in argv else ''
        print('%d files' % Hpi(argv[1]).extract(argv[2], only))
        return
    sys.exit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
