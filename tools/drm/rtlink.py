#!/usr/bin/env python3
"""
rtlink.py - make .RTLink/Plus overlays resident, for a static lift.

A real-mode program linked with Pocket Soft's .RTLink/Plus has an overlay manager in its
load image (the MZ entry point is the manager's) and its *sections* behind it. Each
section was linked at a fixed paragraph, and several share one: only one of them is in
memory at a time. The manager's segment holds a table, 18 bytes a section:

  +00 dw  paragraph (the MZ relocation table names this word)
  +02 dw  the file it is in (a name in the manager's segment; "" is this EXE)
  +04 dw  where in the file, in paragraphs (low 16 bits; the high 8 are at +06)
  +07 db  flags: 1 loaded at the start, 2 in memory, 8 the name is a pointer to one
  +08 dw  size in paragraphs      +0A dw  relocations
  +0C dw  parent section, FFFF none
  +0E dw  a message number        +10 dw  paragraphs in the file

In the file a section is its relocations (dw offset, dw paragraph: to the whole program,
as in an MZ header), padded to a paragraph, then its bytes. A routine in a section is
called through a *vector*, 10 bytes in the manager's segment:

  E8 rel16  call the manager     EA off:seg  jmp far (to the linked address)     dw section

This loads every section once, ahead of time. One that has its paragraphs to itself stays
there; those that share get a fixed home each in memory the program does not use, with
their own references and their vectors moved along. The manager's calls in the vectors
become NOPs, and the program starts where the manager would have jumped.

    sections, entry = rtlink.place(img, relocs, raw, load_seg, regions)

  img      bytearray, the load image (grown as needed)
  relocs   list of (offset, segment) relocations, extended in place
  raw      the whole EXE
  regions  [(start, end)] runtime paragraphs free for code, e.g. [(0xC000, 0xF000)]

Returns [(section, linked paragraph, image segment, size in bytes, vectors)] and the
program's own entry (cs, ip). Seen on SimFarm (Maxis, 1993): 29 sections in one
place, one loaded at the start. The bytes a section has beyond the file's are zero.

ponytail: one file, no nested sections, no RELOAD or data kept in a shared section; each
raises or is checked, none was in the program seen.

    python tools/drm/rtlink.py      # self-check on a synthetic EXE
"""
import struct

NAME = b'eov0001: \0Cannot find overlay file "'
REC = 18


def find_table(raw):
    """(load image offset of the manager's segment, offset of its table there, sections), or None."""
    h = struct.unpack_from('<14H', raw, 0)
    if h[0] != 0x5A4D or NAME[:4] not in raw:
        return None
    hdr, man = h[4] * 16, h[11] * 16                         # the manager's segment is the entry's
    rel = {struct.unpack_from('<H', raw, h[12] + 4 * i)[0] + 16 * struct.unpack_from('<H', raw, h[12] + 4 * i + 2)[0]
           for i in range(h[3])}
    best = None
    for at in sorted(rel):                                   # the longest run of records, each with its first word relocated
        if at < man or at - REC in rel and best and best[0] <= at < best[0] + REC * best[1]:
            continue
        n = 0
        while at + REC * n in rel and _sane(raw, hdr + at + REC * n):
            n += 1
        if n and (best is None or n > best[1]):
            best = (at, n)
    return (man, best[0] - man, best[1]) if best else None


def _sane(raw, p):
    if p + REC > len(raw):
        return False
    w = struct.unpack_from('<9H', raw, p)
    at = (w[2] | (w[3] & 0xFF) << 16) * 16 + (w[5] * 4 + 15 & ~15)
    return 0 < w[8] <= w[4] and at + 16 * (w[8] - 1) < len(raw)


def is_rtlink(raw):
    return find_table(raw) is not None


def place(img, relocs, raw, load_seg, regions):
    t = find_table(raw)
    if not t:
        raise ValueError('no .RTLink/Plus section table')
    man, tab, n = t
    hdr = struct.unpack_from('<H', raw, 8)[0] * 16
    orig = bytes(img)
    recs = [struct.unpack_from('<9H', raw, hdr + man + tab + REC * k) for k in range(n)]
    name = recs[0][1]
    shared = [any(a[0] < b[0] + b[4] and b[0] < a[0] + a[4] for j, b in enumerate(recs) if j != i)
              for i, a in enumerate(recs)]
    regions = [list(r) for r in regions]
    home = {}
    for k in sorted(range(n), key=lambda k: -recs[k][4]):
        seg, fname, _, fl, size, _, parent = recs[k][:7]
        if parent != 0xFFFF or fname != name:
            raise ValueError(f'section {k}: nested, or in another file')
        if not shared[k]:
            home[k] = seg
            continue
        r = next((r for r in regions if r[1] - r[0] >= size), None)
        if r is None:
            raise ValueError(f'section {k}: no room for {size * 16} bytes')
        home[k] = r[0] - load_seg
        r[0] += size

    for k, (seg, _, para, fl, size, nrel, _, _, fsize) in enumerate(recs):
        at = (para | (fl & 0xFF) << 16) * 16
        rel = [struct.unpack_from('<HH', raw, at + 4 * i) for i in range(nrel)]
        at += nrel * 4 + 15 & ~15
        new = home[k]
        need = (new + size) * 16
        if len(img) < need:
            img.extend(bytes(need - len(img)))
        body = raw[at:at + fsize * 16]
        img[new * 16:need] = body + bytes(size * 16 - len(body))
        for o, s in rel:
            if not seg <= s < seg + size:
                raise ValueError(f'section {k}: relocation {s:04X}:{o:04X} outside it')
            p = (s - seg + new) * 16 + o
            v = struct.unpack_from('<H', img, p)[0]
            if shared[k]:                                    # its own paragraphs moved with it; no other section's can be named
                if seg <= v < seg + size:
                    struct.pack_into('<H', img, p, v - seg + new)
                elif any(shared[j] and recs[j][0] <= v < recs[j][0] + recs[j][4] for j in range(n)):
                    raise ValueError(f'section {k}: names paragraph {v:04X} of another section')
            relocs.append((o, s - seg + new))

    # the vectors: every `call same place / jmp far / dw section` in the manager's segment
    count = [0] * n
    here = {}
    for p in range(man, min(man + 0x10000, len(orig)) - 9):
        if orig[p] == 0xE8 and orig[p + 3] == 0xEA:
            off, seg, k = struct.unpack_from('<HHH', orig, p + 4)
            if k < n and recs[k][0] <= seg < recs[k][0] + recs[k][4]:
                to = (p - man + 3 + struct.unpack_from('<H', orig, p + 1)[0]) & 0xFFFF
                here.setdefault(to, []).append((p, seg, k))
    for p, seg, k in max(here.values(), key=len, default=[]):
        img[p:p + 3] = b'\x90\x90\x90'
        struct.pack_into('<H', img, p + 6, seg - recs[k][0] + home[k])
        count[k] += 1

    # the manager ends in `jmp far` to the program
    words = {s * 16 + o for o, s in relocs}
    p = man + struct.unpack_from('<H', raw, 20)[0]
    while not (orig[p] == 0xEA and p + 3 in words):
        p += 1
    ip, cs = struct.unpack_from('<HH', orig, p + 1)
    return [(k, recs[k][0], home[k], recs[k][4] * 16, count[k]) for k in range(n)], (cs, ip)


def _selftest():
    # A load image of 0x200 bytes: a program routine at 0, the manager's segment at 0x10.
    # Sections 0 and 1 share paragraph 0x20, section 2 has 0x22 to itself.
    img = bytearray(0x200)
    man = 0x100
    img[man + 0x0C:man + 0x11] = b'\xEA\x07\x00\x00\x00'          # jmp far 0000:0007: the program
    relocs = [(0x0F, 0x10)]
    for k in range(2):                                            # one vector each, to offset 4
        struct.pack_into('<BHBHHH', img, man + 0x20 + 10 * k, 0xE8, -0x10 - 10 * k & 0xFFFF, 0xEA, 4, 0x20, k)
        relocs.append((0x26 + 10 * k, 0x10))
    bodies = [b'\x20\x00' * 16, b'\x22\x00' + bytes(14), b'\x05\x00' + bytes(14)]   # a self, a cross and a program reference
    at, files = 0x40 + len(img), b''
    for k, (b, size) in enumerate(zip(bodies, (2, 1, 2))):
        seg = 0x22 if k == 2 else 0x20
        struct.pack_into('<9H', img, man + 0x60 + REC * k, seg, 0x50, at // 16, 0, size, 1, 0xFFFF, k, len(b) // 16)
        relocs.append((0x60 + REC * k, 0x10))
        files += struct.pack('<HH', 0, seg) + bytes(12) + b
        at += 16 + len(b)
    img[man + 0xA0:man + 0xA0 + len(NAME)] = NAME
    rt = b''.join(struct.pack('<HH', o, s) for o, s in relocs)
    raw = bytearray(struct.pack('<14H', 0x5A4D, 0, 0, len(relocs), 4, 0, 0, 0, 0, 0, 0x0C, 0x10, 0x1C, 0) + rt)
    assert len(raw) <= 0x40
    raw = bytes(raw + bytes(0x40 - len(raw)) + img + files)
    assert is_rtlink(raw) and not is_rtlink(raw[:0x40])
    out, rel = bytearray(img), list(relocs)
    secs, entry = place(out, rel, raw, 0x10, [(0x40, 0x50)])
    assert entry == (0, 7), entry
    assert [(k, a, b) for k, a, b, _, _ in secs] == [(0, 0x20, 0x30), (1, 0x20, 0x32), (2, 0x22, 0x22)], secs
    assert [s[4] for s in secs] == [1, 1, 0]
    assert out[0x300:0x302] == b'\x30\x00' and out[0x320:0x322] == b'\x22\x00' and out[0x220:0x222] == b'\x05\x00'
    assert out[man + 0x20:man + 0x28] == b'\x90\x90\x90\xEA\x04\x00\x30\x00'
    assert out[man + 0x2A:man + 0x32] == b'\x90\x90\x90\xEA\x04\x00\x32\x00'
    assert (0, 0x30) in rel and (0, 0x32) in rel and (0, 0x22) in rel
    print('rtlink: ok')


if __name__ == '__main__':
    _selftest()
