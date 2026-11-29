#!/usr/bin/env python3
"""ail32.py - a Miles AIL/32 sound driver (`*.DLL`), laid out for lifting.

AIL/32 (Miles Design, 1991-93) is the 32-bit DOS-extender edition of the
Audio Interface Library: a game links its API and loads a card's driver from
a file at run time (A32ADLIB.DLL for an AdLib's FM chip, A32SBDG.DLL for a
Sound Blaster's digital sound; Syndicate ships them as GAMEFM.DLL and
GAMEDG.DLL). A driver is a one-object LX "DLL" with 32-bit offset fixups
only; the API's own loader (DLL_load, from Miles' DLLLOAD.C) copies the
object to the start of the buffer it allocates and applies the fixups there.
So a driver loaded at `base` is exactly `LEImage.build(base)`.

The API calls a driver through the table its first dword points at:
(function number, address) pairs, up to a number of -1. The rest of its
entries are interrupt handlers it installs itself, `mov r32, offset handler`
(the digital driver's IRQ handlers): an immediate fixup whose target follows
a ret, iret or padding.

    img, entries = ail32.driver(open('GAMEFM.DLL', 'rb').read(), 0x08000000)

A host has the game's DLL_load put the driver at `base` (its dest argument,
with DLLMEM_ALLOC cleared), where the lifted copy expects it. Part of the
pcrecomp toolbox; docs/DOS32.md, "Code loaded at run time".
"""
import struct

from le_parse import LEImage

_AFTER_CODE = (0xC3, 0xCB, 0xCF, 0x90, 0xCC)   # ret, retf, iret, nop, int3


def driver(data, base):
    """(image, entries): the driver as its loader lays it out at `base`, and
    the addresses its code is entered at, sorted."""
    le = LEImage(data)
    if le.nobj != 1:
        raise ValueError('ail32: an AIL/32 driver has one object, this has %d' % le.nobj)
    img, lo, objs, relocs = le.build(base)
    u32 = lambda a: struct.unpack_from('<I', img, a - base)[0]
    if img[4:8] != b'Copy':
        raise ValueError('ail32: no AIL/32 driver header (its copyright) at +4')
    ents, t = set(), u32(base)
    while u32(t) != 0xFFFFFFFF:
        ents.add(u32(t + 4))
        t += 8
    for r in relocs:
        op = img[r['at'] - base - 1]
        if (0xB8 <= op <= 0xBF or op == 0x68) and img[r['target'] - base - 1] in _AFTER_CODE:
            ents.add(r['target'])
    return bytes(img), sorted(e for e in ents if base <= e < base + len(img))


if __name__ == '__main__':
    import sys
    for path in sys.argv[1:]:
        img, ents = driver(open(path, 'rb').read(), 0)
        print('%s: %d bytes, %d entries: %s' % (path, len(img), len(ents), ' '.join('%X' % e for e in ents)))
