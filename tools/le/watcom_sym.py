"""
watcom_sym.py - the symbols a Watcom linker left at the end of an executable

`wlink debug all` (and wcl386 -d1/-d2) appends a WATCOM debug section after the
program, whatever its format: MZ, LE, LX, NE or PE. Some retail games shipped
with it. Its global symbol table names every public and static function and
variable with the object file each came from, which gives a lift its function
starts and the host its addresses by name.

The section ends the file: a 14-byte trailer (signature 8386h, versions, the
sizes of the language and segment tables, and the size of the whole), then,
counted back from there, those two tables and one header with the offsets of
the module, symbol and address tables.

    symbols(data) -> [Symbol(seg, off, module, kind, name)], or [] without one
    kind: STATIC 1, DATA 2, CODE 4 (bits; 0 on symbols of version 2 linkers)
    seg counts from 1: an LE's object, a PE's section

Usage:
    python watcom_sym.py MAIN.EXE        # prints them, by address
"""

import struct
import sys
from collections import namedtuple

STATIC, DATA, CODE = 1, 2, 4
SIGNATURE = 0x8386
Symbol = namedtuple("Symbol", "seg off module kind name")


def symbols(data):
    if len(data) < 14:
        return []
    sig, major, _, _, _, lang, seg, size = struct.unpack("<H4BHHI", data[-14:])
    if sig != SIGNATURE:
        return []
    base = len(data) - size
    head = base + lang + seg
    if base < 0 or major not in (2, 3) or head + 18 > len(data) - 14:
        raise ValueError("bad Watcom debug trailer (version %d, %d bytes)" % (major, size))
    mods_at, syms_at, addrs_at = struct.unpack_from("<3I", data, head)
    if not mods_at <= syms_at <= addrs_at <= len(data) - 14 - head:
        raise ValueError("bad Watcom debug section header")

    def text(p, end):
        """A counted string, inside its table."""
        if p >= end or p + 1 + data[p] > end:
            raise ValueError("Watcom debug table cut short at %#x" % p)
        return data[p + 1:p + 1 + data[p]].decode("latin-1"), p + 1 + data[p]

    mods, p, end = [], head + mods_at, head + syms_at
    while p < end:                       # language, three demand links of 6 bytes, name
        name, p = text(p + 20, end)
        mods.append(name)
    out, p, end = [], head + syms_at, head + addrs_at
    fixed = "<IHHB" if major == 3 else "<IHH"
    while p < end:
        if p + struct.calcsize(fixed) >= end:
            raise ValueError("Watcom debug table cut short at %#x" % p)
        off, sg, mod, *kind = struct.unpack_from(fixed, data, p)
        name, p = text(p + struct.calcsize(fixed), end)
        out.append(Symbol(sg, off, mods[mod] if mod < len(mods) else "", kind[0] if kind else 0, name))
    return out


def main():
    with open(sys.argv[1], "rb") as f:
        syms = symbols(f.read())
    for s in sorted(syms):
        print("%d:%08X %-4s %-40s %s" % (s.seg, s.off, "code" if s.kind & CODE else "data", s.name, s.module))
    return 0 if syms else "no Watcom debug section"


if __name__ == "__main__":
    sys.exit(main())
