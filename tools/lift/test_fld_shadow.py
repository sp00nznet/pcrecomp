"""fld st(i) and fcmovcc copy st(i)'s fild shadow (g_st_i64) with its value.

Watcom's memset loads its 8-byte pattern with fild qword, then stores it with
`fld st(0); fistp qword` in a loop. A double keeps 53 bits, so without the
shadow the copy wrote 0x0C0C0C0C0C0C0C00 for a 0x0C fill.

Run: py -3 tools/lift/test_fld_shadow.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import capstone

from generate import LinearInstruction
from lift32 import Lifter

CASES = (                       # encodings, what the last one must emit
    ((bytes((0xD9, 0xC0)),), 'g_st_i64[0] = _s'),                  # fld st(0)
    ((bytes((0xD9, 0xC3)),), 'int64_t _s = g_st_i64[3]'),          # fld st(3)
    ((bytes((0xDF, 0xE9)), bytes((0xDB, 0xC1))), 'g_st_i64[0] = g_st_i64[1]'),  # fucomip; fcmovnb st(1)
)


def main():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    bad = 0
    for encs, want in CASES:
        lf = Lifter()
        lines = []
        for b in encs:
            lines += lf.lift_instruction(LinearInstruction(next(iter(md.disasm(b, 0x1000)))))
        out = "\n".join(lines)
        if "UNIMPLEMENTED" in out or want not in out:
            print("FAIL %s: want %r in\n%s" % (encs[-1].hex(), want, out))
            bad += 1
    print("fld shadow: %s" % ("FAIL" if bad else "ok"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
