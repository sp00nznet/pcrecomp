"""The lifted C wraps where the CPU does: no signed arithmetic that can overflow.

A signed overflow is undefined in C, and an optimiser may assume it never
happens: clang without -fwrapv, and MSVC's cl, which has no such switch. The
CPU wraps, and games lean on it (fixed-point products that overflow on
purpose), so imul is lifted as an unsigned multiply (the low half is the same
signed or unsigned), neg as 0u - x, and idiv's dividend is built unsigned.

Run: py -3 tools/lift/test_wrap_arith.py
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import capstone

from generate import LinearInstruction
from lift32 import Lifter


def emit(encoding):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    insn = LinearInstruction(next(iter(md.disasm(encoding, 0x1000))))
    return "\n".join(Lifter().lift_instruction(insn))


CASES = [
    b"\x0f\xaf\xc8",                  # imul ecx, eax
    b"\x0f\xaf\x48\x1c",              # imul ecx, dword ptr [eax + 0x1c]
    b"\x69\xc0\x00\x00\x01\x00",      # imul eax, eax, 0x10000
    b"\x6b\xc9\xf0",                  # imul ecx, ecx, -0x10
    b"\xf7\xd8",                      # neg eax
    b"\xf7\xf9",                      # idiv ecx
]
# int32_t multiplied, negated or shifted left: what may overflow.
BAD = re.compile(r"\(int32_t\)[^;]*\*\s*\(int32_t\)|-\(int32_t\)|\(int32_t\)edx\s*<<")


def main():
    bad = 0
    for enc in CASES:
        c = emit(enc)
        if not c.strip() or BAD.search(c.replace("(int64_t)(int32_t)eax *", "")):
            print("FAIL %s:\n%s" % (enc.hex(), c))
            bad += 1
    print("%s: %d failed" % ("FAIL" if bad else "ok", bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
