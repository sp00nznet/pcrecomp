"""A rewritten imm8 is read from memory (Lifter(patch_sites8=...)).

Hand-written span routines store bytes into their own instructions: Driver's
Education's rmDGFX.dll patches a shift count (`sar ecx, 0x10`) and the step
of an `adc ah, 1` before each span. The byte in the file is a placeholder;
lifted as a constant, the rasterizer read texels from the wrong place and
faulted. A site makes the operand MEM8(site), the shift count included.

Run: py -3 tools/lift/test_patch_imm8.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import capstone

from generate import LinearInstruction
from lift32 import Lifter


def emit(encoding, sites):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    insn = LinearInstruction(next(iter(md.disasm(encoding, 0x1000))))
    return "\n".join(Lifter(patch_sites8=sites).lift_instruction(insn))


def main():
    bad = 0
    for enc, what in ((b"\xc1\xf9\x10", "sar ecx, 0x10"), (b"\x80\xd4\x01", "adc ah, 1")):
        live = emit(enc, {0x1002})
        if "MEM8(0x00001002u)" not in live:
            print("FAIL %s with a site: no MEM8 read\n%s" % (what, live))
            bad += 1
        if "16u" in live and what.startswith("sar"):
            print("FAIL %s with a site: the placeholder count is still used\n%s" % (what, live))
            bad += 1
        if "MEM8" in emit(enc, set()):
            print("FAIL %s without a site: reads memory" % what)
            bad += 1
    print("FAIL" if bad else "OK", "test_patch_imm8")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
