"""A rewritten ModRM byte picks a mov's source at run time (Lifter(patch_regs=...)).

Interplay's movie decoder (Virtual Pool) draws a block of four colors by storing
ModRM bytes into a run of `mov ax, bx`, `mov al, bl` and `mov [ebp], ebx`: C3h
reads bx, C2h dx, C1h cx, C5h bp. Lifted as in the file, every pixel was the
first color. Each expression is evaluated here for the bytes the decoder stores.

Run: py -3 tools/lift/test_patch_regs.py
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import capstone

from generate import LinearInstruction
from lift32 import Lifter

REGS = dict(eax=0x0A0B, ecx=0x1A1B, edx=0x2A2B, ebx=0x3A3B, esp=0x4A4B, ebp=0x5A5B, esi=0x6A6B, edi=0x7A7B)


def emit(encoding, sites):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    return "\n".join(Lifter(patch_regs=sites).lift_instruction(LinearInstruction(next(iter(md.disasm(encoding, 0x1000))))))


def source(line, modrm):
    """The value the C line picks with this ModRM byte in memory."""
    expr = line[line.index('(MEM8') if '(MEM8' in line else len(line):].split(';')[0]
    while expr.count(')') > expr.count('('):
        expr = expr[:expr.rindex(')')]
    terms = re.findall(r'== (\d) \? (\S+) : ', expr)
    last = re.search(r'.* : (\S+?)\)*$', expr)[1]
    last += ')' * (last.count('(') - last.count(')'))
    n = (modrm >> 3 if '>> 3' in expr else modrm) & 7
    pick = dict((int(k), v) for k, v in terms).get(n, last)
    return eval(pick, {'LO8': lambda r: r & 255, 'HI8': lambda r: r >> 8}, REGS)


CASES = [   # encoding, where its ModRM byte is, [(the byte stored, the source's value)]
    (b"\x66\x8b\xc3", 0x1002, [(0xC3, 0x3A3B), (0xC2, 0x2A2B), (0xC1, 0x1A1B), (0xC5, 0x5A5B), (0xC7, 0x7A7B)]),
    (b"\x8a\xc3", 0x1001, [(0xC3, 0x3B), (0xC7, 0x3A), (0xC1, 0x1B), (0xC5, 0x1A)]),
    (b"\x8b\xc3", 0x1001, [(0xC3, 0x3A3B), (0xC5, 0x5A5B)]),
    (b"\x89\x5d\x04", 0x1001, [(0x5D, 0x3A3B), (0x45, 0x0A0B), (0x4D, 0x1A1B), (0x55, 0x2A2B)]),
]


def main():
    bad = 0
    for enc, site, want in CASES:
        live = emit(enc, {site})
        for modrm, value in want:
            got = source(live, modrm) if "MEM8(0x%08Xu)" % site in live else None
            if got != value:
                print("FAIL %s with %02X stored: %s, not %X\n%s" % (enc.hex(), modrm, got, value, live))
                bad += 1
        if "MEM8(" in emit(enc, set()):
            print("FAIL %s without a site: reads its own code" % enc.hex())
            bad += 1
    if "MEM8(0x00001001u)" in emit(b"\x8b\x03", {0x1001}):      # mov eax, [ebx]: a load is left alone
        print("FAIL a load took the patched register")
        bad += 1
    print("FAIL" if bad else "OK", "test_patch_regs")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
