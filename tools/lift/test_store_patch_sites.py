"""drive32.store_patch_sites finds operands the code rewrites, and lift32 reads them live.

    mov [0x1010], eax      ; patches the disp32 of the load below
    mov [0x1016], eax      ; patches the imm32 of the add below
    mov ecx, [0x12345678]  ; at 0x100E, disp at 0x1010
    add ecx, 0x11223344    ; at 0x1014, imm at 0x1016
    mov [0x2000], eax      ; outside the span: not a site

Alpha Centauri's _SELFMOD renderer is this pattern, 292 times.
Run: py -3 tools/lift/test_store_patch_sites.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'pe'))

import capstone

from drive32 import store_patch_sites
from generate import LinearInstruction
from lift32 import Lifter

CODE = (b'\x90\x90\x90\x90' + b'\xa3\x10\x10\x00\x00' + b'\xa3\x16\x10\x00\x00'
        + b'\x8b\x0d\x78\x56\x34\x12' + b'\x81\xc1\x44\x33\x22\x11' + b'\xa3\x00\x20\x00\x00')


def main():
    sites = store_patch_sites(CODE, 0x1000)
    assert sites == {0x1010, 0x1016}, sorted(map(hex, sites))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    lf = Lifter(patch_sites=sites)
    c = '\n'.join('\n'.join(lf.lift_instruction(LinearInstruction(i))) for i in md.disasm(CODE[14:26], 0x100E))
    assert 'MEM32(0x00001010u)' in c and 'MEM32(0x00001016u)' in c, c
    print('ok')


if __name__ == '__main__':
    main()
