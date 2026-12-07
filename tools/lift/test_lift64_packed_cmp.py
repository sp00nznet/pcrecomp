"""lift64: cmpXXps/cmpXXpd write a mask in every lane (#222).

SSE_CMP_RE matches the packed forms too, so the scalar branch caught them
first and only lane 0 was written; a mask then ANDed across the register
zeroed vector components (a camera's view matrix tilted).

Run: python3 tools/lift/test_lift64_packed_cmp.py   (needs capstone)
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from lift64_cpu import Lifter


def lift(code):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insn = next(iter(md.disasm(code, 0x140001000)))
    return '\n'.join(Lifter(image_size=0x10000, image_base=0x140000000).translate(insn, set()))


ps = lift(b'\x0f\xc2\xc1\x01')            # cmpltps xmm0, xmm1
pd = lift(b'\x66\x0f\xc2\xc1\x01')        # cmpltpd xmm0, xmm1
ss = lift(b'\xf3\x0f\xc2\xc1\x01')        # cmpltss xmm0, xmm1
assert all('c->xmm[0].u32[%d]' % i in ps for i in range(4)), ps
assert all('c->xmm[0].u64[%d]' % i in pd for i in range(2)), pd
assert 'u32[0]' in ss and 'u32[1]' not in ss, ss
print('test_lift64_packed_cmp: ok')
