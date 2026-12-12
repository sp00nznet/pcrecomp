"""lift64: sqrtpd, roundss/roundsd (SSE4.1) and tzcnt (BMI1), compiled and run.

Project Zomboid's PZBullet64 has 181 sqrtpd; its STL and Bullet reach
roundsd/roundss once the CPU reports SSE4.1, and tzcnt sits in MSVC's
string routines. They were RECOMP_TODO, so the host masked cpuid and
emulated them in its TODO handler.

Each case lifts one instruction with Lifter.translate, runs the C from a set
register state (built with the host C compiler against cpu64.h) and compares
with the result computed here from the instruction's definition.

Run: python3 tools/lift/test_lift64_round_tzcnt.py   (needs capstone and cc)
"""

import math
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from lift64_cpu import Lifter

RUNTIME = os.path.join(HERE, '..', '..', 'runtime', 'recomp64_cpu')


def lift(code):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insn = next(iter(md.disasm(code, 0x140001000)))
    lines = Lifter(image_size=0x10000, image_base=0x140000000).translate(insn, set())
    text = '\n'.join(lines)
    assert 'RECOMP_TODO' not in text, (insn.mnemonic, insn.op_str, text)
    return text


def tz(v, bits):
    v &= (1 << bits) - 1
    if not v:
        return bits
    n = 0
    while not (v >> n) & 1:
        n += 1
    return n


def f32(x):
    return struct.unpack('<f', struct.pack('<f', x))[0]


def rnd(x, mode):
    if mode == 0:
        r = float(round(x))             # Python rounds half to even, as RN does
    else:
        r = float([None, math.floor, math.ceil, math.trunc][mode](x))
    return math.copysign(0.0, x) if r == 0 else r


def d64(x):
    return '%x' % struct.unpack('<Q', struct.pack('<d', x))[0]


def d32(x):
    return '%x' % struct.unpack('<I', struct.pack('<f', x))[0]


PR64 = 'printf("%llx %llx\\n", (unsigned long long)c->xmm[0].u64[0], (unsigned long long)c->xmm[0].u64[1]);'


def main():
    cases = []       # (C body, printf of results, expected text)
    # tzcnt at three widths; a zero source gives the width and CF=1; the
    # 32-bit form clears the destination's high half.
    for v in (0, 1, 0x80, 0x80000000, 0xFFFFFFFF00000000, 0x10000):
        for enc, bits in ((b'\xf3\x48\x0f\xbc\xc1', 64), (b'\xf3\x0f\xbc\xc1', 32), (b'\x66\xf3\x0f\xbc\xc1', 16)):
            n = tz(v, bits)
            old = 0xAAAABBBBCCCCDDDD
            rax = n if bits == 64 else n if bits == 32 else (old & ~0xFFFF) | n
            body = 'c->rax = 0x%XULL; c->rcx = 0x%XULL; %s' % (old, v, lift(enc))
            cases.append((body, 'printf("%llx %d %d\\n", (unsigned long long)c->rax, (int)c->cf, (int)c->zf);',
                          '%x %d %d' % (rax, int(v & ((1 << bits) - 1) == 0), int(n == 0))))
    # sqrtpd: both lanes
    for a, b in ((4.0, 2.25), (0.0, 1e300), (2.0, 81.0)):
        body = ('c->xmm[1].f64[0] = %r; c->xmm[1].f64[1] = %r; %s' % (a, b, lift(b'\x66\x0f\x51\xc1')))
        cases.append((body, PR64, '%s %s' % (d64(math.sqrt(a)), d64(math.sqrt(b)))))
    # roundsd / roundss, each mode, and imm bit 2 (MXCSR.RC, here round-down)
    for x in (2.5, -2.5, 3.5, -0.4, 1.7, -1.7):
        for imm in (0, 1, 2, 3, 8 | 1, 4):
            mode = 1 if imm & 4 else imm & 3
            want = rnd(x, mode)
            body = ('c->mxcsr = 0x1F80 | (1u << 13); c->xmm[0].f64[1] = 7.0; c->xmm[1].f64[0] = %r; %s'
                    % (x, lift(b'\x66\x0f\x3a\x0b\xc1' + bytes([imm]))))
            cases.append((body, PR64, '%s %s' % (d64(want), d64(7.0))))
            body = ('c->mxcsr = 0x1F80 | (1u << 13); c->xmm[0].f32[1] = 5.0f; c->xmm[1].f32[0] = %rf; %s'
                    % (f32(x), lift(b'\x66\x0f\x3a\x0a\xc1' + bytes([imm]))))
            cases.append((body, 'printf("%x %x\\n", c->xmm[0].u32[0], c->xmm[0].u32[1]);',
                          '%s %s' % (d32(rnd(f32(x), mode)), d32(5.0))))

    src = ['#include <stdio.h>', '#include <math.h>', '#include "cpu64.h"', 'int main(void) {']
    for body, pr, _ in cases:
        src.append('{ static CPU cpu; CPU *c = &cpu; %s\n %s }' % (body, pr))
    src.append('return 0; }')
    with tempfile.TemporaryDirectory() as t:
        c_path, exe = os.path.join(t, 't.c'), os.path.join(t, 't')
        open(c_path, 'w').write('\n'.join(src) + '\n')
        subprocess.check_call([os.environ.get('CC', 'cc'), '-O1', '-I', RUNTIME, c_path, '-o', exe, '-lm'])
        out = subprocess.check_output([exe]).decode().split('\n')
    bad = 0
    for (body, _, want), got in zip(cases, out):
        if got.strip() != want:
            bad += 1
            print('FAIL: want %s got %s\n  %s' % (want, got.strip(), body.split(';')[-2][:120]))
    print('test_lift64_round_tzcnt: %d cases, %d failed' % (len(cases), bad))
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
