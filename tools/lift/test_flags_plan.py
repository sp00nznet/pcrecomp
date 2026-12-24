"""flags_plan.py on lifted code that runs: same answers, and the check catches a bad drop.

A callee that answers in a flag, and callers that read it by `adc`, `jb`, `inc`
then `jb`, `rcl`, `jz` and `pushfd`, or do not read it at all, are lifted and run
as they are, planned, and planned with every hand-over then dropped by force.
The first two must agree. The last must be reported by RECOMP_FLAGS_CHECK in each
caller that reads, the carry alone included, and in no other.

Needs a C compiler ($RECOMP_CC, or cl, clang-cl, clang, gcc or cc on PATH).
Run: py -3 tools/lift/test_flags_plan.py
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capstone  # noqa: E402

import flags_plan  # noqa: E402
from generate import lift_function_linear, linear_disassemble_function  # noqa: E402
from lift32 import Lifter  # noqa: E402
from test_signed_cmp import GLOBALS, HEADERS  # noqa: E402

CALLEE = 0x401000
CALLERS = {                       # after `call CALLEE`: carry set, ZF set
    0x401100: ('adc', '83D000 C3'),                 # adc eax, 0
    0x401200: ('jb', '7203 6A00 58 40 C3'),         # jb over push 0; pop eax
    0x401300: ('inc, jb', '41 7203 6A00 58 40 C3'),
    0x401400: ('rcl', 'D1D0 C3'),                   # rcl eax, 1
    0x401500: ('jz', '7403 6A00 58 40 C3'),
    0x401600: ('pushfd', '9C 58 83E041 C3'),        # and eax, CF | ZF
    0x401700: ('no read', '83C005 C3'),
}
QUIET = {0x401700}
KEEPS = {0x401300: {CALLEE: 0xF}}    # lifted as LIFT32_ABI does: RECOMP_CALL_K(sub_00401000, 0xFu)


def lift(va, code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    insns, leaders = linear_disassemble_function(md, code, va, va, va + len(code))
    lifter = Lifter()
    lifter.abi_keep = KEEPS.get(va, {})
    return lift_function_linear(lifter, 'sub_%08X' % va, insns, leaders, va)


def main():
    flags_plan.selftest()
    bodies = [lift(CALLEE, bytes.fromhex('31C9 F9 C3'))]              # xor ecx, ecx; stc; ret
    for va, (_, code) in CALLERS.items():
        call = b'\xE8' + (CALLEE - va - 5 & 0xFFFFFFFF).to_bytes(4, 'little')
        bodies.append(lift(va, call + bytes.fromhex(code)))
    decls = ''.join('void sub_%08X(void);\n' % v for v in [CALLEE, *CALLERS])
    host = 'static uint32_t stack[64];\nint main(void) {\n    g_mem_base = (ptrdiff_t)stack - 0x1000;\n' + ''.join(
        '    g_esp = 0x1080; g_eax = 7; g_ecx = 5; sub_%08X(); printf("%%X %%X\\n", g_eax, g_esp);\n' % v
        for v in CALLERS) + '    return 0;\n}\n'
    tried = [os.environ.get('RECOMP_CC'), 'cl', 'clang-cl', 'clang', 'gcc', 'cc']
    ccs = [p for p in (shutil.which(n) for n in tried if n) if p]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        def path(kind):
            return os.path.join(d, kind, 'recomp_0000.c')

        text = '#define RECOMP_GENERATED_CODE\n#include "recomp_types.h"\n' + decls + '\n'.join(bodies)
        for kind in ('plain', 'planned'):
            os.mkdir(os.path.join(d, kind))
            with open(path(kind), 'w', newline='') as f:
                f.write(text)
        # nothing exported, no address taken: only the direct calls count
        plan = flags_plan.Plan()
        plan.read(path('planned'))
        plan.solve(set(), set())
        plan.rewrite()
        plan.write()
        with open(path('planned')) as f:
            planned = f.read()
        assert planned.count('RECOMP_CALL_F(') == len(CALLERS) and 'RECOMP_CALL_F(sub_00401000, 0xFu)' in planned, planned
        assert 'RECOMP_FLAGS_DROP(); esp' in planned and 'RECOMP_FLAGS_OUT(); esp' in planned
        os.mkdir(os.path.join(d, 'forced'))
        with open(path('forced'), 'w') as f:
            f.write(planned.replace('RECOMP_FLAGS_OUT(); esp', 'RECOMP_FLAGS_DROP(); esp'))

        def build(cc, kind, defs):
            with open(path(kind)) as f:
                body = f.read()
            src, exe = os.path.join(d, 't.c'), os.path.join(d, 't.exe')
            with open(src, 'w') as f:
                f.write(body.replace(decls, decls + GLOBALS, 1) + host)
            if os.path.splitext(os.path.basename(cc))[0].lower() in ('cl', 'clang-cl'):
                cmd = [cc, '/nologo', '/w', '/O2', '/I' + HEADERS, *('/D' + x for x in defs), src, '/Fe' + exe, '/Fo' + d + '\\']
            else:
                cmd = [cc, '-w', '-O2', '-fno-strict-aliasing', '-I' + HEADERS, *('-D' + x for x in defs), src, '-o', exe, '-lm']
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode:
                return r.stdout + r.stderr, None
            r = subprocess.run([exe], capture_output=True, text=True, timeout=30)
            return r.stdout, sorted({int(v, 16) for v in re.findall(r'FLAGS: dropped flags read in sub_(\w+)', r.stderr)})

        for cc in ccs:
            want, got = build(cc, 'plain', [])
            if got is None and 'stdlib.h' in want and cc != ccs[-1]:
                continue                     # clang-cl or cl outside a Visual Studio prompt
            assert got == [], want
            assert want.split('\n')[:2] == ['8 1084', '8 1084'], want
            for defs in ([], ['RECOMP_LOCAL_REGS'], ['RECOMP_FLAGS_CHECK'], ['RECOMP_FLAGS_CHECK', 'RECOMP_LOCAL_REGS']):
                assert build(cc, 'planned', defs) == (want, []), defs
                _, got = build(cc, 'forced', defs)
                assert got == (sorted(set(CALLERS) - QUIET) if 'RECOMP_FLAGS_CHECK' in defs else []), (defs, got)
            print('test_flags_plan: ok (%s)' % os.path.basename(cc))
            return 0
    print('test_flags_plan: ok (no C compiler, only the plan)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
