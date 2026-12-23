"""`Lifter(computed_ret=True)` for 16-bit code: a near `ret` is a computed jump.

Hand-written 16-bit asm uses `push continuation; ...; ret` the way lift32's
DOS mode sees `push x; ret`: the popped offset is where control goes, inside
the function's code segment, not a return to the C caller. Lifted as a plain
`cpu->sp += 2; return;` the continuation was lost and the enclosing C frame
returned early.

With the option, a near `ret` pops its IP and, unless that word is the dummy
`0xFFFF` call sentinel (or the `0` some hand-written call sites push), dispatches
to it in this function's code segment (`SEG_xxxx` when `_CODE_SEG` is set,
else `cpu->cs`). `ret imm16` pops the argument bytes too before dispatching.
Without the option, output is unchanged.

Run: py -3 tools/lift/test_lift16_computed_ret.py   (needs gcc/clang/cc or $RECOMP_CC)
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
RUNTIME = os.path.normpath(os.path.join(HERE, '..', '..', 'runtime'))
sys.path.insert(0, os.path.join(HERE, '..', 'disasm'))
sys.path.insert(0, HERE)

from decode16 import Decoder  # noqa: E402
import lift16                  # noqa: E402


def lift(name, code, computed_ret=False, code_seg='0040'):
    d = Decoder(bytes(code), 0)
    insns = []
    while d.pos < len(code):
        ins = d.decode_one()
        if ins is None:
            break
        insns.append(ins)
    old = lift16._CODE_SEG
    lift16._CODE_SEG = code_seg
    try:
        return lift16.Lifter(computed_ret=computed_ret).lift_function(name, insns, 0)
    finally:
        lift16._CODE_SEG = old


def compiler():
    if os.environ.get('RECOMP_CC'):
        return [os.environ['RECOMP_CC']]
    for c in ('gcc', 'clang', 'cc'):
        try:
            subprocess.run([c, '--version'], capture_output=True, check=True)
            return [c]
        except (OSError, subprocess.CalledProcessError):
            pass
    sys.exit('no C compiler: put gcc/clang on PATH or set RECOMP_CC')


def main():
    bad = 0

    # Default off: exactly the old plain-return stack adjustment.
    off_ret = lift('f_off_ret', b'\xC3')
    off_ret8 = lift('f_off_ret8', b'\xC2\x08\x00')
    if 'cpu->sp += 2; return;' not in off_ret or 'recomp_dispatch' in off_ret:
        print('FAIL default-off ret changed:\n' + off_ret)
        bad += 1
    if 'cpu->sp += 0xA; return;' not in off_ret8 or 'recomp_dispatch' in off_ret8:
        print('FAIL default-off ret 8 changed:\n' + off_ret8)
        bad += 1

    # Option on: pop, check sentinels, dispatch in the code segment constant.
    on_ret = lift('f_on_ret', b'\xC3', computed_ret=True)
    for want in ('pop16(cpu)', '_rt != 0xFFFF && _rt != 0',
                 'recomp_dispatch(cpu, SEG_0040, _rt)', 'return;'):
        if want not in on_ret:
            print('FAIL computed ret missing %r:\n%s' % (want, on_ret))
            bad += 1
    if 'cpu->sp += 2; return;' in on_ret:
        print('FAIL computed ret kept the plain return:\n' + on_ret)
        bad += 1

    on_ret8 = lift('f_on_ret8', b'\xC2\x08\x00', computed_ret=True)
    if ('cpu->sp += 0x8;' not in on_ret8
            or 'recomp_dispatch(cpu, SEG_0040, _rt)' not in on_ret8
            or 'cpu->sp += 0xA; return;' in on_ret8):
        print('FAIL computed ret 8 does not pop its arguments:\n' + on_ret8)
        bad += 1

    # No code segment constant: dispatch through the live cpu->cs.
    no_seg = lift('f_no_seg', b'\xC3', computed_ret=True, code_seg=None)
    if 'recomp_dispatch(cpu, cpu->cs, _rt)' not in no_seg:
        print('FAIL computed ret with no code segment constant:\n' + no_seg)
        bad += 1

    # Compile the lifted code against recomp16's CPU and run the shapes.
    src = [
        '#include <stdio.h>',
        '#include <stdint.h>',
        '#include <string.h>',
        '#define SEG_0040 0x40',
        '#include "recomp16/cpu.h"',
        'static unsigned d_seg, d_off, d_calls;',
        'static void recomp_dispatch(CPU *cpu, uint16_t seg, uint16_t off)',
        '{ (void)cpu; d_seg = seg; d_off = off; d_calls++; }',
        lift('f_ret', b'\xC3', computed_ret=True),
        lift('f_push_ret', b'\x50\xC3', computed_ret=True),       # push ax; ret
        lift('f_ret8', b'\xC2\x08\x00', computed_ret=True),
        lift('f_off_push_ret', b'\x50\xC3'),                     # default off
        'static uint8_t mem[MEM_SIZE];',
        'static int bad;',
        'static void check(int ok, const char *what)',
        '{ if (!ok) { printf("FAIL %s\\n", what); bad++; } }',
        'int main(void) {',
        '    CPU c; memset(&c, 0, sizeof c); c.mem = mem; c.ss = 0;',
        '    memset(mem, 0, sizeof mem); c.sp = 0x200;',
        '    mem_write16(&c, 0, 0x200, 0xFFFF); d_calls = 0;',
        '    f_ret(&c);',
        '    check(d_calls == 0 && c.sp == 0x202, "sentinel ret returns to C");',
        '    memset(mem, 0, sizeof mem); c.sp = 0x300; c.ax = 0x1234u;',
        '    d_calls = d_seg = d_off = 0;',
        '    f_push_ret(&c);',
        '    check(d_calls == 1 && d_seg == 0x40 && d_off == 0x1234 && c.sp == 0x300,',
        '          "push; ret dispatches the pushed offset in CS");',
        '    memset(mem, 0, sizeof mem); c.sp = 0x400;',
        '    mem_write16(&c, 0, 0x400, 0x2345); d_calls = d_seg = d_off = 0;',
        '    f_ret8(&c);',
        '    check(d_calls == 1 && d_seg == 0x40 && d_off == 0x2345 && c.sp == 0x40A,',
        '          "ret 8 pops arguments before dispatching");',
        '    memset(mem, 0, sizeof mem); c.sp = 0x500;',
        '    mem_write16(&c, 0, 0x500, 0xFFFF); d_calls = 0;',
        '    f_ret8(&c);',
        '    check(d_calls == 0 && c.sp == 0x50A, "ret 8 sentinel returns to C");',
        '    memset(mem, 0, sizeof mem); c.sp = 0x600; c.ax = 0x1234u; d_calls = 0;',
        '    f_off_push_ret(&c);',
        '    check(d_calls == 0 && c.sp == 0x600, "default off keeps push; ret a return");',
        '    return bad ? 1 : 0;',
        '}',
    ]
    with tempfile.TemporaryDirectory() as tmp:
        c_path, exe = os.path.join(tmp, 't.c'), os.path.join(tmp, 't.exe')
        open(c_path, 'w').write('\n'.join(src))
        r = subprocess.run(compiler() + ['-O1', '-I', RUNTIME, c_path, '-o', exe],
                           capture_output=True, text=True)
        if r.returncode:
            print(r.stderr[:3000])
            sys.exit('the lifted computed returns did not compile')
        run = subprocess.run([exe], capture_output=True, text=True)
        if run.stdout.strip():
            print(run.stdout.rstrip())
        if run.returncode:
            bad += 1

    print('computed_ret (16-bit): %s' % ('FAIL' if bad else 'ok'))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
