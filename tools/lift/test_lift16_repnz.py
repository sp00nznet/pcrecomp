"""lift16: `repnz movsw` repeats like `rep movsw` (the CPU ignores ZF for
movs/stos/ins/outs), and an iret lifted with iret_frame writes cpu->ret_ip,
which the recomp16 CPU has. MSC 5.1's strcpy is `repnz movsw`; lifted as one
move it cut Stunts' driver name short.

Run: py -3 tools/lift/test_lift16_repnz.py
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, '..', 'disasm'))

from decode16 import Decoder
from lift16 import Lifter


def lift(code, iret_frame=False):
    d = Decoder(code, 0)
    insts = []
    while d.pos < len(code):
        insts.append(d.decode_one())
    lf = Lifter(known_funcs={0: 'fn_00000'})
    lf.iret_frame = iret_frame
    return lf.lift_function('fn_00000', insts, 0, entry_addr=0)


def main():
    for code in (b'\xf2\xa5\xc3', b'\xf3\xa5\xc3', b'\xf2\xaa\xc3'):   # repnz movsw, rep movsw, repnz stosb
        out = lift(code)
        assert 'while (cpu->cx != 0)' in out, out
    assert 'cpu->ret_ip = pop16(cpu)' in lift(b'\xcf', iret_frame=True)
    cpu_h = open(os.path.join(HERE, '..', '..', 'runtime', 'recomp16', 'cpu.h')).read()
    assert 'ret_ip;' in cpu_h, 'runtime/recomp16/cpu.h has no ret_ip'
    print('test_lift16_repnz: ok')


if __name__ == '__main__':
    main()
