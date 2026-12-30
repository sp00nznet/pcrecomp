"""Test the Win16 DOS3Call register ABI and DTA using a synthetic entry.

On Windows with LLVM: python tools/ne/test_dos3call.py
Set RECOMP_CC to the path to clang.exe if it is not on PATH.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import gen_image
from gen_win16_stubs import hand_written
from ne_parse import NEHeader, Segment


API = """#include "cpu.h"
void dispatch_far(CPU *, uint16_t, uint16_t);
int recomp_dispatch_lookup(CPU *, uint16_t, uint16_t);
void KERNEL_DOS3CALL(CPU *);
"""

ENTRY = r'''
#include "runtime_api.h"
#include "recomp_game.h"

const RecompGame recomp_game = { .title = "DOS3Call", .guest_dir = "C:\\TEST" };
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed: %s\n", #x); exit(1); } } while (0)

static void dos(CPU *c, uint8_t ah) {
    uint16_t sp = c->sp;
    c->ah = ah;
    push32(c, 0x00011234);  /* far return address, no stack arguments */
    KERNEL_DOS3CALL(c);
    CHECK(c->sp == sp);
}

int recomp_dispatch_lookup(CPU *c, uint16_t seg, uint16_t off) {
    c->flags |= FLAG_CF;
    dos(c, 0x30);  /* version */
    CHECK(c->al == 5 && !(c->flags & FLAG_CF));

    c->ds = 1; c->dx = 0x100;
    dos(c, 0x1a);  /* set DTA */
    c->es = c->bx = 0;
    dos(c, 0x2f);
    CHECK(c->es == 1 && c->bx == 0x100);

    const char spec[] = "*.MTP";
    for (int i = 0; i < sizeof spec; i++) mem_write8(c, 1, 0x200 + i, spec[i]);
    c->cx = 0; c->dx = 0x200;
    dos(c, 0x4e);  /* FindFirst */
    CHECK(!(c->flags & FLAG_CF));
    const char name[] = "TEST.MTP";
    for (int i = 0; i < sizeof name; i++) CHECK(mem_read8(c, 1, 0x100 + 30 + i) == name[i]);
    dos(c, 0x4f);  /* one match only */
    CHECK((c->flags & FLAG_CF) && c->ax == 0x12);
    puts("Win16 DOS3Call: ok");
    return 1;
}
'''

def main():
    if sys.platform != 'win32':
        print('SKIP (Win16 host requires Windows)')
        return
    host = Path(__file__).resolve().parents[2] / 'runtime' / 'win16' / 'host'
    if 'KERNEL_DOS3CALL' not in hand_written([host], 'unused.c'):
        raise RuntimeError('DOS3Call would use a generated fallback')
    ne = NEHeader(filename='dos3call.exe', cs=1, ss=1, sp=0xfffe, auto_data_seg=1,
                  stack_size=4096, segments=[Segment(1, 0, 0, 1, 65536)])
    ne.seg_base = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / 'game').mkdir()
        (root / 'game' / 'TEST.MTP').write_bytes(b'synthetic')
        gen_image.write([ne], root / 'mem_image.bin', root / 'mem_layout.h')
        (root / 'runtime_api.h').write_text(API)
        (root / 'segments.h').write_text('#include "runtime_api.h"\n')
        (root / 'entry.c').write_text(ENTRY)
        subprocess.run([os.environ.get('RECOMP_CC', 'clang'), '-fuse-ld=lld', '-std=gnu11',
                        '-D_CRT_SECURE_NO_WARNINGS', '-DRECOMP_DATA_DIR="game"',
                        '-I', host.parent, '-I', host, '-I', root, 'entry.c', *sorted(host.glob('*.c')),
                        '-o', 'dos3call.exe', '-luser32', '-lgdi32', '-lwinmm', '-lshell32',
                        '-lcomdlg32', '-lcomctl32', '-lmsimg32'], cwd=root, check=True, timeout=60)
        run = subprocess.run([root / 'dos3call.exe'], cwd=root, timeout=10,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if run.returncode or 'Win16 DOS3Call: ok' not in run.stdout:
            raise RuntimeError(run.stdout or 'synthetic entry did not finish')
        print('Win16 DOS3Call: ok')


if __name__ == '__main__':
    main()
