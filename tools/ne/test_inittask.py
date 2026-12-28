"""Exercise the Win16 host's InitTask with a synthetic entry and no game.

On Windows with LLVM: python tools/ne/test_inittask.py
Set RECOMP_CC to the path to clang.exe if it is not on PATH.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import gen_image
from ne_parse import NEHeader, Segment


API = """#include "cpu.h"
void dispatch_far(CPU *, uint16_t, uint16_t);
int recomp_dispatch_lookup(CPU *, uint16_t, uint16_t);
void KERNEL_INITTASK(CPU *);
"""

ENTRY = r'''
#include "runtime_api.h"
#include "recomp_game.h"
#include <string.h>

const RecompGame recomp_game = { .title = "InitTask test" };
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed: %s\n", #x); exit(1); } } while (0)

extern char recomp_guest_cmdline[];

static void startup(CPU *c, const char *cmd) {
    const uint16_t ds = RECOMP_AUTO_DATA_SEG, sp = c->sp;
    size_t len = strlen(cmd);
    memset(c->mem + c->sel_base[ds] + 0x80, 0x5a, 128);
    strcpy(recomp_guest_cmdline, cmd);
    push32(c, 0);
    KERNEL_INITTASK(c);
    CHECK(c->ax && c->di == ds && c->sp == sp);
    CHECK(c->si == 0 && c->dx == 1 && c->cx == 4096 && c->bp == 0);
    for (int i = 0x80; i < 0x100; ++i)
        CHECK(mem_read8(c, ds, i) == 0x5a);
    CHECK(c->es && c->es != ds);
    CHECK(c->bx == (len ? 0x81 : 0x80));
    CHECK(mem_read8(c, c->es, 0x80) == len);
    const char *tail = (const char *)c->mem + c->sel_base[c->es] + c->bx;
    CHECK(!memcmp(tail, cmd, len + 1));
    CHECK(tail[len + 1] == '\r');
}

int recomp_dispatch_lookup(CPU *c, uint16_t seg, uint16_t off) {
    startup(c, "");
    startup(c, "/c");
    startup(c, "/s");

    /* No heap space for a PSP. Startup must report failure and return. */
    uint16_t sp = c->sp;
    uint32_t end = c->heap_end;
    c->heap_end = c->heap_next;
    push32(c, 0);
    KERNEL_INITTASK(c);
    c->heap_end = end;
    CHECK(!c->ax && c->sp == sp);
    CHECK(mem_read8(c, RECOMP_AUTO_DATA_SEG, 0x80) == 0x5a);
    puts("InitTask: ok");
    return 1;
}
'''


def main():
    if sys.platform != 'win32':
        print('SKIP (Win16 host requires Windows)')
        return
    host = Path(__file__).resolve().parents[2] / 'runtime' / 'win16' / 'host'
    ne = NEHeader(filename='inittask.exe', cs=1, ss=1, sp=0xfffe, auto_data_seg=1,
                  stack_size=4096, segments=[Segment(1, 0, 0, 1, 65536)])
    ne.seg_base = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        gen_image.write([ne], root / 'mem_image.bin', root / 'mem_layout.h')
        (root / 'runtime_api.h').write_text(API)
        (root / 'segments.h').write_text('#include "runtime_api.h"\n')
        (root / 'entry.c').write_text(ENTRY)
        subprocess.run([os.environ.get('RECOMP_CC', 'clang'), '-fuse-ld=lld', '-std=gnu11',
                        '-D_CRT_SECURE_NO_WARNINGS', '-DRECOMP_DATA_DIR="game"',
                        '-I', host.parent, '-I', host, '-I', root, 'entry.c', *sorted(host.glob('*.c')),
                        '-o', 'inittask.exe', '-luser32', '-lgdi32', '-lwinmm', '-lshell32',
                        '-lcomdlg32', '-lcomctl32', '-lmsimg32'], cwd=root, check=True, timeout=60)
        run = subprocess.run([root / 'inittask.exe'], cwd=root, check=True, timeout=10,
                             stdout=subprocess.PIPE, text=True)
        if 'InitTask: ok' not in run.stdout:
            raise RuntimeError('synthetic entry did not finish')
        print('InitTask: ok')


if __name__ == '__main__':
    main()
