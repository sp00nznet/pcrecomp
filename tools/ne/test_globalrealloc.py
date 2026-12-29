"""Exercise the Win16 host's global heap with a synthetic entry and no game.

On Windows with LLVM: python tools/ne/test_globalrealloc.py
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
void KERNEL_GLOBALALLOC(CPU *);
void KERNEL_GLOBALREALLOC(CPU *);
void KERNEL_GLOBALFREE(CPU *);
void KERNEL_GLOBALSIZE(CPU *);
void KERNEL_GLOBALLOCK(CPU *);
"""

ENTRY = r'''
#include "runtime_api.h"
#include "recomp_game.h"
const RecompGame recomp_game = { .title = "GlobalReAlloc test" };
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed: %s\n", #x); exit(1); } } while (0)

static uint16_t alloc_block(CPU *c, uint32_t size) {
    push16(c, 2); push32(c, size); push32(c, 0);
    KERNEL_GLOBALALLOC(c);
    return c->ax;
}
static uint16_t grow(CPU *c, uint16_t h, uint32_t size) {
    push16(c, h); push32(c, size); push16(c, 2); push32(c, 0);
    KERNEL_GLOBALREALLOC(c);
    return c->ax;
}

int recomp_dispatch_lookup(CPU *c, uint16_t seg, uint16_t off) {
    uint16_t sp = c->sp, h = alloc_block(c, 4096), other = alloc_block(c, 16);
    CHECK(h && other);
    uint32_t old_base = c->sel_base[h];
    mem_write16(c, h, 4094, 0xcafe);
    mem_write16(c, other, 0, 123);

    /* Even with a tiled block on the free list this grow must leave h live.
       Preserve the larger range for a later request that needs both tiles. */
    uint16_t tiled = alloc_block(c, 68736);
    CHECK(tiled && c->sel_base[tiled + 1] == c->sel_base[tiled] + 65536);
    push16(c, tiled); push32(c, 0); KERNEL_GLOBALFREE(c);
    CHECK(grow(c, h, 8192) == h);
    push16(c, h); push32(c, 0); KERNEL_GLOBALSIZE(c);
    CHECK(c->ax == 8192 && c->dx == 0);
    push16(c, h); push32(c, 0); KERNEL_GLOBALLOCK(c);
    CHECK(c->dx == h && c->ax == 0);
    CHECK(mem_read16(c, h, 4094) == 0xcafe);
    mem_write16(c, h, 4096, 456);
    CHECK(mem_read16(c, other, 0) == 123);

    /* Reusing the old storage must not recycle the live selector. */
    uint16_t reuse = alloc_block(c, 4096);
    CHECK(reuse && reuse != h && c->sel_base[reuse] == old_base);
    mem_write16(c, reuse, 4094, 0);
    CHECK(mem_read16(c, h, 4094) == 0xcafe);
    uint32_t end = c->heap_end;
    c->heap_end = c->heap_next;
    CHECK(!grow(c, h, 65536) && mem_read16(c, h, 4096) == 456);
    c->heap_end = end;
    CHECK(grow(c, h, 65536) == h);
    CHECK(mem_read16(c, h, 4096) == 456);

    /* Two tiles still need consecutive selectors. */
    uint16_t big = grow(c, h, 65552);
    CHECK(big == tiled && mem_read16(c, big, 4096) == 456);
    CHECK(c->sel_base[big + 1] == c->sel_base[big] + 65536);
    push16(c, big); push32(c, 0); KERNEL_GLOBALFREE(c);
    CHECK(c->sp == sp);
    puts("GlobalReAlloc: ok");
    return 1;
}
'''


def main():
    if sys.platform != 'win32':
        print('SKIP (Win16 host requires Windows)')
        return
    host = Path(__file__).resolve().parents[2] / 'runtime' / 'win16' / 'host'
    ne = NEHeader(filename='heap.exe', cs=1, ss=1, sp=0xfffe, auto_data_seg=1,
                  segments=[Segment(1, 0, 0, 1, 65536)])
    ne.seg_base = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        gen_image.write([ne], root / 'mem_image.bin', root / 'mem_layout.h')
        (root / 'runtime_api.h').write_text(API)
        (root / 'segments.h').write_text('#include "runtime_api.h"\n')
        (root / 'entry.c').write_text(ENTRY)
        subprocess.run([os.environ.get('RECOMP_CC', 'clang'), '-fuse-ld=lld', '-std=gnu11',
                        '-D_CRT_SECURE_NO_WARNINGS', '-DRECOMP_DATA_DIR="game"',
                        '-I', host.parent, '-I', host, '-I', root, 'entry.c', *host.glob('*.c'),
                        '-o', 'heap.exe', '-luser32', '-lgdi32', '-lwinmm', '-lshell32',
                        '-lcomdlg32', '-lcomctl32', '-lmsimg32'], cwd=root, check=True, timeout=60)
        run = subprocess.run([root / 'heap.exe'], cwd=root, check=True, timeout=10,
                             stdout=subprocess.PIPE, text=True)
        if 'GlobalReAlloc: ok' not in run.stdout:
            raise RuntimeError('synthetic entry did not finish')
        print('GlobalReAlloc: ok')


if __name__ == '__main__':
    main()
