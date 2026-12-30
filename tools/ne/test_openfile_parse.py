"""Exercise the Win16 host's OpenFile with a synthetic entry and no game.

On Windows with LLVM: python tools/ne/test_openfile_parse.py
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
void KERNEL_OPENFILE(CPU *);
void KERNEL__LREAD(CPU *);
void KERNEL__LCLOSE(CPU *);
"""

ENTRY = r'''
#include "runtime_api.h"
#include "recomp_game.h"
#include <string.h>

const RecompGame recomp_game = { .title = "OpenFile test" };
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed: %s\n", #x); exit(1); } } while (0)

enum { NAME = 512, INFO = 1024, BUFFER = 2048 };

static uint16_t open_file(CPU *c, uint16_t ds, uint16_t style) {
    push16(c, ds); push16(c, NAME);
    push16(c, ds); push16(c, INFO);
    push16(c, style); push32(c, 0);
    KERNEL_OPENFILE(c);
    return c->ax;
}

int recomp_dispatch_lookup(CPU *c, uint16_t seg, uint16_t off) {
    const uint16_t ds = RECOMP_AUTO_DATA_SEG, sp = c->sp;
    char *data = (char *)c->mem + c->sel_base[ds];
    strcpy(data + NAME, "sample.bin");
    memset(data + INFO, 0x5a, 137);
    /* More probes than the host's 64 slots. Parsing must leave slot 5 free. */
    int parsed = 0;
    for (int i = 0; i < 80; ++i)
        parsed += open_file(c, ds, 0x0100) == 0;
    uint16_t h = open_file(c, ds, 0);
    CHECK(h == 5);
    CHECK(parsed == 80);
    push16(c, h); push16(c, ds); push16(c, BUFFER); push16(c, 4); push32(c, 0);
    KERNEL__LREAD(c);
    CHECK(c->ax == 4 && !memcmp(data + BUFFER, "test", 4));
    push16(c, h); push32(c, 0);
    KERNEL__LCLOSE(c);
    CHECK(c->ax == 0);
    CHECK(open_file(c, ds, 0x4000) != 0xffff);  /* OF_EXIST */

    /* A valid path can be parsed even when no file exists. */
    strcpy(data + NAME, "missing.bin");
    CHECK(open_file(c, ds, 0x4000) == 0xffff);
    CHECK(mem_read16(c, ds, INFO + 2) != 0);
    CHECK(open_file(c, ds, 0x0100) == 0);
    CHECK(mem_read8(c, ds, INFO) == 136);
    CHECK(mem_read16(c, ds, INFO + 2) == 0);
    CHECK(!strcmp(data + INFO + 8, "missing.bin"));
    CHECK(mem_read8(c, ds, INFO + 136) == 0x5a);
    CHECK(open_file(c, ds, 0) == 0xffff);
    data[NAME] = 0;
    CHECK(open_file(c, ds, 0x0100) == 0xffff);
    CHECK(c->sp == sp);
    puts("OpenFile: ok");
    return 1;
}
'''


def main():
    if sys.platform != 'win32':
        print('SKIP (Win16 host requires Windows)')
        return
    host = Path(__file__).resolve().parents[2] / 'runtime' / 'win16' / 'host'
    ne = NEHeader(filename='openfile.exe', cs=1, ss=1, sp=0xfffe, auto_data_seg=1,
                  segments=[Segment(1, 0, 0, 1, 65536)])
    ne.seg_base = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / 'game').mkdir()
        (root / 'game/sample.bin').write_bytes(b'test')
        gen_image.write([ne], root / 'mem_image.bin', root / 'mem_layout.h')
        (root / 'runtime_api.h').write_text(API)
        (root / 'segments.h').write_text('#include "runtime_api.h"\n')
        (root / 'entry.c').write_text(ENTRY)
        subprocess.run([os.environ.get('RECOMP_CC', 'clang'), '-fuse-ld=lld', '-std=gnu11',
                        '-D_CRT_SECURE_NO_WARNINGS', '-DRECOMP_DATA_DIR="game"',
                        '-I', host.parent, '-I', host, '-I', root, 'entry.c', *sorted(host.glob('*.c')),
                        '-o', 'openfile.exe', '-luser32', '-lgdi32', '-lwinmm', '-lshell32',
                        '-lcomdlg32', '-lcomctl32', '-lmsimg32'], cwd=root, check=True, timeout=60)
        run = subprocess.run([root / 'openfile.exe'], cwd=root, check=True, timeout=10,
                             stdout=subprocess.PIPE, text=True)
        if 'OpenFile: ok' not in run.stdout:
            raise RuntimeError('synthetic entry did not finish')
        print('OpenFile: ok')


if __name__ == '__main__':
    main()
