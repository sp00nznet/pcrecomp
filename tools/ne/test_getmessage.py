"""Test Win16 GetMessage with a synthetic entry and a real thread queue.

On Windows with LLVM: python tools/ne/test_getmessage.py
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
void USER_GETMESSAGE(CPU *);
"""

ENTRY = r'''
#include "runtime_api.h"
#include "recomp_game.h"
#include <windows.h>

const RecompGame recomp_game = { .title = "Win16 GetMessage", .real_windows = 1 };
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed: %s\n", #x); exit(1); } } while (0)

enum { BUF = 0x100, MESSAGE = BUF + 2, WPARAM_OFF = BUF + 4 };

static uint16_t get_message(CPU *c) {
    uint16_t sp = c->sp;
    push32(c, 0x10000 | BUF);  /* LPMSG in segment 1 */
    push16(c, 0); push16(c, 0); push16(c, 0);
    push32(c, 0);  /* far return address */
    USER_GETMESSAGE(c);
    CHECK(c->sp == sp);
    return c->ax;
}

int recomp_dispatch_lookup(CPU *c, uint16_t seg, uint16_t off) {
    MSG m;
    PeekMessageA(&m, NULL, 0, 0, PM_NOREMOVE);  /* create this thread's queue */
    CHECK(PostThreadMessageA(GetCurrentThreadId(), WM_APP + 7, 42, 0x1234abcd));
    CHECK(get_message(c) == 1);
    CHECK(mem_read16(c, 1, MESSAGE) == WM_APP + 7);
    CHECK(mem_read16(c, 1, WPARAM_OFF) == 42);
    CHECK(mem_read32(c, 1, BUF + 6) == 0x1234abcd);

    /* A pump may check the message field after the zero return. */
    PostQuitMessage(37);
    CHECK(get_message(c) == 0);
    CHECK(mem_read16(c, 1, MESSAGE) == WM_QUIT);
    CHECK(mem_read16(c, 1, WPARAM_OFF) == 37);
    CHECK(mem_read16(c, 1, BUF) == 0);
    puts("Win16 GetMessage: ok");
    return 1;
}
'''


def main():
    if sys.platform != 'win32':
        print('SKIP (Win16 host requires Windows)')
        return
    host = Path(__file__).resolve().parents[2] / 'runtime' / 'win16' / 'host'
    ne = NEHeader(filename='getmsg.exe', cs=1, ss=1, sp=0xfffe, auto_data_seg=1,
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
                        '-o', 'getmsg.exe', '-luser32', '-lgdi32', '-lwinmm', '-lshell32',
                        '-lcomdlg32', '-lcomctl32', '-lmsimg32'], cwd=root, check=True, timeout=60)
        run = subprocess.run([root / 'getmsg.exe'], cwd=root, timeout=10,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if run.returncode or 'Win16 GetMessage: ok' not in run.stdout:
            raise RuntimeError(run.stdout or 'synthetic entry did not finish')
        print('Win16 GetMessage: ok')


if __name__ == '__main__':
    main()
