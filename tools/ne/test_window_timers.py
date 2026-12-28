"""Test Win16 timer callback cleanup with hidden windows and a synthetic entry.

On Windows with LLVM: python tools/ne/test_window_timers.py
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
void USER_CREATEWINDOW(CPU *);
void USER_SETTIMER(CPU *);
void USER_DESTROYWINDOW(CPU *);
"""

ENTRY = r'''
#include "runtime_api.h"
#include "recomp_game.h"
#include <string.h>
#include <windows.h>

const RecompGame recomp_game = { .title = "Window timers", .real_windows = 1 };
HWND recomp_real_hwnd(uint16_t);
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed: %s\n", #x); exit(1); } } while (0)

enum { CLASS_OFF = 0x100, TIMER_OFF = 0x210 };

static uint16_t make_window(CPU *c, uint16_t parent) {
    /* A hidden popup, or a native Static control if a parent was given. */
    uint16_t sp = c->sp;
    push32(c, parent ? 0x10000 | CLASS_OFF : 0); push32(c, 0);
    push32(c, parent ? WS_CHILD : WS_POPUP);
    push16(c, 0); push16(c, 0); push16(c, 32); push16(c, 24);
    push16(c, parent); push16(c, 0); push16(c, 0); push32(c, 0);
    push32(c, 0);
    USER_CREATEWINDOW(c);
    HWND h = recomp_real_hwnd(c->ax);
    CHECK(c->sp == sp && IsWindow(h) && !IsWindowVisible(h));
    return c->ax;
}

static void arm(CPU *c, uint16_t w, uint16_t id) {
    uint16_t sp = c->sp;
    push16(c, w); push16(c, id); push16(c, 30000);
    push32(c, 0x10000 | TIMER_OFF); push32(c, 0);
    USER_SETTIMER(c);
    CHECK(c->sp == sp && c->ax);
}

static void destroy(CPU *c, uint16_t w) {
    uint16_t sp = c->sp;
    HWND h = recomp_real_hwnd(w);
    push16(c, w); push32(c, 0);
    USER_DESTROYWINDOW(c);
    CHECK(c->sp == sp && !IsWindow(h));
}

static int calls;
static uint16_t target;

static void tick(uint16_t w) {
    /* Exercise dispatch directly, without waiting for the timer period. */
    MSG msg = { .hwnd = recomp_real_hwnd(w), .message = WM_TIMER, .wParam = 71 };
    target = w;
    calls = 0;
    DispatchMessageA(&msg);
    CHECK(calls == 1);
}

int recomp_dispatch_lookup(CPU *c, uint16_t seg, uint16_t off) {
    if (seg == 1 && off == TIMER_OFF) {
        CHECK(mem_read16(c, c->ss, c->sp + 12) == target);
        CHECK(mem_read16(c, c->ss, c->sp + 10) == WM_TIMER);
        CHECK(mem_read16(c, c->ss, c->sp + 8) == 71);
        ++calls;
        return 1;
    }

    /* Reserve distinct HWNDs so handle reuse cannot hide a stale callback. */
    uint16_t w[32];
    for (int i = 0; i < 32; ++i) w[i] = make_window(c, 0);
    for (int i = 0; i < 32; ++i) {
        arm(c, w[i], 71);
        tick(w[i]);
        destroy(c, w[i]);  /* no KillTimer */
    }

    /* Parent destruction must drop both child timers and spare a different
       window with the same timer ID. A fresh callback must still fit. */
    uint16_t keep = make_window(c, 0), probe = make_window(c, 0);
    uint16_t child[16];
    memcpy(c->mem + c->sel_base[1] + CLASS_OFF, "Static", sizeof "Static");
    for (int i = 0; i < 16; ++i) w[i] = make_window(c, 0);
    for (int i = 0; i < 16; ++i) child[i] = make_window(c, w[i]);
    arm(c, keep, 71);
    for (int i = 0; i < 16; ++i) {
        HWND h = recomp_real_hwnd(child[i]);
        arm(c, child[i], 71);
        arm(c, child[i], 42);
        destroy(c, w[i]);
        CHECK(!IsWindow(h));
    }
    tick(keep);
    arm(c, probe, 71);
    tick(probe);
    destroy(c, keep);
    destroy(c, probe);
    puts("Window timers: ok");
    return 1;
}
'''


def main():
    if sys.platform != 'win32':
        print('SKIP (Win16 host requires Windows)')
        return
    host = Path(__file__).resolve().parents[2] / 'runtime' / 'win16' / 'host'
    ne = NEHeader(filename='timers.exe', cs=1, ss=1, sp=0xfffe, auto_data_seg=1,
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
                        '-o', 'timers.exe', '-luser32', '-lgdi32', '-lwinmm', '-lshell32',
                        '-lcomdlg32', '-lcomctl32', '-lmsimg32'], cwd=root, check=True, timeout=60)
        run = subprocess.run([root / 'timers.exe'], cwd=root, timeout=10,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if run.returncode or 'Window timers: ok' not in run.stdout:
            raise RuntimeError(run.stdout or 'synthetic entry did not finish')
        print('Window timers: ok')


if __name__ == '__main__':
    main()
