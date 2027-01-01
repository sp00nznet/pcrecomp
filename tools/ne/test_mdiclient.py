"""Exercise a hidden MDI frame and documents via the Win16 USER shims.

Run on Windows with LLVM using python tools/ne/test_mdiclient.py.
Set RECOMP_CC if clang is not on PATH. No game binary or assets required.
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
void USER_REGISTERCLASS(CPU *);
void USER_CREATEWINDOW(CPU *);
void USER_SENDMESSAGE(CPU *);
void USER_POSTMESSAGE(CPU *);
void USER_DISPATCHMESSAGE(CPU *);
void USER_GETMENU(CPU *);
void USER_GETSUBMENU(CPU *);
void USER_CREATEMENU(CPU *);
void USER_DESTROYMENU(CPU *);
void USER_DEFWINDOWPROC(CPU *);
void USER_DEFMDICHILDPROC(CPU *);
void USER_DESTROYWINDOW(CPU *);
"""

ENTRY = r'''
#include "runtime_api.h"
#include "recomp_game.h"
#include <windows.h>

const RecompGame recomp_game = { .title = "MDI test", .real_windows = 1,
                                 .create_message = 1, .destroy_message = 1 };
HWND recomp_real_hwnd(uint16_t);
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
enum { WC = 0x100, FRAME = 0x140, CLIENT = 0x160, DOC = 0x180, TITLE = 0x1a0,
       CCS = 0x200, MCS = 0x220, TEXT = 0x260, QUEUED = 0x2c0, FIRST = 400,
       FRAME_PROC = 0x400, DOC_PROC = 0x410, OWN_PROC = 0x420 };
#define FP(o) (0x10000u | (o))
static uint16_t frame, client, created, active, previous;
static int creates, destroys, refuse, own;
static uint16_t menu, popup;

static void reg(CPU *c, uint16_t name, uint16_t proc) {
    uint16_t sp = c->sp;
    mem_write32(c, 1, WC + 2, FP(proc));
    mem_write32(c, 1, WC + 22, FP(name));
    push32(c, FP(WC)); push32(c, 0);
    USER_REGISTERCLASS(c);
    CHECK(c->sp == sp && c->ax);
}

static uint16_t window(CPU *c, uint16_t name, uint16_t parent, uint32_t param) {
    uint16_t sp = c->sp;
    push32(c, FP(name)); push32(c, 0);
    push32(c, parent ? WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN : WS_OVERLAPPEDWINDOW);
    push16(c, 0); push16(c, 0); push16(c, 500); push16(c, 300);
    push16(c, parent); push16(c, 73); push16(c, 1); push32(c, param); push32(c, 0);
    USER_CREATEWINDOW(c);
    CHECK(c->sp == sp);
    return c->ax;
}

static uint32_t message(CPU *c, uint16_t w, uint16_t msg, uint16_t wp, uint32_t lp) {
    uint16_t sp = c->sp;
    push16(c, w); push16(c, msg); push16(c, wp); push32(c, lp); push32(c, 0);
    USER_SENDMESSAGE(c);
    CHECK(c->sp == sp);
    return MAKELONG(c->ax, c->dx);
}

static uint16_t document(CPU *c) {
    created = 0;
    uint32_t result = message(c, client, WM_MDICREATE, 0, FP(MCS));
    CHECK(created && result == created);
    HWND h = recomp_real_hwnd(created);
    CHECK(IsWindow(h) && !IsWindowVisible(h) && GetParent(h) == recomp_real_hwnd(client));
    CHECK(GetWindowLongA(h, GWL_EXSTYLE) & WS_EX_MDICHILD);
    return created;
}

static void callback(CPU *c, uint16_t proc) {
    uint16_t sp = c->sp;
    uint16_t w = mem_read16(c, c->ss, sp + 12), msg = mem_read16(c, c->ss, sp + 10);
    uint16_t wp = mem_read16(c, c->ss, sp + 8);
    uint32_t lp = mem_read32(c, c->ss, sp + 4);
    if ((proc == FRAME_PROC && msg == WM_APP + 3) || (proc == OWN_PROC && msg == WM_MDICREATE)) {
        CHECK(wp == 25 && lp == 0x87654321);
        c->ax = 0x3210; c->dx = 0; c->sp += 14; return;
    }
    if (msg == WM_CREATE) {
        /* Microsoft Windows 3.1 Programmer's Reference, vol. 3, pp. 147-148,
           253, 261-262, 314-315. Read the records as a Win16 application. */
        uint16_t s = HIWORD(lp), o = LOWORD(lp);
        CHECK(s && !wp);
        if (proc == FRAME_PROC) {
            CHECK(!frame);  /* creating MDICLIENT must not re-enter this branch */
            frame = w;
            CHECK(mem_read32(c, s, o) == 0x12345678);
            HMENU bar = CreateMenu(), list = CreatePopupMenu();
            CHECK(AppendMenuA(bar, MF_POPUP, (UINT_PTR)list, "Window"));
            CHECK(SetMenu(recomp_real_hwnd(w), bar));
            push16(c, w); push32(c, 0); USER_GETMENU(c); menu = c->ax;
            push16(c, menu); push16(c, 0); push32(c, 0); USER_GETSUBMENU(c); popup = c->ax;
            CHECK(menu && popup && c->sp == sp);
            CHECK(!window(c, CLIENT, w, 0));
            mem_write16(c, 1, CCS, 0xffff);
            CHECK(!window(c, CLIENT, w, FP(CCS)));
            mem_write16(c, 1, CCS, popup);
            CHECK(!window(c, CLIENT, w, FP(0xfffd)));
            client = window(c, CLIENT, w, FP(CCS));
            HWND h = recomp_real_hwnd(client);
            char name[64];
            CHECK(client && GetClassNameA(h, name, sizeof name) && !_stricmp(name, "MDICLIENT"));
            CHECK(!IsWindowVisible(h) && GetParent(h) == recomp_real_hwnd(w));
            CHECK(GetDlgCtrlID(h) == 73);
            CHECK(!message(c, client, WM_MDIGETACTIVE, 0, 0));
            reg(c, DOC, DOC_PROC);
            reg(c, FRAME, FRAME_PROC);  /* last registered procedure is not the document's */
            document(c);
            CHECK(mem_read32(c, s, o) == 0x12345678);  /* outer record still live */
        } else if (proc == DOC_PROC) {
            CHECK(mem_read32(c, s, o) == FP(MCS));
            CHECK(mem_read16(c, s, o + 4) == 0x5678);
            if (!creates) CHECK(mem_read16(c, s, o + 6) == FIRST);
            CHECK(mem_read16(c, s, o + 8) == client);
            CHECK(mem_read32(c, s, o + 18) & WS_CHILD);
            if (creates) {
                CHECK((int16_t)mem_read16(c, s, o + 16) == -7 && mem_read16(c, s, o + 14) == 19);
                CHECK(mem_read16(c, s, o + 12) == 240 && mem_read16(c, s, o + 10) == 160);
                CHECK(mem_read32(c, s, o + 18) & WS_HSCROLL);
            }
            CHECK(mem_read32(c, s, o + 22) == FP(TITLE));
            CHECK(mem_read32(c, s, o + 26) == FP(DOC));
            CHECK(mem_read32(c, 1, MCS + 22) == 0x89abcdef);
            CHECK(GetParent(recomp_real_hwnd(w)) == recomp_real_hwnd(client));
            created = w;
            ++creates;
            CHECK(!message(c, client, WM_MDICREATE, 0, FP(MCS))); /* vol. 3 p. 148 */
            if (refuse) { c->ax = c->dx = 0xffff; c->sp += 14; return; }
        } else {
            CHECK(proc == OWN_PROC);
            ++own;
        }
    }
    if (proc == DOC_PROC && msg == WM_MDIACTIVATE) {
        CHECK(wp == (w == LOWORD(lp)));
        if (wp) { active = w; previous = HIWORD(lp); }
    }
    if (proc == DOC_PROC && msg == WM_DESTROY) ++destroys;
    /* Forward the unhandled message directly using this PASCAL frame. */
    if (proc == DOC_PROC) USER_DEFMDICHILDPROC(c);
    else USER_DEFWINDOWPROC(c);
    CHECK(c->sp == (uint16_t)(sp + 14));
}

int recomp_dispatch_lookup(CPU *c, uint16_t seg, uint16_t off) {
    CHECK(seg == 1);
    if (off) { callback(c, off); return 1; }
    uint8_t *data = c->mem + c->sel_base[1];
    strcpy((char *)data + FRAME, "ReferenceFrame");
    strcpy((char *)data + CLIENT, "MdiClient");
    strcpy((char *)data + DOC, "ReferenceDocument");
    strcpy((char *)data + TITLE, "Document");
    mem_write16(c, 1, CCS + 2, FIRST);
    mem_write32(c, 1, MCS, FP(DOC));
    mem_write32(c, 1, MCS + 4, FP(TITLE));
    mem_write16(c, 1, MCS + 8, 0x5678);
    for (int i = 10; i < 18; i += 2) mem_write16(c, 1, MCS + i, 0x8000);
    mem_write32(c, 1, MCS + 22, 0x89abcdef);
    reg(c, FRAME, FRAME_PROC);
    uint16_t f = window(c, FRAME, 0, 0x12345678);
    CHECK(f && f == frame && creates == 1);
    CHECK(SendMessageA(recomp_real_hwnd(f), WM_APP + 3, 25, 0x87654321) == 0x3210);
    uint16_t a = created;
    CHECK(GetDlgCtrlID(recomp_real_hwnd(a)) == FIRST);
    CHECK(message(c, client, WM_MDIGETACTIVE, 0, 0) == a);
    CHECK(!message(c, client, WM_MDICREATE, 0, 0));
    CHECK(!message(c, client, WM_MDICREATE, 0, FP(0xffe7)));
    CHECK(!message(c, client, WM_MDICREATE, 0, 0x77770000));
    CHECK(!message(c, client, WM_MDICREATE, 1, FP(MCS)));
    uint16_t before = c->sp;
    push16(c, client); push16(c, WM_MDICREATE); push16(c, 0); push32(c, FP(MCS)); push32(c, 0);
    USER_POSTMESSAGE(c);
    CHECK(!c->ax && c->sp == before);
    mem_write16(c, 1, QUEUED, client);
    mem_write16(c, 1, QUEUED + 2, WM_MDICREATE);
    mem_write32(c, 1, QUEUED + 6, FP(MCS));
    push32(c, FP(QUEUED)); push32(c, 0); USER_DISPATCHMESSAGE(c);
    CHECK(c->sp == before && creates == 1);
    mem_write8(c, 1, 0xffff, 'X');
    mem_write32(c, 1, MCS + 4, FP(0xffff)); /* unterminated */
    CHECK(!message(c, client, WM_MDICREATE, 0, FP(MCS)));
    mem_write32(c, 1, MCS + 4, FP(TITLE));
    mem_write32(c, 1, MCS, FP(TITLE)); /* unregistered document class */
    CHECK(!message(c, client, WM_MDICREATE, 0, FP(MCS)));
    mem_write32(c, 1, MCS, FP(DOC));
    CHECK(creates == 1);
    mem_write16(c, 1, MCS + 10, (uint16_t)-7);
    mem_write16(c, 1, MCS + 12, 19);
    mem_write16(c, 1, MCS + 14, 240);
    mem_write16(c, 1, MCS + 16, 160);
    mem_write32(c, 1, MCS + 18, WS_HSCROLL);
    c->sp = 0;  /* empty 64 KiB stack: first push lands at SS:FFFE */
    uint16_t b = document(c);
    CHECK(!c->sp);
    c->sp = before;
    CHECK(a != b && active == b && previous == a);
    CHECK(!message(c, client, WM_MDITILE, MDITILE_HORIZONTAL, 0));
    CHECK(!message(c, client, WM_MDICASCADE, 0, 0));
    CHECK(!message(c, client, WM_MDIICONARRANGE, 0, 0));
    CHECK(!message(c, client, WM_MDIACTIVATE, a, 0));
    CHECK(active == a && previous == b);
    CHECK(!message(c, client, WM_MDIMAXIMIZE, a, 0));
    CHECK(message(c, client, WM_MDIGETACTIVE, 0, 0) == (uint32_t)MAKELONG(a, 1));
    CHECK(!message(c, client, WM_MDIRESTORE, a, 0));
    CHECK(message(c, client, WM_MDIGETACTIVE, 0, 0) == a);
    CHECK(!message(c, client, WM_MDINEXT, a, 0));
    CHECK(message(c, client, WM_MDIGETACTIVE, 0, 0) == b);
    CHECK(message(c, b, WM_GETTEXT, 32, FP(TEXT)) == strlen("Document"));
    CHECK(!strcmp((char *)data + TEXT, "Document"));
    CHECK(!message(c, b, WM_GETTEXT, 32, FP(0xffff)));
    CHECK(!message(c, b, WM_SETTEXT, 0, 0x77770000));
    strcpy((char *)data + TEXT, "Updated");
    message(c, b, WM_SETTEXT, 0, FP(TEXT));
    char buf[32];
    CHECK(GetWindowTextA(recomp_real_hwnd(b), buf, sizeof buf) && !strcmp(buf, "Updated"));
    CHECK(!message(c, client, WM_MDIDESTROY, f, 0));
    CHECK(IsWindow(recomp_real_hwnd(f)));
    HWND old = recomp_real_hwnd(b);
    CHECK(!message(c, client, WM_MDIDESTROY, b, 0));
    CHECK(!IsWindow(old) && destroys == 1);
    CHECK(message(c, client, WM_MDIGETACTIVE, 0, 0) == a);
    c->sp = 46;  /* short of the 34-byte record and 14-byte callback */
    CHECK(!message(c, client, WM_MDICREATE, 0, FP(MCS)) && creates == 2);
    c->sp = before;
    refuse = 1;
    CHECK(!message(c, client, WM_MDICREATE, 0, FP(MCS)));
    CHECK(creates == 3 && !IsWindow(recomp_real_hwnd(created)));
    refuse = 0;
    uint16_t q = document(c);
    HWND queued = recomp_real_hwnd(q);
    mem_write16(c, 1, QUEUED + 2, WM_MDIDESTROY);
    mem_write16(c, 1, QUEUED + 4, q);
    mem_write32(c, 1, QUEUED + 6, 0);
    push32(c, FP(QUEUED)); push32(c, 0); USER_DISPATCHMESSAGE(c);
    CHECK(c->sp == before && !IsWindow(queued));
    CHECK(message(c, client, WM_MDIGETACTIVE, 0, 0) == a);
    CHECK(!message(c, a, WM_CLOSE, 0, 0));
    CHECK(!IsWindow(recomp_real_hwnd(a)));
    push32(c, 0); USER_CREATEMENU(c);
    uint16_t bar = c->ax;
    CHECK(bar && message(c, client, WM_MDISETMENU, 0, bar) == menu);
    CHECK(message(c, client, WM_MDISETMENU, 0, MAKELONG(menu, popup)) == bar);
    message(c, client, WM_MDISETMENU, 1, 0);
    push16(c, bar); push32(c, 0); USER_DESTROYMENU(c);
    CHECK(!message(c, client, WM_MDIGETACTIVE, 0, 0));
    /* A registered class of the same name still has its own guest procedure. */
    reg(c, CLIENT, OWN_PROC);
    strcpy((char *)data + CLIENT, "mdiclient");
    uint16_t custom = window(c, CLIENT, frame, 0);
    CHECK(custom && own == 1);
    CHECK(message(c, custom, WM_MDICREATE, 25, 0x87654321) == 0x3210);
    uint16_t sp = c->sp;
    push16(c, frame); push32(c, 0);
    USER_DESTROYWINDOW(c);
    CHECK(c->sp == sp && !IsWindow(recomp_real_hwnd(client)));
    puts("Win16 MDI: ok");
    return 1;
}
'''


def main():
    if sys.platform != 'win32':
        print('SKIP (Win16 host requires Windows)')
        return
    host = Path(__file__).resolve().parents[2] / 'runtime' / 'win16' / 'host'
    ne = NEHeader(filename='mdi.exe', cs=1, ss=1, sp=0xfffe, auto_data_seg=1,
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
                        '-o', 'mdi.exe', '-luser32', '-lgdi32', '-lwinmm', '-lshell32',
                        '-lcomdlg32', '-lcomctl32', '-lmsimg32'], cwd=root, check=True, timeout=60)
        env = {k: v for k, v in os.environ.items() if not k.startswith('RECOMP_')}
        run = subprocess.run([root / 'mdi.exe'], cwd=root, timeout=10, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if run.returncode or 'Win16 MDI: ok' not in run.stdout:
            raise RuntimeError(run.stdout or 'synthetic entry did not finish')
        print('Win16 MDI: ok')


if __name__ == '__main__':
    main()
