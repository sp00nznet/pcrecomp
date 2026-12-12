/*
 * ownerdraw_selftest.c - an owner-drawn button tells its parent when it is
 * pushed and let go (WM_DRAWITEM, ODA_SELECT), as Windows does, and not only
 * when it is painted.
 *
 * Red Alert 2's and Yuri's Revenge's menu buttons are BS_OWNERDRAW, painted by
 * the game's own WM_PAINT handler; the pushed frame comes from the dialog's
 * WM_DRAWITEM (its ODS_SELECTED), and with no WM_DRAWITEM on a press the
 * buttons never looked pushed.
 *
 *   - a click (down, then up) on an owner-drawn button: WM_DRAWITEM to the
 *     parent with ODT_BUTTON, ODA_SELECT and ODS_SELECTED, then ODA_SELECT
 *     without it;
 *   - BM_SETSTATE does the same, once per change;
 *   - a plain push button sends none.
 */
#define RECOMP_GENERATED_CODE
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include "win32hle.h"
#include "host.h"

#define ENTRY_VA   0x00401000u
#define WNDPROC_VA 0x00401100u
#define WS_CHILD   0x40000000u
#define WS_VISIBLE 0x10000000u
#define WM_DRAWITEM 0x002Bu
#define WM_LBUTTONDOWN 0x0201u
#define WM_LBUTTONUP 0x0202u
#define BM_SETSTATE 0x00F3u
#define PM_REMOVE 1u

static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }

#define GUEST_PROLOGUE(va) \
    uint32_t _cf = 0; uint32_t _flag_k = FK_NONE; uint32_t _flag_a = 0, _flag_b = 0; RECOMP_ENTER(va)

static uint32_t VA_RegisterClassA, VA_CreateWindowExA, VA_PeekMessageA, VA_DispatchMessageA, VA_SendMessageA;
static uint32_t g_args[12], g_nargs, g_fn, g_ret;

/* The WM_DRAWITEMs the parent heard: CtlType, itemAction, itemState, hwndItem. */
typedef struct { uint32_t type, action, state, item; } drawn_t;
static drawn_t g_drawn[16];
static int g_ndrawn;

/* One stdcall into a shim with g_args, as the lifted code makes it. */
static void guest_call(void) {
    GUEST_PROLOGUE(ENTRY_VA);
    for (int i = (int)g_nargs - 1; i >= 0; i--) PUSH32(esp, g_args[i]);
    RECOMP_ICALL(g_fn);
    g_ret = eax;
}
/* The parent's WndProc(hwnd, msg, wParam, lParam): note WM_DRAWITEM, return 0. */
static void parent_wndproc(void) {
    GUEST_PROLOGUE(WNDPROC_VA);
    uint32_t message = MEM32(esp + 8), dis = MEM32(esp + 16);
    if (message == WM_DRAWITEM && g_ndrawn < 16)
        g_drawn[g_ndrawn++] = (drawn_t){ MEM32(dis), MEM32(dis + 12), MEM32(dis + 16), MEM32(dis + 20) };
    eax = message == WM_DRAWITEM;
    esp += 4 + 16;
}
const recomp_dispatch_entry_t recomp_dispatch_table[] = {
    { ENTRY_VA,   guest_call },
    { WNDPROC_VA, parent_wndproc },
};
const uint32_t recomp_dispatch_count = 2;

static uint32_t call(uint32_t fn, int n, const uint32_t *a) {
    for (int i = 0; i < n; i++) g_args[i] = a[i];
    g_fn = fn, g_nargs = (uint32_t)n;
    mach_enter();
    guest_call();
    mach_leave();
    return g_ret;
}
static uint32_t create(uint32_t cls, uint32_t style, int x, int y, int w, int h, uint32_t parent, uint32_t id) {
    return call(VA_CreateWindowExA, 12, (uint32_t[]){ 0, cls, 0, style, (uint32_t)x, (uint32_t)y,
                                                      (uint32_t)w, (uint32_t)h, parent, id, 0, 0 });
}
/* What the queue holds for the buttons, dispatched as a message loop would. */
static void pump_mouse(void) {
    uint32_t msg = hle_va(hle_alloc(28));
    while (call(VA_PeekMessageA, 5, (uint32_t[]){ msg, 0, WM_LBUTTONDOWN, WM_LBUTTONUP, PM_REMOVE }))
        call(VA_DispatchMessageA, 1, (uint32_t[]){ msg });
}
static void input(uint32_t m, int x, int y) { mach_enter(); hle_input_mouse(m, x, y); mach_leave(); }

int main(void) {
    recomp_host_init();
    VA_RegisterClassA = hle_resolve("RegisterClassA");
    VA_CreateWindowExA = hle_resolve("CreateWindowExA");
    VA_PeekMessageA = hle_resolve("PeekMessageA");
    VA_DispatchMessageA = hle_resolve("DispatchMessageA");
    VA_SendMessageA = hle_resolve("SendMessageA");
    ok("the shims resolve", VA_RegisterClassA && VA_CreateWindowExA && VA_PeekMessageA && VA_DispatchMessageA && VA_SendMessageA);

    uint32_t wc = hle_va(hle_alloc(40));
    MEM32(wc + 4) = WNDPROC_VA;                              /* lpfnWndProc */
    MEM32(wc + 36) = hle_guest_strdup("parent");             /* lpszClassName */
    call(VA_RegisterClassA, 1, (uint32_t[]){ wc });
    uint32_t button = hle_guest_strdup("Button");

    uint32_t parent = create(hle_guest_strdup("parent"), WS_VISIBLE, 0, 0, 400, 300, 0, 0);
    uint32_t odb = create(button, WS_CHILD | WS_VISIBLE | 0xB /* BS_OWNERDRAW */, 10, 10, 100, 30, parent, 1667);
    uint32_t plain = create(button, WS_CHILD | WS_VISIBLE /* BS_PUSHBUTTON */, 10, 100, 100, 30, parent, 1668);
    ok("windows created", parent && odb && plain);

    /* a click on the owner-drawn button */
    g_ndrawn = 0;
    input(WM_LBUTTONDOWN, 50, 20);
    pump_mouse();
    ok("pushed: WM_DRAWITEM, ODA_SELECT, ODS_SELECTED",
       g_ndrawn == 1 && g_drawn[0].type == 4 && g_drawn[0].action == 2 && (g_drawn[0].state & 1) && g_drawn[0].item == odb);
    input(WM_LBUTTONUP, 50, 20);
    pump_mouse();
    ok("let go: WM_DRAWITEM, ODA_SELECT, not selected",
       g_ndrawn == 2 && g_drawn[1].action == 2 && !(g_drawn[1].state & 1) && g_drawn[1].item == odb);

    /* BM_SETSTATE: once per change */
    g_ndrawn = 0;
    call(VA_SendMessageA, 4, (uint32_t[]){ odb, BM_SETSTATE, 1, 0 });
    call(VA_SendMessageA, 4, (uint32_t[]){ odb, BM_SETSTATE, 1, 0 });
    call(VA_SendMessageA, 4, (uint32_t[]){ odb, BM_SETSTATE, 0, 0 });
    ok("BM_SETSTATE: selected, then not, once each",
       g_ndrawn == 2 && (g_drawn[0].state & 1) && !(g_drawn[1].state & 1));

    /* a plain push button: no WM_DRAWITEM */
    g_ndrawn = 0;
    input(WM_LBUTTONDOWN, 50, 110);
    pump_mouse();
    input(WM_LBUTTONUP, 50, 110);
    pump_mouse();
    ok("a plain push button sends none", g_ndrawn == 0);

    if (fails == 0) printf("ownerdraw_selftest: all checks passed\n");
    return fails != 0;
}
