/*
 * nchittest_selftest.c - a mouse moving over a dialog: Windows asks the
 * window under it what is there (WM_NCHITTEST, in screen coordinates) before
 * it hears of the move (WM_MOUSEMOVE, in client coordinates). Red Alert 2's
 * and Yuri's Revenge's campaign screens watch the pointer that way: their side
 * emblems are statics, transparent to the mouse, and the dialog lights the one
 * under the pointer from its WM_NCHITTEST.
 *
 *   - over a dialog (and over a static in it), the dialog gets WM_NCHITTEST
 *     with the screen point, then WM_MOUSEMOVE with the client point;
 *   - over a window that is not a dialog, only WM_MOUSEMOVE;
 *   - while a window has the mouse captured, only WM_MOUSEMOVE, to it;
 *   - a click is not preceded by one.
 */
#define RECOMP_GENERATED_CODE
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include "win32hle.h"

#define ENTRY_VA 0x00401000u
#define WS_CHILD 0x40000000u
#define WS_VISIBLE 0x10000000u
#define WM_NCHITTEST 0x0084u
#define WM_MOUSEMOVE 0x0200u
#define WM_LBUTTONDOWN 0x0201u
#define PM_REMOVE 1u

static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }

#define GUEST_PROLOGUE(va) \
    uint32_t _cf = 0; uint32_t _flag_k = FK_NONE; uint32_t _flag_a = 0, _flag_b = 0; RECOMP_ENTER(va)

static uint32_t VA_CreateWindowExA, VA_PeekMessageA, VA_SetCapture, VA_ReleaseCapture;
static uint32_t g_args[12], g_nargs, g_fn, g_ret;

/* One stdcall into a shim with g_args, as the lifted code makes it. */
static void guest_call(void) {
    GUEST_PROLOGUE(ENTRY_VA);
    for (int i = (int)g_nargs - 1; i >= 0; i--) PUSH32(esp, g_args[i]);
    RECOMP_ICALL(g_fn);
    g_ret = eax;
}
const recomp_dispatch_entry_t recomp_dispatch_table[] = { { ENTRY_VA, guest_call } };
const uint32_t recomp_dispatch_count = 1;

static uint32_t call(uint32_t fn, int n, const uint32_t *a) {
    for (int i = 0; i < n; i++) g_args[i] = a[i];
    g_fn = fn, g_nargs = (uint32_t)n;
    mach_enter();
    guest_call();
    mach_leave();
    return g_ret;
}
static uint32_t str(const char *s) {
    char *p = hle_alloc(32);
    snprintf(p, 32, "%s", s);
    return hle_va(p);
}
static uint32_t create(const char *cls, uint32_t style, int x, int y, int w, int h, uint32_t parent, uint32_t id) {
    return call(VA_CreateWindowExA, 12, (uint32_t[]){ 0, str(cls), 0, style, (uint32_t)x, (uint32_t)y,
                                                      (uint32_t)w, (uint32_t)h, parent, id, 0, 0 });
}
static void input(uint32_t m, int x, int y) { mach_enter(); hle_input_mouse(m, x, y); mach_leave(); }

/* The queue's mouse messages, oldest first: up to n of (hwnd, message, lParam).
 * Peeked by range (WM_NCHITTEST .. WM_LBUTTONDOWN): a WM_PAINT is not removed by
 * peeking, it stays until the window validates, so an unfiltered loop never ends. */
typedef struct { uint32_t h, m, l; } seen_t;
static int drain(seen_t *out, int n) {
    uint32_t *msg = (uint32_t *)hle_alloc(28);                /* MSG: hwnd, message, wParam, lParam, time, pt */
    int k = 0;
    while (call(VA_PeekMessageA, 5, (uint32_t[]){ hle_va(msg), 0, WM_NCHITTEST, WM_LBUTTONDOWN, PM_REMOVE }))
        if ((msg[1] == WM_NCHITTEST || msg[1] == WM_MOUSEMOVE || msg[1] == WM_LBUTTONDOWN) && k < n)
            out[k].h = msg[0], out[k].m = msg[1], out[k].l = msg[3], k++;
    return k;
}
#define LP(x, y) (((uint32_t)(y) << 16) | (uint32_t)(x))

int main(void) {
    win32hle_register(win32hle_user32);
    VA_CreateWindowExA = hle_resolve("CreateWindowExA");
    VA_PeekMessageA = hle_resolve("PeekMessageA");
    VA_SetCapture = hle_resolve("SetCapture");
    VA_ReleaseCapture = hle_resolve("ReleaseCapture");
    ok("the shims resolve", VA_CreateWindowExA && VA_PeekMessageA && VA_SetCapture && VA_ReleaseCapture);

    /* a dialog at 100,50 with an emblem (a static) in it, and a button elsewhere */
    uint32_t dlg = create("#32770", WS_VISIBLE, 100, 50, 300, 200, 0, 0);
    uint32_t emblem = create("Static", WS_CHILD | WS_VISIBLE, 20, 140, 100, 50, dlg, 1772);
    uint32_t button = create("Button", WS_VISIBLE, 500, 50, 100, 30, 0, 0);
    ok("windows created", dlg && emblem && button);
    seen_t s[8];
    drain(s, 8);                                              /* whatever creating them queued */

    input(WM_MOUSEMOVE, 150, 210);                            /* over the emblem: client 50,160 */
    int n = drain(s, 8);
    ok("over a dialog's static: two messages", n == 2);
    ok("...first WM_NCHITTEST to the dialog, the screen point",
       n >= 1 && s[0].h == dlg && s[0].m == WM_NCHITTEST && s[0].l == LP(150, 210));
    ok("...then WM_MOUSEMOVE to the dialog, the client point",
       n >= 2 && s[1].h == dlg && s[1].m == WM_MOUSEMOVE && s[1].l == LP(50, 160));

    input(WM_MOUSEMOVE, 510, 60);                             /* over the button */
    n = drain(s, 8);
    ok("over a window not a dialog: WM_MOUSEMOVE alone", n == 1 && s[0].h == button && s[0].m == WM_MOUSEMOVE);

    input(WM_LBUTTONDOWN, 150, 210);
    n = drain(s, 8);
    ok("a click: no WM_NCHITTEST before it", n == 1 && s[0].m == WM_LBUTTONDOWN);

    call(VA_SetCapture, 1, (uint32_t[]){ button });
    input(WM_MOUSEMOVE, 150, 210);
    n = drain(s, 8);
    ok("captured: WM_MOUSEMOVE alone, to the capture", n == 1 && s[0].h == button && s[0].m == WM_MOUSEMOVE);
    call(VA_ReleaseCapture, 0, NULL);

    input(WM_MOUSEMOVE, 160, 60);                             /* over the dialog itself */
    n = drain(s, 8);
    ok("released: over the dialog, WM_NCHITTEST again", n == 2 && s[0].m == WM_NCHITTEST && s[0].l == LP(160, 60));

    if (fails == 0) printf("nchittest_selftest: all checks passed\n");
    return fails != 0;
}
