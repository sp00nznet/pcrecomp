/*
 * procfilter_selftest.c - hle_proc_filter hands a window procedure the lParam
 * it returns, and hle_proc_hook sees that one too.
 *
 * A host can put its own text in a control the game empties (Red Alert 2's
 * main menu strip, which the game sets to "" whenever the mouse is on no
 * button): a filter swaps the empty string for the host's before the game's
 * procedure sees it, so the text never flickers.
 *
 *   - a filtered message reaches the procedure (and the hook) with the
 *     filter's lParam;
 *   - an lParam the filter leaves alone, and other messages, go through as
 *     they were;
 *   - with no filter, every lParam is the sender's.
 */
#define RECOMP_GENERATED_CODE
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include "win32hle.h"
#include "host.h"

#define ENTRY_VA   0x00401000u
#define WNDPROC_VA 0x00401100u
#define WS_VISIBLE 0x10000000u
#define MSG_TEXT   0x04B2u                    /* a game's own "set the text" message */
#define MSG_OTHER  0x0400u
#define HOST_TEXT  0x00123450u

static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }

#define GUEST_PROLOGUE(va) \
    uint32_t _cf = 0; uint32_t _flag_k = FK_NONE; uint32_t _flag_a = 0, _flag_b = 0; RECOMP_ENTER(va)

static uint32_t VA_RegisterClassA, VA_CreateWindowExA, VA_SendMessageA;
static uint32_t g_args[12], g_nargs, g_fn, g_ret;
static uint32_t g_seen_msg, g_seen_l, g_hooked_l;

static void guest_call(void) {
    GUEST_PROLOGUE(ENTRY_VA);
    for (int i = (int)g_nargs - 1; i >= 0; i--) PUSH32(esp, g_args[i]);
    RECOMP_ICALL(g_fn);
    g_ret = eax;
}
/* WndProc(hwnd, msg, wParam, lParam): note the message and its lParam. */
static void wndproc(void) {
    GUEST_PROLOGUE(WNDPROC_VA);
    uint32_t m = MEM32(esp + 8);
    if (m == MSG_TEXT || m == MSG_OTHER) g_seen_msg = m, g_seen_l = MEM32(esp + 16);
    eax = 0;
    esp += 4 + 16;
}
const recomp_dispatch_entry_t recomp_dispatch_table[] = {
    { ENTRY_VA,   guest_call },
    { WNDPROC_VA, wndproc },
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
/* The host's filter: an empty text (no string, or "") becomes the host's. */
static uint32_t filter(uint32_t h, uint32_t m, uint32_t w, uint32_t l) {
    (void)h, (void)w;
    return m == MSG_TEXT && (!l || !MEM8(l)) ? HOST_TEXT : l;
}
static void hook(uint32_t h, uint32_t m, uint32_t w, uint32_t l) {
    (void)h, (void)w;
    if (m == MSG_TEXT) g_hooked_l = l;
}
static uint32_t send(uint32_t win, uint32_t m, uint32_t l) {
    g_seen_msg = g_seen_l = g_hooked_l = 0xFFFFFFFFu;
    call(VA_SendMessageA, 4, (uint32_t[]){ win, m, 0, l });
    return g_seen_l;
}

int main(void) {
    recomp_host_init();
    VA_RegisterClassA = hle_resolve("RegisterClassA");
    VA_CreateWindowExA = hle_resolve("CreateWindowExA");
    VA_SendMessageA = hle_resolve("SendMessageA");
    ok("the shims resolve", VA_RegisterClassA && VA_CreateWindowExA && VA_SendMessageA);

    uint32_t wc = hle_va(hle_alloc(40));
    MEM32(wc + 4) = WNDPROC_VA;                              /* lpfnWndProc */
    MEM32(wc + 36) = hle_guest_strdup("strip");              /* lpszClassName */
    call(VA_RegisterClassA, 1, (uint32_t[]){ wc });
    uint32_t win = call(VA_CreateWindowExA, 12, (uint32_t[]){ 0, hle_guest_strdup("strip"), 0, WS_VISIBLE,
                                                              0, 0, 200, 20, 0, 0, 0, 0 });
    ok("window created", win != 0);
    uint32_t empty = hle_guest_strdup(""), text = hle_guest_strdup("Start a new game");

    ok("no filter: an empty text goes through", send(win, MSG_TEXT, empty) == empty);

    hle_proc_filter = filter;
    hle_proc_hook = hook;
    ok("filtered: an empty text becomes the host's", send(win, MSG_TEXT, empty) == HOST_TEXT);
    ok("filtered: the hook sees the host's too", g_hooked_l == HOST_TEXT);
    ok("filtered: no string becomes the host's", send(win, MSG_TEXT, 0) == HOST_TEXT);
    ok("filtered: a text of the game's goes through", send(win, MSG_TEXT, text) == text);
    ok("filtered: another message goes through", send(win, MSG_OTHER, 0) == 0 && g_seen_msg == MSG_OTHER);

    hle_proc_filter = NULL;
    hle_proc_hook = NULL;
    ok("filter gone: an empty text goes through again", send(win, MSG_TEXT, empty) == empty);

    if (fails == 0) printf("procfilter_selftest: all checks passed\n");
    return fails != 0;
}
