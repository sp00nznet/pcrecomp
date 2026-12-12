/*
 * timer_selftest.c - WM_TIMER for several timers that are due at once: the
 * most overdue first, so that no timer starves.
 *
 * Red Alert 2's main menu runs an animation on each of its controls' own
 * timers. In a window a pass of its message loop took longer than the
 * shortest of them, so that timer was due again every time its message had
 * been handled; taken first in the table, it won every time, and the radar's
 * timer went seconds without a WM_TIMER (its movie stood still, then caught
 * up). Here a loop slower than both timers' periods takes one WM_TIMER a pass:
 * the slower timer must still have its turn.
 */
#define RECOMP_GENERATED_CODE
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include "win32hle.h"

#define ENTRY_VA 0x00401000u
#define WS_VISIBLE 0x10000000u
#define WM_TIMER 0x0113u
#define PM_REMOVE 1u

static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }

#define GUEST_PROLOGUE(va) \
    uint32_t _cf = 0; uint32_t _flag_k = FK_NONE; uint32_t _flag_a = 0, _flag_b = 0; RECOMP_ENTER(va)

static uint32_t VA_CreateWindowExA, VA_PeekMessageA, VA_SetTimer;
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

int main(void) {
    win32hle_register(win32hle_user32);
    VA_CreateWindowExA = hle_resolve("CreateWindowExA");
    VA_PeekMessageA = hle_resolve("PeekMessageA");
    VA_SetTimer = hle_resolve("SetTimer");
    ok("the shims resolve", VA_CreateWindowExA && VA_PeekMessageA && VA_SetTimer);

    char *cls = hle_alloc(8);
    snprintf(cls, 8, "Static");
    uint32_t fast = call(VA_CreateWindowExA, 12, (uint32_t[]){ 0, hle_va(cls), 0, WS_VISIBLE, 0, 0, 10, 10, 0, 1, 0, 0 });
    uint32_t slow = call(VA_CreateWindowExA, 12, (uint32_t[]){ 0, hle_va(cls), 0, WS_VISIBLE, 20, 0, 10, 10, 0, 2, 0, 0 });
    ok("windows created", fast && slow);
    /* the first in the table every 10 ms, the second every 30 ms */
    ok("SetTimer", call(VA_SetTimer, 4, (uint32_t[]){ fast, 7, 10, 0 }) && call(VA_SetTimer, 4, (uint32_t[]){ slow, 8, 30, 0 }));

    /* a loop that takes 20 ms a pass and handles one WM_TIMER each time */
    uint32_t *msg = (uint32_t *)hle_alloc(28);
    int got_fast = 0, got_slow = 0;
    for (int pass = 0; pass < 30; pass++) {
        usleep(20000);
        if (call(VA_PeekMessageA, 5, (uint32_t[]){ hle_va(msg), 0, WM_TIMER, WM_TIMER, PM_REMOVE })) {
            if (msg[0] == fast && msg[2] == 7) got_fast++;
            if (msg[0] == slow && msg[2] == 8) got_slow++;
        }
    }
    printf("timer_selftest: 30 passes of 20 ms: the 10 ms timer %d, the 30 ms timer %d\n", got_fast, got_slow);
    ok("the 10 ms timer has its messages", got_fast >= 10);
    /* 600 ms at 30 ms is 20 periods; with the fast one taking turns it has well over a few */
    ok("the 30 ms timer is not starved by the 10 ms one", got_slow >= 5);

    if (fails == 0) printf("timer_selftest: all checks passed\n");
    return fails != 0;
}
