/*
 * pump_timers_selftest.c - input still comes in while a timer is always due.
 *
 * A guest's GetMessageA loop handles a 1 ms timer, and each WM_TIMER takes it
 * 2 ms (a slow frame), so the timer is due again every time the loop asks for
 * a message and the queue is never empty. The stub pump (the SDL present layer
 * in a game) posts a WM_KEYDOWN on its second call, so the pump has to run
 * again while the timer is still due. Before, the pump only ran on an empty
 * queue, and the key never came in; now it must arrive within a few
 * milliseconds, between the timers.
 */
#define RECOMP_GENERATED_CODE
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include "win32hle.h"

#define WM_KEYDOWN 0x0100u
#define WM_TIMER   0x0113u
#define ENTRY_VA   0x00401000u

static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }

#define GUEST_PROLOGUE(va) \
    uint32_t _cf = 0; uint32_t _flag_k = FK_NONE; uint32_t _flag_a = 0, _flag_b = 0; RECOMP_ENTER(va)

static uint32_t g_msg, VA_GetMessageA, VA_SetTimer;
static int g_pump_calls, g_timers, g_key;
static uint32_t g_start, g_key_ms;

static void stub_pump(void) {
    if (++g_pump_calls == 2) hle_post_message(0, WM_KEYDOWN, 0x41, 0);   /* on a later pump, not the first */
}

static void guest_loop(void) {
    GUEST_PROLOGUE(ENTRY_VA);
    PUSH32(esp, 0); PUSH32(esp, 1); PUSH32(esp, 1); PUSH32(esp, 0);   /* SetTimer(NULL, 1, 1 ms, NULL) */
    RECOMP_ICALL(VA_SetTimer);
    g_start = hle_ticks_ms();
    while (hle_ticks_ms() - g_start < 3) {}                         /* the timer is due before the first ask */
    while (hle_ticks_ms() - g_start < 300) {                        /* give up after 300 ms */
        PUSH32(esp, 0); PUSH32(esp, 0); PUSH32(esp, 0); PUSH32(esp, g_msg);
        RECOMP_ICALL(VA_GetMessageA);
        uint32_t m = MEM32(g_msg + 4);
        if (m == WM_KEYDOWN) { g_key = 1; g_key_ms = hle_ticks_ms() - g_start; break; }
        if (m == WM_TIMER) {                                         /* a slow frame: 2 ms */
            g_timers++;
            uint32_t t = hle_ticks_ms();
            while (hle_ticks_ms() - t < 2) {}
        }
    }
    eax = 0;
}

const recomp_dispatch_entry_t recomp_dispatch_table[] = { { ENTRY_VA, guest_loop } };
const uint32_t recomp_dispatch_count = 1;

int main(void) {
    win32hle_register(win32hle_user32);
    VA_GetMessageA = hle_resolve("GetMessageA");
    VA_SetTimer = hle_resolve("SetTimer");
    ok("GetMessageA and SetTimer resolve", VA_GetMessageA && VA_SetTimer);
    hle_set_pump_hook(stub_pump);
    g_msg = hle_va(hle_alloc(28));

    mach_enter();
    guest_loop();
    mach_leave();

    printf("timers handled %d, pump calls %d, key %s after %u ms\n", g_timers, g_pump_calls, g_key ? "in" : "NOT in", g_key_ms);
    ok("the timer kept the queue busy", g_timers > 0);
    ok("the key came in while the timer was always due", g_key);
    ok("and within 50 ms", g_key && g_key_ms < 50);
    if (fails == 0) printf("pump_timers_selftest: all checks passed\n");
    return fails != 0;
}
