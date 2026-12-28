/*
 * isiconic_selftest.c - The Neverhood checks IsIconic in its window loop.
 * Track each guest window independently of the host's display.
 */
#include <stdint.h>
#include <stdio.h>
#include "win32hle.h"

const recomp_dispatch_entry_t recomp_dispatch_table[] = { { 0, 0 } };
const uint32_t recomp_dispatch_count = 0;

#define WS_VISIBLE  0x10000000u
#define WS_MINIMIZE 0x20000000u
static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }
static uint32_t call(const char *s, int n, const uint32_t *a) { return hle_call_guest(hle_resolve(s), n, a); }
static uint32_t create(uint32_t style) {
    return call("CreateWindowExA", 12, (uint32_t[]){ 0, hle_guest_strdup("Static"), 0, style, 0, 0, 80, 60, 0, 0, 0, 0 });
}
static uint32_t show(uint32_t h, uint32_t cmd) {
    return call("ShowWindow", 2, (uint32_t[]){ h, cmd });
}
static int iconic(uint32_t h) {
    uint32_t style = call("GetWindowLongA", 2, (uint32_t[]){ h, (uint32_t)-16 /* GWL_STYLE */ });
    int minimized = (style & WS_MINIMIZE) != 0;
    if (hle_resolve("IsIconic")) ok("IsIconic agrees with style", !!call("IsIconic", 1, &h) == minimized);
    return minimized;
}

int main(void) {
    win32hle_register(win32hle_user32);
    mach_enter();
    ok("IsIconic resolves", hle_resolve("IsIconic") != 0);
    uint32_t a = create(WS_VISIBLE), b = create(WS_MINIMIZE);
    ok("initial styles", a && b && !iconic(a) && iconic(b));
    ok("minimize", show(a, 6) && iconic(a));
    ok("restore just one", !show(b, 9) && !iconic(b) && iconic(a));
    ok("hide preserves state", show(a, 0) && iconic(a));
    ok("show preserves state", !show(a, 5) && iconic(a));
    ok("show normal", show(a, 1) && !iconic(a));
    ok("close minimizes", call("CloseWindow", 1, &a) && iconic(a) && call("IsWindow", 1, &a));
    ok("restore", show(a, 9) && !iconic(a));
    ok("show minimized without activation", show(b, 7) && iconic(b));
    ok("maximize clears minimized", show(b, 3) && !iconic(b));
    ok("show minimized", show(b, 2) && iconic(b));
    ok("show without changing state", show(b, 8) && iconic(b));
    ok("normal without activation", show(b, 4) && !iconic(b));
    call("DefWindowProcA", 4, (uint32_t[]){ b, 0x112 /* WM_SYSCOMMAND */, 0xf020, 0 });
    ok("system minimize", iconic(b));
    call("DefWindowProcA", 4, (uint32_t[]){ b, 0x112, 0xf120, 0 });
    ok("system restore", !iconic(b));
    call("DestroyWindow", 1, &a);
    call("DestroyWindow", 1, &b);
    ok("destroyed window", !iconic(a) && !iconic(b));
    mach_leave();
    return fails != 0;
}
