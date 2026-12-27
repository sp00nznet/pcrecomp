/*
 * activation_selftest.c - The Neverhood waits for WM_ACTIVATEAPP. A window
 * created visible is already active when the game calls ShowWindow.
 */
#include <stdio.h>
#include "win32hle.h"

const recomp_dispatch_entry_t recomp_dispatch_table[] = { { 0, 0 } };
const uint32_t recomp_dispatch_count = 0;

#define WS_VISIBLE 0x10000000u
#define WS_CHILD   0x40000000u
#define WS_DISABLED 0x08000000u
#define WS_EX_NOACTIVATE 0x08000000u
#define WM_ACTIVATEAPP 0x1Cu
#define WM_SETFOCUS    0x07u

static int fails, activations, focuses, destroy_on_activate;
static uint32_t cls, activated;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }
static uint32_t call(const char *name, int n, const uint32_t *a) { return hle_call_guest(hle_resolve(name), n, a); }
static uint32_t create(uint32_t ex, uint32_t style, uint32_t parent) {
    return call("CreateWindowExA", 12, (uint32_t[]){ ex, cls, 0, style, 0, 0, 100, 100, parent, 0, 0, 0 });
}
static uint32_t show(uint32_t h, uint32_t how) {
    return call("ShowWindow", 2, (uint32_t[]){ h, how });
}
static void wndproc(void) {
    if (A32(1) == WM_ACTIVATEAPP && A32(2)) {
        activations++;
        activated = A32(0);
        if (destroy_on_activate) call("DestroyWindow", 1, &activated);
    }
    if (A32(1) == WM_SETFOCUS) {
        focuses++;
        ok("activation before focus", activated == A32(0));
    }
    RET(A32(1) == 0x81 /* WM_NCCREATE */, 4);
}
static const win32hle_shim procs[] = { { "TestWndProc", wndproc }, { 0, 0 } };

int main(void) {
    win32hle_register(win32hle_user32);
    win32hle_register(procs);
    mach_enter();
    uint32_t *wc = hle_alloc(40);
    wc[1] = hle_resolve("TestWndProc");
    wc[9] = cls = hle_guest_strdup("Activation");
    ok("register", call("RegisterClassA", 1, (uint32_t[]){ hle_va(wc) }) != 0);

    uint32_t h = create(0, WS_VISIBLE, 0);
    ok("active at creation", h && activated == h && activations == 1 && focuses == 1);
    ok("active and focused", call("GetActiveWindow", 0, NULL) == h && call("GetFocus", 0, NULL) == h);
    ok("already visible", show(h, 5) && show(h, 5));
    uint32_t child = create(0, WS_VISIBLE | WS_CHILD, h);
    ok("visible child", child && show(child, 5));
    ok("no duplicate", activations == 1 && focuses == 1 && activated == h);
    call("DestroyWindow", 1, &h);

    activations = focuses = activated = 0;
    uint32_t passive = create(WS_EX_NOACTIVATE, WS_VISIBLE, 0);
    uint32_t disabled = create(0, WS_VISIBLE | WS_DISABLED, 0);
    ok("no automatic activation", passive && disabled && !activations && !focuses);
    h = create(0, 0, 0);
    ok("initially hidden", h && !activations && !focuses);
    ok("non-activating shows", !show(h, 4) && show(h, 7) && show(h, 8) && !activations && !focuses);
    show(h, 5);
    show(h, 5);
    ok("one activation on show", activated == h && activations == 1 && focuses == 1);
    call("DestroyWindow", 1, &h);

    h = create(0, 0, 0);
    ok("first ordinary show", h && !show(h, 5) && activated == h && activations == 2 && focuses == 2);
    call("DestroyWindow", 1, &h);

    destroy_on_activate = 1;
    create(0, WS_VISIBLE, 0);
    ok("destroyed during activation", activations == 3 && !call("GetActiveWindow", 0, NULL) && !call("GetFocus", 0, NULL));
    mach_leave();
    return fails != 0;
}
