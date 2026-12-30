/*
 * localmem_selftest.c - The Neverhood calls LocalHandle on a locked pointer
 * before growing or freeing the allocation. Check both kinds of local memory.
 */
#include <stdint.h>
#include <stdio.h>
#include "win32hle.h"

const recomp_dispatch_entry_t recomp_dispatch_table[] = { { 0, 0 } };
const uint32_t recomp_dispatch_count = 0;

static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }
static uint32_t one(const char *name, uint32_t h) { return hle_call_guest(hle_resolve(name), 1, &h); }
static uint32_t alloc(uint32_t flags, uint32_t n) {
    return hle_call_guest(hle_resolve("LocalAlloc"), 2, (uint32_t[]){ flags, n });
}
static uint32_t resize(uint32_t h, uint32_t n, uint32_t flags) {
    return hle_call_guest(hle_resolve("LocalReAlloc"), 3, (uint32_t[]){ h, n, flags });
}
static int unlock(uint32_t h, uint32_t result, uint32_t error) {
    hle_set_last_error(42);
    return one("LocalUnlock", h) == result && hle_get_last_error() == error;
}

int main(void) {
    win32hle_register(win32hle_kernel32);
    mach_enter();
    uint32_t fixed = alloc(0, 16), h = alloc(2 /* LMEM_MOVEABLE */, 16);
    uint32_t p = one("LocalLock", h);
    ok("fixed pointer", fixed && one("LocalLock", fixed) == fixed);
    ok("fixed is never locked", unlock(fixed, 0, 158 /* ERROR_NOT_LOCKED */));
    ok("two locks", h && p && one("LocalLock", h) == p);
    ok("LocalHandle resolves", hle_resolve("LocalHandle") != 0);
    if (hle_resolve("LocalHandle")) {
        ok("fixed handle", one("LocalHandle", fixed) == fixed);
        ok("movable handle", one("LocalHandle", p) == h);
    }
    ok("movable handle differs from pointer", h != p);
    if (p) MEM8(p) = 0x5a;
    ok("still locked", unlock(h, 1, 42));
    ok("last unlock clears last error", unlock(h, 0, 0));
    ok("already unlocked", unlock(h, 0, 158));

    uint32_t grown = resize(h, 66000, 0x42 /* LMEM_MOVEABLE | LMEM_ZEROINIT */);
    ok("handle survives growth", grown && grown == h);
    p = one("LocalLock", grown);
    ok("resized data", p && MEM8(p) == 0x5a && MEM8(p + 65999) == 0 && one("LocalSize", grown) >= 66000);
    if (hle_resolve("LocalHandle")) ok("handle after resize", one("LocalHandle", p) == grown);
    ok("unlock after resize", unlock(grown, 0, 0));
    ok("free both", !one("LocalFree", grown) && !one("LocalFree", fixed));

    if (hle_resolve("LocalHandle")) ok("released mapping removed", !one("LocalHandle", p));

    /* A system-allocated message must still be freeable with LocalFree. */
    uint32_t *text = hle_alloc(4);
    uint32_t a[7] = { 0x100 /* FORMAT_MESSAGE_ALLOCATE_BUFFER */, 0, 2, 0, hle_va(text), 0, 0 };
    ok("allocated text", hle_call_guest(hle_resolve("FormatMessageA"), 7, a) && *text);
    if (hle_resolve("LocalHandle")) ok("message is fixed", one("LocalHandle", *text) == *text);
    ok("free message", !one("LocalFree", *text));
    hle_free(text);

    h = alloc(2, 0);
    ok("discarded allocation", h && !one("LocalLock", h) && hle_get_last_error() == 157);
    ok("free discarded", !one("LocalFree", h));

    /* One heap: a block of one family freed, locked or sized by the other. */
    fixed = alloc(0, 16);
    ok("GlobalFree of a local block", !one("GlobalFree", fixed));
    uint32_t again = alloc(0, 16), more = alloc(0, 16);
    ok("its address can be used again", again && more && one("LocalHandle", again) == again && one("LocalHandle", more) == more);
    ok("free both again", !one("LocalFree", again) && !one("LocalFree", more));
    uint32_t global = hle_call_guest(hle_resolve("GlobalAlloc"), 2, (uint32_t[]){ 0, 24 });
    ok("LocalSize of a global block", one("LocalSize", global) == 24);
    ok("LocalFree of a global block", !one("LocalFree", global));
    h = alloc(2, 16);
    p = one("GlobalLock", h);
    ok("GlobalLock of a movable local block", p && p != h && one("LocalHandle", p) == h && one("GlobalSize", h) == 16);
    ok("GlobalFree of it", !one("GlobalUnlock", h) && !one("GlobalFree", h) && !one("LocalLock", h));
    ok("not a block", one("LocalFree", 0x104) == 0x104 && hle_get_last_error() == 6);
    mach_leave();
    return fails != 0;
}
