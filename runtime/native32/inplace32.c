/*
 * inplace32.c - which native calls run on the guest's own arguments
 * (native32.c's native_bridge, the in-place call), #included by native32.c.
 *
 * A by-value argument that points into itself breaks when the bridge copies
 * the arguments: MSVC's std::function (x86) keeps its small callable inline,
 * a vtable first, and at +0x24 a pointer to it (Rise of Nations'
 * CrossplayNetLib). So: a word that points exactly 0x24 back, at a word that
 * is not itself a pointer into the arguments.
 *
 * It used to be any word in the 24 slots pointing anywhere in them, and the
 * slots past a short call's arguments are its caller's frame: a saved ebp
 * points 0x10-0x60 up, so nearly every call from a lifted window procedure
 * matched. Each match moved the guest stack 1 MB down, and four nested in a
 * dialog's callbacks ran off the end of it (Hellbender on Windows 11, #288).
 *
 * Selftest: cl /DINPLACE32_SELFTEST inplace32.c && inplace32.exe
 */
#include <stdint.h>

#define INPLACE32_SELF 0x24u   /* std::function: the inline storage, then the pointer to it */

static int native32_in_place_args(const uint32_t* src, int slots) {
    uint32_t base = (uint32_t)(uintptr_t)src, any = 0;
    for (int k = INPLACE32_SELF / 4; k < slots; k++)      /* asked at every native call: no branch in it */
        any |= src[k] == base + 4u * (uint32_t)k - INPLACE32_SELF;
    if (!any) return 0;
    for (int k = INPLACE32_SELF / 4; k < slots; k++) {
        uint32_t at = base + 4u * (uint32_t)k - INPLACE32_SELF;
        if (src[k] == at && src[k] != 0 && src[(at - base) / 4] - base >= (uint32_t)slots * 4u) return 1;
    }
    return 0;
}

#ifdef INPLACE32_SELFTEST
#include <stdio.h>
int main(void) {
    uint32_t a[24] = { 0 };
    uint32_t b = (uint32_t)(uintptr_t)a;
    int fails = 0;
#define CHECK(c, w) do { if (!(c)) { printf("FAIL %s\n", w); fails++; } } while (0)
    CHECK(!native32_in_place_args(a, 24), "zeros");
    /* #288's four: a saved ebp or a local's address, above or below it */
    a[6] = b + 0x38;  CHECK(!native32_in_place_args(a, 24), "a saved ebp, 0x38 up");
    a[6] = 0; a[12] = b + 0x20; CHECK(!native32_in_place_args(a, 24), "a local 0x10 back");
    a[12] = 0; a[10] = b + 0x58; CHECK(!native32_in_place_args(a, 24), "0x58 up");
    a[10] = 0;
    /* a std::function as the first argument, and as the third */
    a[0] = 0x00412340u; a[9] = b;              CHECK(native32_in_place_args(a, 24), "std::function at 0");
    a[0] = a[9] = 0;
    a[2] = 0x00412340u; a[11] = b + 8;         CHECK(native32_in_place_args(a, 24), "std::function at 8");
    a[2] = b + 4;                              CHECK(!native32_in_place_args(a, 24), "no vtable: a pointer into the block");
    printf(fails ? "inplace32: %d failed\n" : "inplace32: ok\n", fails);
    return fails != 0;
}
#endif
