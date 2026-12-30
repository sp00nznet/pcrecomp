/* A synthetic PE resource tree in guest memory. The main image and a
 * resource DLL have the same string ID and different language sets. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "win32hle.h"
#include "host.h"

const recomp_dispatch_entry_t recomp_dispatch_table[1];
const uint32_t recomp_dispatch_count = 0;
static int fails;
static void ok(const char *what, int cond) { if (!cond) { printf("FAIL %s\n", what); fails++; } }
static uint32_t call(const char *name, int n, const uint32_t *a) { return hle_call_guest(hle_resolve(name), n, a); }

struct text { uint16_t lang; const char *label; };
static uint32_t image(const char *path, int main_image, const struct text *items, int count) {
    uint32_t base = hle_va(hle_alloc(1024)), root = base + 64;
    MEM16(root + 14) = 1;
    MEM32(root + 16) = 6;                       /* RT_STRING */
    MEM32(root + 20) = 0x80000020;
    MEM16(root + 32 + 14) = 1;
    MEM32(root + 32 + 16) = 1;                  /* block 1, string IDs 0..15 */
    MEM32(root + 32 + 20) = 0x80000040;
    MEM16(root + 64 + 14) = (uint16_t)count;
    for (int i = 0; i < count; i++) {
        uint32_t e = root + 64 + 16 + i * 8, data = 128 + 16 * i, block = 256 + 64 * i;
        MEM32(e) = items[i].lang;
        MEM32(e + 4) = data;                    /* directory offsets are root-relative */
        MEM32(root + data) = 64 + block;        /* data RVAs are image-relative */
        MEM32(root + data + 4) = 36;
        MEM16(root + block) = 2;                /* one two-letter UTF-16 string, then 15 empty */
        MEM16(root + block + 2) = items[i].label[0];
        MEM16(root + block + 4) = items[i].label[1];
    }
    ok("register image", hle_module_add(path, base, 64, 960, main_image) >= 0);
    return base;
}
static void check(const char *what, uint32_t module, const char *expected) {
    uint32_t r = call("FindResourceA", 3, (uint32_t[]){module, 1, 6});
    uint32_t data = call("LoadResource", 2, (uint32_t[]){module, r});
    uint32_t mark = hle_scratch_mark(), buf = hle_scratch(8);
    ok(what, data && MEM16(data + 2) == expected[0] && MEM16(data + 4) == expected[1]
       && hle_first_resource(module, 6) == r && hle_find_resource(module, 1, 6) == r);
    ok("LoadStringA uses the same language", call("LoadStringA", 4, (uint32_t[]){module, 0, buf, 8}) == 2
       && !strcmp(hle_ptr(buf), expected));
    hle_scratch_release(mark);
}
int main(void) {
    recomp_host_init();
    const struct text main_text[] = {{0x0407,"DE"}, {0x0409,"US"}, {0x0410,"IT"}, {0x0809,"GB"}};
    const struct text dll_text[] = {{0,"XX"}, {0x0010,"it"}, {0x0410,"IT"}, {0x0809,"GB"}};
    uint32_t exe = image("test.exe", 1, main_text, 4), dll = image("test.dll", 0, dll_text, 4);
    check("first by default", 0, "DE");
    hle_set_resource_language(0x0410);
    check("exact in main image", exe, "IT");
    check("exact before neutral", dll, "IT");
    hle_set_resource_language(0x0810);
    check("primary neutral", dll, "it");
    check("another region of the same language", 0, "IT");
    hle_set_resource_language(0x0409);
    check("changed preference", 0, "US");
    check("neutral before another region", dll, "XX");
    hle_set_resource_language(0x040c);
    check("no match uses first", exe, "DE");
    ok("no such block", !hle_find_resource(0, 2, 6));
    ok("no such type", !hle_first_resource(0, 5));
    hle_set_resource_language(0x0c09);
    check("first of two regional matches", exe, "US");
    hle_set_resource_language(0);
    check("preference cleared", exe, "DE");
    printf("%s: %d failure(s)\n", fails ? "FAIL" : "ok", fails);
    return fails ? 1 : 0;
}
