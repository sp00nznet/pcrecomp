/*
 * reg_load_selftest.c - a REG_BINARY save in The Neverhood can be 4748 bytes.
 * Its hex record exceeds both the old 2048-character line and 1024-byte value.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "win32hle.h"

const recomp_dispatch_entry_t recomp_dispatch_table[] = { { 0, 0 } };
const uint32_t recomp_dispatch_count = 0;

#define HKCU 0x80000001u
#define REG_BINARY 3u
static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }
static uint32_t call(const char *name, int n, const uint32_t *a) { return hle_call_guest(hle_resolve(name), n, a); }

int main(void) {
    char file[1024];
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = getenv("TEMP");
    if (snprintf(file, sizeof file, "%s/hle-reg-load-XXXXXX", tmp && *tmp ? tmp : "/tmp") >= (int)sizeof file) return 1;
    int fd = mkstemp(file);
    if (fd < 0) return 1;
    close(fd);

    win32hle_register(win32hle_advapi32);
    mach_enter();
    struct { uint32_t key, size, type; uint8_t data[65537], back[65537]; } *g = hle_alloc(sizeof *g);
    const char *path = "Software\\RoundTrip";
    hle_reg_load(file);
    ok("create", call("RegCreateKeyA", 3, (uint32_t[]){ HKCU, hle_guest_strdup(path), hle_va(&g->key) }) == 0);
    for (unsigned i = 0; i < sizeof g->data; i++) g->data[i] = (uint8_t)(i * 37);
    /* Newest first in the file. Check the short record after the long ones too. */
    const char *names[] = { "Tail", "Slot", "Large" };
    uint32_t sizes[] = { 7, 4748, sizeof g->data }, names_va[3];
    for (int i = 0; i < 3; i++) {
        names_va[i] = hle_guest_strdup(names[i]);
        ok("write", call("RegSetValueExA", 6, (uint32_t[]){ g->key, names_va[i], 0, REG_BINARY, hle_va(g->data), sizes[i] }) == 0);
    }
    /* Loading merges into the tree. Overwrite the in-memory copies first. */
    for (int i = 0; i < 3; i++) hle_reg_set_dword(HKCU, path, names[i], 0);
    FILE *f = fopen(file, "ab");
    if (!f) return 1;
    fputs("HKCU\\Software\\RoundTrip\\Odd=hex:abc\r\n"
          "HKCU\\Software\\RoundTrip\\Bad=hex:1z\r\n"
          "HKCU\\Software\\RoundTrip\\Last=hex:AbCd", f);
    if (fclose(f)) return 1;
    hle_reg_load(file);
    for (int i = 0; i < 3; i++) {
        g->size = sizeof g->back;
        ok("query", call("RegQueryValueExA", 6, (uint32_t[]){ g->key, names_va[i], 0, hle_va(&g->type), hle_va(g->back), hle_va(&g->size) }) == 0);
        if (g->size != sizes[i]) printf("%s: got %u bytes, expected %u\n", names[i], g->size, sizes[i]);
        ok(names[i], g->type == REG_BINARY && g->size == sizes[i] && !memcmp(g->data, g->back, sizes[i]));
    }
    g->size = sizeof g->back;
    uint32_t last[] = { g->key, hle_guest_strdup("Last"), 0, 0, hle_va(g->back), hle_va(&g->size) };
    ok("last line", call("RegQueryValueExA", 6, last) == 0 && g->size == 2 && g->back[0] == 0xab && g->back[1] == 0xcd);
    last[1] = hle_guest_strdup("Odd");
    ok("odd length rejected", call("RegQueryValueExA", 6, last) == 2);
    last[1] = hle_guest_strdup("Bad");
    ok("invalid digit rejected", call("RegQueryValueExA", 6, last) == 2);
    call("RegCloseKey", 1, &g->key);
    mach_leave();
    remove(file);
    return fails != 0;
}
