/*
 * storage_selftest.c - structured storage round trip: a compound file with a
 * small stream (the mini stream) and a big one (regular sectors) inside a
 * sub-storage, written, released, opened again and read back. Headless.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "win32hle.h"

const recomp_dispatch_entry_t recomp_dispatch_table[] = { { 0, 0 } };
const uint32_t recomp_dispatch_count = 0;

static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }

static uint32_t call(const char *name, int n, const uint32_t *a) { return hle_call_guest(hle_resolve(name), n, a); }
static uint32_t vcall(uint32_t obj, int slot, int n, const uint32_t *args) {
    uint32_t a[8] = { obj };
    for (int i = 0; i < n; i++) a[1 + i] = args[i];
    return hle_call_guest(MEM32(MEM32(obj) + 4u * (uint32_t)slot), n + 1, a);
}
#define P(x) hle_va(x)                                /* everything handed over is guest memory */
static void wide(uint16_t *w, const char *s) { while ((*w++ = (uint8_t)*s++)) {} }

int main(void) {
    win32hle_register(win32hle_kernel32);
    win32hle_register(win32hle_ole32);
    win32hle_register(win32hle_storage);
    hle_set_drive('Z', "/");
    mach_enter();

    struct {
        uint16_t file[64], sub[16], small[16], big[16];
        uint8_t bigdata[10000], back[10000];
        char hello[18];
        uint32_t stg, s2, stm, n;
    } *g = hle_alloc(sizeof *g);
    wide(g->file, "Z:\\tmp\\win32hle_storage.sav");
    wide(g->sub, "Scenario"), wide(g->small, "Header"), wide(g->big, "Data");
    for (int i = 0; i < (int)sizeof g->bigdata; i++) g->bigdata[i] = (uint8_t)(i * 7);
    strcpy(g->hello, "Tiberian Sun save");

    uint32_t a[6] = { P(g->file), 0x1012u /* CREATE | READWRITE | SHARE_EXCLUSIVE */, 0, P(&g->stg) };
    ok("StgCreateDocfile", call("StgCreateDocfile", 4, a) == 0 && g->stg);
    uint32_t cs[5] = { P(g->sub), 0x12u, 0, 0, P(&g->s2) };
    ok("CreateStorage", vcall(g->stg, 5, 5, cs) == 0 && g->s2);
    uint32_t c1[5] = { P(g->small), 0x12u, 0, 0, P(&g->stm) };
    ok("CreateStream small", vcall(g->s2, 3, 5, c1) == 0 && g->stm);
    uint32_t w1[3] = { P(g->hello), sizeof g->hello, P(&g->n) };
    ok("Write small", vcall(g->stm, 4, 3, w1) == 0 && g->n == sizeof g->hello);
    vcall(g->stm, 2, 0, NULL);
    uint32_t c2[5] = { P(g->big), 0x12u, 0, 0, P(&g->stm) };
    ok("CreateStream big", vcall(g->s2, 3, 5, c2) == 0 && g->stm);
    uint32_t w2[3] = { P(g->bigdata), sizeof g->bigdata, P(&g->n) };
    ok("Write big", vcall(g->stm, 4, 3, w2) == 0 && g->n == sizeof g->bigdata);
    vcall(g->stm, 2, 0, NULL);
    vcall(g->s2, 2, 0, NULL);
    vcall(g->stg, 2, 0, NULL);                           /* the last release writes the file */

    uint32_t o[6] = { P(g->file), 0, 0x10u /* READ | SHARE_EXCLUSIVE */, 0, 0, P(&g->stg) };
    ok("StgOpenStorage", call("StgOpenStorage", 6, o) == 0 && g->stg);
    uint32_t os[6] = { P(g->sub), 0, 0x10u, 0, 0, P(&g->s2) };
    ok("OpenStorage", vcall(g->stg, 6, 6, os) == 0 && g->s2);
    uint32_t r1[5] = { P(g->small), 0, 0x10u, 0, P(&g->stm) };
    ok("OpenStream small", vcall(g->s2, 4, 5, r1) == 0 && g->stm);
    uint32_t rd[3] = { P(g->back), sizeof g->back, P(&g->n) };
    vcall(g->stm, 3, 3, rd);
    ok("small read back", g->n == sizeof g->hello && !memcmp(g->back, g->hello, sizeof g->hello));
    vcall(g->stm, 2, 0, NULL);
    uint32_t r2[5] = { P(g->big), 0, 0x10u, 0, P(&g->stm) };
    ok("OpenStream big", vcall(g->s2, 4, 5, r2) == 0 && g->stm);
    vcall(g->stm, 3, 3, rd);
    ok("big read back", g->n == sizeof g->bigdata && !memcmp(g->back, g->bigdata, sizeof g->bigdata));
    vcall(g->stm, 2, 0, NULL);
    vcall(g->s2, 2, 0, NULL);
    vcall(g->stg, 2, 0, NULL);

    /* A file as Windows writes it, ending at its data in a part sector:
     * [header][FAT][directory][a 5000-byte stream in 10 sectors, the last
     * 392 bytes long]. The stream must read back whole. */
    {
        static uint8_t f[512 * 3 + 5000];
        uint32_t *h = (uint32_t *)f, *fat = (uint32_t *)(f + 512);
        static const uint8_t sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        memcpy(f, sig, 8);
        f[24] = 0x3E, f[26] = 3, f[28] = 0xFE, f[29] = 0xFF, f[30] = 9, f[32] = 6;
        h[11] = 1, h[12] = 1, h[14] = 4096, h[15] = 0xFFFFFFFEu, h[17] = 0xFFFFFFFEu;
        h[19] = 0;                                       /* the FAT is sector 0 */
        for (int i = 1; i < 109; i++) h[19 + i] = 0xFFFFFFFFu;
        for (int i = 0; i < 128; i++) fat[i] = 0xFFFFFFFFu;
        fat[0] = 0xFFFFFFFDu, fat[1] = 0xFFFFFFFEu;      /* FAT, directory */
        for (int i = 2; i < 12; i++) fat[i] = i + 1 < 12 ? (uint32_t)i + 1 : 0xFFFFFFFEu;
        uint8_t *root = f + 1024, *e = root + 128;
        const char *rn = "Root Entry";
        for (int i = 0; rn[i]; i++) root[2 * i] = (uint8_t)rn[i];
        root[64] = 22, root[66] = 5, root[67] = 1;
        for (int i = 0; i < 4; i++) root[68 + i] = root[72 + i] = 0xFF;
        *(uint32_t *)(root + 76) = 1, *(uint32_t *)(root + 116) = 0xFFFFFFFEu;
        for (int i = 0; i < 4; i++) e[2 * i] = (uint8_t)"Data"[i];
        e[64] = 10, e[66] = 2, e[67] = 1;
        for (int i = 0; i < 4; i++) e[68 + i] = e[72 + i] = e[76 + i] = 0xFF;
        *(uint32_t *)(e + 116) = 2, *(uint32_t *)(e + 120) = 5000;
        memcpy(f + 1536, g->bigdata, 5000);
        FILE *fp = fopen("/tmp/win32hle_storage.sav", "wb");
        ok("write the part-sector file", fp && fwrite(f, 1, sizeof f, fp) == sizeof f);
        if (fp) fclose(fp);
        ok("StgOpenStorage (part sector)", call("StgOpenStorage", 6, o) == 0 && g->stg);
        uint32_t r3[5] = { P(g->big), 0, 0x10u, 0, P(&g->stm) };
        ok("OpenStream (part sector)", vcall(g->stg, 4, 5, r3) == 0 && g->stm);
        memset(g->back, 0, sizeof g->back);
        vcall(g->stm, 3, 3, rd);
        ok("read back (part sector)", g->n == 5000 && !memcmp(g->back, g->bigdata, 5000));
        vcall(g->stm, 2, 0, NULL);
        vcall(g->stg, 2, 0, NULL);
    }

    mach_leave();
    if (fails == 0) printf("storage_selftest: all checks passed\n");
    return fails != 0;
}
