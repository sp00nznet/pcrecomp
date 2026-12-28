/*
 * gdi_selftest.c - a GDI game's drawing path and a RIFF read, through the
 * shims as a guest calls them (hle_call_guest on their import VAs):
 *
 *   - a 16-bit 5-5-5 bottom-up DIB section, selected into a memory DC and
 *     BitBlt to a window DC, lands in the window surface the right way up
 *     and converted to 32-bit, and a clip region keeps a column out;
 *   - mmioDescend finds a RIFF form and a chunk in it, mmioRead reads it;
 *   - CreateFontA's width stretches its text as CreateFontIndirectA's lfWidth
 *     does (where a TrueType font is installed to measure).
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include "win32hle.h"
#include "host.h"

static int fails;
static void ok(const char *what, int cond) { if (!cond) { printf("FAIL %s\n", what); fails++; } }
static uint32_t call(const char *name, int n, const uint32_t *a) { return hle_call_guest(hle_resolve(name), n, a); }
#define A(p) hle_va(p)                               /* what the guest is handed lives in guest memory */

const recomp_dispatch_entry_t recomp_dispatch_table[1];
const uint32_t recomp_dispatch_count = 0;

int main(void) {
    recomp_host_init();

    /* the screen: 4x2, 32-bit */
    static uint32_t screen[4 * 2];
    hle_gdi_window_surface((uint8_t *)screen, 4, 2, 16, 32);

    /* a 2x2 BI_RGB 16bpp DIB: bottom-up, so its first row in memory is the bottom one */
    uint8_t *bmi = (uint8_t *)hle_alloc(40);
    bmi[0] = 40, bmi[4] = 2, bmi[8] = 2, bmi[12] = 1, bmi[14] = 16;
    uint32_t *bits = (uint32_t *)hle_alloc(4);
    uint32_t a1[6] = { 0, A(bmi), 0, A(bits), 0, 0 };
    uint32_t dib = call("CreateDIBSection", 6, a1);
    ok("CreateDIBSection", dib && *bits);
    uint16_t *px = (uint16_t *)hle_ptr(*bits);         /* rows are 4 bytes: 2 pixels */
    px[0] = 0x7C00, px[1] = 0x03E0;                       /* bottom row: red, green */
    px[2] = 0x001F, px[3] = 0x7FFF;                       /* top row: blue, white */

    uint32_t z = 0;
    uint32_t mem = call("CreateCompatibleDC", 1, &z);
    uint32_t a2[2] = { mem, dib };
    call("SelectObject", 2, a2);
    uint32_t win = call("GetDC", 1, &z);
    uint32_t a3[9] = { win, 1, 0, 2, 2, mem, 0, 0, 0x00CC0020u };   /* SRCCOPY to (1,0) */
    call("BitBlt", 9, a3);
    ok("top row blue", screen[1] == 0x0000FF);
    ok("top row white", screen[2] == 0xFFFFFF);
    ok("bottom row red", screen[4 + 1] == 0xFF0000);
    ok("bottom row green", screen[4 + 2] == 0x00FF00);
    ok("left of the blit untouched", screen[0] == 0 && screen[4] == 0);

    /* clip to x < 2: the second column stays */
    memset(screen, 0, sizeof screen);
    uint32_t *rc = (uint32_t *)hle_alloc(16);
    rc[2] = rc[3] = 2;
    uint32_t rgn = call("CreateRectRgnIndirect", 1, (uint32_t[]){ A(rc) });
    call("SelectClipRgn", 2, (uint32_t[]){ win, rgn });
    call("BitBlt", 9, a3);
    ok("clipped: inside", screen[1] == 0x0000FF);
    ok("clipped: outside", screen[2] == 0);

    /* RIFF: "RIFF" n "WAVE" "fmt " 4 [1 2 3 4] "data" 2 [9 9] */
    static const uint8_t riff[] = { 'R','I','F','F', 26,0,0,0, 'W','A','V','E', 'f','m','t',' ', 4,0,0,0, 1,2,3,4,
                                    'd','a','t','a', 2,0,0,0, 9,9 };
    /* Use a private drive on both hosts. Windows need not have a /tmp. */
#ifdef _WIN32
    char dir[] = "hle-gdi-XXXXXX";
    if (_mktemp_s(dir, sizeof dir) || mkdir(dir, 0700)) { perror("test directory"); return 2; }
#else
    char dir[] = "/tmp/hle-gdi-XXXXXX";
    if (!mkdtemp(dir)) { perror("test directory"); return 2; }
#endif
    char path[128];
    snprintf(path, sizeof path, "%s/test.wav", dir);
    FILE *f = fopen(path, "wb");
    if (!f) { perror("test.wav"); rmdir(dir); return 2; }
    ok("write RIFF fixture", fwrite(riff, 1, sizeof riff, f) == sizeof riff);
    ok("close RIFF fixture", fclose(f) == 0);
    hle_set_drive('X', dir);
    uint32_t h = call("mmioOpenA", 3, (uint32_t[]){ hle_scratch_copy("X:\\test.wav", sizeof "X:\\test.wav"), 0, 0 });
    ok("mmioOpenA", h != 0);
    uint32_t *form = (uint32_t *)hle_alloc(20), *ck = (uint32_t *)hle_alloc(20);
    form[2] = 0x45564157u;                               /* 'WAVE' */
    ok("descend RIFF WAVE", call("mmioDescend", 4, (uint32_t[]){ h, A(form), 0, 0x20 }) == 0);
    ck[0] = 0x61746164u;                                 /* 'data': past 'fmt ' */
    ok("find data", call("mmioDescend", 4, (uint32_t[]){ h, A(ck), A(form), 0x10 }) == 0 && ck[1] == 2);
    uint8_t *got = (uint8_t *)hle_alloc(4);
    ok("read data", call("mmioRead", 3, (uint32_t[]){ h, A(got), 4 }) == 2 && got[0] == 9 && got[1] == 9);
    call("mmioClose", 2, (uint32_t[]){ h, 0 });
    hle_set_drive('X', NULL);
    ok("remove RIFF fixture", remove(path) == 0);
    ok("remove test directory", rmdir(dir) == 0);

    /* a font's width: CreateFontA's as LOGFONT's lfWidth */
    {
        uint32_t dc = call("CreateCompatibleDC", 1, (uint32_t[]){ 0 });
        const char *face = "Arial";
        uint32_t fa = hle_scratch_copy(face, (uint32_t)strlen(face) + 1);
        uint32_t *sz = (uint32_t *)hle_alloc(8);
        uint32_t text = hle_scratch_copy("MMMM", 5);
        int cx[3];
        for (int i = 0; i < 3; i++) {
            uint32_t f;
            if (i < 2) {
                uint32_t a[14] = { (uint32_t)-20, i ? 20u : 0u, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, fa };
                f = call("CreateFontA", 14, a);
            } else {                                     /* LOGFONTA: height, width, ..., face at +28 */
                uint8_t *lf = (uint8_t *)hle_alloc(60);
                memset(lf, 0, 60);
                ((int32_t *)lf)[0] = -20, ((int32_t *)lf)[1] = 20, ((int32_t *)lf)[4] = 400;
                memcpy(lf + 28, face, strlen(face) + 1);
                f = call("CreateFontIndirectA", 1, (uint32_t[]){ A(lf) });
            }
            call("SelectObject", 2, (uint32_t[]){ dc, f });
            sz[0] = sz[1] = 0;
            call("GetTextExtentPoint32A", 4, (uint32_t[]){ dc, text, 4, A(sz) });
            cx[i] = (int)sz[0];
        }
        if (cx[0] > 0) {
            ok("CreateFontA's width widens its text", cx[1] > cx[0]);
            ok("...as CreateFontIndirectA's lfWidth does", cx[1] == cx[2]);
        } else {
            printf("(no TrueType font to measure: CreateFontA's width not checked)\n");
        }
    }

    /* a 24bpp DIB section: three bytes a pixel, blue first; text drawn into
     * it (W3D renders its fonts so, a glyph at a time, and reads them back) */
    {
        uint8_t *bi = (uint8_t *)hle_alloc(40);
        bi[0] = 40, bi[4] = 32, bi[12] = 1, bi[14] = 24;
        ((int32_t *)bi)[2] = -32;                              /* top-down, 32x32 */
        uint32_t *pv = (uint32_t *)hle_alloc(4);
        uint32_t d24 = call("CreateDIBSection", 6, (uint32_t[]){ 0, A(bi), 0, A(pv), 0, 0 });
        uint32_t dc = call("CreateCompatibleDC", 1, (uint32_t[]){ 0 });
        call("SelectObject", 2, (uint32_t[]){ dc, d24 });
        uint8_t *p24 = (uint8_t *)hle_ptr(*pv);
        call("SetPixel", 4, (uint32_t[]){ dc, 1, 1, 0x00332211u });   /* RGB(0x11, 0x22, 0x33) */
        ok("24bpp SetPixel: B, G, R at 3 bytes a pixel", p24[96 + 3] == 0x33 && p24[96 + 4] == 0x22 && p24[96 + 5] == 0x11);
        memset(p24, 0, 96 * 32);
        uint32_t fa = hle_scratch_copy("Arial", 6);
        uint32_t f = call("CreateFontA", 14, (uint32_t[]){ (uint32_t)-20, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, fa });
        call("SelectObject", 2, (uint32_t[]){ dc, f });
        call("SetBkColor", 2, (uint32_t[]){ dc, 0 });
        call("SetTextColor", 2, (uint32_t[]){ dc, 0x00FFFFFFu });
        uint32_t *sz = (uint32_t *)hle_alloc(8);
        call("GetTextExtentPoint32A", 4, (uint32_t[]){ dc, hle_scratch_copy("W", 2), 1, A(sz) });
        if (sz[0] > 0) {
            call("TextOutA", 5, (uint32_t[]){ dc, 0, 0, hle_scratch_copy("W", 2), 1 });
            int lit = 0;
            for (int i = 0; i < 96 * 32; i += 3) lit += p24[i] != 0;
            ok("24bpp TextOutA draws", lit > 10);
        } else {
            printf("(no TrueType font: 24bpp text not checked)\n");
        }
    }

    printf("%s: %d failure(s)\n", fails ? "FAIL" : "ok", fails);
    return fails != 0;
}
