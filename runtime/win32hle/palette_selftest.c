/* A 256-colour guest through GDI's imports and a real DirectDraw primary.
 * PALETTEENTRY bytes are R,G,B,flags. An 8-bit DIB's RGBQUADs are B,G,R,0. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "win32hle.h"
#include "host.h"

const recomp_dispatch_entry_t recomp_dispatch_table[1];
const uint32_t recomp_dispatch_count = 0;
static int fails;
static void ok(const char *what, int cond) { if (!cond) { printf("FAIL %s\n", what); fails++; } }
#define A(p) hle_va(p)
#define CALL(fn, ...) hle_call_guest(hle_resolve(fn), sizeof((uint32_t[]){__VA_ARGS__}) / 4, (uint32_t[]){__VA_ARGS__})

static unsigned frame(uint32_t index, uint32_t expected) {
    const uint8_t *px;
    const uint32_t *pal = NULL;
    int w, h, pitch, depth;
    unsigned seq = 0;
    ok("8-bit primary", hle_dd_frame(&px, &w, &h, &pitch, &depth, &pal, &seq) && depth == 8);
    ok("presented palette", expected == ~0u ? !pal : pal && pal[index] == expected);
    return seq;
}

int main(void) {
    recomp_host_init();
    uint32_t dc = CALL("GetDC", 0);
    ok("default depth", CALL("GetDeviceCaps", dc, 12) == 32);
    ok("no system palette by default", CALL("GetSystemPaletteEntries", dc, 0, 0, 0) == 0);

    uint32_t *out = hle_alloc(4), *desc = hle_alloc(108);
    CALL("DirectDrawCreate", 0, A(out), 0);
    uint32_t dd = *out;
    CALL("IDirectDraw::SetDisplayMode", dd, 4, 2, 8);
    desc[0] = 108, desc[1] = 1, desc[26] = 0x200;   /* DDSD_CAPS, PRIMARYSURFACE */
    ok("create primary", CALL("IDirectDraw::CreateSurface", dd, A(desc), A(out), 0) == 0);
    uint32_t primary = *out;
    frame(0, ~0u);

    hle_set_palette_device(1);
    ok("depth and planes", CALL("GetDeviceCaps", dc, 12) == 8 && CALL("GetDeviceCaps", dc, 14) == 1);
    ok("display resolution", CALL("GetDeviceCaps", dc, 8) == 4 && CALL("GetDeviceCaps", dc, 10) == 2);
    ok("RC_PALETTE", CALL("GetDeviceCaps", dc, 38) & 0x100);
    ok("palette caps", CALL("GetDeviceCaps", dc, 104) == 256 && CALL("GetDeviceCaps", dc, 106) == 20
       && CALL("GetDeviceCaps", dc, 24) == 20 && CALL("GetDeviceCaps", dc, 108) == 18);
    ok("query size", CALL("GetSystemPaletteEntries", dc, 100, 1, 0) == 256);
    uint32_t *buf = hle_alloc(257 * 4);
    uint32_t compat = CALL("CreateCompatibleBitmap", dc, 2, 1);
    ok("compatible bitmap depth", CALL("GetObjectA", compat, 24, A(buf)) == 24 && (buf[4] >> 16) == 8);
    CALL("DeleteObject", compat);
    buf[1] = 0xDEADBEEF;
    ok("clip to white", CALL("GetSystemPaletteEntries", dc, 255, ~0u, A(buf)) == 1
       && buf[0] == 0xffffff && buf[1] == 0xDEADBEEF);
    ok("past the end", !CALL("GetSystemPaletteEntries", dc, 256, 1, A(buf)));

    uint32_t *lp = hle_alloc(257 * 4), *e = lp + 1;
    *lp = 0x01000300;                             /* LOGPALETTE, 256 entries */
    e[1] = e[246] = 0xffffff;                     /* cannot replace static colours */
    e[10] = 0x01332211;                          /* PC_RESERVED */
    e[11] = 0x00665544;
    e[12] = 0x020000ff;                          /* PC_EXPLICIT */
    e[42] = e[43] = 0x00775533;                  /* equal colours at different indices */
    uint32_t p = CALL("CreatePalette", A(lp));
    CALL("SelectPalette", dc, p, 0);
    unsigned before = frame(10, 0);
    ok("realize only changed slots", CALL("RealizePalette", dc) == 4);
    ok("realize presents", frame(10, 0x332211) != before);
    ok("realize unchanged", CALL("RealizePalette", dc) == 0);
    ok("system entries", CALL("GetSystemPaletteEntries", dc, 0, 256, A(buf)) == 256
       && buf[1] == 0x80 && buf[10] == 0x332211 && buf[12] == 0 && buf[246] == 0xf0fbff);
    before = frame(11, 0x665544);
    buf[0] = 0x563412, buf[1] = 0x123456;
    ok("animate", CALL("AnimatePalette", p, 10, 2, A(buf)) != 0);
    ok("animation presents", frame(10, 0x563412) != before);
    frame(11, 0x665544);
    ok("only reserved entries animate", CALL("GetPaletteEntries", p, 10, 2, A(buf)) == 2
       && buf[0] == 0x01563412 && buf[1] == 0x665544);
    buf[0] = 0x112233;
    CALL("SetPaletteEntries", p, 11, 1, A(buf));
    frame(11, 0x665544);
    ok("realize pending change", CALL("RealizePalette", dc) == 1);
    frame(11, 0x112233);

    /* The DIB's first row is last in memory. Blit to the surface DC, keeping
     * matching indices (even duplicates) and remapping other RGBQUADs. */
    uint32_t *bmi = hle_alloc(40 + 256 * 4), *table = bmi + 10;
    bmi[0] = 40, bmi[1] = 2, bmi[2] = 2, bmi[3] = 0x00080001;
    table[1] = 0x123456, table[2] = 0x332212, table[43] = 0x335577;
    uint32_t dib = CALL("CreateDIBSection", dc, A(bmi), 0, A(out), 0, 0);
    uint8_t *bits = hle_ptr(*out);
    bits[0] = 43, bits[1] = 1, bits[4] = 1, bits[5] = 2;
    uint32_t mem = CALL("CreateCompatibleDC", dc);
    CALL("SelectObject", mem, dib);
    CALL("IDirectDrawSurface::GetDC", primary, A(out));
    uint32_t dst = *out;
    uint8_t *px = NULL;
    int w, h, pitch, bpp;
    if (!hle_dd_surface_pixels(primary, &px, &w, &h, &pitch, &bpp) || !px || w != 4 || h != 2) return 1;
    CALL("BitBlt", dst, 1, 0, 2, 2, mem, 0, 0, 0x00CC0020);
    ok("exact, nearest and duplicate", px[1] == 10 && px[2] == 11 && px[pitch + 1] == 43);
    ok("read surface as COLORREF", CALL("GetPixel", dst, 1, 0) == 0x563412);
    CALL("SetPixel", dst, 0, 1, 0x112233);
    ok("write surface from COLORREF", px[pitch] == 11);
    buf[0] = 0x335577;
    CALL("SetDIBColorTable", mem, 1, 1, A(buf));
    CALL("StretchBlt", dst, 0, 0, 4, 1, mem, 0, 0, 2, 1, 0x00CC0020);
    ok("stretch after table change", px[0] == 42 && px[1] == 42 && px[2] == 11 && px[3] == 11);
    uint32_t rgb[2] = {0};
    uint32_t rgbdc = hle_gdi_surface_dc((uint8_t *)rgb, 2, 1, 8, 32);
    CALL("BitBlt", rgbdc, 0, 0, 2, 1, dst, 1, 0, 0x00CC0020);
    ok("indexed to truecolour", rgb[0] == 0x335577 && rgb[1] == 0x332211);
    CALL("BitBlt", mem, 0, 0, 2, 1, rgbdc, 0, 0, 0x00CC0020);
    ok("truecolour to DIB uses its own table", bits[4] == 1 && bits[5] == 2);
    hle_gdi_release_dc(rgbdc);
    CALL("IDirectDrawSurface::ReleaseDC", primary, dst);

    /* An attached palette wins over GDI, for drawing and presenting. */
    memset(buf, 0, 256 * 4);
    buf[77] = 0x775533;
    CALL("IDirectDraw::CreatePalette", dd, 4, A(buf), A(out), 0);
    uint32_t attached = *out;
    CALL("IDirectDrawSurface::SetPalette", primary, attached);
    CALL("IDirectDrawSurface::GetDC", primary, A(out));
    dst = *out;
    CALL("BitBlt", dst, 0, 0, 1, 1, mem, 0, 0, 0x00CC0020);
    ok("blit to attached palette", px[0] == 77);
    CALL("IDirectDrawSurface::ReleaseDC", primary, dst);
    before = frame(77, 0x775533);
    *lp = 0x00010300, e[0] = 0x01010203;
    uint32_t small = CALL("CreatePalette", A(lp));
    ok("previously selected palette", CALL("SelectPalette", dc, small, 0) == p);
    ok("realize small palette", CALL("RealizePalette", dc) == 1);
    ok("explicit palette undisturbed", frame(77, 0x775533) == before);
    CALL("IDirectDrawSurface::SetPalette", primary, 0);
    ok("detach returns its reference", CALL("IDirectDrawPalette::Release", attached) == 0);
    frame(10, 0x010203);
    CALL("AnimatePalette", p, 10, 1, A(buf));
    frame(10, 0x010203);
    CALL("SelectPalette", dc, p, 0);
    CALL("DeleteObject", small);
    uint32_t replacement = CALL("CreatePalette", A(lp));
    CALL("AnimatePalette", replacement, 0, 1, A(buf));
    frame(10, 0x010203);                         /* reused handle is not realized */
    hle_set_palette_device(0);
    frame(0, ~0u);
    ok("back to truecolour", CALL("GetDeviceCaps", dc, 12) == 32 && !CALL("GetDeviceCaps", dc, 38));
    CALL("IDirectDrawSurface::Release", primary);
    CALL("IDirectDraw::SetDisplayMode", dd, 4, 2, 16);
    CALL("IDirectDraw::CreateSurface", dd, A(desc), A(out), 0);
    hle_set_palette_device(1);
    const uint8_t *pixels;
    const uint32_t *pal;
    ok("no GDI palette on a 16-bit primary", hle_dd_frame(&pixels, &w, &h, &pitch, &bpp, &pal, NULL)
       && bpp == 16 && !pal);
    printf("%s: %d failure(s)\n", fails ? "FAIL" : "ok", fails);
    return fails ? 1 : 0;
}
