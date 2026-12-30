/*
 * ddraw.c - DirectDraw in software: IDirectDraw (and IDirectDraw2 and DirectX
 * 6's IDirectDraw4), surfaces (IDirectDrawSurface 1-4), palettes and clippers.
 *
 * DirectX 6's descriptions are the old ones grown: a DDSURFACEDESC2 is a
 * DDSURFACEDESC with the caps widened to a DDSCAPS2 and a texture stage
 * after, every field before them where it was, so the code that fills one
 * fills both (it clears what the caller's dwSize says).
 *
 * Every surface is system memory the game Locks and draws into, or blits
 * between; Blt and BltFast do the copy, colour fill, source colour key and
 * stretch in C. The display is virtual: SetDisplayMode records the mode, and
 * the primary surface's pixels are what a presenter (screen.c) shows,
 * through hle_dd_frame. Nothing is exclusive and nothing touches a real
 * display mode.
 *
 * Each surface gets a 64 KB tail behind its last row: a 1990s blitter that
 * checks only where a block starts runs past the bottom (Tiberian Sun's movie
 * decoder does, by up to 4.6 KB), into slack Windows happens to leave.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "win32hle.h"
#include "ddraw_int.h"

#define DD_OK                   0u
#define DDERR_INVALIDPARAMS     0x80070057u
#define DDERR_UNSUPPORTED       0x80004001u
#define DDERR_NOTFOUND          0x887600FFu
#define DDERR_NOPALETTEATTACHED 0x8876023Cu
#define DDERR_NOCLIPPERATTACHED 0x88760082u
#define DDERR_NOCOLORKEY        0x887600D7u
#define DDERR_NOTLOCKED         0x887602ACu
#define DDERR_GENERIC           0x80004005u
#define DDERR_SURFACEBUSY       0x887601B6u

#define DDSD_CAPS        0x00000001u
#define DDSD_HEIGHT      0x00000002u
#define DDSD_WIDTH       0x00000004u
#define DDSD_PITCH       0x00000008u
#define DDSD_BACKBUFFERCOUNT 0x00000020u
#define DDSD_LPSURFACE   0x00000800u
#define DDSD_PIXELFORMAT 0x00001000u
#define DDSD_CKSRCBLT    0x00010000u
#define DDSD_REFRESHRATE 0x00040000u
#define DDSCAPS_BACKBUFFER     0x00000004u
#define DDSCAPS_COMPLEX        0x00000008u
#define DDSCAPS_FLIP           0x00000010u
#define DDSCAPS_FRONTBUFFER    0x00000020u
#define DDSCAPS_OFFSCREENPLAIN 0x00000040u
#define DDSCAPS_PRIMARYSURFACE 0x00000200u
#define DDSCAPS_SYSTEMMEMORY   0x00000800u
#define DDSCAPS_VIDEOMEMORY    0x00004000u
#define DDSCAPS_VISIBLE        0x00008000u
#define DDSCAPS_LOCALVIDMEM    0x10000000u
#define DDPF_PALETTEINDEXED8   0x00000020u
#define DDPF_RGB               0x00000040u
#define DDPF_ALPHAPIXELS       0x00000001u
#define DDPF_ZBUFFER           0x00000400u
#define DDSD_MIPMAPCOUNT       0x00020000u
#define DDSCAPS_TEXTURE        0x00001000u
#define DDSCAPS_ZBUFFER        0x00020000u
#define DDSCAPS_MIPMAP         0x00400000u
#define DDBLT_COLORFILL        0x00000400u
#define DDBLT_KEYSRC           0x00008000u
#define DDBLT_KEYSRCOVERRIDE   0x00010000u
#define DDBLTFAST_SRCCOLORKEY  0x00000001u
#define DDCKEY_SRCBLT          0x00000008u
#define SURF_TAIL              (64u << 10)

/* ---- the display ---- */
static int g_mode_w = 640, g_mode_h = 480, g_mode_bpp = 16, g_mode_set;
static int g_trace = -1;
static int trace(void) { if (g_trace < 0) g_trace = getenv("HLE_DDTRACE") != NULL; return g_trace; }

typedef struct { uint32_t entries[256]; int refs; } pal_t;   /* PALETTEENTRY: r, g, b, flags */

static surf_t *g_primary;
static uint32_t g_vt_dd, g_vt_dd2, g_vt_dd4, g_vt_dd7, g_vt_surf, g_vt_pal, g_vt_clip;
static uint32_t g_dd, g_dd2, g_dd4, g_dd7;                      /* the one DirectDraw object, all four faces */
static volatile unsigned g_frame_seq;                    /* bumped when the primary may have changed */
static int g_flipping;                                   /* marking the primary for a Flip */
int hle_dd_flipping(void) { return g_flipping; }

/* Hooks for Direct3D's renderer (d3d.c, ddraw_int.h): ACCESS before DirectDraw
 * reads or writes any surface, TOUCH for each one it does. */
void (*hle_dd_access_hook)(void);
void (*hle_dd_sync_hook)(surf_t *s);
int (*hle_dd_blit_hook)(surf_t *d, int dl, int dt, int dr, int db, surf_t *s, int sl, int st, int sr, int sb,
                        int keyed, uint32_t klo, uint32_t khi);
const uint8_t *(*hle_dd_frame_hook)(surf_t *primary);
#define ACCESS() do { if (hle_dd_access_hook) hle_dd_access_hook(); } while (0)
#define TOUCH(s) do { if (hle_dd_sync_hook && (s)) hle_dd_sync_hook(s); } while (0)

/* The host state behind an object is in guest memory too (hle_alloc), so
 * the object holds its VA at +8. */
#define S(self) ((surf_t *)hle_ptr(MEM32((self) + 8)))
#define P(self) ((pal_t *)hle_ptr(MEM32((self) + 8)))

/* An explicit DirectDraw palette takes precedence over the GDI desktop.
 * The back buffer uses its front buffer's palette when it has none. */
const uint32_t *hle_dd_palette(const surf_t *s) {
    if (s->palette) return P(s->palette)->entries;
    if (s->bpp != 8) return NULL;
    if (g_primary && g_primary->back == s && g_primary->palette) return P(g_primary->palette)->entries;
    return hle_gdi_system_palette();
}
void hle_dd_system_palette_changed(void) {
    if (g_primary && g_primary->bpp == 8 && !g_primary->palette) {
        g_frame_seq++;
        if (hle_dd_primary_hook) hle_dd_primary_hook();
    }
}

/* What the presenter shows: the primary's pixels and their format. 0 if
 * there is no primary yet. */
int hle_dd_frame(const uint8_t **px, int *w, int *h, int *pitch, int *bpp, const uint32_t **palette, unsigned *seq) {
    surf_t *s = g_primary;
    if (!s) return 0;
    const uint8_t *shown = hle_dd_frame_hook ? hle_dd_frame_hook(s) : NULL;
    *px = shown ? shown : s->px, *w = s->w, *h = s->h, *pitch = s->pitch, *bpp = s->bpp;
    *palette = hle_dd_palette(s);
    if (seq) *seq = g_frame_seq;
    return 1;
}
/* A surface object's pixels, for a host that reads the game's surfaces
 * (an HD layer, a recorder): 0 if obj is not one of ours. */
int hle_dd_surface_pixels(uint32_t obj, uint8_t **px, int *w, int *h, int *pitch, int *bpp) {
    if (!obj || !g_vt_surf || MEM32(obj) != g_vt_surf) return 0;
    surf_t *s = S(obj);
    TOUCH(s);
    *px = s->px, *w = s->w, *h = s->h, *pitch = s->pitch, *bpp = s->bpp;
    return 1;
}
surf_t *hle_dd_surf(uint32_t obj) {
    if (!obj || !g_vt_surf || MEM32(obj) != g_vt_surf) return NULL;
    return S(obj);
}
void hle_dd_mark(surf_t *s) { s->gen++; if (s == g_primary) { g_frame_seq++; if (hle_dd_primary_hook) hle_dd_primary_hook(); } }

/* The host wrote the primary's pixels itself (win32hle's bink.c, blitting a
 * movie into it for a DirectDraw game): mark it as any guest blit would,
 * so the presenter shows the new frame. */
void hle_dd_touch(void) { if (g_primary) hle_dd_mark(g_primary); }
void hle_dd_mode(int *w, int *h, int *bpp) { *w = g_mode_w, *h = g_mode_h, *bpp = g_mode_bpp; }

static void masks(int bpp, uint32_t *r, uint32_t *g, uint32_t *b) {
    if (bpp == 16) *r = 0xF800, *g = 0x07E0, *b = 0x001F;
    else if (bpp >= 24) *r = 0xFF0000, *g = 0x00FF00, *b = 0x0000FF;
    else *r = *g = *b = 0;
}
static void put_pf(uint32_t pf, int bpp) {
    uint32_t r, g, b;
    masks(bpp, &r, &g, &b);
    memset(hle_ptr(pf), 0, 32);
    MEM32(pf) = 32;
    MEM32(pf + 4) = bpp == 8 ? DDPF_RGB | DDPF_PALETTEINDEXED8 : DDPF_RGB;
    MEM32(pf + 12) = (uint32_t)bpp, MEM32(pf + 16) = r, MEM32(pf + 20) = g, MEM32(pf + 24) = b;
}
/* A surface's own format: what it was created with (a texture's 1555 or
 * 4444, a z-buffer's depth), else the display's. */
static void put_pf_surf(uint32_t pf, const surf_t *s) {
    if (!s->pf_flags) { put_pf(pf, s->bpp); return; }
    memset(hle_ptr(pf), 0, 32);
    MEM32(pf) = 32;
    MEM32(pf + 4) = s->pf_flags;
    MEM32(pf + 12) = (uint32_t)s->bpp;
    if (s->pf_flags & DDPF_ZBUFFER) { MEM32(pf + 20) = s->bpp == 16 ? 0xFFFFu : 0xFFFFFFFFu; return; }
    MEM32(pf + 16) = s->rmask, MEM32(pf + 20) = s->gmask, MEM32(pf + 24) = s->bmask, MEM32(pf + 28) = s->amask;
}
static void put_desc(uint32_t d, surf_t *s) {
    uint32_t size = MEM32(d) >= 108 ? MEM32(d) : 108;
    memset(hle_ptr(d + 4), 0, size - 4);
    MEM32(d + 4) = DDSD_CAPS | DDSD_HEIGHT | DDSD_WIDTH | DDSD_PITCH | DDSD_PIXELFORMAT | DDSD_LPSURFACE;
    MEM32(d + 8) = (uint32_t)s->h, MEM32(d + 12) = (uint32_t)s->w, MEM32(d + 16) = (uint32_t)s->pitch;
    MEM32(d + 36) = hle_va(s->px);
    if (s->ck_src) MEM32(d + 4) |= DDSD_CKSRCBLT, MEM32(d + 64) = s->ck_lo, MEM32(d + 68) = s->ck_hi;
    put_pf_surf(d + 72, s);
    MEM32(d + 104) = s->caps;
    if (s->mip_count) MEM32(d + 4) |= DDSD_MIPMAPCOUNT, MEM32(d + 24) = (uint32_t)s->mip_count;
}

static uint32_t new_surface(int w, int h, int bpp, uint32_t caps, int primary) {
    surf_t *s = (surf_t *)hle_alloc(sizeof *s);
    s->w = w, s->h = h, s->bpp = bpp, s->caps = caps, s->primary = primary;
    s->pitch = ((w * (bpp / 8)) + 3) & ~3;
    s->px = s->own_px = (uint8_t *)hle_alloc((uint32_t)s->pitch * (uint32_t)h + SURF_TAIL);
    if (!s->px) hle_fatal("no guest memory for a %dx%d surface", w, h);
    masks(bpp, &s->rmask, &s->gmask, &s->bmask);
    uint32_t o = hle_com_new(g_vt_surf, 12);
    MEM32(o + 8) = hle_va(s);
    s->self = o;
    return o;
}
void (*hle_dd_free_hook)(surf_t *s);
void (*hle_dd_flip_hook)(surf_t *front, surf_t *back);
/* Let go of an attached z-buffer: AddAttachedSurface took a reference. */
static void free_surface(surf_t *s);
static void release_zbuf(surf_t *s) {
    surf_t *z = s->zbuf;
    if (!z) return;
    uint32_t zo = z->self;
    s->zbuf = NULL;
    if (MEM32(zo + 4) && --MEM32(zo + 4) == 0) { free_surface(z); hle_com_free(zo); }
}
static uint32_t release_palette(uint32_t p) {
    uint32_t n = --MEM32(p + 4);
    if (!n) { hle_free(P(p)); hle_com_free(p); }
    return n;
}
static void free_surface(surf_t *s) {
    if (hle_dd_free_hook) hle_dd_free_hook(s);
    free(s->argb), free(s->keyed);
    release_zbuf(s);
    if (g_primary == s) g_primary = NULL, g_frame_seq++;
    if (s->mip) { surf_t *m = s->mip; uint32_t mo = m->self; s->mip = NULL; free_surface(m); hle_com_free(mo); }
    if (s->palette) release_palette(s->palette);
    hle_free(s->own_px);
    hle_free(s);
}

/* ---- IDirectDraw ---- */
static void dd_QueryInterface(void) {                    /* (this, iid, &out) */
    const uint8_t *iid = (const uint8_t *)APTR(1);
    uint32_t d1 = *(const uint32_t *)iid;
    char s[40];
    hle_guid_string(iid, s);
    if (trace()) fprintf(stderr, "[ddraw] IDirectDraw::QueryInterface %s\n", s);
    if (d1 == 0x6C14DB80u || d1 == 0x00000000u) { MEM32(A32(2)) = g_dd, MEM32(g_dd + 4)++; RET(DD_OK, 3); }    /* IDirectDraw, IUnknown */
    if (d1 == 0xB3A6F3E0u) { MEM32(A32(2)) = g_dd2, MEM32(g_dd2 + 4)++; RET(DD_OK, 3); }                       /* IDirectDraw2 */
    if (d1 == 0x9C59509Au) { MEM32(A32(2)) = g_dd4, MEM32(g_dd4 + 4)++; RET(DD_OK, 3); }                       /* IDirectDraw4 */
    if (d1 == 0x15E65EC0u) { MEM32(A32(2)) = g_dd7, MEM32(g_dd7 + 4)++; RET(DD_OK, 3); }                       /* IDirectDraw7: its own object (the 4's slots plus its two new ones) */
    {                                                    /* Direct3D (d3d.c) */
        uint32_t hle_d3d_query(const uint8_t *iid), out = hle_d3d_query(iid);
        if (out) { MEM32(A32(2)) = out; RET(DD_OK, 3); }
    }
    if (hle_dd_qi_hook) {                                /* a host's */
        uint32_t out = hle_dd_qi_hook(iid);
        if (out) { MEM32(A32(2)) = out; RET(DD_OK, 3); }
    }
    fprintf(stderr, "[ddraw] QueryInterface(%s): not served\n", s);
    MEM32(A32(2)) = 0;
    RET(0x80004002u, 3);
}
static void dd_Release(void) { uint32_t n = MEM32(A32(0) + 4) ? --MEM32(A32(0) + 4) : 0; RET(n, 1); }   /* the object lives on */
static void dd_Compact(void) { RET(DD_OK, 1); }
static void dd_CreateClipper(void) {                     /* (this, flags, &out, outer) */
    uint32_t o = hle_com_new(g_vt_clip, 12);
    MEM32(A32(2)) = o;
    RET(DD_OK, 4);
}
static void dd_CreatePalette(void) {                     /* (this, flags, entries, &out, outer) */
    pal_t *p = (pal_t *)hle_alloc(sizeof *p);
    if (A32(2)) memcpy(p->entries, APTR(2), 256 * 4);
    uint32_t o = hle_com_new(g_vt_pal, 12);
    MEM32(o + 8) = hle_va(p);
    MEM32(A32(3)) = o;
    RET(DD_OK, 5);
}
static void dd_CreateSurface(void) {                     /* (this, &DDSURFACEDESC, &out, outer) */
    uint32_t d = A32(1), fl = MEM32(d + 4), caps = fl & DDSD_CAPS ? MEM32(d + 104) : 0;
    int primary = (caps & DDSCAPS_PRIMARYSURFACE) != 0;
    int w = primary ? g_mode_w : (int)MEM32(d + 12), h = primary ? g_mode_h : (int)MEM32(d + 8);
    int bpp = !primary && (fl & DDSD_PIXELFORMAT) ? (int)MEM32(d + 72 + 12) : g_mode_bpp;
    if (w <= 0 || h <= 0 || w > 8192 || h > 8192) { fprintf(stderr, "[ddraw] CreateSurface %dx%d: no\n", w, h); RET(DDERR_INVALIDPARAMS, 4); }
    caps = (caps & ~(DDSCAPS_VIDEOMEMORY | DDSCAPS_LOCALVIDMEM)) | DDSCAPS_SYSTEMMEMORY;
    if (!primary && !(caps & 0x1000u)) caps |= DDSCAPS_OFFSCREENPLAIN;
    uint32_t o = new_surface(w, h, bpp, primary ? caps | DDSCAPS_VISIBLE | DDSCAPS_FRONTBUFFER : caps, primary);
    surf_t *s = S(o);
    if (!primary && (fl & DDSD_PIXELFORMAT)) {            /* keep the format asked for */
        uint32_t pf = d + 72;
        s->pf_flags = MEM32(pf + 4);
        if (s->pf_flags & DDPF_ZBUFFER) s->rmask = s->gmask = s->bmask = 0;
        else if (!(s->pf_flags & DDPF_PALETTEINDEXED8))
            s->rmask = MEM32(pf + 16), s->gmask = MEM32(pf + 20), s->bmask = MEM32(pf + 24),
            s->amask = s->pf_flags & DDPF_ALPHAPIXELS ? MEM32(pf + 28) : 0;
    } else if (caps & DDSCAPS_ZBUFFER) {
        s->pf_flags = DDPF_ZBUFFER;
    }
    /* A mipmap chain: each level half the last, linked through ->mip and
     * reached by GetAttachedSurface(DDSCAPS_MIPMAP). */
    if ((fl & DDSD_MIPMAPCOUNT) && (caps & DDSCAPS_MIPMAP) && MEM32(d + 24) > 1) {
        surf_t *prev = s;
        s->mip_count = (int)MEM32(d + 24);
        for (int k = 1, mw = w, mh = h; k < s->mip_count && (mw > 1 || mh > 1); k++) {
            mw = mw > 1 ? mw / 2 : 1, mh = mh > 1 ? mh / 2 : 1;
            uint32_t mo = new_surface(mw, mh, bpp, caps, 0);
            surf_t *m = S(mo);
            m->pf_flags = s->pf_flags, m->rmask = s->rmask, m->gmask = s->gmask, m->bmask = s->bmask, m->amask = s->amask;
            m->mip_count = s->mip_count - k;
            prev->mip = m, prev = m;
        }
    }
    if (fl & DDSD_CKSRCBLT) s->ck_src = 1, s->ck_lo = MEM32(d + 64), s->ck_hi = MEM32(d + 68);
    if (fl & DDSD_LPSURFACE && MEM32(d + 36)) {           /* the game's own memory */
        hle_free(s->own_px);
        s->own_px = NULL;
        s->px = (uint8_t *)hle_ptr(MEM32(d + 36));
        if (fl & DDSD_PITCH) s->pitch = (int)MEM32(d + 16);
    }
    if (primary) {
        g_primary = s, g_frame_seq++;
        if ((fl & DDSD_BACKBUFFERCOUNT) && MEM32(d + 20)) {   /* a flip chain: one back buffer is all anyone uses */
            uint32_t b = new_surface(w, h, bpp, DDSCAPS_BACKBUFFER | DDSCAPS_SYSTEMMEMORY | (caps & (DDSCAPS_FLIP | DDSCAPS_COMPLEX)), 0);
            s->back = S(b);
            S(b)->back = s;
        }
    }
    if (trace() || primary)
        fprintf(stderr, "[ddraw] CreateSurface %dx%d %d bpp caps 0x%X%s -> 0x%08X\n", w, h, bpp, caps, primary ? " primary" : "", o);
    MEM32(A32(2)) = o;
    RET(DD_OK, 4);
}
static void dd_DuplicateSurface(void) { RET(DDERR_UNSUPPORTED, 3); }

/* The modes a game is offered: the common 4:3, 16:9 and 16:10 sizes up to 4K
 * and the usual ultrawides, and the display's own size (its logical size on
 * a Retina Mac), which the window shows at whole pixels. Nothing past
 * 3840x2160, the largest the games here are tested at. */
static const int g_modes[][2] = { { 640, 480 }, { 800, 600 }, { 1024, 768 }, { 1152, 864 }, { 1280, 720 }, { 1280, 768 },
                                  { 1280, 800 }, { 1280, 960 }, { 1280, 1024 }, { 1360, 768 }, { 1366, 768 }, { 1440, 900 },
                                  { 1600, 900 }, { 1600, 1200 }, { 1680, 1050 }, { 1920, 1080 }, { 1920, 1200 },
                                  { 2560, 1080 }, { 2560, 1440 }, { 2560, 1600 }, { 3440, 1440 }, { 3840, 1600 },
                                  { 3840, 2160 } };
#define NMODES ((int)(sizeof g_modes / sizeof *g_modes))
int hle_dd_modes(int dw, int dh, int (*out)[2]) {      /* the table, with the display's size in its place */
    int n = 0;
    if (dw < 640 || dh < 480 || dw > 3840 || dh > 2160) dw = 0;
    for (int i = 0; i < NMODES; i++) {
        if (dw && (dw < g_modes[i][0] || (dw == g_modes[i][0] && dh <= g_modes[i][1]))) {
            if (dw != g_modes[i][0] || dh != g_modes[i][1]) out[n][0] = dw, out[n++][1] = dh;
            dw = 0;
        }
        out[n][0] = g_modes[i][0], out[n++][1] = g_modes[i][1];
    }
    return n;
}
/* (this, flags, desc filter, ctx, callback). The callback is handed a
 * DDSURFACEDESC, or from IDirectDraw4 a DDSURFACEDESC2: `size` bytes. */
static void enum_modes(uint32_t size) {
    uint32_t cb = A32(4), filter = A32(2), ctx = A32(3), mark = hle_scratch_mark();
    uint32_t dva = hle_scratch(size);
    uint32_t *d = (uint32_t *)hle_ptr(dva);
    int modes[HLE_DD_MAX_MODES][2], dw = 0, dh = 0;
    hle_screen_desktop(&dw, &dh);
    int n = hle_dd_modes(dw, dh, modes);
    for (int bpp = 8; bpp <= 32; bpp += 8) {
        if (bpp == 24) continue;
        for (int i = 0; i < n; i++) {
            if (filter && (MEM32(filter + 4) & DDSD_WIDTH) && MEM32(filter + 12) != (uint32_t)modes[i][0]) continue;
            if (filter && (MEM32(filter + 4) & DDSD_HEIGHT) && MEM32(filter + 8) != (uint32_t)modes[i][1]) continue;
            if (filter && (MEM32(filter + 4) & DDSD_PIXELFORMAT) && MEM32(filter + 84) != (uint32_t)bpp) continue;
            memset(d, 0, size);
            d[0] = size;
            d[1] = DDSD_HEIGHT | DDSD_WIDTH | DDSD_PITCH | DDSD_PIXELFORMAT | DDSD_REFRESHRATE;
            d[2] = (uint32_t)modes[i][1], d[3] = (uint32_t)modes[i][0], d[4] = (uint32_t)(modes[i][0] * bpp / 8);
            d[6] = 60;
            put_pf(dva + 18 * 4, bpp);
            uint32_t a[2] = { dva, ctx }, more = hle_call_guest(cb, 2, a);
            if (trace()) fprintf(stderr, "[ddraw] EnumDisplayModes -> 0x%08X: %dx%dx%d\n", cb, modes[i][0], modes[i][1], bpp);
            if (!more) { hle_scratch_release(mark); RET(DD_OK, 5); }   /* DDENUMRET_CANCEL */
        }
    }
    hle_scratch_release(mark);
    RET(DD_OK, 5);
}
static void dd_EnumDisplayModes(void) { enum_modes(108); }
static void dd4_EnumDisplayModes(void) { enum_modes(124); }
static void dd_EnumSurfaces(void) { RET(DD_OK, 5); }
static void dd_FlipToGDISurface(void) { RET(DD_OK, 1); }
static void dd_GetCaps(void) {                           /* (this, &driver, &hel) */
    for (int k = 1; k <= 2; k++) {
        uint32_t c = A32(k);
        if (!c) continue;
        uint32_t size = MEM32(c) ? MEM32(c) : 316;
        memset(hle_ptr(c + 4), 0, size - 4);
        MEM32(c + 4) = 0x00000040u | 0x00000200u | 0x00400000u | 0x04000000u;   /* BLT, BLTSTRETCH, COLORKEY, BLTCOLORFILL */
        MEM32(c + 12) = 0x00000200u;                     /* DDCKEYCAPS_SRCBLT */
        MEM32(c + 24) = 0x00000004u | 0x00000040u;       /* DDPCAPS_8BIT, PRIMARYSURFACE */
        MEM32(c + 60) = 256u << 20, MEM32(c + 64) = 192u << 20;   /* video memory: 256 MB, 192 free */
        if (size >= 108) MEM32(c + 104) = DDSCAPS_PRIMARYSURFACE | DDSCAPS_OFFSCREENPLAIN | DDSCAPS_FLIP | DDSCAPS_SYSTEMMEMORY | DDSCAPS_VIDEOMEMORY;
    }
    RET(DD_OK, 3);
}
static void dd_GetDisplayMode(void) {                    /* (this, &desc) */
    uint32_t d = A32(1);
    uint32_t size = MEM32(d) >= 108 ? MEM32(d) : 108;
    memset(hle_ptr(d + 4), 0, size - 4);
    MEM32(d + 4) = DDSD_HEIGHT | DDSD_WIDTH | DDSD_PITCH | DDSD_PIXELFORMAT | DDSD_REFRESHRATE;
    MEM32(d + 8) = (uint32_t)g_mode_h, MEM32(d + 12) = (uint32_t)g_mode_w, MEM32(d + 16) = (uint32_t)(g_mode_w * g_mode_bpp / 8);
    MEM32(d + 24) = 60;
    put_pf(d + 72, g_mode_bpp);
    RET(DD_OK, 2);
}
static void dd_GetFourCCCodes(void) { if (A32(1)) MEM32(A32(1)) = 0; RET(DD_OK, 3); }
static void dd_GetGDISurface(void) { if (!g_primary) RET(DDERR_NOTFOUND, 2); MEM32(A32(1)) = g_primary->self; MEM32(g_primary->self + 4)++; RET(DD_OK, 2); }
static void dd_GetMonitorFrequency(void) { if (A32(1)) MEM32(A32(1)) = 60; RET(DD_OK, 2); }

/* Pacing diagnostics (HLE_DDTRACE): how a guest's frame loop waits and flips,
 * once a second. A loop that waits N vblanks and flips should show N waits
 * per flip; a loss between the two is the host's overhead per tick. */
static uint32_t g_pace_wait, g_pace_status, g_pace_scan, g_pace_flip, g_pace_flip_at, g_pace_flip_gap, g_pace_tick;
static void pace_note_flip(void) {
    uint32_t now = hle_ticks_ms();
    g_pace_flip++;
    if (g_pace_flip_at) {
        uint32_t gap = now - g_pace_flip_at;
        if (gap > g_pace_flip_gap) g_pace_flip_gap = gap;
    }
    g_pace_flip_at = now;
    if ((int32_t)(now - g_pace_tick) >= 1000 && trace()) {
        fprintf(stderr, "[pace] %u flips, %u vblank waits, %u status polls, %u scanlines (worst gap %u ms)\n",
                g_pace_flip, g_pace_wait, g_pace_status, g_pace_scan, g_pace_flip_gap);
        g_pace_tick = now;
        g_pace_wait = g_pace_status = g_pace_scan = 0;
    }
}

static void dd_GetScanLine(void) { if (A32(1)) MEM32(A32(1)) = (hle_ticks_ms() * 29) % (uint32_t)g_mode_h; g_pace_scan++; RET(DD_OK, 2); }
static void dd_GetVerticalBlankStatus(void) { if (A32(1)) MEM32(A32(1)) = (hle_ticks_ms() % 16) == 0; g_pace_status++; RET(DD_OK, 2); }
static void dd_Initialize(void) { RET(DD_OK, 2); }
static void dd_RestoreDisplayMode(void) { RET(DD_OK, 1); }
static void dd_SetCooperativeLevel(void) { if (trace()) fprintf(stderr, "[ddraw] SetCooperativeLevel(0x%X)\n", A32(2)); RET(DD_OK, 3); }
static void set_mode(int w, int h, int bpp) {
    g_mode_w = w, g_mode_h = h, g_mode_bpp = bpp, g_mode_set = 1;
    hle_set_screen_size(w, h);
    fprintf(stderr, "[ddraw] SetDisplayMode(%dx%dx%d)\n", w, h, bpp);
}
static void dd_SetDisplayMode(void)  { set_mode((int)A32(1), (int)A32(2), (int)A32(3)); RET(DD_OK, 4); }
static void dd2_SetDisplayMode(void) { set_mode((int)A32(1), (int)A32(2), (int)A32(3)); RET(DD_OK, 6); }
static void dd_WaitForVerticalBlank(void) {              /* (this, flags, event): the next 60 Hz tick */
    uint32_t now = hle_ticks_ms(), wait = 16 - now % 16;
    hle_block_begin();
    struct timespec ts = { 0, (long)wait * 1000000L };
    nanosleep(&ts, NULL);
    hle_block_end();
    g_pace_wait++;
    RET(DD_OK, 3);
}
static void dd2_GetAvailableVidMem(void) {               /* (this, &caps, &total, &free) */
    if (A32(2)) MEM32(A32(2)) = 256u << 20;
    if (A32(3)) MEM32(A32(3)) = 192u << 20;
    RET(DD_OK, 4);
}

/* ---- IDirectDraw4's own ---- */
static void dd4_GetSurfaceFromDC(void) { if (A32(2)) MEM32(A32(2)) = 0; RET(DDERR_NOTFOUND, 3); }
static void dd4_RestoreAllSurfaces(void) { RET(DD_OK, 1); }
static void dd4_TestCooperativeLevel(void) { RET(DD_OK, 1); }
static void dd4_GetDeviceIdentifier(void) {              /* (this, &DDDEVICEIDENTIFIER, flags) */
    uint32_t d = A32(1);
    if (!d) RET(DDERR_INVALIDPARAMS, 3);
    memset(hle_ptr(d), 0, 512 + 512 + 8 + 16 + 16);
    strcpy((char *)hle_ptr(d), "display");
    strcpy((char *)hle_ptr(d + 512), "win32hle software DirectDraw");
    MEM32(d + 1024) = 1, MEM32(d + 1028) = 0x00040006u;    /* driver version 4.6.0.1 */
    RET(DD_OK, 3);
}

/* ---- IDirectDrawSurface ---- */
static void sf_QueryInterface(void) {
    const uint8_t *iid = (const uint8_t *)APTR(1);
    uint32_t d1 = *(const uint32_t *)iid;
    /* IUnknown, Surface, Surface2, Surface3, Surface4: the same object (one vtable is all four) */
    if (d1 == 0 || d1 == 0x6C14DB81u || d1 == 0x57805885u || d1 == 0xDA044E00u || d1 == 0x0B2B8630u) {
        MEM32(A32(2)) = A32(0); MEM32(A32(0) + 4)++; RET(DD_OK, 3);
    }
    {                                                    /* Direct3D's texture face (d3d.c) */
        uint32_t hle_d3d_surface_query(uint32_t surface, const uint8_t *iid);
        uint32_t out = hle_d3d_surface_query(A32(0), iid);
        if (out) { MEM32(A32(2)) = out; RET(DD_OK, 3); }
    }
    /* What a host serves on a surface besides: hle_dd_surface_qi_hook. */
    if (hle_dd_surface_qi_hook) {
        uint32_t out = hle_dd_surface_qi_hook(A32(0), iid);
        if (out) { MEM32(A32(2)) = out; RET(DD_OK, 3); }
    }
    char s[40];
    hle_guid_string(iid, s);
    fprintf(stderr, "[ddraw] Surface::QueryInterface(%s): not served\n", s);
    MEM32(A32(2)) = 0;
    RET(0x80004002u, 3);
}
static void sf_Release(void) {
    ACCESS();
    uint32_t self = A32(0), n = --MEM32(self + 4);
    if (!n) {
        surf_t *s = S(self);
        if (s->back && s->back->back == s && s->primary) {  /* the chain goes with its front */
            surf_t *b = s->back;
            uint32_t bo = b->self;
            b->back = NULL;
            free_surface(b);
            hle_com_free(bo);
        }
        free_surface(s);
        hle_com_free(self);
    }
    RET(n, 1);
}
static void sf_AddAttachedSurface(void) {
    surf_t *s = S(A32(0)), *b = A32(1) ? S(A32(1)) : NULL;
    if (b && (b->caps & DDSCAPS_ZBUFFER)) s->zbuf = b, MEM32(A32(1) + 4)++;   /* a render target's depth */
    else if (b) s->back = b, MEM32(A32(1) + 4)++;
    RET(DD_OK, 2);
}
static void sf_AddOverlayDirtyRect(void) { RET(DDERR_UNSUPPORTED, 2); }

static inline uint32_t get_px(const surf_t *s, int x, int y) {
    const uint8_t *p = s->px + (size_t)y * (size_t)s->pitch + (size_t)x * (size_t)(s->bpp / 8);
    return s->bpp == 16 ? *(const uint16_t *)p : s->bpp == 8 ? *p : s->bpp == 32 ? *(const uint32_t *)p : (uint32_t)(p[0] | p[1] << 8 | p[2] << 16);
}
static inline void put_px(surf_t *s, int x, int y, uint32_t v) {
    uint8_t *p = s->px + (size_t)y * (size_t)s->pitch + (size_t)x * (size_t)(s->bpp / 8);
    if (s->bpp == 16) *(uint16_t *)p = (uint16_t)v;
    else if (s->bpp == 8) *p = (uint8_t)v;
    else if (s->bpp == 32) *(uint32_t *)p = v;
    else p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8), p[2] = (uint8_t)(v >> 16);
}
static void get_rect(uint32_t r, const surf_t *s, int *l, int *t, int *rr, int *b) {
    if (r) *l = (int)MEM32(r), *t = (int)MEM32(r + 4), *rr = (int)MEM32(r + 8), *b = (int)MEM32(r + 12);
    else *l = 0, *t = 0, *rr = s->w, *b = s->h;
}
uint32_t (*hle_dd_surface_qi_hook)(uint32_t surface, const uint8_t *iid);
uint32_t (*hle_dd_qi_hook)(const uint8_t *iid);

/* On Windows the primary is the screen: what the game puts there shows at
 * once, pumping messages or not. A presenter that wants the same hears of
 * each change here (screen.c). */
void (*hle_dd_primary_hook)(void);
static void mark(surf_t *d) {
    d->gen++;
    if (d != g_primary) return;
    g_frame_seq++;
    if (hle_dd_primary_hook) hle_dd_primary_hook();
}

/* The copy: same format at both ends (DirectDraw does not convert either),
 * clipped to both surfaces, stretched nearest-neighbour when the sizes
 * differ, and keyed when a source colour key applies. */
static void blit(surf_t *d, int dl, int dt, int dr, int db, surf_t *s, int sl, int st, int sr, int sb, int keyed, uint32_t klo, uint32_t khi) {
    int dw = dr - dl, dh = db - dt, sw = sr - sl, sh = sb - st;
    if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0) return;
    int bpp = d->bpp / 8;
    uint8_t *tmp = NULL;
    const uint8_t *spx = s->px;
    if (s == d) {                                        /* overlapping: copy the source out first */
        tmp = (uint8_t *)malloc((size_t)s->pitch * (size_t)s->h);
        memcpy(tmp, s->px, (size_t)s->pitch * (size_t)s->h);
        spx = tmp;
    }
    if (dw == sw && dh == sh && !keyed && s->bpp == d->bpp) {
        int x0 = dl < 0 ? -dl : 0, y0 = dt < 0 ? -dt : 0;
        if (sl + x0 < 0) x0 = -sl;
        if (st + y0 < 0) y0 = -st;
        int x1 = dw, y1 = dh;
        if (dl + x1 > d->w) x1 = d->w - dl;
        if (dt + y1 > d->h) y1 = d->h - dt;
        if (sl + x1 > s->w) x1 = s->w - sl;
        if (st + y1 > s->h) y1 = s->h - st;
        for (int y = y0; y < y1 && x1 > x0; y++)
            memcpy(d->px + (size_t)(dt + y) * (size_t)d->pitch + (size_t)(dl + x0) * (size_t)bpp,
                   spx + (size_t)(st + y) * (size_t)s->pitch + (size_t)(sl + x0) * (size_t)bpp, (size_t)(x1 - x0) * (size_t)bpp);
    } else {
        surf_t src = *s;
        src.px = (uint8_t *)spx;
        for (int y = 0; y < dh; y++) {
            int ty = dt + y, sy = st + y * sh / dh;
            if (ty < 0 || ty >= d->h || sy < 0 || sy >= s->h) continue;
            for (int x = 0; x < dw; x++) {
                int tx = dl + x, sx = sl + x * sw / dw;
                if (tx < 0 || tx >= d->w || sx < 0 || sx >= s->w) continue;
                uint32_t v = get_px(&src, sx, sy);
                if (keyed && v >= klo && v <= khi) continue;
                put_px(d, tx, ty, v);
            }
        }
    }
    free(tmp);
    mark(d);
}
static void fill(surf_t *d, int l, int t, int r, int b, uint32_t c) {
    if (l < 0) l = 0;
    if (t < 0) t = 0;
    if (r > d->w) r = d->w;
    if (b > d->h) b = d->h;
    for (int y = t; y < b; y++) {
        if (d->bpp == 16) { uint16_t *p = (uint16_t *)(d->px + (size_t)y * (size_t)d->pitch) + l; for (int x = l; x < r; x++) *p++ = (uint16_t)c; }
        else if (d->bpp == 8) memset(d->px + (size_t)y * (size_t)d->pitch + l, (int)(c & 0xFF), (size_t)(r > l ? r - l : 0));
        else for (int x = l; x < r; x++) put_px(d, x, y, c);
    }
    mark(d);
}
static void sf_Blt(void) {                               /* (this, dstRect, src, srcRect, flags, fx) */
    ACCESS();
    surf_t *d = S(A32(0)), *s = A32(2) ? S(A32(2)) : NULL;
    uint32_t fl = A32(4), fx = A32(5);
    int dl, dt, dr, db;
    get_rect(A32(1), d, &dl, &dt, &dr, &db);
    if (fl & DDBLT_COLORFILL) {
        TOUCH(d);
        fill(d, dl, dt, dr, db, fx ? MEM32(fx + 80) : 0);
        RET(DD_OK, 6);
    }
    if (!s) RET(DD_OK, 6);                               /* a raster op with no source: nothing to do here */
    int sl, st, sr, sb;
    get_rect(A32(3), s, &sl, &st, &sr, &sb);
    int keyed = 0;
    uint32_t lo = 0, hi = 0;
    if ((fl & DDBLT_KEYSRCOVERRIDE) && fx) keyed = 1, lo = MEM32(fx + 92), hi = MEM32(fx + 96);
    else if ((fl & DDBLT_KEYSRC) && s->ck_src) keyed = 1, lo = s->ck_lo, hi = s->ck_hi;
    if (hi < lo) hi = lo;
    if (!(hle_dd_blit_hook && hle_dd_blit_hook(d, dl, dt, dr, db, s, sl, st, sr, sb, keyed, lo, hi))) {
        TOUCH(d); TOUCH(s);
        blit(d, dl, dt, dr, db, s, sl, st, sr, sb, keyed, lo, hi);
    }
    RET(DD_OK, 6);
}
static void sf_BltBatch(void) { RET(DDERR_UNSUPPORTED, 4); }
static void sf_BltFast(void) {                           /* (this, x, y, src, srcRect, trans) */
    ACCESS();
    surf_t *d = S(A32(0)), *s = A32(3) ? S(A32(3)) : NULL;
    if (!s) RET(DDERR_INVALIDPARAMS, 6);
    int sl, st, sr, sb, x = (int)A32(1), y = (int)A32(2);
    get_rect(A32(4), s, &sl, &st, &sr, &sb);
    int keyed = (A32(5) & DDBLTFAST_SRCCOLORKEY) && s->ck_src;
    uint32_t hi = s->ck_hi < s->ck_lo ? s->ck_lo : s->ck_hi;
    if (!(hle_dd_blit_hook && hle_dd_blit_hook(d, x, y, x + (sr - sl), y + (sb - st), s, sl, st, sr, sb, keyed, s->ck_lo, hi))) {
        TOUCH(d); TOUCH(s);
        blit(d, x, y, x + (sr - sl), y + (sb - st), s, sl, st, sr, sb, keyed, s->ck_lo, hi);
    }
    RET(DD_OK, 6);
}
static void sf_DeleteAttachedSurface(void) {
    surf_t *s = S(A32(0)), *b = A32(2) ? S(A32(2)) : NULL;
    if (b && b == s->zbuf) release_zbuf(s); else s->back = NULL;
    RET(DD_OK, 3);
}
static void sf_EnumAttachedSurfaces(void) {              /* (this, ctx, callback) */
    surf_t *s = S(A32(0));
    if (s->back) {
        uint32_t mark = hle_scratch_mark(), d = hle_scratch(27 * 4);
        MEM32(d) = 108;
        put_desc(d, s->back);
        MEM32(s->back->self + 4)++;
        uint32_t a[3] = { s->back->self, d, A32(1) };
        hle_call_guest(A32(2), 3, a);
        hle_scratch_release(mark);
    }
    RET(DD_OK, 3);
}
static void sf_EnumOverlayZOrders(void) { RET(DD_OK, 4); }
/* Flip(target): the target's pixels become the front's, the front's go to
 * the target -- the next back buffer when there is no target. A target that
 * is the front itself is already showing: nothing moves. SciTech MGL (GTA1)
 * flips by page this way, Flip(page 1's surface) then Flip(page 0's -- the
 * primary), drawing the second page straight into the front; swapping on
 * that second Flip put the page from two frames before back on the screen,
 * every other frame -- the picture stuttering back and forth. */
static void sf_Flip(void) {                              /* (this, target, flags) */
    ACCESS();
    surf_t *s = S(A32(0)), *to = s->back;
    uint32_t target = A32(1);
    if (target) {
        surf_t *t = hle_dd_surf(target);
        if (t) to = t == s ? NULL : t;
    }
    if (to) {
        uint8_t *t = s->px;
        s->px = to->px, to->px = t;
        /* A second, unused primary can hide the chain still being flipped.
         * Follow a real swap with its own back buffer in the current mode.
         * A newer chain or a primary already drawn into keeps the display. */
        if (s->primary && to == s->back && to->back == s && (!target || target == to->self)
            && g_primary && !g_primary->back && !g_primary->gen
            && s->w == g_primary->w && s->h == g_primary->h && s->bpp == g_primary->bpp
            && s->w == g_mode_w && s->h == g_mode_h && s->bpp == g_mode_bpp)
            g_primary = s;
        if (hle_dd_flip_hook) hle_dd_flip_hook(s, to);
    }
    if (s->back || to) {
        g_flipping = 1;                                  /* the presenter shows every flip (screen.c) */
        mark(s);
        g_flipping = 0;
    }
    pace_note_flip();
    RET(DD_OK, 3);
}
static void sf_GetAttachedSurface(void) {                /* (this, &caps, &out) */
    surf_t *s = S(A32(0)), *a;
    uint32_t want = A32(1) ? MEM32(A32(1)) : 0;
    a = want & DDSCAPS_ZBUFFER ? s->zbuf : want & DDSCAPS_MIPMAP ? s->mip : s->back;
    if (!a) { MEM32(A32(2)) = 0; RET(DDERR_NOTFOUND, 3); }
    MEM32(A32(2)) = a->self;
    MEM32(a->self + 4)++;
    RET(DD_OK, 3);
}
static void sf_ok_2(void) { RET(DD_OK, 2); }
static void sf_ok_1(void) { RET(DD_OK, 1); }
static void sf_GetCaps(void) { if (A32(1)) MEM32(A32(1)) = S(A32(0))->caps; RET(DD_OK, 2); }
static void sf_GetClipper(void) {
    surf_t *s = S(A32(0));
    if (!s->clipper) RET(DDERR_NOCLIPPERATTACHED, 2);
    MEM32(A32(1)) = s->clipper, MEM32(s->clipper + 4)++;
    RET(DD_OK, 2);
}
static void sf_GetColorKey(void) {                       /* (this, flags, &key) */
    surf_t *s = S(A32(0));
    if (!(A32(1) & DDCKEY_SRCBLT) || !s->ck_src) RET(DDERR_NOCOLORKEY, 3);
    MEM32(A32(2)) = s->ck_lo, MEM32(A32(2) + 4) = s->ck_hi;
    RET(DD_OK, 3);
}
/* A DC on a surface: GDI text drawn into its pixels (gdidc.c). */
static void sf_GetDC(void) {
    ACCESS();
    surf_t *s = S(A32(0));
    TOUCH(s);
    if (A32(1)) MEM32(A32(1)) = hle_gdi_ddraw_dc(s);
    RET(DD_OK, 2);
}
static void sf_GetOverlayPosition(void) { RET(DDERR_UNSUPPORTED, 3); }
static void sf_GetPalette(void) {
    surf_t *s = S(A32(0));
    if (!s->palette) RET(DDERR_NOPALETTEATTACHED, 2);
    MEM32(A32(1)) = s->palette, MEM32(s->palette + 4)++;
    RET(DD_OK, 2);
}
static void sf_GetPixelFormat(void) { put_pf_surf(A32(1), S(A32(0))); RET(DD_OK, 2); }
static void sf_GetSurfaceDesc(void) { put_desc(A32(1), S(A32(0))); RET(DD_OK, 2); }
static void sf_Initialize(void) { RET(DD_OK, 3); }
static void sf_Lock(void) {                              /* (this, rect, &desc, flags, event) */
    ACCESS();
    surf_t *s = S(A32(0));
    TOUCH(s);
    s->gen++;                                            /* whatever the game writes, from now */
    uint32_t d = A32(2);
    if (!d) RET(DDERR_INVALIDPARAMS, 5);
    put_desc(d, s);
    if (A32(1)) {
        int l = (int)MEM32(A32(1)), t = (int)MEM32(A32(1) + 4);
        MEM32(d + 36) = hle_va(s->px + (size_t)t * (size_t)s->pitch + (size_t)l * (size_t)(s->bpp / 8));
    }
    s->locks++;
    RET(DD_OK, 5);
}
static void sf_ReleaseDC(void) { hle_gdi_release_dc(A32(1)); mark(S(A32(0))); RET(DD_OK, 2); }
static void sf_SetClipper(void) {
    surf_t *s = S(A32(0));
    if (A32(1)) MEM32(A32(1) + 4)++;
    s->clipper = A32(1);
    RET(DD_OK, 2);
}
static void sf_SetColorKey(void) {                       /* (this, flags, &key) */
    ACCESS();                                            /* a texture's key changes what queued drawing samples */
    surf_t *s = S(A32(0));
    if (A32(1) & DDCKEY_SRCBLT) {
        if (A32(2)) s->ck_src = 1, s->ck_lo = MEM32(A32(2)), s->ck_hi = MEM32(A32(2) + 4);
        else s->ck_src = 0;
        s->gen++;
    }
    RET(DD_OK, 3);
}
static void sf_SetOverlayPosition(void) { RET(DDERR_UNSUPPORTED, 3); }
static void sf_SetPalette(void) {
    surf_t *s = S(A32(0));
    if (A32(1)) MEM32(A32(1) + 4)++;
    if (s->palette) release_palette(s->palette);
    s->palette = A32(1);
    mark(s);
    RET(DD_OK, 2);
}
static void sf_Unlock(void) {
    surf_t *s = S(A32(0));
    if (s->locks) s->locks--;
    mark(s);
    RET(DD_OK, 2);
}
static void sf_UpdateOverlay(void) { RET(DDERR_UNSUPPORTED, 6); }
static void sf_UpdateOverlayDisplay(void) { RET(DDERR_UNSUPPORTED, 2); }
static void sf_UpdateOverlayZOrder(void) { RET(DDERR_UNSUPPORTED, 3); }
static void sf_GetDDInterface(void) { MEM32(A32(1)) = g_dd; RET(DD_OK, 2); }
static void sf_PageLock(void) { RET(DD_OK, 2); }
static void sf_PageUnlock(void) { RET(DD_OK, 2); }
static void sf_SetSurfaceDesc(void) {                    /* (this, &desc, flags): the game's own memory */
    ACCESS();                                            /* queued drawing reads the old pixels first */
    surf_t *s = S(A32(0));
    uint32_t d = A32(1), fl = MEM32(d + 4);
    if ((fl & DDSD_LPSURFACE) && MEM32(d + 36)) s->px = (uint8_t *)hle_ptr(MEM32(d + 36));   /* own_px is kept until the surface goes */
    if (fl & DDSD_PITCH) s->pitch = (int)MEM32(d + 16);
    if (fl & DDSD_WIDTH) s->w = (int)MEM32(d + 12);
    if (fl & DDSD_HEIGHT) s->h = (int)MEM32(d + 8);
    s->gen++;
    RET(DD_OK, 3);
}

/* IDirectDrawSurface4's own: private data (by GUID) and a uniqueness value,
 * which changes whenever the surface does. */
static void sf_SetPrivateData(void) { RET(DD_OK, 5); }
static void sf_GetPrivateData(void) { RET(DDERR_NOTFOUND, 4); }
static void sf_FreePrivateData(void) { RET(DD_OK, 2); }
/* The uniqueness value is the surface's own change counter (gen), which
 * moves whenever its pixels or colour key do. */
static void sf_GetUniquenessValue(void) { if (A32(1)) MEM32(A32(1)) = S(A32(0))->gen; RET(DD_OK, 2); }
static void sf_ChangeUniquenessValue(void) { S(A32(0))->gen++; RET(DD_OK, 1); }

/* ---- IDirectDrawPalette, IDirectDrawClipper ---- */
static void pl_Release(void) { RET(release_palette(A32(0)), 1); }
static void pl_GetCaps(void) { if (A32(1)) MEM32(A32(1)) = 0x4u; RET(DD_OK, 2); }   /* DDPCAPS_8BIT */
static void pl_GetEntries(void) {                        /* (this, flags, start, count, entries) */
    pal_t *p = P(A32(0));
    uint32_t start = A32(2), n = A32(3);
    if (start + n > 256) RET(DDERR_INVALIDPARAMS, 5);
    memcpy(APTR(4), p->entries + start, n * 4);
    RET(DD_OK, 5);
}
static void pl_SetEntries(void) {
    pal_t *p = P(A32(0));
    uint32_t start = A32(2), n = A32(3);
    if (start + n > 256) RET(DDERR_INVALIDPARAMS, 5);
    memcpy(p->entries + start, APTR(4), n * 4);
    g_frame_seq++;
    if (hle_dd_primary_hook) hle_dd_primary_hook();
    RET(DD_OK, 5);
}
static void pl_Initialize(void) { RET(DD_OK, 4); }
static void cl_Release(void) { uint32_t self = A32(0), n = --MEM32(self + 4); if (!n) hle_com_free(self); RET(n, 1); }
static void cl_GetClipList(void) { if (A32(3)) MEM32(A32(3)) = 0; RET(DDERR_UNSUPPORTED, 4); }
static void cl_GetHWnd(void) { MEM32(A32(1)) = MEM32(A32(0) + 8); RET(DD_OK, 2); }
static void cl_IsClipListChanged(void) { if (A32(1)) MEM32(A32(1)) = 0; RET(DD_OK, 2); }
static void cl_SetClipList(void) { RET(DD_OK, 3); }
static void cl_SetHWnd(void) { MEM32(A32(0) + 8) = A32(2); RET(DD_OK, 3); }
static void cl_Initialize(void) { RET(DD_OK, 3); }

static void dd7_StartModeTests(void) { RET(DDERR_UNSUPPORTED, 2); }
static void dd7_EvaluateMode(void) { RET(DDERR_UNSUPPORTED, 3); }

static void vtables(void) {
    if (g_vt_dd) return;
#define DD_COMMON(I) \
        { I "QueryInterface", dd_QueryInterface }, { I "AddRef", hle_com_AddRef }, { I "Release", dd_Release }, \
        { I "Compact", dd_Compact }, { I "CreateClipper", dd_CreateClipper }, { I "CreatePalette", dd_CreatePalette }, \
        { I "CreateSurface", dd_CreateSurface }, { I "DuplicateSurface", dd_DuplicateSurface }, \
        { I "EnumDisplayModes", dd_EnumDisplayModes }, { I "EnumSurfaces", dd_EnumSurfaces }, \
        { I "FlipToGDISurface", dd_FlipToGDISurface }, { I "GetCaps", dd_GetCaps }, { I "GetDisplayMode", dd_GetDisplayMode }, \
        { I "GetFourCCCodes", dd_GetFourCCCodes }, { I "GetGDISurface", dd_GetGDISurface }, \
        { I "GetMonitorFrequency", dd_GetMonitorFrequency }, { I "GetScanLine", dd_GetScanLine }, \
        { I "GetVerticalBlankStatus", dd_GetVerticalBlankStatus }, { I "Initialize", dd_Initialize }, \
        { I "RestoreDisplayMode", dd_RestoreDisplayMode }, { I "SetCooperativeLevel", dd_SetCooperativeLevel }
    static const win32hle_shim dd[] = { DD_COMMON("IDirectDraw::"), { "IDirectDraw::SetDisplayMode", dd_SetDisplayMode },
        { "IDirectDraw::WaitForVerticalBlank", dd_WaitForVerticalBlank }, { 0, 0 } };
    static const win32hle_shim dd2[] = { DD_COMMON("IDirectDraw2::"), { "IDirectDraw2::SetDisplayMode", dd2_SetDisplayMode },
        { "IDirectDraw2::WaitForVerticalBlank", dd_WaitForVerticalBlank },
        { "IDirectDraw2::GetAvailableVidMem", dd2_GetAvailableVidMem }, { 0, 0 } };
    /* IDirectDraw4: IDirectDraw2's methods, a DDSURFACEDESC2 to the mode
     * callback, and four new ones at the end. */
    static const win32hle_shim dd4[] = {
        { "IDirectDraw4::QueryInterface", dd_QueryInterface }, { "IDirectDraw4::AddRef", hle_com_AddRef },
        { "IDirectDraw4::Release", dd_Release }, { "IDirectDraw4::Compact", dd_Compact },
        { "IDirectDraw4::CreateClipper", dd_CreateClipper }, { "IDirectDraw4::CreatePalette", dd_CreatePalette },
        { "IDirectDraw4::CreateSurface", dd_CreateSurface }, { "IDirectDraw4::DuplicateSurface", dd_DuplicateSurface },
        { "IDirectDraw4::EnumDisplayModes", dd4_EnumDisplayModes }, { "IDirectDraw4::EnumSurfaces", dd_EnumSurfaces },
        { "IDirectDraw4::FlipToGDISurface", dd_FlipToGDISurface }, { "IDirectDraw4::GetCaps", dd_GetCaps },
        { "IDirectDraw4::GetDisplayMode", dd_GetDisplayMode }, { "IDirectDraw4::GetFourCCCodes", dd_GetFourCCCodes },
        { "IDirectDraw4::GetGDISurface", dd_GetGDISurface }, { "IDirectDraw4::GetMonitorFrequency", dd_GetMonitorFrequency },
        { "IDirectDraw4::GetScanLine", dd_GetScanLine }, { "IDirectDraw4::GetVerticalBlankStatus", dd_GetVerticalBlankStatus },
        { "IDirectDraw4::Initialize", dd_Initialize }, { "IDirectDraw4::RestoreDisplayMode", dd_RestoreDisplayMode },
        { "IDirectDraw4::SetCooperativeLevel", dd_SetCooperativeLevel }, { "IDirectDraw4::SetDisplayMode", dd2_SetDisplayMode },
        { "IDirectDraw4::WaitForVerticalBlank", dd_WaitForVerticalBlank },
        { "IDirectDraw4::GetAvailableVidMem", dd2_GetAvailableVidMem },
        { "IDirectDraw4::GetSurfaceFromDC", dd4_GetSurfaceFromDC },
        { "IDirectDraw4::RestoreAllSurfaces", dd4_RestoreAllSurfaces },
        { "IDirectDraw4::TestCooperativeLevel", dd4_TestCooperativeLevel },
        { "IDirectDraw4::GetDeviceIdentifier", dd4_GetDeviceIdentifier }, { 0, 0 } };
    static const win32hle_shim sf[] = {
        { "IDirectDrawSurface::QueryInterface", sf_QueryInterface }, { "IDirectDrawSurface::AddRef", hle_com_AddRef },
        { "IDirectDrawSurface::Release", sf_Release }, { "IDirectDrawSurface::AddAttachedSurface", sf_AddAttachedSurface },
        { "IDirectDrawSurface::AddOverlayDirtyRect", sf_AddOverlayDirtyRect }, { "IDirectDrawSurface::Blt", sf_Blt },
        { "IDirectDrawSurface::BltBatch", sf_BltBatch }, { "IDirectDrawSurface::BltFast", sf_BltFast },
        { "IDirectDrawSurface::DeleteAttachedSurface", sf_DeleteAttachedSurface },
        { "IDirectDrawSurface::EnumAttachedSurfaces", sf_EnumAttachedSurfaces },
        { "IDirectDrawSurface::EnumOverlayZOrders", sf_EnumOverlayZOrders }, { "IDirectDrawSurface::Flip", sf_Flip },
        { "IDirectDrawSurface::GetAttachedSurface", sf_GetAttachedSurface }, { "IDirectDrawSurface::GetBltStatus", sf_ok_2 },
        { "IDirectDrawSurface::GetCaps", sf_GetCaps }, { "IDirectDrawSurface::GetClipper", sf_GetClipper },
        { "IDirectDrawSurface::GetColorKey", sf_GetColorKey }, { "IDirectDrawSurface::GetDC", sf_GetDC },
        { "IDirectDrawSurface::GetFlipStatus", sf_ok_2 }, { "IDirectDrawSurface::GetOverlayPosition", sf_GetOverlayPosition },
        { "IDirectDrawSurface::GetPalette", sf_GetPalette }, { "IDirectDrawSurface::GetPixelFormat", sf_GetPixelFormat },
        { "IDirectDrawSurface::GetSurfaceDesc", sf_GetSurfaceDesc }, { "IDirectDrawSurface::Initialize", sf_Initialize },
        { "IDirectDrawSurface::IsLost", sf_ok_1 }, { "IDirectDrawSurface::Lock", sf_Lock },
        { "IDirectDrawSurface::ReleaseDC", sf_ReleaseDC }, { "IDirectDrawSurface::Restore", sf_ok_1 },
        { "IDirectDrawSurface::SetClipper", sf_SetClipper }, { "IDirectDrawSurface::SetColorKey", sf_SetColorKey },
        { "IDirectDrawSurface::SetOverlayPosition", sf_SetOverlayPosition }, { "IDirectDrawSurface::SetPalette", sf_SetPalette },
        { "IDirectDrawSurface::Unlock", sf_Unlock }, { "IDirectDrawSurface::UpdateOverlay", sf_UpdateOverlay },
        { "IDirectDrawSurface::UpdateOverlayDisplay", sf_UpdateOverlayDisplay },
        { "IDirectDrawSurface::UpdateOverlayZOrder", sf_UpdateOverlayZOrder },
        { "IDirectDrawSurface2::GetDDInterface", sf_GetDDInterface }, { "IDirectDrawSurface2::PageLock", sf_PageLock },
        { "IDirectDrawSurface2::PageUnlock", sf_PageUnlock }, { "IDirectDrawSurface3::SetSurfaceDesc", sf_SetSurfaceDesc },
        { "IDirectDrawSurface4::SetPrivateData", sf_SetPrivateData },
        { "IDirectDrawSurface4::GetPrivateData", sf_GetPrivateData },
        { "IDirectDrawSurface4::FreePrivateData", sf_FreePrivateData },
        { "IDirectDrawSurface4::GetUniquenessValue", sf_GetUniquenessValue },
        { "IDirectDrawSurface4::ChangeUniquenessValue", sf_ChangeUniquenessValue },
        { 0, 0 } };
    static const win32hle_shim pl[] = {
        { "IDirectDrawPalette::QueryInterface", hle_com_QueryInterface }, { "IDirectDrawPalette::AddRef", hle_com_AddRef },
        { "IDirectDrawPalette::Release", pl_Release }, { "IDirectDrawPalette::GetCaps", pl_GetCaps },
        { "IDirectDrawPalette::GetEntries", pl_GetEntries }, { "IDirectDrawPalette::Initialize", pl_Initialize },
        { "IDirectDrawPalette::SetEntries", pl_SetEntries }, { 0, 0 } };
    static const win32hle_shim cl[] = {
        { "IDirectDrawClipper::QueryInterface", hle_com_QueryInterface }, { "IDirectDrawClipper::AddRef", hle_com_AddRef },
        { "IDirectDrawClipper::Release", cl_Release }, { "IDirectDrawClipper::GetClipList", cl_GetClipList },
        { "IDirectDrawClipper::GetHWnd", cl_GetHWnd }, { "IDirectDrawClipper::Initialize", cl_Initialize },
        { "IDirectDrawClipper::IsClipListChanged", cl_IsClipListChanged }, { "IDirectDrawClipper::SetClipList", cl_SetClipList },
        { "IDirectDrawClipper::SetHWnd", cl_SetHWnd }, { 0, 0 } };
    g_vt_dd = hle_com_vtable(dd);
    g_vt_dd2 = hle_com_vtable(dd2);
    g_vt_dd4 = hle_com_vtable(dd4);
    /* IDirectDraw7: the 4's table plus its two new methods at the
     * end (StartModeTests, EvaluateMode, answered as never tested): a
     * DirectX 7 game handed QueryInterface the 7's GUID, and its slots
     * past the 4's 26 read past the vtable (GTA2's dmavideo.dll calls
     * slot 27 as it sets its menu up). */
    static const win32hle_shim dd7[] = {
        { "IDirectDraw7::StartModeTests", dd7_StartModeTests },
        { "IDirectDraw7::EvaluateMode", dd7_EvaluateMode },
        { 0, 0 } };
    g_vt_dd7 = hle_com_vtable_ext(dd4, dd7);
    g_vt_surf = hle_com_vtable(sf);
    g_vt_pal = hle_com_vtable(pl);
    g_vt_clip = hle_com_vtable(cl);
    g_dd = hle_com_new(g_vt_dd, 12);
    g_dd2 = hle_com_new(g_vt_dd2, 12);
    g_dd4 = hle_com_new(g_vt_dd4, 12);
    g_dd7 = hle_com_new(g_vt_dd7, 12);
    MEM32(g_dd + 4) = MEM32(g_dd2 + 4) = MEM32(g_dd4 + 4) = 0;   /* held by nobody until DirectDrawCreate: the last Release is 0 */
}

static void x_DirectDrawCreate(void) {                   /* (guid, &out, outer) */
    vtables();
    MEM32(g_dd + 4)++;
    MEM32(A32(1)) = g_dd;
    RET(DD_OK, 3);
}
static void x_DirectDrawEnumerateA(void) {               /* (callback, ctx): the primary display */
    static uint32_t desc, name;                          /* the guest may keep them */
    if (!desc) desc = hle_guest_strdup("Primary Display Driver"), name = hle_guest_strdup("display");
    uint32_t a[4] = { 0, desc, name, A32(1) };
    if (A32(0)) hle_call_guest(A32(0), 4, a);
    RET(DD_OK, 2);
}
static void x_DirectDrawCreateClipper(void) {            /* (flags, &out, outer) */
    vtables();
    uint32_t o = hle_com_new(g_vt_clip, 12);
    MEM32(A32(1)) = o;
    RET(DD_OK, 3);
}

const win32hle_shim win32hle_ddraw[] = {
    { "DirectDrawCreate", x_DirectDrawCreate }, { "DirectDrawEnumerateA", x_DirectDrawEnumerateA },
    { "DirectDrawCreateClipper", x_DirectDrawCreateClipper },
    { 0, 0 }
};
