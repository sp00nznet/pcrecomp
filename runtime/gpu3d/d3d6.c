/*
 * d3d6.c - Direct3D 6 on gpu3d, over the real DirectDraw (d3d6.h).
 *
 * Patched in DirectDraw's own vtables, as native32's DirectDraw fixes are
 * (each slot remembers what it replaced and calls it, so the two layers
 * chain in either order):
 *
 *   IDirectDraw, IDirectDraw4   QueryInterface: IDirect3D3 is d3d6's
 *   IDirectDraw4                CreateSurface: a surface without a format gets 5-6-5;
 *                               the primary is noted; the surface vtable hooked
 *   IDirectDrawSurface4         QueryInterface: which surface an
 *                               IDirect3DTexture2 is; Blt, BltFast, GetDC and
 *                               Lock: the 2D into the back buffer, a new
 *                               version of a texture, and the present (a blit
 *                               of the back buffer to the primary)
 *   IDirectDrawPalette          SetEntries: 8-bit textures made again
 *
 * A DirectX 5 game (Recoil) the same way: IDirectDraw2's QueryInterface
 * answers IDirect3D2 with d3d6's (its device an IDirect3DDevice2 over the
 * same one, textures by handle), IDirectDraw2's CreateSurface is
 * IDirectDraw4's hook (a DDSURFACEDESC is the start of a DDSURFACEDESC2),
 * and IDirectDrawSurface 1 to 3 take the surface hooks (the slots d3d6
 * hooks are the same). IDirect3DTexture2's GetHandle and Load: a handle
 * d3d6's device knows, a texture loaded is a new version.
 *
 * A DirectX 2 or 3 game (Overboard!) too: IDirect3D, whose device is the back
 * buffer asked for a device's GUID, and which draws with execute buffers:
 * PROCESSVERTICES (copies: transformed vertices), STATERENDER, TRIANGLE,
 * LINE and TEXTURELOAD go to the same device's states and draws, triangles in a
 * row as one draw. IDirect3DTexture's GetHandle and Load as IDirect3DTexture2's.
 *
 * IDirect3D3 wraps the real one: the devices enumerated and their caps are
 * Windows', and a real RGB device is made once on the render target to list
 * its texture formats, so the game picks what it picked before. CreateDevice
 * then makes d3d6's device, whatever device was asked for. What it draws:
 * DrawPrimitive and DrawIndexedPrimitive of pre-transformed vertices
 * (D3DFVF_XYZRHW, any colors, up to two texture coordinate sets) as lists,
 * strips and fans, with stages 0 and 1 (a lightmap or a detail texture over
 * the base one, as LithTech 2 draws in one pass). Table fog is made vertex fog,
 * from w. What it does not answer logs once (g_d3d6.log or D3D6_LOG=1) and
 * fails.
 *
 * ponytail: one device and one back buffer at a time (the games of the day
 * had one); objects are never freed; textures are found by surface address
 * in a fixed table (64K surfaces), and a GPU copy is dropped when a new
 * surface is made at its address rather than when the old one is released.
 */
#define WIN32_LEAN_AND_MEAN
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define DIRECT3D_VERSION 0x0700
#include <windows.h>
#include <ddraw.h>
#include <d3d.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gpu3d.h"
#include "d3d6.h"

d3d6_settings g_d3d6 = { 1, 1.0f, 0, 0, 0, 1, NULL, 0, 0, 0, 1 };

#define KEY 0x0001   /* the 2D's holes, in the back buffer's 5-6-5 */

static void lg(const char* what) {
    static const char* told[64];
    static int n;
    static int env = -1;
    if (env < 0) env = getenv("D3D6_LOG") != NULL;
    if (!g_d3d6.log && !env) return;
    for (int i = 0; i < n; i++) if (told[i] == what) return;
    if (n < 64) told[n++] = what;
    fprintf(stderr, "[d3d6] %s\n", what);
}
#define UNANSWERED(name) do { lg("not answered: " name); } while (0)

/* A vtable slot hooked. Windows' compatibility shims give some objects
 * vtables of their own, and hook a slot again over ours (CreateSurface on a
 * QueryInterface, say), so each hook keeps, per vtable, what the slot held
 * when it last went in (`real`) and what it held the first time (`first`),
 * and goes in again whenever it finds another function there. A shim that
 * calls on to us would then call us again from inside ourselves: one level
 * down, a hook calls `first`, so the chain ends. */
enum { K_SQI, K_BLT, K_FAST, K_GETDC, K_LOCK, K_SETENT, K_DDQI1, K_DDQI4, K_CS4, K_EDM,
       K_FLIP, K_GAS, K_SCL, K_SDM1, K_SDM4, K_GDM, K_RDM, K_CAPS, K_TCL, K_UNLOCK, K_TGH, K_TLOAD, K_TGH1, K_TLOAD1, K_VIDMEM, K_EDM4, K_DESC, NK };
static struct { void** vt; void* real; void* first; } g_hooked[NK][16];
static __declspec(thread) int t_depth[NK];
static void hook(int k, void* obj, int idx, void* mine) {
    void** vt = *(void***)obj;
    DWORD old;
    int i;
    if (vt[idx] == mine) return;
    for (i = 0; i < 16 && g_hooked[k][i].vt && g_hooked[k][i].vt != vt; i++) ;
    if (i == 16 || !VirtualProtect(&vt[idx], sizeof(void*), PAGE_READWRITE, &old)) return;
    if (!g_hooked[k][i].vt) g_hooked[k][i].vt = vt, g_hooked[k][i].first = vt[idx];
    g_hooked[k][i].real = vt[idx];
    vt[idx] = mine;
    VirtualProtect(&vt[idx], sizeof(void*), old, &old);
}
static void* real_of(int k, const void* obj) {
    void** vt = *(void** const*)obj;
    int i;
    for (i = 0; i < 16 && g_hooked[k][i].vt && g_hooked[k][i].vt != vt; i++) ;
    if (i == 16 || !g_hooked[k][i].vt) i = 0;   /* a vtable copied from a hooked one */
    return t_depth[k] ? g_hooked[k][i].first : g_hooked[k][i].real;
}
/* A hook's call on: the function found first, then this thread one level down. */
static __declspec(thread) void* t_fn[NK];
static __declspec(thread) HRESULT t_hr[NK];
#define CALL(k, type, self, ...)     (t_fn[k] = real_of(k, self), t_depth[k]++, t_hr[k] = ((type)t_fn[k])(self, __VA_ARGS__), t_depth[k]--, t_hr[k])

/* ---- surfaces: versions, GPU copies, which texture is which ------------- */

#define NSURF 65536   /* a power of two */
typedef struct { const void* key; uint32_t ver, built; gpu3d_tex* tex; const void* surf; int vid; } slot_t;
static slot_t g_surf[NSURF];   /* by IDirectDrawSurface4: its version and GPU copy */
static slot_t g_tex2[NSURF];   /* by IDirect3DTexture2: its surface */
static uint32_t g_gen, g_pal_epoch;

static slot_t* find(slot_t* t, const void* key) {
    uint32_t h = (uint32_t)((uintptr_t)key >> 3) * 2654435761u;
    for (int i = 0; i < NSURF; i++) {
        slot_t* s = &t[(h + i) & (NSURF - 1)];
        if (s->key == key) return s;
        if (!s->key) { s->key = key; return s; }
    }
    return &t[0];   /* full: share the first; ponytail: 64K surfaces is past any game of the day */
}

d3d6_counts g_d3d6_counts;
static LARGE_INTEGER g_qpf;
static int64_t now_us(void) {
    LARGE_INTEGER t;
    if (!g_qpf.QuadPart) QueryPerformanceFrequency(&g_qpf);
    QueryPerformanceCounter(&t);
    return t.QuadPart * 1000000 / g_qpf.QuadPart;
}

static IDirectDrawSurface4* g_target;   /* the device's render target, the back buffer */
static IDirectDrawSurface4* g_primary;
static IDirectDrawSurface4* g_back;     /* windowed: the back buffer of a full-screen game's flip chain */
static int g_fullscreen;                /* windowed: the game asked for exclusive full screen */
static int g_lone_front;                /* windowed: a full-screen primary with no back buffer (a film's) */
static int g_front_stale;               /* windowed: flipped since the front last had the picture */
static DWORD g_mode_w, g_mode_h, g_mode_bpp;   /* windowed: the display mode it set */
static int g_began, g_dirty;            /* the frame's 3D began; 2D drawn into the target since */
static long g_frames;
/* D3D6_TRACE=N: every call of frame N (and the next two), one line each:
 * the order a game draws a frame in. */
static long g_trace_at = -1;
#define TRACE(...) do { if (g_trace_at >= 0 && g_frames >= g_trace_at && g_frames < g_trace_at + 3) \
    fprintf(stderr, "[d3d6 %ld] ", g_frames), fprintf(stderr, __VA_ARGS__); } while (0)
static const char* sname(const void* s) { return s == g_primary ? "front" : s == g_target ? "back" : "surf"; }
static HWND g_hwnd;
static int g_dx5;                      /* the game makes its surfaces with a DDSURFACEDESC: an
                                         * IDirectDraw2 game (Recoil), on IDirectDrawSurface 1 to 3 */

/* A surface's description: IDirectDrawSurface 1 to 3 take only a
 * DDSURFACEDESC, whose fields are the start of a DDSURFACEDESC2. */
static HRESULT desc_of(IDirectDrawSurface4* s, DDSURFACEDESC2* d) {
    memset(d, 0, sizeof *d);
    d->dwSize = sizeof *d;
    HRESULT hr = s->lpVtbl->GetSurfaceDesc(s, d);
    if (hr < 0) d->dwSize = sizeof(DDSURFACEDESC), hr = s->lpVtbl->GetSurfaceDesc(s, d);
    return hr;
}

typedef HRESULT (WINAPI *sqi_t)(IDirectDrawSurface4*, REFIID, void**);
typedef HRESULT (WINAPI *blt_t)(IDirectDrawSurface4*, LPRECT, IDirectDrawSurface4*, LPRECT, DWORD, LPDDBLTFX);
typedef HRESULT (WINAPI *fast_t)(IDirectDrawSurface4*, DWORD, DWORD, IDirectDrawSurface4*, LPRECT, DWORD);
typedef HRESULT (WINAPI *getdc_t)(IDirectDrawSurface4*, HDC*);
typedef HRESULT (WINAPI *lock_t)(IDirectDrawSurface4*, LPRECT, LPDDSURFACEDESC2, DWORD, HANDLE);
typedef HRESULT (WINAPI *setent_t)(IDirectDrawPalette*, DWORD, DWORD, DWORD, LPPALETTEENTRY);
#define r_sqi(s, ...) CALL(K_SQI, sqi_t, s, __VA_ARGS__)
#define r_blt(s, ...) CALL(K_BLT, blt_t, s, __VA_ARGS__)
#define r_fast(s, ...) CALL(K_FAST, fast_t, s, __VA_ARGS__)
#define r_getdc(s, ...) CALL(K_GETDC, getdc_t, s, __VA_ARGS__)
#define r_lock(s, ...) CALL(K_LOCK, lock_t, s, __VA_ARGS__)
#define r_setent(p, ...) CALL(K_SETENT, setent_t, p, __VA_ARGS__)

static void touched(IDirectDrawSurface4* s) {
    if (s == g_target) g_dirty = 1;
    else if (s) find(g_surf, s)->ver = ++g_gen;
}

/* A surface as gpu3d sees it, locked (unlock it after); a texture's palette
 * and color key go in too. */
static int image_of(IDirectDrawSurface4* s, gpu3d_image* img, uint32_t* pal) {
    DDSURFACEDESC2 d;
    memset(&d, 0, sizeof d);
    d.dwSize = sizeof d;
    if (r_lock(s, NULL, &d, DDLOCK_WAIT | DDLOCK_READONLY | DDLOCK_NOSYSLOCK, NULL) < 0) {
        d.dwSize = sizeof(DDSURFACEDESC);   /* IDirectDrawSurface 1 to 3 */
        if (r_lock(s, NULL, &d, DDLOCK_WAIT | DDLOCK_READONLY | DDLOCK_NOSYSLOCK, NULL) < 0) return 0;
    }
    memset(img, 0, sizeof *img);
    img->bits = d.lpSurface;
    img->w = (int)d.dwWidth, img->h = (int)d.dwHeight, img->pitch = (int)d.lPitch;
    img->bpp = (int)d.ddpfPixelFormat.dwRGBBitCount;
    img->rmask = d.ddpfPixelFormat.dwRBitMask, img->gmask = d.ddpfPixelFormat.dwGBitMask;
    img->bmask = d.ddpfPixelFormat.dwBBitMask;
    img->amask = d.ddpfPixelFormat.dwFlags & DDPF_ALPHAPIXELS ? d.ddpfPixelFormat.dwRGBAlphaBitMask : 0;
    if (pal && d.ddpfPixelFormat.dwFlags & DDPF_PALETTEINDEXED8) {
        IDirectDrawPalette* p = NULL;
        PALETTEENTRY e[256];
        img->bpp = 8;
        if (s->lpVtbl->GetPalette(s, &p) >= 0 && p) {
            if (p->lpVtbl->GetEntries(p, 0, 0, 256, e) >= 0) {
                for (int i = 0; i < 256; i++) pal[i] = (uint32_t)e[i].peRed << 16 | e[i].peGreen << 8 | e[i].peBlue;
                img->pal = pal;
            }
            p->lpVtbl->Release(p);
        }
    }
    DDCOLORKEY ck;
    if (pal && s->lpVtbl->GetColorKey(s, DDCKEY_SRCBLT, &ck) >= 0)
        img->keyed = 1, img->key_lo = ck.dwColorSpaceLowValue, img->key_hi = ck.dwColorSpaceHighValue;
    return 1;
}

static const void* tex_surf(IDirect3DTexture2* t) {
    slot_t* m = find(g_tex2, t);
    if (!m->surf) {   /* made before d3d6 was there: ask it */
        IDirectDrawSurface4* s = NULL;
        if (t->lpVtbl->QueryInterface(t, &IID_IDirectDrawSurface4, (void**)&s) >= 0 && s) {
            m->surf = s;
            s->lpVtbl->Release(s);
        }
    }
    return m->surf;
}

static int g_dx7;                      /* Direct3D 7: a texture is its IDirectDrawSurface7 */
static gpu3d_tex* texture_of(IDirect3DTexture2* t) {
    if (!t || (!g_dx7 && !tex_surf(t))) return NULL;
    IDirectDrawSurface4* s = (IDirectDrawSurface4*)(g_dx7 ? (const void*)t : find(g_tex2, t)->surf);
    slot_t* e = find(g_surf, s);
    uint32_t v = e->ver * 31u + g_pal_epoch;
    gpu3d_image img;
    static uint32_t pal[256];
    if (e->tex && e->built == v) return e->tex;   /* this version is on the GPU */
    if (!image_of(s, &img, pal)) return e->tex;
    gpu3d_texture(&e->tex, v, &img);
    g_d3d6_counts.uploads++;
    s->lpVtbl->Unlock(s, NULL);
    e->built = v;
    return e->tex;
}

/* ---- the frame: the 2D into the 3D, in order, and the present ----------- */

static void key_fill(void) {
    DDBLTFX fx;
    memset(&fx, 0, sizeof fx);
    fx.dwSize = sizeof fx;
    fx.dwFillColor = KEY;
    HRESULT hr = r_blt(g_target, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx);
    TRACE("key fill %p: %08lX\n", (void*)g_target, (unsigned long)hr);
}

static float g_view_w = 640;
static void view(void) {
    DDSURFACEDESC2 d;
    IDirectDrawSurface4* s = g_lone_front ? g_primary : g_target;
    if (s && desc_of(s, &d) >= 0)
        g_view_w = (float)d.dwWidth, gpu3d_view((int)d.dwWidth, (int)d.dwHeight, g_d3d6.wide);
}

static int open_gpu(void) {
    if (gpu3d_ready()) return 1;
    static int tried;
    if (tried) return 0;
    IDirectDrawClipper* c = NULL;   /* the game's window: its primary's clipper's */
    if (g_primary && g_primary->lpVtbl->GetClipper(g_primary, &c) >= 0 && c) {
        c->lpVtbl->GetHWnd(c, &g_hwnd);
        c->lpVtbl->Release(c);
    }
    if (!g_hwnd) g_hwnd = (HWND)g_d3d6.hwnd;
    if (g_d3d6.offscreen_w > 0) return tried = 1, gpu3d_open(NULL, g_d3d6.offscreen_w, g_d3d6.offscreen_h);
    if (!g_hwnd) return 0;   /* not yet: the title may name it at a later present */
    return tried = 1, gpu3d_open(g_hwnd, 0, 0);
}

/* Before any 3D: the 2D drawn since the last 3D goes in as a layer (the first
 * of a frame: its under layer), and the back buffer becomes holes. */
static int frame_3d(void) {
    if (!g_target || !open_gpu()) return 0;
    if (!g_began || g_dirty) {
        gpu3d_image img;
        if (!g_began) view();
        if (g_dirty && image_of(g_target, &img, NULL)) {
            gpu3d_overlay(&img, KEY);
            g_d3d6_counts.layers++;
            g_target->lpVtbl->Unlock(g_target, NULL);
        } else if (!g_began) {
            gpu3d_begin(NULL, -1);
        }
        key_fill();
        g_began = 1, g_dirty = 0;
    }
    return 1;
}

static volatile LONG g_resized;
void d3d6_resized(void) { InterlockedExchange(&g_resized, 1); }

static int g_presenting;   /* present's own lock and unlock of the front are not the game's */
static int present(IDirectDrawSurface4* src) {
    gpu3d_image img;
    int64_t t0 = now_us();
    if (!open_gpu()) return 0;
    if (InterlockedExchange(&g_resized, 0)) gpu3d_resize();
    if (!g_began) view();
    if (!image_of(src, &img, NULL)) return 0;
    TRACE("present %s %p %dx%d began %d (back %p target %p)\n", sname(src), (void*)src, img.w, img.h, g_began, (void*)g_back, (void*)g_target);
    if (src == g_primary && g_back) gpu3d_present_again(&img, KEY);   /* the front: last flip's 3D shows through */
    else gpu3d_present(&img, g_began ? KEY : -1);
    g_presenting = 1;
    src->lpVtbl->Unlock(src, NULL);
    g_presenting = 0;
    g_began = g_dirty = 0;
    g_frames++;
    g_d3d6_counts.frames++;
    g_d3d6_counts.us += now_us() - t0;
    return 1;
}

static void hook_surface(IDirectDrawSurface4* s);
static void hook_texture2(void* t);
static void hook_texture1(void* t);
static int d3d1_device(IDirectDrawSurface4* s, REFIID r, void** out);
static HRESULT WINAPI h_sqi(IDirectDrawSurface4* s, REFIID r, void** out) {
    if (out && d3d1_device(s, r, out)) return DD_OK;   /* DirectX 3's CreateDevice */
    HRESULT hr = r_sqi(s, r, out);
    if (hr < 0 || !out || !*out) return hr;
    if (!memcmp(r, &IID_IDirect3DTexture2, sizeof(GUID)) || !memcmp(r, &IID_IDirect3DTexture, sizeof(GUID))) {
        find(g_tex2, *out)->surf = s;
        if (!memcmp(r, &IID_IDirect3DTexture2, sizeof(GUID))) hook_texture2(*out);
        else hook_texture1(*out);
    } else if (g_dx5 && (!memcmp(r, &IID_IDirectDrawSurface, sizeof(GUID)) || !memcmp(r, &IID_IDirectDrawSurface2, sizeof(GUID)) ||
                         !memcmp(r, &IID_IDirectDrawSurface3, sizeof(GUID)))) {
        /* A DirectX 5 game makes a surface, asks it for IDirectDrawSurface3
         * and lets the first go (GameZ): the primary, back buffer and target
         * are known by the interface it keeps, and the back follows the front. */
        IDirectDrawSurface4* n = (IDirectDrawSurface4*)*out;
        void* b = NULL;
        hook_surface(n);
        if (s == g_target) g_target = n;
        if (s == g_back) g_back = n;
        if (s == g_primary && n != s) {
            g_primary = n;
            if (g_back) g_back->lpVtbl->QueryInterface(g_back, r, &b);   /* through here: g_back follows */
        }
    }
    return hr;
}
/* Windowed, the front of a flip chain is a surface like any other: what is
 * blitted to it lands there (a movie in a rectangle of the screen), over the
 * last picture flipped, and shows. */
static void front_current(void) {
    if (g_front_stale) g_front_stale = 0, r_blt(g_primary, NULL, g_back, NULL, DDBLT_WAIT, NULL);
}
static HRESULT WINAPI h_blt(IDirectDrawSurface4* s, LPRECT dr, IDirectDrawSurface4* src, LPRECT sr, DWORD f, LPDDBLTFX fx) {
    TRACE("Blt %s %p <- %s %p (%ld,%ld)-(%ld,%ld) flags %lX\n", sname(s), (void*)s, src ? sname(src) : "-", (void*)src,
          dr ? dr->left : -1, dr ? dr->top : -1, dr ? dr->right : -1, dr ? dr->bottom : -1, f);
    if (s == g_primary && g_back && src != g_back) {
        front_current();
        HRESULT hr = r_blt(s, dr, src, sr, f, fx);
        present(s);
        return hr;
    }
    if (s == g_primary && g_primary && src && present(src)) return DD_OK;
    /* A depth fill of the game's depth buffer: gpu3d's depth (GameZ fills it
     * and then tests GREATEREQUAL, so 1.0 would hide everything). */
    if (f & DDBLT_DEPTHFILL && fx && g_target && g_d3d6.gpu) {
        DDSURFACEDESC2 d;
        if (desc_of(s, &d) >= 0 && frame_3d()) {
            DWORD bits = d.ddpfPixelFormat.dwZBufferBitDepth;
            double max = bits >= 32 ? 4294967295.0 : (double)((1u << (bits ? bits : 16)) - 1);
            gpu3d_clear(dr ? dr->left : 0, dr ? dr->top : 0, dr ? dr->right : (int)d.dwWidth, dr ? dr->bottom : (int)d.dwHeight,
                        0, 0, 1, (float)(fx->dwFillDepth / max));
        }
    }
    touched(s);
    int64_t t0 = now_us();
    HRESULT hr = r_blt(s, dr, src, sr, f, fx);
    g_d3d6_counts.blits++, g_d3d6_counts.blit_us += now_us() - t0;
    return hr;
}
static HRESULT WINAPI h_fast(IDirectDrawSurface4* s, DWORD x, DWORD y, IDirectDrawSurface4* src, LPRECT sr, DWORD f) {
    TRACE("BltFast %s %p at %lu,%lu <- %s %p\n", sname(s), (void*)s, x, y, src ? sname(src) : "-", (void*)src);
    if (s == g_primary && g_back && src != g_back) {
        front_current();
        HRESULT hr = r_fast(s, x, y, src, sr, f);
        present(s);
        return hr;
    }
    if (s == g_primary && g_primary && src && present(src)) return DD_OK;
    touched(s);
    int64_t t0 = now_us();
    HRESULT hr = r_fast(s, x, y, src, sr, f);
    g_d3d6_counts.blits++, g_d3d6_counts.blit_us += now_us() - t0;
    return hr;
}
static HRESULT WINAPI h_getdc(IDirectDrawSurface4* s, HDC* dc) { TRACE("GetDC %s %p\n", sname(s), (void*)s); touched(s); return r_getdc(s, dc); }
/* The game reads its depth buffer (is the sun behind a hill?): gpu3d's depth
 * goes into the locked one, which nothing else fills. */
static void depth_in(const DDSURFACEDESC2* d) {
    DDSURFACEDESC2 t;
    int bits = (int)d->ddpfPixelFormat.dwZBufferBitDepth, w = (int)d->dwWidth, h = (int)d->dwHeight;
    if (!g_target || !d->lpSurface || (bits != 16 && bits != 32) || desc_of(g_target, &t) < 0 ||
        w != (int)t.dwWidth || h != (int)t.dwHeight) return;
    const float* z = gpu3d_depth(w, h);
    for (int y = 0; z && y < h; y++, z += w) {
        void* row = (uint8_t*)d->lpSurface + (size_t)y * d->lPitch;
        if (bits == 16) for (int x = 0; x < w; x++) ((uint16_t*)row)[x] = (uint16_t)(z[x] * 65535.0f + 0.5f);
        else for (int x = 0; x < w; x++) ((uint32_t*)row)[x] = (uint32_t)(z[x] * 4294967295.0);
    }
}

static HRESULT WINAPI h_lock(IDirectDrawSurface4* s, LPRECT r, LPDDSURFACEDESC2 d, DWORD f, HANDLE h) {
    TRACE("Lock %s %p flags %lX\n", sname(s), (void*)s, f);
    if (s == g_primary && g_back) front_current();   /* the front shows what was flipped */
    if (!(f & DDLOCK_READONLY)) touched(s);
    HRESULT hr = r_lock(s, r, d, f, h);
    if (hr >= 0 && !r && d->ddpfPixelFormat.dwFlags & DDPF_ZBUFFER) depth_in(d);
    if (hr < 0 && g_d3d6.log) {
        static int n;
        if (n++ < 8) fprintf(stderr, "[d3d6] Lock %s%p: %08lX\n", s == g_primary ? "primary " : s == g_back ? "back " : "", (void*)s, (unsigned long)hr);
    }
    return hr;
}
typedef HRESULT (WINAPI *unlock_t)(IDirectDrawSurface4*, LPRECT);
static HRESULT WINAPI h_unlock(IDirectDrawSurface4* s, LPRECT r) {
    HRESULT hr = CALL(K_UNLOCK, unlock_t, s, r);
    if (s == g_primary && (g_back || g_lone_front) && !g_presenting) present(s);   /* drawn on the front: it shows */
    return hr;
}
static HRESULT WINAPI h_setent(IDirectDrawPalette* p, DWORD f, DWORD start, DWORD n, LPPALETTEENTRY e) {
    g_pal_epoch++;
    return r_setent(p, f, start, n, e);
}

/* Windowed, a full-screen game's flip chain: its primary's back buffer is
 * d3d6's, and its Flip is the present. */
typedef HRESULT (WINAPI *flip_t)(IDirectDrawSurface4*, IDirectDrawSurface4*, DWORD);
typedef HRESULT (WINAPI *gas_t)(IDirectDrawSurface4*, LPDDSCAPS2, IDirectDrawSurface4**);
static HRESULT WINAPI h_flip(IDirectDrawSurface4* s, IDirectDrawSurface4* to, DWORD f) {
    TRACE("Flip %s\n", sname(s));
    if (s == g_primary && g_back) { present(g_back); g_front_stale = 1; return DD_OK; }
    return CALL(K_FLIP, flip_t, s, to, f);
}
static HRESULT WINAPI h_gas(IDirectDrawSurface4* s, LPDDSCAPS2 c, IDirectDrawSurface4** out) {
    if (s == g_primary && g_back && c && c->dwCaps & (DDSCAPS_BACKBUFFER | DDSCAPS_FLIP)) {
        g_back->lpVtbl->AddRef(g_back);
        *out = g_back;
        return DD_OK;
    }
    return CALL(K_GAS, gas_t, s, c, out);
}

/* The windowed flip chain and a depth buffer asked for in video memory are
 * made in system memory (h_cs4) and still say video memory: Test Drive 5
 * makes no hardware device on a back buffer, or with a depth buffer, that is
 * not there. */
typedef HRESULT (WINAPI *desc_t)(IDirectDrawSurface4*, LPDDSURFACEDESC2);
static HRESULT WINAPI h_desc(IDirectDrawSurface4* s, LPDDSURFACEDESC2 d) {
    HRESULT hr = CALL(K_DESC, desc_t, s, d);
    if (hr >= 0 && find(g_surf, s)->vid)
        d->ddsCaps.dwCaps = (d->ddsCaps.dwCaps & ~DDSCAPS_SYSTEMMEMORY) | DDSCAPS_VIDEOMEMORY | DDSCAPS_LOCALVIDMEM;
    return hr;
}

static void hook_surface(IDirectDrawSurface4* s) {
    hook(K_DESC, s, 22, (void*)h_desc);
    hook(K_SQI, s, 0, (void*)h_sqi);
    hook(K_FLIP, s, 11, (void*)h_flip);
    hook(K_GAS, s, 12, (void*)h_gas);
    hook(K_UNLOCK, s, 32, (void*)h_unlock);
    hook(K_BLT, s, 5, (void*)h_blt);
    hook(K_FAST, s, 7, (void*)h_fast);
    hook(K_GETDC, s, 17, (void*)h_getdc);
    hook(K_LOCK, s, 25, (void*)h_lock);
}

/* ---- IDirect3DMaterial3 ---- */
typedef struct { const IDirect3DMaterial3Vtbl* vt; LONG refs; D3DMATERIAL m; DWORD handle; } mat_t;
static mat_t* g_mats[256];
static int g_nmats;
static HRESULT WINAPI m_qi(mat_t* o, REFIID r, void** out) { (void)o; (void)r; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m_addref(mat_t* o) { return ++o->refs; }
static ULONG WINAPI m_release(mat_t* o) { return o->refs > 0 ? --o->refs : 0; }
static HRESULT WINAPI m_set(mat_t* o, LPD3DMATERIAL m) { if (m) o->m = *m; return D3D_OK; }
static HRESULT WINAPI m_get(mat_t* o, LPD3DMATERIAL m) { if (m) *m = o->m; return D3D_OK; }
static HRESULT WINAPI m_handle(mat_t* o, LPDIRECT3DDEVICE3 d, LPD3DMATERIALHANDLE h) { (void)d; *h = o->handle; return D3D_OK; }
static IDirect3DMaterial3Vtbl g_mat_vt;
static uint32_t mat_rgb(DWORD h) {
    if (!h || h > (DWORD)g_nmats) return 0;
    D3DCOLORVALUE c = g_mats[h - 1]->m.diffuse;
#define C8(v) ((uint32_t)((v) <= 0 ? 0 : (v) >= 1 ? 255 : (v) * 255.0f + 0.5f))
    return C8(c.r) << 16 | C8(c.g) << 8 | C8(c.b);
}

/* ---- IDirect3DViewport3 ---- */
typedef struct { const IDirect3DViewport3Vtbl* vt; LONG refs; D3DVIEWPORT2 v; DWORD bg; } vp_t;
static IDirect3DViewport3Vtbl g_vp_vt;
static HRESULT WINAPI v_qi(vp_t* o, REFIID r, void** out) {
    if (!memcmp(r, &IID_IDirect3DViewport3, sizeof(GUID))) { o->refs++; *out = o; return D3D_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI v_addref(vp_t* o) { return ++o->refs; }
static ULONG WINAPI v_release(vp_t* o) { return o->refs > 0 ? --o->refs : 0; }
static HRESULT WINAPI v_init(vp_t* o, LPDIRECT3D d) { (void)o; (void)d; return D3D_OK; }
static HRESULT WINAPI v_getvp(vp_t* o, LPD3DVIEWPORT p) {
    p->dwX = o->v.dwX, p->dwY = o->v.dwY, p->dwWidth = o->v.dwWidth, p->dwHeight = o->v.dwHeight;
    p->dvMinZ = o->v.dvMinZ, p->dvMaxZ = o->v.dvMaxZ;
    return D3D_OK;
}
static HRESULT WINAPI v_setvp(vp_t* o, LPD3DVIEWPORT p) {
    o->v.dwX = p->dwX, o->v.dwY = p->dwY, o->v.dwWidth = p->dwWidth, o->v.dwHeight = p->dwHeight;
    o->v.dvMinZ = p->dvMinZ, o->v.dvMaxZ = p->dvMaxZ;
    return D3D_OK;
}
static HRESULT WINAPI v_xform(vp_t* o, DWORD n, LPD3DTRANSFORMDATA d, DWORD f, LPDWORD c) {
    (void)o; (void)n; (void)d; (void)f; (void)c; UNANSWERED("Viewport::TransformVertices"); return DDERR_UNSUPPORTED;
}
static HRESULT WINAPI v_light(vp_t* o, DWORD n, LPD3DLIGHTDATA d) { (void)o; (void)n; (void)d; return DDERR_UNSUPPORTED; }
static HRESULT WINAPI v_setbg(vp_t* o, D3DMATERIALHANDLE h) { o->bg = h; return D3D_OK; }
static HRESULT WINAPI v_getbg(vp_t* o, LPD3DMATERIALHANDLE h, LPBOOL valid) { *h = o->bg; if (valid) *valid = o->bg != 0; return D3D_OK; }
static HRESULT WINAPI v_setbgd(vp_t* o, LPDIRECTDRAWSURFACE s) { (void)o; (void)s; UNANSWERED("Viewport::SetBackgroundDepth"); return D3D_OK; }
static HRESULT WINAPI v_getbgd(vp_t* o, LPDIRECTDRAWSURFACE* s, LPBOOL valid) { (void)o; *s = NULL; if (valid) *valid = 0; return D3D_OK; }
static void clear(vp_t* o, DWORD n, LPD3DRECT r, DWORD f, uint32_t rgb, float z) {
    TRACE("Clear %lu rects flags %lX rgb %06X\n", n, f, rgb);
    if (!frame_3d()) return;
    for (DWORD i = 0; i < n; i++)
        gpu3d_clear(r[i].x1, r[i].y1, r[i].x2, r[i].y2, (f & D3DCLEAR_TARGET) != 0, rgb, (f & D3DCLEAR_ZBUFFER) != 0, z);
    (void)o;
}
static HRESULT WINAPI v_clear(vp_t* o, DWORD n, LPD3DRECT r, DWORD f) { clear(o, n, r, f, mat_rgb(o->bg), 1.0f); return D3D_OK; }
static HRESULT WINAPI v_addlight(vp_t* o, LPDIRECT3DLIGHT l) { (void)o; (void)l; return D3D_OK; }
static HRESULT WINAPI v_dellight(vp_t* o, LPDIRECT3DLIGHT l) { (void)o; (void)l; return D3D_OK; }
static HRESULT WINAPI v_nextlight(vp_t* o, LPDIRECT3DLIGHT l, LPDIRECT3DLIGHT* n, DWORD f) {
    (void)o; (void)l; (void)f; *n = NULL; return DDERR_UNSUPPORTED;
}
static HRESULT WINAPI v_getvp2(vp_t* o, LPD3DVIEWPORT2 p) { DWORD sz = p->dwSize; *p = o->v; p->dwSize = sz; return D3D_OK; }
static HRESULT WINAPI v_setvp2(vp_t* o, LPD3DVIEWPORT2 p) { o->v = *p; return D3D_OK; }
static HRESULT WINAPI v_setbgd2(vp_t* o, LPDIRECTDRAWSURFACE4 s) { (void)o; (void)s; UNANSWERED("Viewport::SetBackgroundDepth2"); return D3D_OK; }
static HRESULT WINAPI v_getbgd2(vp_t* o, LPDIRECTDRAWSURFACE4* s, LPBOOL valid) { (void)o; *s = NULL; if (valid) *valid = 0; return D3D_OK; }
static HRESULT WINAPI v_clear2(vp_t* o, DWORD n, LPD3DRECT r, DWORD f, D3DCOLOR c, D3DVALUE z, DWORD st) {
    (void)st;
    clear(o, n, r, f, c & 0xFFFFFF, z);
    return D3D_OK;
}

/* ---- IDirect3DDevice3 ---- */
typedef struct {
    const IDirect3DDevice3Vtbl* vt;
    LONG refs;
    GUID guid;
    vp_t* vp;
    DWORD rs[256];
    DWORD tss[2][32];
    IDirect3DTexture2* tex[2];
    int texop_legacy;            /* TEXTUREMAPBLEND set after stage 0's ops */
} dev_t;
static IDirect3DDevice3Vtbl g_dev_vt;
static struct real3d_s { const IDirect3D3Vtbl* vt; LONG refs; IDirect3D3* real; } g_d3d;
static struct real3d_s g_d3d1;   /* IDirect3D: `real` is the real IDirect3D3, asked for beside it */
static struct real3d_s g_d3d2;   /* IDirect3D2: its real one in `real` (the slots d3d6 calls on it are IDirect3D3's) */
static IDirect3DDevice2Vtbl g_dev2_vt;
static IDirect3DDeviceVtbl g_dev1_vt;
static D3DDEVICEDESC g_hal[8], g_hel[8];
static GUID g_guids[8];
static int g_ndev;
static DDPIXELFORMAT g_texfmt[32];
static int g_ntexfmt = -1;

static HRESULT WINAPI d_qi(dev_t* o, REFIID r, void** out) {
    if (!memcmp(r, &IID_IDirect3DDevice3, sizeof(GUID))) { o->refs++; *out = o; return D3D_OK; }
    lg("Device::QueryInterface refused");
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI d_addref(dev_t* o) { return ++o->refs; }
static ULONG WINAPI d_release(dev_t* o) { return o->refs > 0 ? --o->refs : 0; }
static void know_devices(void);
static void add_hal(void);
static HRESULT WINAPI d_getcaps(dev_t* o, LPD3DDEVICEDESC hal, LPD3DDEVICEDESC hel) {
    int k = -1;
    for (int i = 0; i < g_ndev; i++) if (!memcmp(&g_guids[i], &o->guid, sizeof(GUID))) k = i;
    if (k < 0) {   /* a game that never enumerated through d3d6 (KISS: it did before asking for
                    * IDirect3D3, or not at all): the real devices, now */
        know_devices();
        for (int i = 0; i < g_ndev; i++) if (!memcmp(&g_guids[i], &o->guid, sizeof(GUID))) k = i;
        if (k < 0) k = 0;
    }
    if (hal && hal->dwSize) { DWORD sz = hal->dwSize; memcpy(hal, &g_hal[k], min(sz, sizeof(D3DDEVICEDESC))); hal->dwSize = sz; }
    if (hel && hel->dwSize) { DWORD sz = hel->dwSize; memcpy(hel, &g_hel[k], min(sz, sizeof(D3DDEVICEDESC))); hel->dwSize = sz; }
    LPD3DDEVICEDESC both[] = { hal, hel };
    for (int i = 0; i < 2; i++)
        if (both[i] && both[i]->dwFlags && both[i]->dwSize >= offsetof(D3DDEVICEDESC, dwDeviceRenderBitDepth))
            both[i]->dpcTriCaps.dwTextureCaps |= g_d3d6.texture_caps, both[i]->dpcLineCaps.dwTextureCaps |= g_d3d6.texture_caps;
    if (g_d3d6.log) {
        static int n;
        if (n++ < 4)
            fprintf(stderr, "[d3d6] GetCaps: device {%08lX} (%d of %d): hal flags %lX blend %lX/%lX, hel flags %lX blend %lX/%lX\n",
                    o->guid.Data1, k, g_ndev, g_hal[k].dwFlags, g_hal[k].dpcTriCaps.dwSrcBlendCaps,
                    g_hal[k].dpcTriCaps.dwDestBlendCaps, g_hel[k].dwFlags, g_hel[k].dpcTriCaps.dwSrcBlendCaps,
                    g_hel[k].dpcTriCaps.dwDestBlendCaps);
    }
    return D3D_OK;
}
static HRESULT WINAPI d_getstats(dev_t* o, LPD3DSTATS s) { (void)o; DWORD sz = s->dwSize; memset(s, 0, sz); s->dwSize = sz; return D3D_OK; }
static HRESULT WINAPI d_addvp(dev_t* o, LPDIRECT3DVIEWPORT3 v) { if (!o->vp) o->vp = (vp_t*)v; return D3D_OK; }
static HRESULT WINAPI d_delvp(dev_t* o, LPDIRECT3DVIEWPORT3 v) { if (o->vp == (vp_t*)v) o->vp = NULL; return D3D_OK; }
static HRESULT WINAPI d_nextvp(dev_t* o, LPDIRECT3DVIEWPORT3 v, LPDIRECT3DVIEWPORT3* n, DWORD f) {
    (void)v; *n = f == D3DNEXT_HEAD ? (LPDIRECT3DVIEWPORT3)o->vp : NULL; return *n ? D3D_OK : DDERR_INVALIDPARAMS;
}
static HRESULT WINAPI d_enumtex(dev_t* o, LPD3DENUMPIXELFORMATSCALLBACK cb, LPVOID ctx) {
    (void)o;
    for (int i = 0; i < g_ntexfmt; i++) if (cb(&g_texfmt[i], ctx) == D3DENUMRET_CANCEL) break;
    return D3D_OK;
}
static HRESULT WINAPI d_begin(dev_t* o) { (void)o; return D3D_OK; }
static HRESULT WINAPI d_end(dev_t* o) { (void)o; return D3D_OK; }
static HRESULT WINAPI d_getd3d(dev_t* o, LPDIRECT3D3* d) { (void)o; g_d3d.refs++; *d = (LPDIRECT3D3)&g_d3d; return D3D_OK; }
static HRESULT WINAPI d_setcurvp(dev_t* o, LPDIRECT3DVIEWPORT3 v) { o->vp = (vp_t*)v; return D3D_OK; }
static HRESULT WINAPI d_getcurvp(dev_t* o, LPDIRECT3DVIEWPORT3* v) {
    *v = (LPDIRECT3DVIEWPORT3)o->vp; if (o->vp) o->vp->refs++; return o->vp ? D3D_OK : D3DERR_NOCURRENTVIEWPORT;
}
static HRESULT WINAPI d_settarget(dev_t* o, LPDIRECTDRAWSURFACE4 s, DWORD f) { (void)o; (void)f; g_target = s; return D3D_OK; }
static HRESULT WINAPI d_gettarget(dev_t* o, LPDIRECTDRAWSURFACE4* s) {
    (void)o; *s = g_target; if (g_target) g_target->lpVtbl->AddRef(g_target); return D3D_OK;
}
static HRESULT WINAPI d_beginprim(dev_t* o, D3DPRIMITIVETYPE t, DWORD f, DWORD fl) { (void)o; (void)t; (void)f; (void)fl; UNANSWERED("Device::Begin"); return DDERR_UNSUPPORTED; }
static HRESULT WINAPI d_beginidx(dev_t* o, D3DPRIMITIVETYPE t, DWORD f, LPVOID v, DWORD n, DWORD fl) {
    (void)o; (void)t; (void)f; (void)v; (void)n; (void)fl; UNANSWERED("Device::BeginIndexed"); return DDERR_UNSUPPORTED;
}
static HRESULT WINAPI d_vertex(dev_t* o, LPVOID v) { (void)o; (void)v; return DDERR_UNSUPPORTED; }
static HRESULT WINAPI d_index(dev_t* o, WORD i) { (void)o; (void)i; return DDERR_UNSUPPORTED; }
static HRESULT WINAPI d_endprim(dev_t* o, DWORD f) { (void)o; (void)f; return DDERR_UNSUPPORTED; }
static HRESULT WINAPI d_getrs(dev_t* o, D3DRENDERSTATETYPE s, LPDWORD v) { *v = (unsigned)s < 256 ? o->rs[s] : 0; return D3D_OK; }
static HRESULT WINAPI d_setrs(dev_t* o, D3DRENDERSTATETYPE s, DWORD v) {
    if ((unsigned)s < 256) o->rs[s] = v;
    if (s == D3DRENDERSTATE_TEXTUREADDRESS) o->rs[D3DRENDERSTATE_TEXTUREADDRESSU] = o->rs[D3DRENDERSTATE_TEXTUREADDRESSV] = v;   /* both ways */
    if (s == D3DRENDERSTATE_TEXTUREMAPBLEND) o->texop_legacy = 1;
    if (s == D3DRENDERSTATE_TEXTUREHANDLE && v) lg("not answered: TEXTUREHANDLE (texture handles)");
    return D3D_OK;
}
static HRESULT WINAPI d_getls(dev_t* o, D3DLIGHTSTATETYPE s, LPDWORD v) { (void)o; (void)s; *v = 0; return D3D_OK; }
static HRESULT WINAPI d_setls(dev_t* o, D3DLIGHTSTATETYPE s, DWORD v) { (void)o; (void)s; (void)v; return D3D_OK; }
static HRESULT WINAPI d_setxf(dev_t* o, D3DTRANSFORMSTATETYPE s, LPD3DMATRIX m) { (void)o; (void)s; (void)m; return D3D_OK; }
static HRESULT WINAPI d_getxf(dev_t* o, D3DTRANSFORMSTATETYPE s, LPD3DMATRIX m) {
    (void)o; (void)s; memset(m, 0, sizeof *m); m->_11 = m->_22 = m->_33 = m->_44 = 1; return D3D_OK;
}
static HRESULT WINAPI d_mulxf(dev_t* o, D3DTRANSFORMSTATETYPE s, LPD3DMATRIX m) { (void)o; (void)s; (void)m; return D3D_OK; }

/* Stage 0's ops (or the legacy TEXTUREMAPBLEND) as gpu3d's D3DTBLEND_ value;
 * 0 with no texture. */
static int texop(const dev_t* o) {
    if (o->texop_legacy) return (int)o->rs[D3DRENDERSTATE_TEXTUREMAPBLEND];
    DWORD c = o->tss[0][D3DTSS_COLOROP], a = o->tss[0][D3DTSS_ALPHAOP];
    DWORD c1 = o->tss[0][D3DTSS_COLORARG1] & D3DTA_SELECTMASK;
    if (c == D3DTOP_DISABLE) return 0;
    if (c == D3DTOP_SELECTARG1 && c1 == D3DTA_TEXTURE) return D3DTBLEND_DECAL;
    if (c == D3DTOP_SELECTARG1 || c == D3DTOP_SELECTARG2) return 0;   /* the diffuse only */
    if (c == D3DTOP_ADD) return D3DTBLEND_ADD;
    if (c == D3DTOP_BLENDTEXTUREALPHA) return D3DTBLEND_DECALALPHA;
    if (c == D3DTOP_MODULATE || c == D3DTOP_MODULATE2X || c == D3DTOP_MODULATE4X) {
        return a == D3DTOP_MODULATE ? D3DTBLEND_MODULATEALPHA : D3DTBLEND_MODULATE;
    }
    lg("a stage 0 color op drawn as MODULATE");
    return D3DTBLEND_MODULATE;
}

static float g_uv2[65536 * 2];   /* the draw's second coordinate set, if it has one */
static int g_nuv2;

/* gpu3d_state's clampv: 0, a game that never set it, is the same as across. */
static int addressing_down(DWORD v) {
    return v == D3DTADDRESS_WRAP ? 1 : v == D3DTADDRESS_CLAMP ? 2 : v == D3DTADDRESS_MIRROR ? 3 : 0;
}
static void state_of(dev_t* o, gpu3d_state* st) {
    const DWORD* rs = o->rs;
    memset(st, 0, sizeof *st);
    st->texop = texop(o);
    st->tex = st->texop ? texture_of(o->tex[0]) : NULL;
    if (!st->tex) st->texop = 0;
    if (!o->texop_legacy) {   /* with no texture bound D3DTA_TEXTURE is white: the gain still counts */
        DWORD c = o->tss[0][D3DTSS_COLOROP];
        st->gain = c == D3DTOP_MODULATE2X ? 2 : c == D3DTOP_MODULATE4X ? 4 : 0;
    }
    DWORD mag = o->tss[0][D3DTSS_MAGFILTER];
    st->linear = mag ? mag >= D3DTFG_LINEAR : rs[D3DRENDERSTATE_TEXTUREMAG] == D3DFILTER_LINEAR;
    DWORD addr = o->tss[0][D3DTSS_ADDRESSU] ? o->tss[0][D3DTSS_ADDRESSU] : rs[D3DRENDERSTATE_TEXTUREADDRESSU];
    DWORD addrv = o->tss[0][D3DTSS_ADDRESSV] ? o->tss[0][D3DTSS_ADDRESSV] : rs[D3DRENDERSTATE_TEXTUREADDRESSV];
    st->clamp = addr == D3DTADDRESS_CLAMP ? 1 : addr == D3DTADDRESS_MIRROR ? 2 : 0;
    st->clampv = addressing_down(addrv);
    st->perspective = rs[D3DRENDERSTATE_TEXTUREPERSPECTIVE] != 0;
    st->colorkey = rs[D3DRENDERSTATE_COLORKEYENABLE] != 0;
    st->blend = rs[D3DRENDERSTATE_ALPHABLENDENABLE] != 0;
    st->src = (int)rs[D3DRENDERSTATE_SRCBLEND], st->dst = (int)rs[D3DRENDERSTATE_DESTBLEND];
    st->atest = rs[D3DRENDERSTATE_ALPHATESTENABLE] != 0;
    st->afunc = (int)rs[D3DRENDERSTATE_ALPHAFUNC], st->aref = (int)(rs[D3DRENDERSTATE_ALPHAREF] & 255);
    st->ztest = rs[D3DRENDERSTATE_ZENABLE] != 0;
    st->zwrite = rs[D3DRENDERSTATE_ZWRITEENABLE] != 0;
    st->zfunc = (int)rs[D3DRENDERSTATE_ZFUNC];
    st->specular = rs[D3DRENDERSTATE_SPECULARENABLE] != 0;
    st->fog = rs[D3DRENDERSTATE_FOGENABLE] != 0;
    st->fogcolor = rs[D3DRENDERSTATE_FOGCOLOR] & 0xFFFFFF;
    st->flat = rs[D3DRENDERSTATE_SHADEMODE] == D3DSHADE_FLAT;
    st->cull = (int)rs[D3DRENDERSTATE_CULLMODE];
    /* stage 1, when stage 0 is on (Direct3D stops at the first disabled stage) */
    DWORD op1 = o->tss[1][D3DTSS_COLOROP];
    if (o->tss[0][D3DTSS_COLOROP] != D3DTOP_DISABLE && op1 > D3DTOP_DISABLE) {
        const DWORD* t1 = o->tss[1];
        st->op2 = (int)op1, st->arg1_2 = (int)t1[D3DTSS_COLORARG1], st->arg2_2 = (int)t1[D3DTSS_COLORARG2];
        st->aop2 = (int)t1[D3DTSS_ALPHAOP], st->aarg1_2 = (int)t1[D3DTSS_ALPHAARG1], st->aarg2_2 = (int)t1[D3DTSS_ALPHAARG2];
        if ((t1[D3DTSS_COLORARG1] & D3DTA_SELECTMASK) == D3DTA_TEXTURE || (t1[D3DTSS_COLORARG2] & D3DTA_SELECTMASK) == D3DTA_TEXTURE ||
            (t1[D3DTSS_ALPHAARG1] & D3DTA_SELECTMASK) == D3DTA_TEXTURE || (t1[D3DTSS_ALPHAARG2] & D3DTA_SELECTMASK) == D3DTA_TEXTURE)
            st->tex2 = texture_of(o->tex[1]);
        st->linear2 = t1[D3DTSS_MAGFILTER] >= D3DTFG_LINEAR;
        st->clamp2 = t1[D3DTSS_ADDRESSU] == D3DTADDRESS_CLAMP ? 1 : t1[D3DTSS_ADDRESSU] == D3DTADDRESS_MIRROR ? 2 : 0;
        st->clampv2 = addressing_down(t1[D3DTSS_ADDRESSV]);
        st->uv2 = (t1[D3DTSS_TEXCOORDINDEX] & 0xFFFF) == 1 && g_nuv2 ? g_uv2 : NULL;
        if ((t1[D3DTSS_TEXCOORDINDEX] & 0xFFFF) > 1) lg("stage 1's coordinates from a third set: the first used");
    }
}

/* Table fog, per vertex from w (the cards of the day fogged by w when they
 * could, and the game's FOGSTART/FOGEND are in its units, not 0..1). */
static uint8_t fog_of(const DWORD* rs, DWORD mode, float rhw) {
    float w = rhw > 1e-9f ? 1.0f / rhw : 1e9f, f;
    float start, end, dens;
    memcpy(&start, &rs[D3DRENDERSTATE_FOGTABLESTART], 4);
    memcpy(&end, &rs[D3DRENDERSTATE_FOGTABLEEND], 4);
    memcpy(&dens, &rs[D3DRENDERSTATE_FOGTABLEDENSITY], 4);
    switch (mode) {
    case D3DFOG_LINEAR: f = end > start ? (end - w) / (end - start) : 1; break;
    case D3DFOG_EXP: f = expf(-dens * w); break;
    case D3DFOG_EXP2: f = expf(-(dens * w) * (dens * w)); break;
    default: return 255;
    }
    return (uint8_t)(f <= 0 ? 0 : f >= 1 ? 255 : f * 255.0f);
}

static gpu3d_vertex g_v[65536];
static uint16_t g_i[65536 * 3];

static int stride_of(DWORD fvf) {   /* of a pre-transformed vertex */
    return 16 + (fvf & D3DFVF_DIFFUSE ? 4 : 0) + (fvf & D3DFVF_SPECULAR ? 4 : 0) +
           8 * (int)((fvf & D3DFVF_TEXCOUNT_MASK) >> D3DFVF_TEXCOUNT_SHIFT);
}
/* The game's vertices as gpu3d's; 0 if their format isn't pre-transformed. */
static int vertices(dev_t* o, DWORD fvf, const void* v, DWORD n) {
    if ((fvf & D3DFVF_POSITION_MASK) != D3DFVF_XYZRHW) { lg("not drawn: untransformed vertices"); return 0; }
    if (n > 65536) n = 65536;
    g_nuv2 = 0;
    if (fvf == D3DFVF_TLVERTEX) memcpy(g_v, v, n * sizeof *g_v);
    else {
        int ntex = (int)((fvf & D3DFVF_TEXCOUNT_MASK) >> D3DFVF_TEXCOUNT_SHIFT);
        int stride = stride_of(fvf);
        for (DWORD k = 0; k < n; k++) {
            const uint8_t* p = (const uint8_t*)v + k * stride;
            gpu3d_vertex* d = &g_v[k];
            memcpy(d, p, 16);
            p += 16;
            d->color = 0xFFFFFFFFu, d->specular = 0xFF000000u, d->tu = d->tv = 0;
            if (fvf & D3DFVF_DIFFUSE) memcpy(&d->color, p, 4), p += 4;
            if (fvf & D3DFVF_SPECULAR) memcpy(&d->specular, p, 4), p += 4;
            if (ntex) memcpy(&d->tu, p, 8);
            if (ntex > 1) memcpy(&g_uv2[k * 2], p + 8, 8);
        }
        g_nuv2 = ntex > 1 ? (int)n : 0;
    }
    if (o->rs[D3DRENDERSTATE_FOGENABLE] && o->rs[D3DRENDERSTATE_FOGTABLEMODE] != D3DFOG_NONE)
        for (DWORD k = 0; k < n; k++) g_v[k].specular = (g_v[k].specular & 0xFFFFFF) | (uint32_t)fog_of(o->rs, o->rs[D3DRENDERSTATE_FOGTABLEMODE], g_v[k].rhw) << 24;
    return (int)n;
}

/* A primitive's indices as a triangle list; idx NULL is 0..n-1. */
/* A line or a point as a quad one pixel wide, its corners appended to g_v
 * from *nv (copies of its ends: their colors, coordinates, depth). */
static int g_flat_prim;   /* the draw was lines or points: not culled */
static int quad_of(int a, int b, int* nv, int m) {
    if (*nv + 4 > 65536 || m + 6 > 65536 * 3) return m;
    gpu3d_vertex* v = &g_v[*nv];
    float dx = g_v[b].sx - g_v[a].sx, dy = g_v[b].sy - g_v[a].sy, l = sqrtf(dx * dx + dy * dy);
    float nx, ny, ex = 0, ey = 0;
    if (l < 1e-3f) nx = 0.5f, ny = 0, ex = 0, ey = 0.5f;   /* a point: a pixel around it */
    else nx = -dy / l * 0.5f, ny = dx / l * 0.5f;
    v[0] = g_v[a], v[1] = g_v[a], v[2] = g_v[b], v[3] = g_v[b];
    v[0].sx += nx - ex, v[0].sy += ny - ey, v[1].sx -= nx + ex, v[1].sy -= ny + ey;
    v[2].sx += nx + ex, v[2].sy += ny + ey, v[3].sx -= nx - ex, v[3].sy -= ny - ey;
    g_i[m++] = (uint16_t)*nv, g_i[m++] = (uint16_t)(*nv + 1), g_i[m++] = (uint16_t)(*nv + 2);
    g_i[m++] = (uint16_t)(*nv + 2), g_i[m++] = (uint16_t)(*nv + 1), g_i[m++] = (uint16_t)(*nv + 3);
    *nv += 4;
    return m;
}

static int triangles(D3DPRIMITIVETYPE t, const WORD* idx, DWORD n, int* nv) {
    int m = 0;
#define I(k) (idx ? idx[k] : (WORD)(k))
    g_flat_prim = t == D3DPT_LINELIST || t == D3DPT_LINESTRIP || t == D3DPT_POINTLIST;
    switch (t) {
    case D3DPT_POINTLIST:
        for (DWORD k = 0; k < n; k++) m = quad_of(I(k), I(k), nv, m);
        break;
    case D3DPT_LINELIST:
        for (DWORD k = 0; k + 1 < n; k += 2) m = quad_of(I(k), I(k + 1), nv, m);
        break;
    case D3DPT_LINESTRIP:
        for (DWORD k = 0; k + 1 < n; k++) m = quad_of(I(k), I(k + 1), nv, m);
        break;
    case D3DPT_TRIANGLELIST:
        for (DWORD k = 0; k + 2 < n && m + 3 <= 65536 * 3; k += 3) g_i[m++] = I(k), g_i[m++] = I(k + 1), g_i[m++] = I(k + 2);
        break;
    case D3DPT_TRIANGLESTRIP:
        for (DWORD k = 0; k + 2 < n && m + 3 <= 65536 * 3; k++) {
            g_i[m++] = I(k + (k & 1)), g_i[m++] = I(k + 1 - (k & 1)), g_i[m++] = I(k + 2);
        }
        break;
    case D3DPT_TRIANGLEFAN:
        for (DWORD k = 1; k + 1 < n && m + 3 <= 65536 * 3; k++) g_i[m++] = I(0), g_i[m++] = I(k), g_i[m++] = I(k + 1);
        break;
    default:
        lg("not drawn: an unknown primitive");
    }
#undef I
    return m;
}

static HRESULT draw(dev_t* o, D3DPRIMITIVETYPE t, DWORD fvf, LPVOID v, DWORD nv, const WORD* idx, DWORD ni) {
    TRACE("Draw type %d fvf %lX %lu vertices, tex %p, z %lu, blend %lu; v0 %.1f,%.1f z %.4f\n", (int)t, fvf, nv, (void*)o->tex[0],
          o->rs[D3DRENDERSTATE_ZENABLE], o->rs[D3DRENDERSTATE_ALPHABLENDENABLE], ((float*)v)[0], ((float*)v)[1], ((float*)v)[2]);
    int64_t t0 = now_us();
    static WORD rel[65536];
    if (idx && ni && ni <= 65536) {   /* only the vertices it uses: a game may name its whole buffer at every polygon */
        WORD lo = 0xFFFF, hi = 0;
        for (DWORD k = 0; k < ni; k++) lo = min(lo, idx[k]), hi = max(hi, idx[k]);
        if (hi < nv && (DWORD)(hi - lo + 1) < nv) {
            for (DWORD k = 0; k < ni; k++) rel[k] = (WORD)(idx[k] - lo);
            v = (uint8_t*)v + lo * stride_of(fvf), nv = hi - lo + 1, idx = rel;
        }
    }
    int n = vertices(o, fvf, v, nv);
    int all = n;   /* with the corners of lines and points */
    int m = n ? triangles(t, idx, idx ? ni : nv, &all) : 0;
    if (m && frame_3d()) {
        if (g_d3d6.stretch) {
            float lo = g_v[0].sx, hi = lo, k, mid = g_view_w * 0.5f;
            for (int i = 1; i < all; i++) lo = min(lo, g_v[i].sx), hi = max(hi, g_v[i].sx);
            if ((k = g_d3d6.stretch(lo, hi)) != 1) for (int i = 0; i < all; i++) g_v[i].sx = mid + (g_v[i].sx - mid) * k;
        }
        gpu3d_state st;
        state_of(o, &st);
        if (g_flat_prim) st.cull = D3DCULL_NONE;
        if (g_d3d6.log) {   /* each new combination of what a draw asks, once (64 at most) */
            static uint32_t seen[64];
            static int ns;
            const DWORD* s0 = o->tss[0];
            const DWORD* s1 = o->tss[1];
            uint32_t k = fvf * 2654435761u ^ (uint32_t)st.texop * 97u ^ (uint32_t)st.op2 * 7919u ^ (uint32_t)st.gain * 104729u ^
                         s1[D3DTSS_COLORARG1] * 131u ^ s1[D3DTSS_COLORARG2] * 1031u ^ (uint32_t)st.blend * 3u ^
                         (uint32_t)st.src * 17u ^ (uint32_t)st.dst * 257u ^ (st.tex ? 1u : 0u) << 30 ^
                         (st.tex2 ? 1u : 0u) << 29 ^ (st.uv2 ? 1u : 0u) << 28 ^ s0[D3DTSS_COLOROP] << 20 ^
                         (o->tex[1] ? 1u : 0u) << 27 ^ (uint32_t)st.texop << 24 ^
                         o->rs[D3DRENDERSTATE_FOGENABLE] << 13 ^ o->rs[D3DRENDERSTATE_FOGTABLEMODE] << 14;
            int i;
            for (i = 0; i < ns && seen[i] != k; i++) ;
            if (i == ns && ns < 64) {
                seen[ns++] = k;
                fprintf(stderr, "[d3d6] draw: fvf %lX; stage 0 op %lu (%lX, %lX) tex %d -> texop %d; stage 1 op %lu (%lX, %lX) "
                        "alpha %lu tex %p/%d uv %lu/%d; blend %d %d/%d; z %d/%d; fog %lu table %lu %g..%g color %06lX\n", fvf, s0[D3DTSS_COLOROP],
                        s0[D3DTSS_COLORARG1], s0[D3DTSS_COLORARG2], st.tex != NULL, st.texop, s1[D3DTSS_COLOROP],
                        s1[D3DTSS_COLORARG1], s1[D3DTSS_COLORARG2], s1[D3DTSS_ALPHAOP], (void*)o->tex[1],
                        st.tex2 != NULL, s1[D3DTSS_TEXCOORDINDEX], st.uv2 != NULL, st.blend, st.src, st.dst,
                        st.ztest, st.zwrite, o->rs[D3DRENDERSTATE_FOGENABLE], o->rs[D3DRENDERSTATE_FOGTABLEMODE],
                        *(float*)&o->rs[D3DRENDERSTATE_FOGTABLESTART], *(float*)&o->rs[D3DRENDERSTATE_FOGTABLEEND],
                        o->rs[D3DRENDERSTATE_FOGCOLOR] & 0xFFFFFF);
            }
        }
        TRACE("  tex %p texop %d aop %lu blend %d %d/%d atest %d/%d/%d z %d/%d/%d cull %d color %08X spec %08X fog %d rhw %.3f z %.4f uv %.2f,%.2f\n",
              (void*)st.tex, st.texop, o->tss[0][D3DTSS_ALPHAOP], st.blend, st.src, st.dst, st.atest, st.afunc, st.aref,
              st.ztest, st.zwrite, st.zfunc, st.cull, g_v[0].color, g_v[0].specular, st.fog, g_v[0].rhw, g_v[0].sz, g_v[0].tu, g_v[0].tv);
        gpu3d_triangles(g_v, all, g_i, m, &st);
        g_d3d6_counts.draws++, g_d3d6_counts.tris += m / 3;
    }
    g_d3d6_counts.us += now_us() - t0;
    return D3D_OK;
}
static HRESULT WINAPI d_dp(dev_t* o, D3DPRIMITIVETYPE t, DWORD f, LPVOID v, DWORD n, DWORD fl) {
    (void)fl; return draw(o, t, f, v, n, NULL, 0);
}
static HRESULT WINAPI d_dip(dev_t* o, D3DPRIMITIVETYPE t, DWORD f, LPVOID v, DWORD n, LPWORD ix, DWORD ni, DWORD fl) {
    (void)fl; return draw(o, t, f, v, n, ix, ni);
}
static HRESULT WINAPI d_setclip(dev_t* o, LPD3DCLIPSTATUS c) { (void)o; (void)c; return D3D_OK; }
static HRESULT WINAPI d_getclip(dev_t* o, LPD3DCLIPSTATUS c) { (void)o; memset(c, 0, sizeof *c); return D3D_OK; }
static HRESULT WINAPI d_dps(dev_t* o, D3DPRIMITIVETYPE t, DWORD f, LPD3DDRAWPRIMITIVESTRIDEDDATA v, DWORD n, DWORD fl) {
    (void)o; (void)t; (void)f; (void)v; (void)n; (void)fl; UNANSWERED("Device::DrawPrimitiveStrided"); return DDERR_UNSUPPORTED;
}
static HRESULT WINAPI d_dips(dev_t* o, D3DPRIMITIVETYPE t, DWORD f, LPD3DDRAWPRIMITIVESTRIDEDDATA v, DWORD n, LPWORD ix, DWORD ni, DWORD fl) {
    (void)o; (void)t; (void)f; (void)v; (void)n; (void)ix; (void)ni; (void)fl;
    UNANSWERED("Device::DrawIndexedPrimitiveStrided"); return DDERR_UNSUPPORTED;
}
static HRESULT WINAPI d_dpvb(dev_t* o, D3DPRIMITIVETYPE t, LPDIRECT3DVERTEXBUFFER vb, DWORD s, DWORD n, DWORD fl) {
    (void)o; (void)t; (void)vb; (void)s; (void)n; (void)fl; UNANSWERED("Device::DrawPrimitiveVB"); return DDERR_UNSUPPORTED;
}
static HRESULT WINAPI d_dipvb(dev_t* o, D3DPRIMITIVETYPE t, LPDIRECT3DVERTEXBUFFER vb, LPWORD ix, DWORD ni, DWORD fl) {
    (void)o; (void)t; (void)vb; (void)ix; (void)ni; (void)fl; UNANSWERED("Device::DrawIndexedPrimitiveVB"); return DDERR_UNSUPPORTED;
}
static HRESULT WINAPI d_sphere(dev_t* o, LPD3DVECTOR c, LPD3DVALUE r, DWORD n, DWORD f, LPDWORD res) {
    (void)o; (void)c; (void)r; (void)n; (void)f; (void)res; UNANSWERED("Device::ComputeSphereVisibility"); return DDERR_UNSUPPORTED;
}
static HRESULT WINAPI d_gettex(dev_t* o, DWORD s, LPDIRECT3DTEXTURE2* t) {
    *t = s < 2 ? o->tex[s] : NULL; if (*t) (*t)->lpVtbl->AddRef(*t); return D3D_OK;
}
static HRESULT WINAPI d_settex(dev_t* o, DWORD s, LPDIRECT3DTEXTURE2 t) {
    if (s < 2) o->tex[s] = t;
    if (s > 1 && t) lg("not drawn: a texture on stage 2 or later");
    return D3D_OK;
}
static HRESULT WINAPI d_gettss(dev_t* o, DWORD s, D3DTEXTURESTAGESTATETYPE t, LPDWORD v) {
    *v = s < 2 && (unsigned)t < 32 ? o->tss[s][t] : 0; return D3D_OK;
}
static HRESULT WINAPI d_settss(dev_t* o, DWORD s, D3DTEXTURESTAGESTATETYPE t, DWORD v) {
    if (s < 2 && (unsigned)t < 32) o->tss[s][t] = v;
    if (s < 2 && t == D3DTSS_ADDRESS) o->tss[s][D3DTSS_ADDRESSU] = o->tss[s][D3DTSS_ADDRESSV] = v;   /* both ways */
    if (s == 0 && (t == D3DTSS_COLOROP || t == D3DTSS_ALPHAOP)) o->texop_legacy = 0;
    if (s >= 2 && t == D3DTSS_COLOROP && v != D3DTOP_DISABLE) lg("not drawn: stage 2's color op or later");
    return D3D_OK;
}
static HRESULT WINAPI d_validate(dev_t* o, LPDWORD passes) {
    *passes = 1;
    if (g_d3d6.stages == 1 && o->tss[0][D3DTSS_COLOROP] != D3DTOP_DISABLE && o->tss[1][D3DTSS_COLOROP] > D3DTOP_DISABLE)
        return D3DERR_TOOMANYOPERATIONS;
    return D3D_OK;
}

/* ---- IDirect3DDevice2: the same device, DirectX 5's slots ---- */
/* Textures by handle: IDirect3DTexture2::GetHandle on d3d6's device answers
 * one of these, and D3DRENDERSTATE_TEXTUREHANDLE takes it back. The handle
 * is kept in the texture's g_tex2 slot (its `ver`). */
static IDirect3DTexture2* g_th[8192];
static int g_nth;
static HRESULT WINAPI d2_qi(dev_t* o, REFIID r, void** out) {
    if (!memcmp(r, &IID_IDirect3DDevice2, sizeof(GUID))) { o->refs++; *out = o; return D3D_OK; }
    lg("Device2::QueryInterface refused");
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI d2_swap(dev_t* o, LPDIRECT3DTEXTURE2 a, LPDIRECT3DTEXTURE2 b) {
    (void)o; (void)a; (void)b; UNANSWERED("Device2::SwapTextureHandles"); return DDERR_UNSUPPORTED;
}
static HRESULT WINAPI d2_enumtex(dev_t* o, LPD3DENUMTEXTUREFORMATSCALLBACK cb, LPVOID ctx) {
    (void)o;
    for (int i = 0; i < g_ntexfmt; i++) {
        DDSURFACEDESC d;
        memset(&d, 0, sizeof d);
        d.dwSize = sizeof d;
        d.dwFlags = DDSD_CAPS | DDSD_PIXELFORMAT;
        d.ddsCaps.dwCaps = DDSCAPS_TEXTURE;
        d.ddpfPixelFormat = g_texfmt[i];
        if (cb(&d, ctx) == D3DENUMRET_CANCEL) break;
    }
    return D3D_OK;
}
static HRESULT WINAPI d2_getd3d(dev_t* o, LPDIRECT3D2* d) { (void)o; g_d3d2.refs++; *d = (LPDIRECT3D2)&g_d3d2; return D3D_OK; }
static HRESULT WINAPI d2_setrs(dev_t* o, D3DRENDERSTATETYPE s, DWORD v) {
    if (s != D3DRENDERSTATE_TEXTUREHANDLE) return d_setrs(o, s, v);
    o->rs[s] = v;
    o->tex[0] = v && v <= (DWORD)g_nth ? g_th[v - 1] : NULL;
    return D3D_OK;
}
static DWORD fvf_of(D3DVERTEXTYPE t) {
    return t == D3DVT_TLVERTEX ? D3DFVF_TLVERTEX : t == D3DVT_LVERTEX ? D3DFVF_LVERTEX : D3DFVF_VERTEX;
}
static HRESULT WINAPI d2_dp(dev_t* o, D3DPRIMITIVETYPE t, D3DVERTEXTYPE vt, LPVOID v, DWORD n, DWORD fl) {
    (void)fl; return draw(o, t, fvf_of(vt), v, n, NULL, 0);
}
static HRESULT WINAPI d2_dip(dev_t* o, D3DPRIMITIVETYPE t, D3DVERTEXTYPE vt, LPVOID v, DWORD n, LPWORD ix, DWORD ni, DWORD fl) {
    (void)fl; return draw(o, t, fvf_of(vt), v, n, ix, ni);
}

typedef HRESULT (WINAPI *tgh_t)(IDirect3DTexture2*, LPDIRECT3DDEVICE2, LPD3DTEXTUREHANDLE);
typedef HRESULT (WINAPI *tload_t)(IDirect3DTexture2*, LPDIRECT3DTEXTURE2);
static HRESULT handle_of(IDirect3DTexture2* t, LPD3DTEXTUREHANDLE h) {
    slot_t* m = find(g_tex2, t);
    if (!m->ver && g_nth < 8192) g_th[g_nth++] = t, m->ver = (uint32_t)g_nth;
    *h = m->ver;
    return m->ver ? D3D_OK : DDERR_OUTOFMEMORY;
}
static HRESULT WINAPI h_tgh(IDirect3DTexture2* t, LPDIRECT3DDEVICE2 d, LPD3DTEXTUREHANDLE h) {
    if (!d || ((dev_t*)d)->vt != (void*)&g_dev2_vt) return CALL(K_TGH, tgh_t, t, d, h);
    return handle_of(t, h);
}
static HRESULT WINAPI h_tgh1(IDirect3DTexture2* t, LPDIRECT3DDEVICE2 d, LPD3DTEXTUREHANDLE h) {   /* IDirect3DTexture */
    if (!d || ((dev_t*)d)->vt != (void*)&g_dev1_vt) return CALL(K_TGH1, tgh_t, t, d, h);
    return handle_of(t, h);
}
static HRESULT WINAPI h_tload(IDirect3DTexture2* t, LPDIRECT3DTEXTURE2 src) {   /* a new version of t */
    HRESULT hr = CALL(K_TLOAD, tload_t, t, src);
    if (hr >= 0) touched((IDirectDrawSurface4*)tex_surf(t));
    return hr;
}
static HRESULT WINAPI h_tload1(IDirect3DTexture2* t, LPDIRECT3DTEXTURE2 src) {
    HRESULT hr = CALL(K_TLOAD1, tload_t, t, src);
    if (hr >= 0) touched((IDirectDrawSurface4*)tex_surf(t));
    else lg("IDirect3DTexture::Load failed");
    return hr;
}
static void hook_texture1(void* t) {
    if (!g_d3d6.gpu) return;
    hook(K_TGH1, t, 4, (void*)h_tgh1);
    hook(K_TLOAD1, t, 6, (void*)h_tload1);
}
static void hook_texture2(void* t) {
    if (!g_d3d6.gpu) return;
    hook(K_TGH, t, 3, (void*)h_tgh);
    hook(K_TLOAD, t, 5, (void*)h_tload);
}

/* ---- IDirect3D3: the real one's devices, d3d6's device ---- */
typedef HRESULT (WINAPI *d3qi_t)(IDirect3D3*, REFIID, void**);
static HRESULT WINAPI x_qi(struct real3d_s* o, REFIID r, void** out) {
    if (!memcmp(r, &IID_IDirect3D3, sizeof(GUID))) { o->refs++; *out = o; return D3D_OK; }
    lg("IDirect3D3::QueryInterface refused");
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI x_addref(struct real3d_s* o) { return ++o->refs; }
static ULONG WINAPI x_release(struct real3d_s* o) { return o->refs > 0 ? --o->refs : 0; }
static struct { LPD3DENUMDEVICESCALLBACK cb; LPVOID ctx; } g_enum;
static HRESULT CALLBACK enum_one(GUID* g, LPSTR desc, LPSTR name, LPD3DDEVICEDESC hal, LPD3DDEVICEDESC hel, LPVOID ctx) {
    (void)ctx;
    if (g && g_ndev < 8) {
        int k = g_ndev++;
        g_guids[k] = *g;
        memcpy(&g_hal[k], hal, min(hal->dwSize, sizeof(D3DDEVICEDESC)));
        memcpy(&g_hel[k], hel, min(hel->dwSize, sizeof(D3DDEVICEDESC)));
        if (g_d3d6.log) fprintf(stderr, "[d3d6] device %d: {%08lX} %s\n", k, g->Data1, name ? name : "");
    }
    return g_enum.cb ? g_enum.cb(g, desc, name, hal, hel, g_enum.ctx) : D3DENUMRET_OK;
}
static void know_devices_of(IDirect3D3* real) {   /* any version's: EnumDevices is one slot in all */
    g_enum.cb = NULL;
    g_ndev = 0;
    real->lpVtbl->EnumDevices(real, enum_one, NULL);
    add_hal();
}
static void know_devices(void) { if (g_d3d.real) know_devices_of(g_d3d.real); }
/* With no hardware device among Windows' (a VM, or any machine with no
 * Direct3D 6 HAL), one more: "Direct3D HAL", with the RGB device's caps on
 * its hardware side. A game that takes only hardware devices (Zipper's GameZ:
 * "Does not interface with hardware") then finds one, and d3d6 draws it on
 * the GPU, as it does any device. */
static int g_stop;
static HRESULT CALLBACK enum_note(GUID* g, LPSTR desc, LPSTR name, LPD3DDEVICEDESC hal, LPD3DDEVICEDESC hel, LPVOID ctx) {
    HRESULT r = g_stop ? D3DENUMRET_CANCEL : enum_one(g, desc, name, hal, hel, ctx);
    if (r == D3DENUMRET_CANCEL) g_stop = 1;
    return D3DENUMRET_OK;
}
static int g_hal_ours;
static void add_hal(void) {   /* windowed only: the device a full-screen game looks for */
    int rgb = -1;
    if (!g_d3d6.windowed || !g_d3d6.gpu) return;
    for (int i = 0; i < g_ndev; i++) {
        if (g_hal[i].dwFlags) return;   /* there is one */
        if (!memcmp(&g_guids[i], &IID_IDirect3DRGBDevice, sizeof(GUID))) rgb = i;
    }
    if (rgb < 0 || g_ndev >= 8) return;
    int k = g_ndev++;
    g_guids[k] = IID_IDirect3DHALDevice;
    g_hal_ours = 1;
    g_hal[k] = g_hel[rgb];
    g_hel[k] = g_hel[rgb];
    if (g_d3d6.log) fprintf(stderr, "[d3d6] device %d: Direct3D HAL (d3d6's, the RGB device's caps)\n", k);
}
static HRESULT WINAPI x_enumdev(struct real3d_s* o, LPD3DENUMDEVICESCALLBACK cb, LPVOID ctx) {
    g_enum.cb = cb, g_enum.ctx = ctx;
    g_ndev = 0, g_stop = 0;
    HRESULT hr = o->real->lpVtbl->EnumDevices(o->real, enum_note, NULL);
    int n = g_ndev;
    add_hal();
    if (g_ndev > n && !g_stop) {
        static char hal[] = "Direct3D HAL";
        cb(&g_guids[n], hal, hal, &g_hal[n], &g_hel[n], ctx);
    }
    g_enum.cb = NULL;
    return hr;
}
static HRESULT WINAPI x_light(struct real3d_s* o, LPDIRECT3DLIGHT* l, IUnknown* u) {
    (void)o; (void)l; (void)u; UNANSWERED("IDirect3D3::CreateLight"); return DDERR_UNSUPPORTED;
}
static HRESULT WINAPI x_mat(struct real3d_s* o, LPDIRECT3DMATERIAL3* out, IUnknown* u) {
    (void)o; (void)u;
    if (g_nmats >= 256) return DDERR_OUTOFMEMORY;
    mat_t* m = (mat_t*)calloc(1, sizeof *m);
    m->vt = &g_mat_vt, m->refs = 1, m->handle = (DWORD)(g_nmats + 1);
    g_mats[g_nmats++] = m;
    *out = (LPDIRECT3DMATERIAL3)m;
    return D3D_OK;
}
static HRESULT WINAPI x_vp(struct real3d_s* o, LPDIRECT3DVIEWPORT3* out, IUnknown* u) {
    (void)o; (void)u;
    vp_t* v = (vp_t*)calloc(1, sizeof *v);
    v->vt = &g_vp_vt, v->refs = 1;
    v->v.dwSize = sizeof v->v;
    v->v.dvMaxZ = 1;
    *out = (LPDIRECT3DVIEWPORT3)v;
    return D3D_OK;
}
/* A device found, as the caller lays it out: its descriptions are DirectX 3's, 5's or 6's size. */
static HRESULT found(LPD3DFINDDEVICERESULT r, const GUID* g, const D3DDEVICEDESC* hw, const D3DDEVICEDESC* sw) {
    DWORD n = r->dwSize > 20 ? (r->dwSize - 20) / 2 : 0;
    uint8_t* d = (uint8_t*)&r->ddHwDesc;
    if (n < 0x40 || n > sizeof *hw) return DDERR_INVALIDPARAMS;
    r->guid = *g;
    memcpy(d, hw, n), memcpy(d + n, sw, n);
    *(DWORD*)d = *(DWORD*)(d + n) = n;
    return D3D_OK;
}
/* IDirect3D's real one here is an IDirect3D3, which answers in DirectX 6's size whatever the
 * caller's is, past its end: so into one of ours first. Where Windows' own finds no hardware
 * device, a search for one, by bHardware or by the HAL's GUID, finds the one add_hal lists.
 * What it asks of the caps is not looked at: they are the RGB device's, which has all a card
 * of the day had. */
static HRESULT WINAPI x_find(struct real3d_s* o, LPD3DFINDDEVICESEARCH s, LPD3DFINDDEVICERESULT r) {
    D3DFINDDEVICERESULT full;
    if (!s || !r) return DDERR_INVALIDPARAMS;
    memset(&full, 0, sizeof full);
    full.dwSize = sizeof full;
    HRESULT hr = o->real->lpVtbl->FindDevice(o->real, s, o == &g_d3d2 ? r : &full);
    if (hr >= 0) return o == &g_d3d2 ? hr : found(r, &full.guid, &full.ddHwDesc, &full.ddSwDesc);
    if (((s->dwFlags & D3DFDS_HARDWARE) && s->bHardware) ||
        ((s->dwFlags & D3DFDS_GUID) && !memcmp(&s->guid, &IID_IDirect3DHALDevice, sizeof(GUID)))) {
        know_devices_of(o->real);
        if (g_ndev && g_hal_ours)   /* add_hal's is the last */
            return found(r, &g_guids[g_ndev - 1], &g_hal[g_ndev - 1], &g_hel[g_ndev - 1]);
    }
    UNANSWERED("IDirect3D3::FindDevice");
    return hr;
}
static HRESULT CALLBACK keep_fmt(LPDDPIXELFORMAT f, LPVOID ctx) {
    (void)ctx;
    if (g_ntexfmt < 32) g_texfmt[g_ntexfmt++] = *f;
    return D3DENUMRET_OK;
}
static HRESULT WINAPI x_dev(struct real3d_s* o, REFCLSID id, LPDIRECTDRAWSURFACE4 s, LPDIRECT3DDEVICE3* out, LPUNKNOWN u) {
    (void)u;
    if (g_ntexfmt < 0) {   /* the texture formats: a real RGB device's, made once on a small
                            * surface of its own (the RGB device refuses one over 2048 wide) */
        IDirect3DDevice3* rd = NULL;
        IUnknown* unk = NULL;
        IDirectDraw4* dd = NULL;
        IDirectDrawSurface4* tmp = NULL;
        g_ntexfmt = 0;
        IDirectDrawSurface4* s4 = NULL;   /* IDirectDrawSurface 1 has no GetDDInterface: asked of its IDirectDrawSurface4 */
        if (s->lpVtbl->QueryInterface(s, &IID_IDirectDrawSurface4, (void**)&s4) >= 0 && s4) {
            if (s4->lpVtbl->GetDDInterface(s4, (void**)&unk) < 0) unk = NULL;
            s4->lpVtbl->Release(s4);
        }
        if (unk) {
            unk->lpVtbl->QueryInterface(unk, &IID_IDirectDraw4, (void**)&dd);
            unk->lpVtbl->Release(unk);
        }
        if (dd) {
            DDSURFACEDESC2 sd;
            memset(&sd, 0, sizeof sd);
            sd.dwSize = sizeof sd;
            sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
            sd.dwWidth = sd.dwHeight = 64;
            sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE | DDSCAPS_SYSTEMMEMORY;
            dd->lpVtbl->CreateSurface(dd, &sd, &tmp, NULL);
            dd->lpVtbl->Release(dd);
        }
        if (o->real->lpVtbl->CreateDevice(o->real, &IID_IDirect3DRGBDevice, tmp ? tmp : s, &rd, NULL) >= 0 && rd) {
            rd->lpVtbl->EnumTextureFormats(rd, keep_fmt, NULL);
            rd->lpVtbl->Release(rd);
        }
        if (tmp) tmp->lpVtbl->Release(tmp);
        fprintf(stderr, "[d3d6] Direct3D 6 on gpu3d: %d texture formats (the RGB device's)\n", g_ntexfmt);
    }
    if (g_d3d6.log) fprintf(stderr, "[d3d6] CreateDevice {%08lX} on %p\n", id->Data1, (void*)s);
    dev_t* d = (dev_t*)calloc(1, sizeof *d);
    d->vt = &g_dev_vt, d->refs = 1, d->guid = *id;
    /* Direct3D's defaults */
    d->rs[D3DRENDERSTATE_TEXTUREPERSPECTIVE] = 1;
    d->rs[D3DRENDERSTATE_ZENABLE] = 1, d->rs[D3DRENDERSTATE_ZWRITEENABLE] = 1, d->rs[D3DRENDERSTATE_ZFUNC] = D3DCMP_LESSEQUAL;
    d->rs[D3DRENDERSTATE_SHADEMODE] = D3DSHADE_GOURAUD, d->rs[D3DRENDERSTATE_CULLMODE] = D3DCULL_CCW;
    d->rs[D3DRENDERSTATE_SRCBLEND] = D3DBLEND_ONE, d->rs[D3DRENDERSTATE_DESTBLEND] = D3DBLEND_ZERO;
    d->rs[D3DRENDERSTATE_ALPHAFUNC] = D3DCMP_ALWAYS, d->rs[D3DRENDERSTATE_TEXTUREADDRESSU] = D3DTADDRESS_WRAP;
    d->tss[0][D3DTSS_COLOROP] = D3DTOP_MODULATE, d->tss[0][D3DTSS_ALPHAOP] = D3DTOP_SELECTARG1;
    d->tss[0][D3DTSS_COLORARG1] = d->tss[0][D3DTSS_ALPHAARG1] = D3DTA_TEXTURE;
    d->tss[0][D3DTSS_COLORARG2] = d->tss[0][D3DTSS_ALPHAARG2] = D3DTA_CURRENT;
    d->tss[1][D3DTSS_COLOROP] = d->tss[1][D3DTSS_ALPHAOP] = D3DTOP_DISABLE;
    d->tss[1][D3DTSS_COLORARG1] = d->tss[1][D3DTSS_ALPHAARG1] = D3DTA_TEXTURE;
    d->tss[1][D3DTSS_COLORARG2] = d->tss[1][D3DTSS_ALPHAARG2] = D3DTA_CURRENT;
    d->tss[1][D3DTSS_TEXCOORDINDEX] = 1;
    g_target = s;
    hook_surface(s);
    *out = (LPDIRECT3DDEVICE3)d;
    return D3D_OK;
}
/* IDirect3D2: the real one's devices, d3d6's device as an IDirect3DDevice2
 * (the IDirect3D3 that makes it is the real one asked for that). */
static HRESULT WINAPI x2_qi(struct real3d_s* o, REFIID r, void** out) {
    if (!memcmp(r, &IID_IDirect3D2, sizeof(GUID))) { o->refs++; *out = o; return D3D_OK; }
    lg("IDirect3D2::QueryInterface refused");
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI x2_dev(struct real3d_s* o, REFCLSID id, LPDIRECTDRAWSURFACE s, LPDIRECT3DDEVICE2* out) {
    IDirect3DDevice3* d3 = NULL;
    if (!g_d3d.real) {   /* Direct3D's QueryInterface is DirectDraw's: d3d6's ddqi keeps the real one */
        void* r3 = NULL;
        if (o->real->lpVtbl->QueryInterface(o->real, &IID_IDirect3D3, &r3) >= 0 && r3 && r3 != &g_d3d)
            g_d3d.real = (IDirect3D3*)r3;
    }
    if (!g_d3d.real) { lg("IDirect3D2: no IDirect3D3 behind it"); return DDERR_UNSUPPORTED; }
    x_dev(&g_d3d, id, (LPDIRECTDRAWSURFACE4)s, &d3, NULL);
    dev_t* d = (dev_t*)d3;
    d->vt = (const IDirect3DDevice3Vtbl*)&g_dev2_vt;
    d->texop_legacy = 1, d->rs[D3DRENDERSTATE_TEXTUREMAPBLEND] = D3DTBLEND_MODULATE;   /* DirectX 5's default */
    *out = (LPDIRECT3DDEVICE2)d;
    return D3D_OK;
}

/* ---- IDirect3D and its device: DirectX 3's execute buffers --------------- */
static HRESULT WINAPI x1_qi(struct real3d_s* o, REFIID r, void** out) {
    if (!memcmp(r, &IID_IDirect3D, sizeof(GUID))) { o->refs++; *out = o; return D3D_OK; }
    lg("IDirect3D::QueryInterface refused");
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI ok1(void* o, void* a) { (void)o; (void)a; return D3D_OK; }   /* Initialize, DeleteMatrix */
static HRESULT WINAPI ok0(void* o) { (void)o; return D3D_OK; }                     /* material Reserve, Unreserve */

static IDirect3DMaterialVtbl g_mat1_vt;
static HRESULT WINAPI x1_mat(struct real3d_s* o, LPDIRECT3DMATERIAL* out, IUnknown* u) {
    LPDIRECT3DMATERIAL3 m;
    HRESULT hr = x_mat(o, &m, u);
    if (hr >= 0) ((mat_t*)m)->vt = (const IDirect3DMaterial3Vtbl*)&g_mat1_vt, *out = (LPDIRECT3DMATERIAL)m;
    return hr;
}

/* An execute buffer: memory the game fills between Lock and Unlock. */
typedef struct { const IDirect3DExecuteBufferVtbl* vt; LONG refs; uint8_t* buf; DWORD size; D3DEXECUTEDATA ed; } eb_t;
static IDirect3DExecuteBufferVtbl g_eb_vt;
static HRESULT WINAPI e_qi(eb_t* e, REFIID r, void** out) { (void)e; (void)r; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI e_addref(eb_t* e) { return ++e->refs; }
static ULONG WINAPI e_release(eb_t* e) {
    LONG n = --e->refs;
    if (!n) free(e->buf), free(e);
    return n;
}
static HRESULT WINAPI e_init(eb_t* e, LPDIRECT3DDEVICE d, LPD3DEXECUTEBUFFERDESC x) { (void)e; (void)d; (void)x; return D3D_OK; }
static HRESULT WINAPI e_lock(eb_t* e, LPD3DEXECUTEBUFFERDESC d) {
    d->dwFlags |= D3DDEB_LPDATA | D3DDEB_BUFSIZE;
    d->lpData = e->buf, d->dwBufferSize = e->size;
    return D3D_OK;
}
static HRESULT WINAPI e_set(eb_t* e, LPD3DEXECUTEDATA d) { e->ed = *d; return D3D_OK; }
static HRESULT WINAPI e_get(eb_t* e, LPD3DEXECUTEDATA d) { *d = e->ed; return D3D_OK; }
static HRESULT WINAPI e_valid(eb_t* e, LPDWORD o, LPD3DVALIDATECALLBACK cb, LPVOID c, DWORD r) {
    (void)e; (void)o; (void)cb; (void)c; (void)r; return D3D_OK;
}
static HRESULT WINAPI d1_eb(dev_t* o, LPD3DEXECUTEBUFFERDESC d, LPDIRECT3DEXECUTEBUFFER* out, IUnknown* u) {
    (void)o; (void)u;
    eb_t* e = (eb_t*)calloc(1, sizeof *e);
    if (!e) return DDERR_OUTOFMEMORY;
    e->vt = &g_eb_vt, e->refs = 1;
    e->size = d->dwFlags & D3DDEB_BUFSIZE && d->dwBufferSize ? d->dwBufferSize : 65536;
    if (!(e->buf = (uint8_t*)calloc(1, e->size))) { free(e); return DDERR_OUTOFMEMORY; }
    *out = (LPDIRECT3DEXECUTEBUFFER)e;
    return D3D_OK;
}

static D3DTLVERTEX g_tl[65536];         /* what PROCESSVERTICES put where */
static WORD g_tri[65536 * 3];
/* The indices collected, as one draw of the vertices they span. */
static void eb_flush(dev_t* o, D3DPRIMITIVETYPE t, int* n) {
    WORD lo = 65535, hi = 0;
    for (int i = 0; i < *n; i++) lo = min(lo, g_tri[i]), hi = max(hi, g_tri[i]);
    for (int i = 0; i < *n; i++) g_tri[i] = (WORD)(g_tri[i] - lo);
    if (*n) draw(o, t, D3DFVF_TLVERTEX, g_tl + lo, hi - lo + 1u, g_tri, (DWORD)*n);
    *n = 0;
}
static HRESULT WINAPI d1_execute(dev_t* o, eb_t* e, LPDIRECT3DVIEWPORT v, DWORD f) {
    const D3DEXECUTEDATA* ed = &e->ed;
    int n = 0;
    D3DPRIMITIVETYPE t = D3DPT_TRIANGLELIST;
    (void)v; (void)f;                    /* transformed vertices are the screen's: no viewport, no clipping */
    if (ed->dwInstructionOffset > e->size || ed->dwInstructionLength > e->size - ed->dwInstructionOffset) return DDERR_INVALIDPARAMS;
    const uint8_t *p = e->buf + ed->dwInstructionOffset, *end = p + ed->dwInstructionLength;
    while (p + sizeof(D3DINSTRUCTION) <= end) {
        const D3DINSTRUCTION* in = (const D3DINSTRUCTION*)p;
        const uint8_t* d = p + sizeof *in;
        if (in->bOpcode == D3DOP_EXIT || d + (size_t)in->bSize * in->wCount > end) break;
        D3DPRIMITIVETYPE want = in->bOpcode == D3DOP_LINE ? D3DPT_LINELIST : D3DPT_TRIANGLELIST;
        if ((in->bOpcode != D3DOP_TRIANGLE && in->bOpcode != D3DOP_LINE) || want != t) eb_flush(o, t, &n);
        t = want;
        p = d + (size_t)in->bSize * in->wCount;
        for (int i = 0; i < in->wCount; i++, d += in->bSize) switch (in->bOpcode) {
        case D3DOP_PROCESSVERTICES: {
            const D3DPROCESSVERTICES* pv = (const D3DPROCESSVERTICES*)d;
            size_t from = ed->dwVertexOffset + (size_t)pv->wStart * sizeof *g_tl, len = pv->dwCount * sizeof *g_tl;
            if ((pv->dwFlags & D3DPROCESSVERTICES_OPMASK) != D3DPROCESSVERTICES_COPY) lg("not answered: PROCESSVERTICES that transform");
            else if (pv->dwCount <= 65536u - pv->wDest && from <= e->size && len <= e->size - from) memcpy(g_tl + pv->wDest, e->buf + from, len);
            break;
        }
        case D3DOP_STATERENDER:
            d2_setrs(o, ((const D3DSTATE*)d)->drstRenderStateType, ((const D3DSTATE*)d)->dwArg[0]);
            break;
        case D3DOP_TRIANGLE:
            if (n + 3 > 65535) eb_flush(o, t, &n);
            g_tri[n++] = ((const D3DTRIANGLE*)d)->v1, g_tri[n++] = ((const D3DTRIANGLE*)d)->v2, g_tri[n++] = ((const D3DTRIANGLE*)d)->v3;
            break;
        case D3DOP_LINE:
            if (n + 2 > 65535) eb_flush(o, t, &n);
            g_tri[n++] = ((const D3DLINE*)d)->v1, g_tri[n++] = ((const D3DLINE*)d)->v2;
            break;
        case D3DOP_TEXTURELOAD: {
            DWORD to = ((const D3DTEXTURELOAD*)d)->hDestTexture, src = ((const D3DTEXTURELOAD*)d)->hSrcTexture;
            if (to && src && to <= (DWORD)g_nth && src <= (DWORD)g_nth) h_tload1(g_th[to - 1], g_th[src - 1]);
            break;
        }
        case D3DOP_POINT: lg("not answered: execute buffer POINT"); break;
        case D3DOP_SPAN: lg("not answered: execute buffer SPAN"); break;
        case D3DOP_BRANCHFORWARD: lg("not answered: execute buffer BRANCHFORWARD (not taken)"); break;
        case D3DOP_MATRIXLOAD: case D3DOP_MATRIXMULTIPLY: case D3DOP_STATETRANSFORM:
            lg("not answered: execute buffer matrices"); break;
        case D3DOP_STATELIGHT: case D3DOP_SETSTATUS: break;
        default: lg("an execute buffer opcode unknown"); break;
        }
    }
    eb_flush(o, t, &n);
    return D3D_OK;
}
static HRESULT WINAPI d1_qi(dev_t* o, REFIID r, void** out) {
    if (!memcmp(r, &IID_IDirect3DDevice, sizeof(GUID))) { o->refs++; *out = o; return D3D_OK; }
    lg("Device::QueryInterface refused");
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI d1_init(dev_t* o, void* d, void* g, void* x) { (void)o; (void)d; (void)g; (void)x; return D3D_OK; }
static HRESULT WINAPI d1_pick(dev_t* o, void* e, void* v, DWORD f, void* r) {
    (void)o; (void)e; (void)v; (void)f; (void)r; UNANSWERED("Device::Pick"); return DDERR_UNSUPPORTED;
}
static HRESULT WINAPI d1_picks(dev_t* o, LPDWORD n, void* r) { (void)o; (void)r; *n = 0; return D3D_OK; }
static HRESULT WINAPI d1_mat(dev_t* o, LPD3DMATRIXHANDLE h) { static DWORD n; (void)o; *h = ++n; return D3D_OK; }
static HRESULT WINAPI d1_setmat(dev_t* o, D3DMATRIXHANDLE h, LPD3DMATRIX m) {   /* only transformed vertices are drawn */
    (void)o; (void)h; (void)m; return D3D_OK;
}
static HRESULT WINAPI d1_getd3d(dev_t* o, void** d) { (void)o; g_d3d1.refs++; *d = &g_d3d1; return D3D_OK; }

/* DirectX 3 makes a device by asking the render target for the device's GUID. */
static int d3d1_device(IDirectDrawSurface4* s, REFIID r, void** out) {
    int k;
    if (!g_d3d1.real || !g_d3d6.gpu) return 0;
    for (k = 0; k < g_ndev && memcmp(&g_guids[k], r, sizeof(GUID)); k++) ;
    if (k == g_ndev) return 0;
    IDirect3DDevice3* d3 = NULL;
    x_dev(&g_d3d1, r, (LPDIRECTDRAWSURFACE4)s, &d3, NULL);
    dev_t* d = (dev_t*)d3;
    d->vt = (const IDirect3DDevice3Vtbl*)&g_dev1_vt;
    d->texop_legacy = 1, d->rs[D3DRENDERSTATE_TEXTUREMAPBLEND] = D3DTBLEND_MODULATE;
    *out = d;
    return 1;
}

static HRESULT WINAPI x_vb(struct real3d_s* o, LPD3DVERTEXBUFFERDESC d, LPDIRECT3DVERTEXBUFFER* vb, DWORD f, LPUNKNOWN u) {
    (void)o; (void)d; (void)vb; (void)f; (void)u; UNANSWERED("IDirect3D3::CreateVertexBuffer"); return DDERR_UNSUPPORTED;
}
static HRESULT WINAPI x_zfmt(struct real3d_s* o, REFCLSID id, LPD3DENUMPIXELFORMATSCALLBACK cb, LPVOID ctx) {
    const GUID* d = g_hal_ours && !memcmp(id, &IID_IDirect3DHALDevice, sizeof(GUID)) ? &IID_IDirect3DRGBDevice : id;
    HRESULT hr = o->real->lpVtbl->EnumZBufferFormats(o->real, d, cb, ctx);
    if (hr < 0 && g_d3d6.log) fprintf(stderr, "[d3d6] EnumZBufferFormats {%08lX}: %08lX\n", id->Data1, (unsigned long)hr);
    return hr;
}
static HRESULT WINAPI x_evict(struct real3d_s* o) { (void)o; return D3D_OK; }

static void make_vtables(void) {
    static int done;
    if (done++) return;
    g_mat_vt.QueryInterface = (void*)m_qi, g_mat_vt.AddRef = (void*)m_addref, g_mat_vt.Release = (void*)m_release;
    g_mat_vt.SetMaterial = (void*)m_set, g_mat_vt.GetMaterial = (void*)m_get, g_mat_vt.GetHandle = (void*)m_handle;

    IDirect3DViewport3Vtbl* v = &g_vp_vt;
    v->QueryInterface = (void*)v_qi, v->AddRef = (void*)v_addref, v->Release = (void*)v_release;
    v->Initialize = (void*)v_init, v->GetViewport = (void*)v_getvp, v->SetViewport = (void*)v_setvp;
    v->TransformVertices = (void*)v_xform, v->LightElements = (void*)v_light, v->SetBackground = (void*)v_setbg;
    v->GetBackground = (void*)v_getbg, v->SetBackgroundDepth = (void*)v_setbgd, v->GetBackgroundDepth = (void*)v_getbgd;
    v->Clear = (void*)v_clear, v->AddLight = (void*)v_addlight, v->DeleteLight = (void*)v_dellight;
    v->NextLight = (void*)v_nextlight, v->GetViewport2 = (void*)v_getvp2, v->SetViewport2 = (void*)v_setvp2;
    v->SetBackgroundDepth2 = (void*)v_setbgd2, v->GetBackgroundDepth2 = (void*)v_getbgd2, v->Clear2 = (void*)v_clear2;

    IDirect3DDevice3Vtbl* d = &g_dev_vt;
    d->QueryInterface = (void*)d_qi, d->AddRef = (void*)d_addref, d->Release = (void*)d_release;
    d->GetCaps = (void*)d_getcaps, d->GetStats = (void*)d_getstats, d->AddViewport = (void*)d_addvp;
    d->DeleteViewport = (void*)d_delvp, d->NextViewport = (void*)d_nextvp, d->EnumTextureFormats = (void*)d_enumtex;
    d->BeginScene = (void*)d_begin, d->EndScene = (void*)d_end, d->GetDirect3D = (void*)d_getd3d;
    d->SetCurrentViewport = (void*)d_setcurvp, d->GetCurrentViewport = (void*)d_getcurvp;
    d->SetRenderTarget = (void*)d_settarget, d->GetRenderTarget = (void*)d_gettarget;
    d->Begin = (void*)d_beginprim, d->BeginIndexed = (void*)d_beginidx, d->Vertex = (void*)d_vertex;
    d->Index = (void*)d_index, d->End = (void*)d_endprim, d->GetRenderState = (void*)d_getrs;
    d->SetRenderState = (void*)d_setrs, d->GetLightState = (void*)d_getls, d->SetLightState = (void*)d_setls;
    d->SetTransform = (void*)d_setxf, d->GetTransform = (void*)d_getxf, d->MultiplyTransform = (void*)d_mulxf;
    d->DrawPrimitive = (void*)d_dp, d->DrawIndexedPrimitive = (void*)d_dip, d->SetClipStatus = (void*)d_setclip;
    d->GetClipStatus = (void*)d_getclip, d->DrawPrimitiveStrided = (void*)d_dps;
    d->DrawIndexedPrimitiveStrided = (void*)d_dips, d->DrawPrimitiveVB = (void*)d_dpvb;
    d->DrawIndexedPrimitiveVB = (void*)d_dipvb, d->ComputeSphereVisibility = (void*)d_sphere;
    d->GetTexture = (void*)d_gettex, d->SetTexture = (void*)d_settex;
    d->GetTextureStageState = (void*)d_gettss, d->SetTextureStageState = (void*)d_settss;
    d->ValidateDevice = (void*)d_validate;

    static IDirect3D3Vtbl x;
    x.QueryInterface = (void*)x_qi, x.AddRef = (void*)x_addref, x.Release = (void*)x_release;
    x.EnumDevices = (void*)x_enumdev, x.CreateLight = (void*)x_light, x.CreateMaterial = (void*)x_mat;
    x.CreateViewport = (void*)x_vp, x.FindDevice = (void*)x_find, x.CreateDevice = (void*)x_dev;
    x.CreateVertexBuffer = (void*)x_vb, x.EnumZBufferFormats = (void*)x_zfmt, x.EvictManagedTextures = (void*)x_evict;
    g_d3d.vt = &x;

    IDirect3DDevice2Vtbl* e = &g_dev2_vt;
    e->QueryInterface = (void*)d2_qi, e->AddRef = (void*)d_addref, e->Release = (void*)d_release;
    e->GetCaps = (void*)d_getcaps, e->SwapTextureHandles = (void*)d2_swap, e->GetStats = (void*)d_getstats;
    e->AddViewport = (void*)d_addvp, e->DeleteViewport = (void*)d_delvp, e->NextViewport = (void*)d_nextvp;
    e->EnumTextureFormats = (void*)d2_enumtex, e->BeginScene = (void*)d_begin, e->EndScene = (void*)d_end;
    e->GetDirect3D = (void*)d2_getd3d, e->SetCurrentViewport = (void*)d_setcurvp, e->GetCurrentViewport = (void*)d_getcurvp;
    e->SetRenderTarget = (void*)d_settarget, e->GetRenderTarget = (void*)d_gettarget;
    e->Begin = (void*)d_beginprim, e->BeginIndexed = (void*)d_beginidx, e->Vertex = (void*)d_vertex;
    e->Index = (void*)d_index, e->End = (void*)d_endprim, e->GetRenderState = (void*)d_getrs;
    e->SetRenderState = (void*)d2_setrs, e->GetLightState = (void*)d_getls, e->SetLightState = (void*)d_setls;
    e->SetTransform = (void*)d_setxf, e->GetTransform = (void*)d_getxf, e->MultiplyTransform = (void*)d_mulxf;
    e->DrawPrimitive = (void*)d2_dp, e->DrawIndexedPrimitive = (void*)d2_dip;
    e->SetClipStatus = (void*)d_setclip, e->GetClipStatus = (void*)d_getclip;

    IDirect3DDeviceVtbl* a = &g_dev1_vt;
    a->QueryInterface = (void*)d1_qi, a->AddRef = (void*)d_addref, a->Release = (void*)d_release;
    a->Initialize = (void*)d1_init, a->GetCaps = (void*)d_getcaps, a->SwapTextureHandles = (void*)d2_swap;
    a->CreateExecuteBuffer = (void*)d1_eb, a->GetStats = (void*)d_getstats, a->Execute = (void*)d1_execute;
    a->AddViewport = (void*)d_addvp, a->DeleteViewport = (void*)d_delvp, a->NextViewport = (void*)d_nextvp;
    a->Pick = (void*)d1_pick, a->GetPickRecords = (void*)d1_picks, a->EnumTextureFormats = (void*)d2_enumtex;
    a->CreateMatrix = (void*)d1_mat, a->SetMatrix = (void*)d1_setmat, a->GetMatrix = (void*)d_getxf;
    a->DeleteMatrix = (void*)ok1, a->BeginScene = (void*)d_begin, a->EndScene = (void*)d_end;
    a->GetDirect3D = (void*)d1_getd3d;

    IDirect3DExecuteBufferVtbl* b = &g_eb_vt;
    b->QueryInterface = (void*)e_qi, b->AddRef = (void*)e_addref, b->Release = (void*)e_release;
    b->Initialize = (void*)e_init, b->Lock = (void*)e_lock, b->Unlock = (void*)ok0;
    b->SetExecuteData = (void*)e_set, b->GetExecuteData = (void*)e_get, b->Validate = (void*)e_valid, b->Optimize = (void*)ok1;

    IDirect3DMaterialVtbl* m = &g_mat1_vt;
    m->QueryInterface = (void*)m_qi, m->AddRef = (void*)m_addref, m->Release = (void*)m_release;
    m->Initialize = (void*)ok1, m->SetMaterial = (void*)m_set, m->GetMaterial = (void*)m_get;
    m->GetHandle = (void*)m_handle, m->Reserve = (void*)ok0, m->Unreserve = (void*)ok0;

    static IDirect3DVtbl x1;
    x1.QueryInterface = (void*)x1_qi, x1.AddRef = (void*)x_addref, x1.Release = (void*)x_release;
    x1.Initialize = (void*)ok1, x1.EnumDevices = (void*)x_enumdev, x1.CreateLight = (void*)x_light;
    x1.CreateMaterial = (void*)x1_mat, x1.CreateViewport = (void*)x_vp, x1.FindDevice = (void*)x_find;
    g_d3d1.vt = (const IDirect3D3Vtbl*)&x1;

    /* IDirect3D2: IDirect3D3's first nine slots, CreateDevice aside (no IUnknown) */
    static IDirect3D3Vtbl x2;
    x2 = x;
    x2.QueryInterface = (void*)x2_qi, x2.CreateDevice = (void*)x2_dev;
    x2.CreateVertexBuffer = NULL, x2.EnumZBufferFormats = NULL, x2.EvictManagedTextures = NULL;
    g_d3d2.vt = &x2;
}

#include "d3d7.c"

/* ---- DirectDraw ---- */
typedef HRESULT (WINAPI *ddqi_t)(void*, REFIID, void**);
typedef HRESULT (WINAPI *cs4_t)(void*, LPDDSURFACEDESC2, LPDIRECTDRAWSURFACE4*, IUnknown*);
#define r_cs4(dd, ...) CALL(K_CS4, cs4_t, dd, __VA_ARGS__)

static HRESULT WINAPI h_cs4(void* dd, LPDDSURFACEDESC2 d, LPDIRECTDRAWSURFACE4* out, IUnknown* u) {
    HRESULT hr;
    /* IDirectDraw2's CreateSurface too: its DDSURFACEDESC is a DDSURFACEDESC2's
     * start, and the surfaces d3d6 makes for it are as long. */
    DWORD dsz = d && d->dwSize == sizeof(DDSURFACEDESC) ? sizeof(DDSURFACEDESC) : sizeof(DDSURFACEDESC2);
    if (dsz == sizeof(DDSURFACEDESC)) g_dx5 = 1;
    /* Windowed, a full-screen flip chain is two surfaces of the mode's size,
     * 5-6-5 in system memory: the front (the game's primary: no real one, so
     * nothing of it is ever lost) and the back. Flip presents the back; the
     * front, locked and unlocked or blitted to, presents itself. */
    if (g_fullscreen && d && out && d->ddsCaps.dwCaps & DDSCAPS_PRIMARYSURFACE &&
        (d->ddsCaps.dwCaps & DDSCAPS_FLIP || d->dwFlags & DDSD_BACKBUFFERCOUNT)) {
        DDSURFACEDESC2 b;
        memset(&b, 0, sizeof b);
        b.dwSize = dsz;
        b.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
        b.dwWidth = g_mode_w ? g_mode_w : 640, b.dwHeight = g_mode_h ? g_mode_h : 480;
        b.ddpfPixelFormat.dwSize = sizeof b.ddpfPixelFormat;
        b.ddpfPixelFormat.dwFlags = DDPF_RGB, b.ddpfPixelFormat.dwRGBBitCount = 16;
        b.ddpfPixelFormat.dwRBitMask = 0xF800, b.ddpfPixelFormat.dwGBitMask = 0x07E0, b.ddpfPixelFormat.dwBBitMask = 0x001F;
        b.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE | DDSCAPS_SYSTEMMEMORY;
        g_lone_front = 0;
        if (g_mode_bpp && g_mode_bpp != 16) lg("a full-screen mode not 16-bit: its back buffer is 16-bit");
        if ((hr = h_cs4(dd, &b, &g_back, u)) < 0 || (hr = h_cs4(dd, &b, out, u)) < 0) return hr;
        g_primary = *out;
        find(g_surf, g_back)->vid = find(g_surf, *out)->vid = 1;
        fprintf(stderr, "[d3d6] full screen in a window: a %lux%lu flip chain\n", b.dwWidth, b.dwHeight);
        return DD_OK;
    }
    /* A DirectX 3 game's primary with no flip chain: its film player's, which
     * locks it and draws at the mode it set (Overboard!: 640x480 in 32 bits).
     * A surface of ours in that mode too, and each unlock shows it. */
    if (g_fullscreen && d && out && g_d3d1.real && g_d3d6.gpu && g_mode_w && (g_mode_bpp == 16 || g_mode_bpp == 32) &&
        d->ddsCaps.dwCaps & DDSCAPS_PRIMARYSURFACE) {
        DDSURFACEDESC2 b;
        memset(&b, 0, sizeof b);
        b.dwSize = dsz;
        b.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
        b.dwWidth = g_mode_w, b.dwHeight = g_mode_h;
        b.ddpfPixelFormat.dwSize = sizeof b.ddpfPixelFormat;
        b.ddpfPixelFormat.dwFlags = DDPF_RGB, b.ddpfPixelFormat.dwRGBBitCount = g_mode_bpp;
        b.ddpfPixelFormat.dwRBitMask = g_mode_bpp == 32 ? 0xFF0000 : 0xF800;
        b.ddpfPixelFormat.dwGBitMask = g_mode_bpp == 32 ? 0x00FF00 : 0x07E0;
        b.ddpfPixelFormat.dwBBitMask = g_mode_bpp == 32 ? 0x0000FF : 0x001F;
        b.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
        if ((hr = h_cs4(dd, &b, out, u)) < 0) return hr;
        g_primary = *out;
        g_lone_front = 1, g_back = g_target = NULL, g_began = g_dirty = 0;   /* the 3D's surfaces are gone */
        fprintf(stderr, "[d3d6] full screen in a window: a %lux%lux%lu front\n", b.dwWidth, b.dwHeight, g_mode_bpp);
        return DD_OK;
    }
    /* Every surface made without a pixel format but the primary: the 3D
     * device's, and the 2D the game blits into it, which it fills in the back
     * buffer's format (Windows' "reduced color mode" did this for the whole
     * process). Not textures (they give a format) or depth buffers. */
    /* A depth buffer goes where the render target is, in system memory (a
     * video memory one does not attach to it); gpu3d keeps the real depth. */
    if (g_fullscreen && d && d->ddsCaps.dwCaps & DDSCAPS_ZBUFFER && d->ddsCaps.dwCaps & DDSCAPS_VIDEOMEMORY && g_d3d6.gpu) {
        DDSURFACEDESC2 c;
        memcpy(&c, d, dsz);
        c.ddsCaps.dwCaps = (c.ddsCaps.dwCaps & ~(DDSCAPS_VIDEOMEMORY | DDSCAPS_LOCALVIDMEM | DDSCAPS_NONLOCALVIDMEM)) | DDSCAPS_SYSTEMMEMORY;
        if ((hr = h_cs4(dd, &c, out, u)) >= 0) find(g_surf, *out)->vid = 1;
        return hr;
    }
    /* A DirectX 3 game's textures: system memory, which needs no display driver,
     * and made now, not when loaded (Load copies into them). And a surface of its
     * own format named only as system memory is an offscreen one: on a 32-bit
     * desktop DirectDraw makes it only when told so. */
#define VIDMEM (DDSCAPS_VIDEOMEMORY | DDSCAPS_LOCALVIDMEM | DDSCAPS_NONLOCALVIDMEM)
    DWORD caps = d ? d->ddsCaps.dwCaps : 0;
    if (caps & DDSCAPS_TEXTURE) caps = (caps & ~(DDSCAPS_ALLOCONLOAD | VIDMEM)) | DDSCAPS_SYSTEMMEMORY;
    if (caps == DDSCAPS_SYSTEMMEMORY) caps |= DDSCAPS_OFFSCREENPLAIN;
    if (d && caps != d->ddsCaps.dwCaps && (g_d3d1.real || g_dx7) && g_d3d6.gpu) {   /* and a Direct3D 7 game's, managed ones too */
        DDSURFACEDESC2 c;
        memcpy(&c, d, dsz);
        c.ddsCaps.dwCaps = caps;
        if (g_dx7) c.ddsCaps.dwCaps2 = 0;   /* managed, a hint, not to persist: a card's */
        return h_cs4(dd, &c, out, u);
    }
    if (d && !(d->ddsCaps.dwCaps & (DDSCAPS_PRIMARYSURFACE | DDSCAPS_ZBUFFER | DDSCAPS_TEXTURE)) &&
        !(d->dwFlags & DDSD_PIXELFORMAT) && g_d3d6.force16) {
        DDSURFACEDESC2 c;
        memcpy(&c, d, dsz);
        c.dwFlags |= DDSD_PIXELFORMAT;
        memset(&c.ddpfPixelFormat, 0, sizeof c.ddpfPixelFormat);
        c.ddpfPixelFormat.dwSize = sizeof c.ddpfPixelFormat;
        c.ddpfPixelFormat.dwFlags = DDPF_RGB;
        c.ddpfPixelFormat.dwRGBBitCount = 16;
        c.ddpfPixelFormat.dwRBitMask = 0xF800, c.ddpfPixelFormat.dwGBitMask = 0x07E0, c.ddpfPixelFormat.dwBBitMask = 0x001F;
        c.ddsCaps.dwCaps |= DDSCAPS_OFFSCREENPLAIN;   /* a 32-bit desktop's DirectDraw takes another format only so */
        hr = r_cs4(dd, &c, out, u);
        if (hr < 0) c.ddsCaps.dwCaps = d->ddsCaps.dwCaps, hr = r_cs4(dd, &c, out, u);
    } else {
        hr = r_cs4(dd, d, out, u);
        /* With a display driver there, a mip chain of a size that is no power of
         * two is refused; a chain of one level is as well made without. */
        if (hr == E_INVALIDARG && d && d->ddsCaps.dwCaps & DDSCAPS_MIPMAP && d->dwFlags & DDSD_MIPMAPCOUNT && d->dwMipMapCount <= 1) {
            DDSURFACEDESC2 c;
            memcpy(&c, d, dsz);
            c.dwFlags &= ~DDSD_MIPMAPCOUNT, c.ddsCaps.dwCaps &= ~(DDSCAPS_MIPMAP | DDSCAPS_COMPLEX);
            hr = r_cs4(dd, &c, out, u);
        }
    }
    if (d && (g_d3d6.log || getenv("D3D6_LOG")) && (hr < 0 || !(d->ddsCaps.dwCaps & DDSCAPS_TEXTURE)))
        fprintf(stderr, "[d3d6] CreateSurface %lux%lu caps %lX flags %lX: %08lX\n", d->dwWidth, d->dwHeight,
                d->ddsCaps.dwCaps, d->dwFlags, (unsigned long)hr);
    if (hr >= 0 && out && *out) {
        IDirectDrawSurface4* s = *out;
        if (d && d->ddsCaps.dwCaps & DDSCAPS_PRIMARYSURFACE) g_primary = s;
        slot_t* e = find(g_surf, s);   /* a new surface where an old one was: its GPU copy is stale */
        gpu3d_texture_free(&e->tex);
        e->ver = ++g_gen, e->built = 0, e->vid = 0;
        hook_surface(s);
    }
    return hr;
}

static HRESULT WINAPI d3d6_ddqi4(void* s, REFIID r, void** o);
static HRESULT WINAPI d3d6_ddqi1(void* s, REFIID r, void** o);
/* EnumDisplayModes, IDirectDraw's, 2's and 4's: each mode also as 16-bit 5-6-5, and the
 * title's own size (g_d3d6.mode_w x mode_h): a game that takes a windowed
 * size only from the list (LithTech) then takes one the display lacks. */
typedef HRESULT (WINAPI *edm_t)(void*, DWORD, LPDDSURFACEDESC, LPVOID, LPDDENUMMODESCALLBACK);
static struct { LPDDENUMMODESCALLBACK cb; LPVOID ctx; DWORD size; int stop, n; DWORD seen[128]; } g_edm;
static HRESULT edm_give(DDSURFACEDESC* d) {
    DWORD key = d->dwWidth << 16 ^ d->dwHeight << 4 ^ d->ddpfPixelFormat.dwRGBBitCount;
    for (int i = 0; i < g_edm.n; i++) if (g_edm.seen[i] == key) return DDENUMRET_OK;
    if (g_edm.n < 128) g_edm.seen[g_edm.n++] = key;
    if (g_edm.stop) return DDENUMRET_CANCEL;
    HRESULT r = g_edm.cb(d, g_edm.ctx);
    if (r == DDENUMRET_CANCEL) g_edm.stop = 1;
    return r;
}
typedef union { DDSURFACEDESC d; DDSURFACEDESC2 d4; } edm_desc;   /* the same up to the pixel format's end */
static void mode16(edm_desc* m, DWORD w, DWORD h) {
    DDSURFACEDESC* d = &m->d;
    memset(m, 0, sizeof *m);
    d->dwSize = g_edm.size;
    d->dwFlags = DDSD_WIDTH | DDSD_HEIGHT | DDSD_PITCH | DDSD_PIXELFORMAT;
    d->dwWidth = w, d->dwHeight = h, d->lPitch = (LONG)w * 2;
    d->ddpfPixelFormat.dwSize = sizeof d->ddpfPixelFormat;
    d->ddpfPixelFormat.dwFlags = DDPF_RGB, d->ddpfPixelFormat.dwRGBBitCount = 16;
    d->ddpfPixelFormat.dwRBitMask = 0xF800, d->ddpfPixelFormat.dwGBitMask = 0x07E0, d->ddpfPixelFormat.dwBBitMask = 0x001F;
}
static HRESULT CALLBACK edm_one(LPDDSURFACEDESC d, LPVOID ctx) {
    (void)ctx;
    if (edm_give(d) == DDENUMRET_CANCEL) return DDENUMRET_CANCEL;
    edm_desc m;
    mode16(&m, d->dwWidth, d->dwHeight);
    return edm_give(&m.d);
}
static HRESULT edm(int k, DWORD size, void* dd, DWORD f, LPDDSURFACEDESC filt, LPVOID ctx, LPDDENUMMODESCALLBACK cb) {
    if (!cb) return CALL(k, edm_t, dd, f, filt, ctx, cb);
    g_edm.cb = cb, g_edm.ctx = ctx, g_edm.size = size, g_edm.stop = 0, g_edm.n = 0;
    HRESULT hr = CALL(k, edm_t, dd, f, filt, NULL, edm_one);
    if (g_d3d6.log) fprintf(stderr, "[d3d6] EnumDisplayModes: %d modes, with their 16-bit ones: %08lX\n", g_edm.n, (unsigned long)hr);
    if (g_d3d6.mode_w > 0 && g_d3d6.mode_h > 0) {
        edm_desc m;
        mode16(&m, (DWORD)g_d3d6.mode_w, (DWORD)g_d3d6.mode_h);
        edm_give(&m.d);
    }
    return hr;
}
static HRESULT WINAPI h_edm(void* dd, DWORD f, LPDDSURFACEDESC filt, LPVOID ctx, LPDDENUMMODESCALLBACK cb) {
    return edm(K_EDM, sizeof(DDSURFACEDESC), dd, f, filt, ctx, cb);
}
static HRESULT WINAPI h_edm4(void* dd, DWORD f, LPDDSURFACEDESC filt, LPVOID ctx, LPDDENUMMODESCALLBACK cb) {
    return edm(K_EDM4, sizeof(DDSURFACEDESC2), dd, f, filt, ctx, cb);   /* Test Drive 5 looks for 640x480x16 here */
}

/* Windowed: exclusive full screen is the normal level, in the game's window
 * (d3d6_window), and its display mode is only remembered. */
typedef HRESULT (WINAPI *scl_t)(void*, HWND, DWORD);
typedef HRESULT (WINAPI *sdm1_t)(void*, DWORD, DWORD, DWORD);
typedef HRESULT (WINAPI *sdm4_t)(void*, DWORD, DWORD, DWORD, DWORD, DWORD);
typedef HRESULT (WINAPI *gdm_t)(void*, LPDDSURFACEDESC2);
typedef HRESULT (WINAPI *dd0_t)(void*);
static HRESULT WINAPI h_scl(void* dd, HWND w, DWORD f) {
    if (g_d3d6.windowed && f & DDSCL_FULLSCREEN) {
        g_fullscreen = 1;
        if (w) g_hwnd = w;
        f = DDSCL_NORMAL | (f & (DDSCL_MULTITHREADED | DDSCL_FPUSETUP | DDSCL_FPUPRESERVE));
    }
    return CALL(K_SCL, scl_t, dd, w, f);
}
static HRESULT mode_set(DWORD w, DWORD h, DWORD bpp) {
    g_mode_w = w, g_mode_h = h, g_mode_bpp = bpp;
    fprintf(stderr, "[d3d6] display mode %lux%lux%lu: kept in the window\n", w, h, bpp);
    return DD_OK;
}
static HRESULT WINAPI h_sdm1(void* dd, DWORD w, DWORD h, DWORD bpp) {
    return g_fullscreen ? mode_set(w, h, bpp) : CALL(K_SDM1, sdm1_t, dd, w, h, bpp);
}
static HRESULT WINAPI h_sdm4(void* dd, DWORD w, DWORD h, DWORD bpp, DWORD hz, DWORD f) {
    return g_fullscreen ? mode_set(w, h, bpp) : CALL(K_SDM4, sdm4_t, dd, w, h, bpp, hz, f);
}
static HRESULT WINAPI h_gdm(void* dd, LPDDSURFACEDESC2 d) {   /* a DDSURFACEDESC or DDSURFACEDESC2: the start is the same */
    HRESULT hr = CALL(K_GDM, gdm_t, dd, d);
    if (hr >= 0 && g_fullscreen && g_mode_w && d) {
        d->dwWidth = g_mode_w, d->dwHeight = g_mode_h, d->lPitch = (LONG)(g_mode_w * 2);
        d->ddpfPixelFormat.dwFlags = DDPF_RGB, d->ddpfPixelFormat.dwRGBBitCount = 16;
        d->ddpfPixelFormat.dwRBitMask = 0xF800, d->ddpfPixelFormat.dwGBitMask = 0x07E0, d->ddpfPixelFormat.dwBBitMask = 0x001F;
        d->ddpfPixelFormat.dwRGBAlphaBitMask = 0;
    }
    return hr;
}
static HRESULT WINAPI h_rdm(void* dd) { return g_fullscreen ? DD_OK : CALL(K_RDM, dd0_t, dd); }
static HRESULT WINAPI h_tcl(void* dd) {   /* in front or not, the window is the game's screen */
    HRESULT hr = CALL(K_TCL, dd0_t, dd);
    if (hr < 0) lg("TestCooperativeLevel failed: answered DD_OK");
    return DD_OK;
}
/* GetCaps: the 3D here is gpu3d's whatever the display driver has. A desktop
 * with none behind it (native32_headless) reports no DDCAPS_3D and no video
 * memory, and Episode I Racer lists only cards with it ("No 3D Hardware
 * Found"). */
typedef HRESULT (WINAPI *gcaps_t)(void*, LPDDCAPS, LPDDCAPS);
static HRESULT WINAPI h_caps(void* dd, LPDDCAPS hal, LPDDCAPS hel) {
    HRESULT hr = CALL(K_CAPS, gcaps_t, dd, hal, hel);
    if (hr >= 0 && hal && !(hal->dwCaps & DDCAPS_3D)) {
        hal->dwCaps |= DDCAPS_3D | DDCAPS_BLT | DDCAPS_BLTSTRETCH | DDCAPS_BLTCOLORFILL;
        hal->dwCaps2 |= DDCAPS2_CANRENDERWINDOWED;
        /* DirectX 5's DDCAPS and older end before ddsCaps; ddsOldCaps is where theirs is. */
        hal->ddsOldCaps.dwCaps |= DDSCAPS_3DDEVICE | DDSCAPS_TEXTURE | DDSCAPS_ZBUFFER;
        if (hal->dwSize >= sizeof *hal) hal->ddsCaps.dwCaps |= DDSCAPS_3DDEVICE | DDSCAPS_TEXTURE | DDSCAPS_ZBUFFER;
        if (!hal->dwVidMemTotal) hal->dwVidMemTotal = hal->dwVidMemFree = 64u << 20;
    }
    return hr;
}
/* GetAvailableVidMem the same: with no display driver it answers none, and a
 * game that fits its textures to it (Overboard!) then has room for few. With
 * g_d3d6.vidmem_max it is never more than that: Test Drive 5 takes it as a
 * signed number, today's 3.5 GB is below 0, and it writes past its table. */
typedef HRESULT (WINAPI *gavm_t)(void*, void*, LPDWORD, LPDWORD);
static HRESULT WINAPI h_vidmem(void* dd, void* caps, LPDWORD total, LPDWORD avail) {
    DWORD t = 0, a = 0;
    HRESULT hr = CALL(K_VIDMEM, gavm_t, dd, caps, &t, &a);
    if (hr < 0 || !t || !a) t = a = 64u << 20;
    if (g_d3d6.vidmem_max) t = min(t, g_d3d6.vidmem_max), a = min(a, t);
    if (total) *total = t;
    if (avail) *avail = a;
    return DD_OK;
}
static void hook_dd(void* dd, int v) {   /* IDirectDraw v: 1, 2 or 4 */
    hook(K_CAPS, dd, 11, (void*)h_caps);
    hook(K_SCL, dd, 20, (void*)h_scl);
    hook(K_GDM, dd, 12, (void*)h_gdm);
    hook(K_RDM, dd, 19, (void*)h_rdm);
    if (v > 1) hook(K_SDM4, dd, 21, (void*)h_sdm4);   /* IDirectDraw2's has a refresh rate and flags too */
    else hook(K_SDM1, dd, 21, (void*)h_sdm1);
    if (v > 1) hook(K_VIDMEM, dd, 23, (void*)h_vidmem);
    if (v == 4) hook(K_TCL, dd, 26, (void*)h_tcl);
}

static HRESULT ddqi(int k, void* self, REFIID r, void** out) {
    HRESULT hr = k ? CALL(K_DDQI4, ddqi_t, self, r, out) : CALL(K_DDQI1, ddqi_t, self, r, out);
    if (g_d3d6.log || getenv("D3D6_LOG"))
        fprintf(stderr, "[d3d6] IDirectDraw%s::QueryInterface {%08lX}: %08lX\n", k ? "4" : "", r->Data1, (unsigned long)hr);
    if (hr < 0 || !out || !*out) return hr;
    if (!memcmp(r, &IID_IDirectDraw4, sizeof(GUID))) {
        hook(K_DDQI4, *out, 0, (void*)d3d6_ddqi4);
        hook(K_CS4, *out, 6, (void*)h_cs4);
        if (g_d3d6.force16) hook(K_EDM4, *out, 8, (void*)h_edm4);
        if (g_d3d6.windowed && g_d3d6.gpu) hook_dd(*out, 4);
    } else if (!memcmp(r, &IID_IDirectDraw2, sizeof(GUID))) {   /* a DirectX 5 game (Recoil) */
        hook(K_DDQI1, *out, 0, (void*)d3d6_ddqi1);
        hook(K_CS4, *out, 6, (void*)h_cs4);
        if (g_d3d6.windowed && g_d3d6.gpu) hook_dd(*out, 2);
        if (g_d3d6.force16) hook(K_EDM, *out, 8, (void*)h_edm);
    } else if (g_d3d6.gpu && !memcmp(r, &IID_IDirect3D7, sizeof(GUID))) {
        ((IUnknown*)*out)->lpVtbl->Release((IUnknown*)*out);   /* nothing of Windows' is asked */
        *out = d3d7_object();
    } else if (g_d3d6.gpu && !memcmp(r, &IID_IDirect3D3, sizeof(GUID))) {
        make_vtables();
        g_d3d.real = (IDirect3D3*)*out;   /* kept: the devices, their caps, the z formats */
        g_d3d.refs++;
        *out = &g_d3d;
    } else if (g_d3d6.gpu && !memcmp(r, &IID_IDirect3D2, sizeof(GUID))) {
        make_vtables();
        g_d3d2.real = (IDirect3D3*)*out;
        g_d3d2.refs++;
        *out = &g_d3d2;
    } else if (g_d3d6.gpu && !memcmp(r, &IID_IDirect3D, sizeof(GUID))) {   /* a DirectX 2 or 3 game (Overboard!) */
        void* r3 = NULL;
        CALL(K_DDQI1, ddqi_t, self, &IID_IDirect3D3, &r3);   /* its devices and texture formats: asked of a real IDirect3D3 */
        if (!r3) { lg("IDirect3D: no IDirect3D3 behind it"); return hr; }
        make_vtables();
        g_d3d1.real = (IDirect3D3*)r3;
        g_d3d1.refs++;
        *out = &g_d3d1;
    }
    return hr;
}
static HRESULT WINAPI d3d6_ddqi1(void* s, REFIID r, void** o) { return ddqi(0, s, r, o); }
static HRESULT WINAPI d3d6_ddqi4(void* s, REFIID r, void** o) { return ddqi(1, s, r, o); }

void d3d6_attach(void* ddraw) {
    IDirectDraw* dd = (IDirectDraw*)ddraw;
    if (!dd) return;
    if (getenv("D3D6_LOG")) g_d3d6.log = 1;
    if (getenv("D3D6_STAGES")) g_d3d6.stages = atoi(getenv("D3D6_STAGES"));
    if (getenv("D3D6_TRACE")) g_trace_at = atol(getenv("D3D6_TRACE"));
    hook(K_DDQI1, dd, 0, (void*)d3d6_ddqi1);
    if (g_d3d6.force16) hook(K_EDM, dd, 8, (void*)h_edm);
    if (g_d3d6.windowed && g_d3d6.gpu) hook_dd(dd, 1);
    if (g_d3d1.real) hook(K_CS4, dd, 6, (void*)h_cs4);   /* a DirectX 3 game's film player makes its primary here */
    /* a palette's vtable, for SetEntries: made once here and let go */
    PALETTEENTRY e[256];
    IDirectDrawPalette* p = NULL;
    memset(e, 0, sizeof e);
    if (dd->lpVtbl->CreatePalette(dd, DDPCAPS_8BIT | DDPCAPS_ALLOW256, e, &p, NULL) >= 0 && p) {
        hook(K_SETENT, p, 6, (void*)h_setent);
        p->lpVtbl->Release(p);
    }
}

/* An IDirectDraw7: IDirectDraw4's slots, made whole by DirectDrawCreateEx. */
void d3d7_attach(void* ddraw7) {
    if (!ddraw7) return;
    if (getenv("D3D6_LOG")) g_d3d6.log = 1;
    if (getenv("D3D6_TRACE")) g_trace_at = atol(getenv("D3D6_TRACE"));
    g_dx7 = 1;
    hook(K_DDQI4, ddraw7, 0, (void*)d3d6_ddqi4);
    hook(K_CS4, ddraw7, 6, (void*)h_cs4);
    if (g_d3d6.force16) hook(K_EDM4, ddraw7, 8, (void*)h_edm4);
    if (g_d3d6.windowed && g_d3d6.gpu) hook_dd(ddraw7, 4);
}

void* d3d6_window(void) { return g_hwnd; }
long d3d6_frames(void) { return g_frames; }
