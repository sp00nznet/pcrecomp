/*
 * gpu3d - the 3D of a DirectX 3-6 game, drawn with Direct3D 11 at the
 * window's size.
 *
 * A game of 1995-1999 hands Direct3D screen-space triangles (D3DTLVERTEX:
 * it transformed, lit and clipped them itself) with the fixed-function state
 * of the cards of the day. A title's Direct3D shim -- execute buffers or
 * DrawPrimitive, whichever its game uses, on whatever DirectDraw shim it has
 * -- hands those triangles here instead of to a software rasterizer. They are
 * drawn into a target the size of the picture on screen, so the geometry is
 * as sharp as the window is big, and composited with the game's 2D:
 *
 *   under  what the game drew before its 3D (gpu3d_begin), scaled up
 *   3D     the triangles, in the game's coordinates (640x480, say); Hor+ is a
 *          target wider than the picture, whose middle is the game's view,
 *          for a game the title has made draw past the edges of its screen
 *   over   what the game drew after its 3D (gpu3d_present): a cockpit, a HUD,
 *          text. Pixels of the key value are holes the 3D shows through.
 *
 * The 2D is scaled with the presenter's shaders (sharp-bilinear, smooth, CRT,
 * nearest, integer). A frame with no 3D is the 2D alone (menus). The window
 * is the title's, which runtime/present's present_attach gives F10, F11, the
 * ini and the pad; gpu3d draws into it with a swap chain of its own, or
 * offscreen (no window: over ssh in session 0, where a swap chain can't
 * present, and gpu3d_selftest). docs/GPU3D.md has the reasoning.
 */
#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One D3DTLVERTEX: screen x, y, z (0..1), 1/w, diffuse and specular
 * 0xAARRGGBB (the specular's alpha is the fog factor), texture u, v. */
typedef struct { float sx, sy, sz, rhw; uint32_t color, specular; float tu, tv; } gpu3d_vertex;

/* A picture in memory: a texture, the 2D. */
typedef struct {
    const void* bits;          /* the top row first */
    int w, h, pitch;
    int bpp;                   /* 8 (pal), 16 or 32 */
    uint32_t rmask, gmask, bmask, amask;   /* 16 and 32 bits; amask 0: opaque */
    const uint32_t* pal;       /* 8 bits: 256 colors, 0x00RRGGBB (NULL: gray) */
    int keyed;                 /* a source color key: values key_lo..key_hi are holes */
    uint32_t key_lo, key_hi;
} gpu3d_image;

typedef struct gpu3d_tex gpu3d_tex;   /* the GPU's copy of a texture */

/* A draw's fixed-function state, in Direct3D's own values (D3DBLEND_*,
 * D3DCMP_*, D3DTBLEND_*, D3DCULL_*), so a shim copies its render states. */
typedef struct {
    gpu3d_tex* tex;            /* NULL: untextured */
    int linear;                /* TEXTUREMAG is D3DFILTER_LINEAR (else nearest) */
    int clamp;                 /* TEXTUREADDRESS: 0 wrap, 1 clamp, 2 mirror */
    int perspective;           /* TEXTUREPERSPECTIVE */
    int colorkey;              /* COLORKEYENABLE: a keyed texture's holes are holes */
    int texop;                 /* TEXTUREMAPBLEND, D3DTBLEND_DECAL (1) .. ADD (8); 0 MODULATE */
    int gain;                  /* the textured color times this: 2 for MODULATE2X, 4 for MODULATE4X; 0 or 1 as is */
    int blend, src, dst;       /* ALPHABLENDENABLE, SRCBLEND, DESTBLEND */
    int atest, afunc, aref;    /* ALPHATESTENABLE, ALPHAFUNC, ALPHAREF (0..255) */
    int ztest, zwrite, zfunc;  /* ZENABLE, ZWRITEENABLE, ZFUNC */
    int specular;              /* SPECULARENABLE */
    int fog;                   /* FOGENABLE: vertex fog, by the specular's alpha */
    uint32_t fogcolor;         /* FOGCOLOR, 0x00RRGGBB */
    int flat;                  /* SHADEMODE flat: a triangle's first vertex colors it */
    int cull;                  /* CULLMODE: 1 none, 2 clockwise, 3 counter-clockwise */
    /* Stage 1 (Direct3D 6's second texture stage: a lightmap or a detail map
     * over stage 0's result), in Direct3D 6's own values. op2 0 or
     * D3DTOP_DISABLE (1): none. */
    int op2, arg1_2, arg2_2;   /* D3DTSS_COLOROP (D3DTOP_*), COLORARG1, COLORARG2 (D3DTA_*, with modifiers) */
    int aop2, aarg1_2, aarg2_2;   /* D3DTSS_ALPHAOP, ALPHAARG1, ALPHAARG2; aop2 0 or 1: stage 0's alpha */
    gpu3d_tex* tex2;           /* stage 1's texture (NULL: D3DTA_TEXTURE is white) */
    int linear2, clamp2;       /* its filter and addressing, as linear and clamp */
    const float* uv2;          /* stage 1's coordinates: u, v for each vertex of the draw; NULL: the first set */
    int clampv, clampv2;       /* addressing down, where it is not as across (clamp, clamp2): 1 wrap, 2 clamp, 3 mirror; 0 the same */
} gpu3d_state;

enum { GPU3D_SHARP, GPU3D_SMOOTH, GPU3D_CRT, GPU3D_NEAREST, GPU3D_INTEGER };   /* present's order */
enum { GPU3D_FILTER_GAME, GPU3D_FILTER_NEAREST, GPU3D_FILTER_BILINEAR, GPU3D_FILTER_TRILINEAR,
       GPU3D_FILTER_ANISOTROPIC };

typedef struct {
    int scale;                 /* the 2D's scaling, GPU3D_SHARP .. GPU3D_INTEGER */
    int filter;                /* the 3D's textures, GPU3D_FILTER_*: the game's choice, or better */
    int msaa;                  /* the 3D's samples a pixel: 1, 2, 4, 8 */
    int vsync;                 /* presents wait for the display */
    int ss;                    /* 2: the 3D is drawn twice as large each way and scaled down, over the samples (its
                                * textures and cut-out edges too); 0 or 1: at the picture's size */
} gpu3d_settings;
extern gpu3d_settings g_gpu3d;   /* { sharp, anisotropic, 4, 0, 0 }; change them any time */

/* Direct3D 11 for hwnd's client area (a swap chain of its own: flip model,
 * Alt+Enter left to the title), or with hwnd NULL offscreen at w x h. The
 * hardware adapter, else WARP (GPU3D_DRIVER=warp asks for WARP). 0 if Direct3D
 * 11 can't be had: the title draws the old way. */
int  gpu3d_open(void* hwnd, int w, int h);
int  gpu3d_ready(void);
void gpu3d_resize(void);             /* the window's client area changed (WM_SIZE) */

/* The game's coordinates: its 2D's size (640x480), which the 3D's vertices
 * are in too, and how much wider than that view the 3D is drawn (Hor+: 1 as
 * made; 16:9 from 4:3 is 1.333). The picture is the 2D's shape, letterboxed;
 * the 3D widens into the bars, up to the window's edges. */
void gpu3d_view(int w, int h, float wide);
float gpu3d_wide_max(void);          /* the widest the window allows now (its width / the picture's) */

/* A texture, kept with the title's surface in *t (NULL the first time),
 * made again when version is not the one it was made from. Freed with the
 * surface, so a new surface never meets an old one's picture. */
void gpu3d_texture(gpu3d_tex** t, uint32_t version, const gpu3d_image* img);
void gpu3d_texture_free(gpu3d_tex** t);

/* The frame's 3D begins: its target holds `under` scaled up (NULL: black), in
 * which pixels of value `key` are black. Then clears and triangles, in the
 * game's coordinates, and the 2D over them at the present. */
void gpu3d_begin(const gpu3d_image* under, int key);
void gpu3d_clear(int x0, int y0, int x1, int y1, int target, uint32_t rgb, int depth, float z);
void gpu3d_triangles(const gpu3d_vertex* v, int nv, const uint16_t* idx, int ni, const gpu3d_state* st);
/* 2D drawn between two parts of the frame's 3D (a game that blits its 2D
 * between scenes): `img` over the 3D so far, its pixels of value `key` holes;
 * what is drawn after goes over it. Before the frame's 3D began, it begins it
 * with img as the under layer. */
void gpu3d_overlay(const gpu3d_image* img, int key);
/* The picture: the frame's 3D, if it began, and `over` scaled over it, its
 * pixels of value `key` holes (-1: none). Then shown, or kept offscreen. */
void gpu3d_present(const gpu3d_image* over, int key);
/* The last frame's 3D again, `over` over it (keyed as above): a game that
 * draws on its front buffer between flips (a movie in a rectangle). */
void gpu3d_present_again(const gpu3d_image* over, int key);

/* The 3D's depth so far (the last frame's, before this one's clear), as a w x h depth buffer of the game's view
 * (0 near to 1 far), for a game that reads its own (is a wall before the sun,
 * for a lens flare). Asked for here, it is read back by a later call without
 * waiting for the card, so what comes back is a frame or two old: NULL until
 * the first is in. Valid until the next call. */
const float* gpu3d_depth(int w, int h);

/* A point in the client area -> the game's coordinates; 0 if it is outside
 * the picture (then held to its edge). */
int  gpu3d_to_game(int* x, int* y);
/* The next picture presented, as a 32-bit BMP at its full size. */
void gpu3d_shot(const char* path);
int  gpu3d_shot_pending(void);
/* The last picture presented, read back: w x h of 0x00RRGGBB, top row first
 * (valid until the next call). NULL if there is none. */
const uint32_t* gpu3d_pixels(int* w, int* h);
const char* gpu3d_adapter(void);     /* the adapter's name, for logs */

#ifdef __cplusplus
}
#endif
