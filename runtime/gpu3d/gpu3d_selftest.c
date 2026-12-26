/*
 * gpu3d_selftest.c - gpu3d's checks, offscreen: no window and no game, so it
 * runs over ssh (session 0) and on WARP. Each check draws a few D3DTLVERTEX
 * triangles with one piece of the fixed-function pipeline and reads the
 * picture back: Gouraud color, a texture through the game's nearest filter,
 * the color key, alpha blending, vertex fog, flat shading, the 2D over the
 * 3D with its holes, 2D between two parts of the 3D (gpu3d_overlay), Hor+,
 * a texture made again for a new version, a second texture stage (a
 * lightmap MODULATE2X over the base texture, with coordinates of its own),
 * and the mouse's way back to the game's coordinates.
 *
 *   clang-cl /I. gpu3d_selftest.c gpu3d.c d3d11.lib dxgi.lib dxguid.lib user32.lib
 *   gpu3d_selftest [out.bmp]       (GPU3D_DRIVER=warp: on WARP)
 *
 * Prints one line per check and exits with the number that failed.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gpu3d.h"

static int fails;
static void check(const char* what, int ok) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    fails += !ok;
}

enum { W = 960, H = 480, LEFT = 160 };   /* the 640x480 picture sits at x 160..800 */

static uint32_t px(int x, int y) {
    int w, h;
    const uint32_t* p = gpu3d_pixels(&w, &h);
    return p && x >= 0 && y >= 0 && x < w && y < h ? p[y * w + x] : 0xDEADBEEFu;
}
static int close_to(uint32_t a, uint32_t b, int tol) {
    for (int s = 0; s < 24; s += 8) {
        int d = (int)(a >> s & 255) - (int)(b >> s & 255);
        if (d < -tol || d > tol) return 0;
    }
    return 1;
}
static void expect(const char* what, int x, int y, uint32_t want, int tol) {
    char buf[160];
    uint32_t got = px(LEFT + x, y);
    snprintf(buf, sizeof buf, "%s: (%d,%d) %06X, want %06X", what, x, y, got, want);
    check(buf, close_to(got, want, tol));
}

static gpu3d_state base(void) {
    gpu3d_state s;
    memset(&s, 0, sizeof s);
    s.cull = 1;
    s.perspective = 1;
    return s;
}

/* A rectangle as two triangles, color c0 at its top-left (c1 elsewhere), uv over it. */
static void rect(float x0, float y0, float x1, float y1, uint32_t c0, uint32_t c1, uint32_t spec, const gpu3d_state* st) {
    gpu3d_vertex v[4] = {
        { x0, y0, 0.5f, 1, c0, spec, 0, 0 }, { x1, y0, 0.5f, 1, c1, spec, 1, 0 },
        { x1, y1, 0.5f, 1, c1, spec, 1, 1 }, { x0, y1, 0.5f, 1, c1, spec, 0, 1 },
    };
    uint16_t idx[6] = { 0, 1, 2, 0, 2, 3 };
    gpu3d_triangles(v, 4, idx, 6, st);
}

int main(int argc, char** argv) {
    if (argc > 1 && !strcmp(argv[1], "ss")) g_gpu3d.ss = 2;   /* all of it again, twice the size */
    if (!gpu3d_open(NULL, W, H)) { printf("FAIL no Direct3D 11\n"); return 1; }
    printf("adapter: %s\n", gpu3d_adapter());
    g_gpu3d.msaa = 1;
    g_gpu3d.filter = GPU3D_FILTER_GAME;
    g_gpu3d.scale = GPU3D_NEAREST;
    gpu3d_view(640, 480, 1.0f);

    /* a 2x2 texture, 5-6-5: red, green / blue, white */
    static const uint16_t tex4[4] = { 0xF800, 0x07E0, 0x001F, 0xFFFF };
    gpu3d_image ti = { tex4, 2, 2, 4, 16, 0xF800, 0x07E0, 0x001F, 0, NULL, 0, 0, 0 };
    gpu3d_tex* tex = NULL;
    gpu3d_texture(&tex, 1, &ti);
    gpu3d_image tk = ti;
    tk.keyed = 1, tk.key_lo = tk.key_hi = 0x001F;   /* blue is the key */
    gpu3d_tex* keyed = NULL;
    gpu3d_texture(&keyed, 1, &tk);

    gpu3d_begin(NULL, -1);
    gpu3d_state st = base();
    rect(100, 100, 200, 200, 0xFFFF0000u, 0xFFFF0000u, 0, &st);                 /* solid red */
    st.tex = tex;                                                              /* MODULATE by white */
    rect(300, 100, 400, 200, 0xFFFFFFFFu, 0xFFFFFFFFu, 0, &st);
    gpu3d_state gray = base();
    rect(450, 100, 550, 200, 0xFF808080u, 0xFF808080u, 0, &gray);              /* gray, then the keyed texture on it */
    st.tex = keyed, st.colorkey = 1;
    rect(450, 100, 550, 200, 0xFFFFFFFFu, 0xFFFFFFFFu, 0, &st);
    gpu3d_state bl = base();                                                   /* half-white over black */
    bl.blend = 1, bl.src = 5, bl.dst = 6;
    rect(100, 250, 200, 350, 0x80FFFFFFu, 0x80FFFFFFu, 0, &bl);
    gpu3d_state fog = base();                                                  /* full fog: blue */
    fog.fog = 1, fog.fogcolor = 0x0000FF;
    rect(300, 250, 400, 350, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, &fog);
    gpu3d_state flat = base();                                                 /* flat: the first vertex's green */
    flat.flat = 1;
    rect(450, 250, 550, 350, 0xFF00FF00u, 0xFFFF0000u, 0, &flat);
    gpu3d_state gour = base();                                                 /* Gouraud: red at one corner */
    rect(100, 380, 200, 470, 0xFFFF0000u, 0xFF0000FFu, 0, &gour);

    /* the 2D over it: a white square at 10..20, the rest holes (the key, 0x0001) */
    static uint16_t over[640 * 480];
    for (int i = 0; i < 640 * 480; i++) over[i] = 0x0001;
    for (int y = 10; y < 20; y++) for (int x = 10; x < 20; x++) over[y * 640 + x] = 0xFFFF;
    gpu3d_image oi = { over, 640, 480, 1280, 16, 0xF800, 0x07E0, 0x001F, 0, NULL, 0, 0, 0 };
    if (argc > 1) gpu3d_shot(argv[1]);   /* this picture, to look at */
    gpu3d_present(&oi, 0x0001);

    expect("solid", 150, 150, 0xFF0000, 1);
    expect("texture red texel", 325, 125, 0xFF0000, 1);
    expect("texture green texel", 375, 125, 0x00FF00, 1);
    expect("texture blue texel", 325, 175, 0x0000FF, 1);
    expect("texture white texel", 375, 175, 0xFFFFFF, 1);
    expect("color key: the hole shows what is under", 475, 175, 0x808080, 2);
    expect("color key: unkeyed texel", 475, 125, 0xFF0000, 1);
    expect("alpha blend: half white over black", 150, 300, 0x808080, 2);
    expect("vertex fog", 350, 300, 0x0000FF, 1);
    expect("flat shading", 540, 340, 0x00FF00, 1);
    expect("2D over the 3D", 15, 15, 0xFFFFFF, 1);
    expect("2D's holes show the 3D", 150, 150, 0xFF0000, 1);
    {   /* Gouraud: red fades to blue across the rectangle */
        uint32_t a = px(LEFT + 102, 382), b = px(LEFT + 198, 468);
        char buf[120];
        snprintf(buf, sizeof buf, "Gouraud: %06X at one corner, %06X at the other", a, b);
        check(buf, (a >> 16 & 255) > 200 && (b & 255) > 200 && (b >> 16 & 255) < 40);
    }
    check("outside the picture is black", px(LEFT - 5, 240) == 0);

    /* Hor+: the 3D widens into the bars; game x -100 is left of the picture */
    gpu3d_view(640, 480, 1.5f);
    gpu3d_begin(NULL, -1);
    gpu3d_state s2 = base();
    rect(-120, 200, -20, 280, 0xFF00FF00u, 0xFF00FF00u, 0, &s2);
    gpu3d_present(NULL, -1);
    expect("Hor+: drawn left of the picture", -70, 240, 0x00FF00, 1);

    /* a texture made again for a new version */
    static const uint16_t tex2[4] = { 0x07E0, 0x07E0, 0x07E0, 0x07E0 };
    ti.bits = tex2;
    gpu3d_texture(&tex, 2, &ti);
    gpu3d_view(640, 480, 1.0f);
    gpu3d_begin(NULL, -1);
    gpu3d_state s3 = base();
    s3.tex = tex;
    rect(300, 100, 400, 200, 0xFFFFFFFFu, 0xFFFFFFFFu, 0, &s3);
    gpu3d_present(NULL, -1);
    expect("a new version of a texture", 325, 125, 0x00FF00, 1);

    /* the under picture: the 2D before the 3D, its key black */
    static uint16_t under[640 * 480];
    for (int i = 0; i < 640 * 480; i++) under[i] = 0x8410;   /* gray */
    under[240 * 640 + 320] = 0x0001;
    gpu3d_image ui = { under, 640, 480, 1280, 16, 0xF800, 0x07E0, 0x001F, 0, NULL, 0, 0, 0 };
    gpu3d_begin(&ui, 0x0001);
    gpu3d_present(NULL, -1);
    expect("under: the 2D before the 3D", 100, 100, 0x848484, 3);
    expect("under: its key is black", 320, 240, 0x000000, 1);

    {   /* 2D between two parts of the 3D: over what came before, under what comes after */
        static uint16_t mid[640 * 480];
        for (int i = 0; i < 640 * 480; i++) mid[i] = 0x0001;
        for (int y = 100; y < 200; y++) for (int x = 100; x < 300; x++) mid[y * 640 + x] = 0xFFFF;
        gpu3d_image mi = { mid, 640, 480, 1280, 16, 0xF800, 0x07E0, 0x001F, 0, NULL, 0, 0, 0 };
        gpu3d_begin(NULL, -1);
        gpu3d_state s4 = base();
        rect(50, 100, 350, 200, 0xFFFF0000u, 0xFFFF0000u, 0, &s4);   /* red, under all of it */
        gpu3d_overlay(&mi, 0x0001);
        rect(250, 100, 350, 200, 0xFF00FF00u, 0xFF00FF00u, 0, &s4);  /* green, after it */
        gpu3d_present(NULL, -1);
        expect("overlay: over the 3D before it", 150, 150, 0xFFFFFF, 1);
        expect("overlay: its holes show the 3D before it", 75, 150, 0xFF0000, 1);
        expect("overlay: the 3D after it is over it", 275, 150, 0x00FF00, 1);
    }

    {   /* stage 1: a lightmap over the base texture, MODULATE2X, its own coordinates */
        static const uint16_t gray4[4] = { 0x8410, 0x8410, 0x8410, 0x8410 };   /* 0.52 gray */
        static const uint16_t lm[4] = { 0xFFFF, 0x0000, 0x8410, 0x8410 };     /* white, black / gray */
        gpu3d_image gi = { gray4, 2, 2, 4, 16, 0xF800, 0x07E0, 0x001F, 0, NULL, 0, 0, 0 };
        gpu3d_image li = gi;
        li.bits = lm;
        gpu3d_tex *base_t = NULL, *lm_t = NULL;
        gpu3d_texture(&base_t, 1, &gi);
        gpu3d_texture(&lm_t, 1, &li);
        gpu3d_begin(NULL, -1);
        gpu3d_state s5 = base();
        s5.tex = base_t;
        s5.op2 = 5, s5.arg1_2 = 2, s5.arg2_2 = 1;   /* D3DTOP_MODULATE2X: TEXTURE, CURRENT */
        s5.tex2 = lm_t;
        float uv2[8] = { 0, 0, 0.5f, 0, 0.5f, 1, 0, 1 };   /* the lightmap's left column only */
        s5.uv2 = uv2;
        rect(100, 100, 200, 200, 0xFFFFFFFFu, 0xFFFFFFFFu, 0, &s5);
        s5.op2 = 1;                                  /* D3DTOP_DISABLE: the base alone */
        rect(300, 100, 400, 200, 0xFFFFFFFFu, 0xFFFFFFFFu, 0, &s5);
        gpu3d_present(NULL, -1);
        expect("stage 1: lightmap white, 2X", 150, 125, 0xFFFFFF, 6);
        expect("stage 1: lightmap gray, 2X", 150, 175, 0x878287, 3);
        expect("stage 1 off: the base alone", 350, 150, 0x848484, 3);
        gpu3d_texture_free(&base_t);
        gpu3d_texture_free(&lm_t);
    }

    {   /* stage 0's MODULATE2X: a dark vertex color doubled, held at white */
        gpu3d_state s6 = base();
        s6.gain = 2;
        gpu3d_begin(NULL, -1);
        rect(0, 0, 640, 480, 0xFF204060u, 0xFF204060u, 0, &s6);
        rect(0, 0, 100, 100, 0xFFC0C0C0u, 0xFFC0C0C0u, 0, &s6);
        gpu3d_present(NULL, -1);
        expect("MODULATE2X: doubled", 300, 300, 0x4080C0, 2);
        expect("MODULATE2X: held at white", 50, 50, 0xFFFFFF, 1);
    }

    {   /* draws of one state go together: in their order, and before anything that changes what they show */
        static const uint16_t red[4] = { 0xF800, 0xF800, 0xF800, 0xF800 };
        gpu3d_tex* t = NULL;
        gpu3d_image ri = { red, 2, 2, 4, 16, 0xF800, 0x07E0, 0x001F, 0, NULL, 0, 0, 0 };
        gpu3d_state s7 = base();
        gpu3d_begin(NULL, -1);
        rect(100, 100, 300, 200, 0xFFFF0000u, 0xFFFF0000u, 0, &s7);
        rect(200, 100, 400, 200, 0xFF00FF00u, 0xFF00FF00u, 0, &s7);
        gpu3d_texture(&t, 1, &ri);
        s7.tex = t;
        rect(100, 300, 200, 400, 0xFFFFFFFFu, 0xFFFFFFFFu, 0, &s7);
        ri.bits = tex2;                              /* green, before the picture is out */
        gpu3d_texture(&t, 2, &ri);
        rect(300, 300, 400, 400, 0xFFFFFFFFu, 0xFFFFFFFFu, 0, &s7);
        gpu3d_texture_free(&t);
        s7.tex = NULL;
        for (int i = 0; i < 3000; i++) rect(500, 100, 600, 200, i < 2999 ? 0xFFFF0000u : 0xFF0000FFu, i < 2999 ? 0xFFFF0000u : 0xFF0000FFu, 0, &s7);
        gpu3d_present(NULL, -1);
        expect("batch: the first", 150, 150, 0xFF0000, 1);
        expect("batch: the later draw is on top", 250, 150, 0x00FF00, 1);
        expect("batch: a texture as it was when drawn", 150, 350, 0xFF0000, 1);
        expect("batch: and as it is after", 350, 350, 0x00FF00, 1);
        expect("batch: more than one holds", 550, 150, 0x0000FF, 1);
    }

    {   /* the 2D from frame to frame: only its rows that changed go up */
        for (int f = 0; f < 4; f++) {
            /* the white square at y 10, moved to y 300, left there, gone */
            int y0 = f == 0 ? 10 : 300;
            for (int i = 0; i < 640 * 480; i++) over[i] = 0x0001;
            for (int y = y0; f < 3 && y < y0 + 10; y++) for (int x = 10; x < 20; x++) over[y * 640 + x] = 0xFFFF;
            gpu3d_begin(NULL, -1);
            rect(0, 0, 640, 480, 0xFFFF0000u, 0xFFFF0000u, 0, &gour);
            gpu3d_present(&oi, 0x0001);
            expect(f == 0 ? "2D rows: drawn" : "2D rows: the old place is a hole again", 15, 15, f ? 0xFF0000 : 0xFFFFFF, 1);
            if (f) expect(f == 3 ? "2D rows: gone" : f == 2 ? "2D rows: kept" : "2D rows: the new place", 15, 305,
                          f == 3 ? 0xFF0000 : 0xFFFFFF, 1);
        }
        gpu3d_present(&oi, -1);   /* no 3D: the whole layer, opaque (the key's own color) */
        expect("2D alone: no holes", 15, 305, 0x000008, 1);
        gpu3d_begin(NULL, -1);
        rect(0, 0, 640, 480, 0xFFFF0000u, 0xFFFF0000u, 0, &gour);
        gpu3d_present(&oi, 0x0001);
        expect("2D rows: holes again after it", 15, 305, 0xFF0000, 1);
    }

    {   /* addressing across and down apart: the 2x2 texture three times each way */
        static const struct { int u, v; uint32_t right, down; } m[] = {      /* the color 1.25 across, and 1.25 down */
            { 0, 0, 0xFF0000, 0xFF0000 }, { 1, 0, 0x00FF00, 0x0000FF }, { 1, 1, 0x00FF00, 0xFF0000 }, { 0, 2, 0xFF0000, 0x0000FF },
            { 2, 1, 0x00FF00, 0xFF0000 },
        };
        ti.bits = tex4;
        gpu3d_tex* four = NULL;
        gpu3d_texture(&four, 1, &ti);
        for (int i = 0; i < 5; i++) {
            gpu3d_state s = base();
            s.tex = four, s.clamp = m[i].u, s.clampv = m[i].v;
            gpu3d_vertex v[4] = { { 100, 100, .5f, 1, ~0u, 0, 0, 0 }, { 220, 100, .5f, 1, ~0u, 0, 3, 0 },
                                  { 220, 220, .5f, 1, ~0u, 0, 3, 3 }, { 100, 220, .5f, 1, ~0u, 0, 0, 3 } };
            uint16_t ix[6] = { 0, 1, 2, 0, 2, 3 };
            gpu3d_begin(NULL, -1);
            gpu3d_triangles(v, 4, ix, 6, &s);
            gpu3d_present(NULL, -1);
            char what[60];
            snprintf(what, sizeof what, "addressing %d across, %d down: right", m[i].u, m[i].v);
            expect(what, 150, 110, m[i].right, 1);
            snprintf(what, sizeof what, "addressing %d across, %d down: below", m[i].u, m[i].v);
            expect(what, 110, 150, m[i].down, 1);
        }
        gpu3d_texture_free(&four);
    }

    for (int ms = 1; ms <= 4; ms += 3) {   /* the depth, read back in the game's coordinates, the 3D wider than them */
        const float* z = NULL;
        g_gpu3d.msaa = ms;
        gpu3d_view(640, 480, 1.0f), gpu3d_view(640, 480, 1.5f);   /* the new samples */
        for (int f = 0; f < 200; f++) {
            gpu3d_begin(NULL, -1);
            gpu3d_clear(0, 0, 640, 480, 0, 0, 1, 1.0f);
            gpu3d_clear(100, 100, 200, 200, 0, 0, 1, 0.25f);
            z = gpu3d_depth(640, 480);
            gpu3d_present(NULL, -1);
            if (z) break;
            Sleep(5);
        }
        check(ms > 1 ? "depth read back, multisampled" : "depth read back",
              z && z[150 * 640 + 101] == 0.25f && z[150 * 640 + 198] == 0.25f && z[150 * 640 + 98] == 1 &&
              z[150 * 640 + 201] == 1 && z[98 * 640 + 150] == 1);
    }

    for (int ms = 1; ms <= 4; ms += 3) {   /* a pixel half covered: averaged with ss, with one sample too */
        g_gpu3d.msaa = ms, g_gpu3d.ss = 2;
        gpu3d_view(640, 480, 1.5f), gpu3d_view(640, 480, 1.0f);
        gpu3d_state s = base();
        gpu3d_begin(NULL, -1);
        rect(100, 100, 150, 200, 0xFFFF0000, 0xFFFF0000, 0, &s);
        gpu3d_present(NULL, -1);
        expect("ss: inside", 120, 150, 0xFF0000, 0);
        expect("ss: its edge", 150, 150, 0x800000, 2);
        expect("ss: outside", 152, 150, 0, 0);
    }

    {   /* the mouse: a client point to the game's */
        int x = LEFT + 320, y = 240, x2 = 5, y2 = 240;
        int in = gpu3d_to_game(&x, &y), in2 = gpu3d_to_game(&x2, &y2);
        check("to_game: the picture's middle", in && x == 320 && y == 240);
        check("to_game: the bars are outside, held to the edge", !in2 && x2 == 0);
    }
    gpu3d_texture_free(&tex);
    gpu3d_texture_free(&keyed);
    check("texture freed", tex == NULL && keyed == NULL);
    printf("%d failed\n", fails);
    return fails;
}
