/* scale2x.h - Scale2x (Andrea Mazzoleni's rule) for a 32-bit picture: each
 * pixel becomes four, and a corner takes its two neighbours' color where they
 * agree and the others don't. Pixel art's staircases smooth out; text and
 * dithering stay sharp. `out` holds 2w x 2h. Twice over is Scale4x. */
#pragma once
#include <stddef.h>
#include <stdint.h>

static inline void scale2x(const uint32_t* in, int w, int h, uint32_t* out) {
    for (int y = 0; y < h; y++) {
        const uint32_t *r = in + (size_t)y * w, *u = y ? r - w : r, *d = y < h - 1 ? r + w : r;
        uint32_t *a = out + (size_t)y * 4 * w, *b = a + 2 * w;
        for (int x = 0; x < w; x++) {
            uint32_t p = r[x], n = u[x], s = d[x], l = r[x ? x - 1 : 0], e = r[x < w - 1 ? x + 1 : x];
            int edge = n != s && l != e;
            a[2 * x]     = edge && l == n ? l : p;
            a[2 * x + 1] = edge && n == e ? e : p;
            b[2 * x]     = edge && l == s ? l : p;
            b[2 * x + 1] = edge && s == e ? e : p;
        }
    }
}
