/* Guest programs for the speed comparison: written for this repo, no game's
 * code. Built twice: to x86-32 and lifted (lift.py), and natively, where
 * the integer results are the reference (host.c). Each function is exported,
 * so its entry is known; NOINLINE keeps the calls. */
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;
#ifdef GUEST_X86
#define FN __declspec(dllexport) __declspec(noinline)
int _fltused;
#else
#define FN __attribute__((noinline))
#endif
#define W 320
#define H 200

static u8  src8[W * H], fb8[W * H];
static u16 pal[256], fb16[W * H];
static u32 words[4096], sorted[2048];
static u32 rng;

FN u32 g_rand(void) { rng = rng * 1664525u + 1013904223u; return rng >> 8; }

FN void g_init(void) {
    int i;
    rng = 1;
    for (i = 0; i < W * H; i++) src8[i] = (g_rand() & 3) ? (u8)g_rand() : 0;
    for (i = 0; i < 256; i++) pal[i] = (u16)g_rand();
    for (i = 0; i < 4096; i++) words[i] = g_rand() ^ (g_rand() << 12);
}

/* 1. integer loops: a sieve and a shift/xor mix */
FN u32 k_intloop(u32 n) {
    u32 r = 0, i, j, k;
    for (k = 0; k < n; k++) {
        for (i = 0; i < W * H; i++) fb8[i] = 1;
        for (i = 2; i * i < W * H; i++)
            if (fb8[i]) for (j = i * i; j < W * H; j += i) fb8[j] = 0;
        for (i = 2; i < W * H; i++) r = (r << 5 | r >> 27) + (fb8[i] ? i : r ^ i);
    }
    return r;
}

/* 2. memory: dword copy and fill loops, with a sum read back */
FN u32 k_copy(u32 n) {
    u32 k, i, s = 0;
    for (k = 0; k < n; k++) {
        u32 *d = (u32 *)fb16, *p = (u32 *)src8;
        for (i = 0; i < W * H / 4; i++) d[i] = p[i];
        for (i = 0; i < W * H / 4; i++) d[i + W * H / 4] = d[i] + k;
        for (i = 0; i < W * H / 2; i += 7) s += d[i];
    }
    return s;
}

/* 3. a transparent, palettised sprite blit with clipping, row by row */
FN void g_blit(int x, int y, int w, int h, const u8 *s, int pitch) {
    int i, j;
    if (x < 0) { s -= x; w += x; x = 0; }
    if (y < 0) { s -= y * pitch; h += y; y = 0; }
    if (x + w > W) w = W - x;
    if (y + h > H) h = H - y;
    for (j = 0; j < h; j++) {
        u16 *d = fb16 + (y + j) * W + x;
        const u8 *p = s + j * pitch;
        for (i = 0; i < w; i++) { u8 c = p[i]; if (c) d[i] = pal[c]; }
    }
}
FN u32 k_blit(u32 n) {
    u32 k, s = 0;
    for (k = 0; k < n; k++) {
        g_blit((int)(k * 13 % (W + 32)) - 32, (int)(k * 7 % (H + 32)) - 32, 48, 48, src8 + (k * 5 & 127), W);
        s = s * 31 + fb16[k * 97 % (W * H)];
    }
    return s;
}

/* 4. call-heavy: recursion and small leaf functions through arguments on the stack */
FN u32 g_leaf(u32 a, u32 b) { return a > b ? a - b : b + 1; }
FN u32 g_mid(u32 a) { return g_leaf(a, 7) + g_leaf(3, a); }
FN u32 g_fib(u32 n) { return n < 2 ? n : g_fib(n - 1) + g_fib(n - 2); }
FN u32 k_calls(u32 n) {
    u32 k, s = 0;
    for (k = 0; k < n; k++) s += g_fib(10 + (k & 3)) + g_mid(k);
    return s;
}

/* 5. virtual calls: objects with a table of functions */
struct obj; typedef u32 (*method)(struct obj *, u32);
struct obj { const method *vt; u32 a, b; };
FN u32 m_add(struct obj *o, u32 x) { o->a += x; return o->a; }
FN u32 m_mix(struct obj *o, u32 x) { o->b = o->b * 33 + x; return o->a ^ o->b; }
FN u32 m_cnt(struct obj *o, u32 x) { if (x & 1) o->a++; else o->b--; return o->a + o->b; }
static const method vt0[2] = { m_add, m_mix }, vt1[2] = { m_mix, m_cnt };
static struct obj objs[64];
FN u32 k_virtual(u32 n) {
    u32 k, i, s = 0;
    for (i = 0; i < 64; i++) { objs[i].vt = words[i] & 1 ? vt1 : vt0; objs[i].a = i; objs[i].b = 0; }
    for (k = 0; k < n; k++)
        for (i = 0; i < 64; i++) s += objs[i].vt[(k + i) & 1](&objs[i], s & 0xFF);
    return s;
}

/* 6. flags: 64-bit sums and shifts, compare chains, a sort */
FN u32 k_flags(u32 n) {
    u64 acc = 1; u32 k, i, j, gap, c = 0;
    for (k = 0; k < n; k++) {
        for (i = 0; i < 4096; i++) {
            acc += (u64)words[i] << 9; acc -= words[(i * 7) & 4095];
            if (acc > ((u64)1 << 60)) acc >>= 7;
            if ((int)words[i] < 0 && words[i] > 0xC0000000u) c++; else if ((int)words[i] >= 0x1000) c += 2;
        }
        for (i = 0; i < 2048; i++) sorted[i] = words[(i + k) & 4095];
        for (gap = 1024; gap; gap >>= 1)
            for (i = gap; i < 2048; i++) {
                u32 v = sorted[i];
                for (j = i; j >= gap && sorted[j - gap] > v; j -= gap) sorted[j] = sorted[j - gap];
                sorted[j] = v;
            }
        c += sorted[k & 2047];
    }
    return c ^ (u32)acc ^ (u32)(acc >> 32);
}

/* 7. bytes: an LZ-style unpacker over a stream made here */
FN u32 k_unpack(u32 n) {
    u32 k, s = 0;
    for (k = 0; k < n; k++) {
        const u8 *p = src8 + (k & 63); u8 *d = fb8, *e = fb8 + W * H - 64;
        while (d < e) {
            u32 t = *p++; if (p >= src8 + W * H - 64) p = src8;
            if ((t & 1) && d > fb8 + 256) { const u8 *q = d - 1 - (t >> 1); u32 l = 3 + (t & 15); while (l--) *d++ = *q++; }
            else { u32 l = 1 + (t >> 5); while (l--) { *d++ = *p++; } }
        }
        s = s * 17 + fb8[k * 31 % (W * H - 64)];
    }
    return s;
}

/* 8. floating point: transform, light and project 1024 points. Built as x87
 * (guest.c) and as SSE (guest_sse.c, which renames it). */
#ifndef K_FLOAT
#define K_FLOAT k_x87
#define G_XFORM g_xform_x87
#endif
static float pts[1024][3], outp[1024][4];
FN void G_XFORM(const float *m, const float *v, float *o) {
    float w = m[12] * v[0] + m[13] * v[1] + m[14] * v[2] + m[15];
    o[0] = (m[0] * v[0] + m[1] * v[1] + m[2] * v[2] + m[3]) / w;
    o[1] = (m[4] * v[0] + m[5] * v[1] + m[6] * v[2] + m[7]) / w;
    o[2] = m[8] * v[0] + m[9] * v[1] + m[10] * v[2] + m[11];
    o[3] = w;
}
FN u32 K_FLOAT(u32 n) {
    static float m[16] = { 1.1f, 0.2f, 0.1f, 3, 0.3f, 0.9f, 0.2f, 2, 0.1f, 0.4f, 1.2f, 9, 0, 0, 0.01f, 40 };
    u32 k, i; float s = 0;
    for (i = 0; i < 1024; i++) { pts[i][0] = (float)(int)(i & 63); pts[i][1] = (float)(int)(i >> 6); pts[i][2] = (float)(int)(i * 7 & 31); }
    for (k = 0; k < n; k++) {
        m[3] = (float)(int)(k & 15);
        for (i = 0; i < 1024; i++) G_XFORM(m, pts[i], outp[i]);
        for (i = 0; i < 1024; i++) {
            float d = outp[i][0] * 0.3f + outp[i][1] * 0.5f + outp[i][2] * 0.1f;
            if (d > 0) s += d * 0.001f; else s -= 0.25f;
        }
        if (s > 1000.0f) s *= 0.5f;
    }
    return (u32)(int)(s * 256.0f);
}

#ifndef GUEST_SSE
/* the spin test: wait for a word something else writes */
FN u32 t_spin(u32 *flag) { while (!*(volatile u32 *)flag) { } return *flag; }
FN u32 g_peek(u32 *flag) { return *(volatile u32 *)flag; }
FN u32 t_spin_call(u32 *flag) { while (!g_peek(flag)) { } return *flag; }
/* one that works while it waits: a counter in memory */
FN u32 t_spin_work(u32 *flag, u32 *count) { while (!*(volatile u32 *)flag) ++*count; return *flag; }
#ifdef GUEST_X86
void start(void) { }
#endif
#endif
