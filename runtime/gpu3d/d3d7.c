/*
 * d3d7.c - Direct3D 7 on gpu3d, included by d3d6.c.
 *
 * d3d7_attach hooks an IDirectDraw7 (DirectDrawCreateEx's) as d3d6_attach does
 * an IDirectDraw4: the surfaces, the windowed flip chain and the present are the
 * same code, whose slots IDirectDrawSurface7 shares. Its QueryInterface answers
 * IDirect3D7 with the one here, which needs nothing of Windows' Direct3D: one
 * hardware device ("Direct3D HAL"), its caps those of a card of 1999 with two
 * texture stages and no transform and lighting of its own, five texture formats
 * and a 16-bit depth buffer.
 *
 * A Direct3D 7 game may leave the transform to Direct3D, so this does it, on the
 * CPU as the HAL device of the day did: world, view and projection, materials and
 * up to eight lights, fog by the eye's distance, texture coordinates generated
 * (eye normal, position, reflection) and transformed, then what crosses the near
 * plane cut there, and a viewport smaller than the target cut at its edges
 * (a full one is not, so gpu3d_view's wider picture shows what the game drew
 * past them). Vertices come in any flexible format, from memory, strided, or
 * from vertex buffers, which are plain memory.
 *
 * ponytail: no state blocks, no vertex blending, no user clip planes, no
 * stencil, no stage 2: each is logged once. A mip map's own levels are not
 * read, gpu3d makes its own.
 */

typedef struct { const IDirect3DVertexBuffer7Vtbl* vt; LONG refs; D3DVERTEXBUFFERDESC d; DWORD stride; uint8_t* p; } vb7_t;
static IDirect3DVertexBuffer7Vtbl g_vb7_vt;
static IDirect3DDevice7Vtbl g_dev7_vt;
static IDirect3D7Vtbl g_x7_vt;
static struct { const IDirect3D7Vtbl* vt; LONG refs; } g_d3d7;

static struct {
    D3DMATRIX world, view, proj, tex[2];
    D3DMATRIX wv, wvp;          /* made from them when dirty */
    int dirty;
    D3DVIEWPORT7 vp;
    D3DMATERIAL7 mat;
    D3DLIGHT7 light[64];
    uint8_t lit[64];
} T;

static const D3DMATRIX k_ident = { 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1 };

static void mat_mul(D3DMATRIX* out, const D3DMATRIX* a, const D3DMATRIX* b) {   /* rows times a, then b */
    const float *x = (const float*)a, *y = (const float*)b;
    float r[16];
    for (int i = 0; i < 4; i++) for (int j = 0; j < 4; j++)
        r[i * 4 + j] = x[i * 4] * y[j] + x[i * 4 + 1] * y[4 + j] + x[i * 4 + 2] * y[8 + j] + x[i * 4 + 3] * y[12 + j];
    memcpy(out, r, sizeof r);
}

/* ---- a vertex format's fields ---- */
typedef struct { int xyzrhw, pos, nrm, col, spec, tex[8], tdim[8], ntex, stride; } fvf_t;
static int fvf_read(DWORD fvf, fvf_t* f) {
    int at = 0, p = (int)(fvf & D3DFVF_POSITION_MASK);
    memset(f, 0, sizeof *f);
    f->nrm = f->col = f->spec = -1;
    if (p == D3DFVF_XYZRHW) f->xyzrhw = 1, at = 16;
    else if (p == D3DFVF_XYZ) at = 12;
    else if (p >= D3DFVF_XYZB1 && p <= D3DFVF_XYZB5) at = 12 + 4 * ((p - D3DFVF_XYZB1) / 2 + 1), lg("vertex blending: the first matrix only");
    else return 0;
    if (fvf & D3DFVF_NORMAL) f->nrm = at, at += 12;
    if (fvf & D3DFVF_RESERVED1) at += 4;
    if (fvf & D3DFVF_DIFFUSE) f->col = at, at += 4;
    if (fvf & D3DFVF_SPECULAR) f->spec = at, at += 4;
    f->ntex = (int)((fvf & D3DFVF_TEXCOUNT_MASK) >> D3DFVF_TEXCOUNT_SHIFT);
    if (f->ntex > 8) f->ntex = 8;
    for (int i = 0; i < f->ntex; i++) {
        static const uint8_t dim[4] = { 2, 3, 4, 1 };   /* D3DFVF_TEXTUREFORMATn */
        f->tex[i] = at, f->tdim[i] = dim[fvf >> (16 + 2 * i) & 3], at += 4 * f->tdim[i];
    }
    f->stride = at;
    return 1;
}

/* A draw's vertices, wherever each field is. */
typedef struct { const uint8_t *pos, *nrm, *col, *spec, *tex[8]; int spos, snrm, scol, sspec, stex[8], tdim[8], ntex, xyzrhw; } src_t;
static int src_of(DWORD fvf, const void* v, src_t* s) {
    fvf_t f;
    const uint8_t* p = (const uint8_t*)v;
    if (!fvf_read(fvf, &f)) { lg("not drawn: a vertex format without a position"); return 0; }
    memset(s, 0, sizeof *s);
    s->xyzrhw = f.xyzrhw, s->ntex = f.ntex;
    s->pos = p, s->spos = s->snrm = s->scol = s->sspec = f.stride;
    if (f.nrm >= 0) s->nrm = p + f.nrm;
    if (f.col >= 0) s->col = p + f.col;
    if (f.spec >= 0) s->spec = p + f.spec;
    for (int i = 0; i < f.ntex; i++) s->tex[i] = p + f.tex[i], s->stex[i] = f.stride, s->tdim[i] = f.tdim[i];
    return 1;
}

/* ---- transform and lighting ---- */
static float g_clip[65536][4];     /* each vertex in clip space (g_v has its color and coordinates) */

static uint32_t pack(const float c[4]) {
    uint32_t r = 0;
    for (int i = 0; i < 4; i++) {
        float x = c[i] <= 0 ? 0 : c[i] >= 1 ? 1 : c[i];
        r |= (uint32_t)(x * 255.0f + 0.5f) << (i == 3 ? 24 : 16 - 8 * i);
    }
    return r;
}
static void unpack(uint32_t c, float o[4]) {
    o[0] = (c >> 16 & 255) / 255.0f, o[1] = (c >> 8 & 255) / 255.0f, o[2] = (c & 255) / 255.0f, o[3] = (c >> 24) / 255.0f;
}
static float len3(const float* a) { return sqrtf(a[0] * a[0] + a[1] * a[1] + a[2] * a[2]); }
static void norm3(float* a) { float l = len3(a); if (l > 1e-20f) a[0] /= l, a[1] /= l, a[2] /= l; }
static float dot3(const float* a, const float* b) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; }
static void xf_point(const D3DMATRIX* m, const float* p, float* o) {
    o[0] = p[0] * m->_11 + p[1] * m->_21 + p[2] * m->_31 + m->_41;
    o[1] = p[0] * m->_12 + p[1] * m->_22 + p[2] * m->_32 + m->_42;
    o[2] = p[0] * m->_13 + p[1] * m->_23 + p[2] * m->_33 + m->_43;
}
static void xf_dir(const D3DMATRIX* m, const float* p, float* o) {
    o[0] = p[0] * m->_11 + p[1] * m->_21 + p[2] * m->_31;
    o[1] = p[0] * m->_12 + p[1] * m->_22 + p[2] * m->_32;
    o[2] = p[0] * m->_13 + p[1] * m->_23 + p[2] * m->_33;
}

/* The lights on, in the eye's space. */
typedef struct { const D3DLIGHT7* l; float pos[3], dir[3]; } eyelight_t;
static eyelight_t g_el[8];
static int g_nel;
static void eye_lights(void) {
    g_nel = 0;
    for (int i = 0; i < 64 && g_nel < 8; i++) {
        if (!T.lit[i]) continue;
        eyelight_t* e = &g_el[g_nel++];
        e->l = &T.light[i];
        xf_point(&T.view, (const float*)&e->l->dvPosition, e->pos);
        xf_dir(&T.view, (const float*)&e->l->dvDirection, e->dir);
        norm3(e->dir);
    }
}

/* A vertex at p with normal n (both in the eye's space), its own colors c and s: lit. */
static void light_vertex(const dev_t* o, const float* p, const float* n, float c[4], float s[4]) {
    const DWORD* rs = o->rs;
    int cv = rs[D3DRENDERSTATE_COLORVERTEX] != 0;
#define FROM(state, m) (!cv ? (const float*)&T.mat.m : rs[state] == D3DMCS_COLOR1 ? c : rs[state] == D3DMCS_COLOR2 ? s : (const float*)&T.mat.m)
    const float *md = FROM(D3DRENDERSTATE_DIFFUSEMATERIALSOURCE, dcvDiffuse), *ms = FROM(D3DRENDERSTATE_SPECULARMATERIALSOURCE, dcvSpecular),
                *ma = FROM(D3DRENDERSTATE_AMBIENTMATERIALSOURCE, dcvAmbient), *me = FROM(D3DRENDERSTATE_EMISSIVEMATERIALSOURCE, dcvEmissive);
    float amb[4], dif[3] = { 0, 0, 0 }, spc[3] = { 0, 0, 0 };
    unpack(rs[D3DRENDERSTATE_AMBIENT], amb);
    for (int i = 0; i < g_nel; i++) {
        const D3DLIGHT7* l = g_el[i].l;
        float L[3], att = 1;
        if (l->dltType == D3DLIGHT_DIRECTIONAL) L[0] = -g_el[i].dir[0], L[1] = -g_el[i].dir[1], L[2] = -g_el[i].dir[2];
        else {
            for (int k = 0; k < 3; k++) L[k] = g_el[i].pos[k] - p[k];
            float d = len3(L);
            if (d > l->dvRange) continue;
            norm3(L);
            float q = l->dvAttenuation0 + d * (l->dvAttenuation1 + d * l->dvAttenuation2);
            att = q > 1e-12f ? 1 / q : 1;
            if (l->dltType == D3DLIGHT_SPOT) {
                float r = -dot3(g_el[i].dir, L), in = cosf(l->dvTheta / 2), out = cosf(l->dvPhi / 2);
                att *= r > in ? 1 : r <= out ? 0 : powf((r - out) / (in - out), l->dvFalloff);
            }
        }
        for (int k = 0; k < 3; k++) amb[k] += att * ((const float*)&l->dcvAmbient)[k];
        float nl = dot3(n, L);
        if (nl <= 0) continue;
        for (int k = 0; k < 3; k++) dif[k] += att * nl * ((const float*)&l->dcvDiffuse)[k];
        if (rs[D3DRENDERSTATE_SPECULARENABLE]) {
            float h[3], e[3] = { 0, 0, -1 };
            if (rs[D3DRENDERSTATE_LOCALVIEWER]) e[0] = -p[0], e[1] = -p[1], e[2] = -p[2], norm3(e);
            for (int k = 0; k < 3; k++) h[k] = L[k] + e[k];
            norm3(h);
            float nh = dot3(n, h);
            if (nh > 0) for (int k = 0; k < 3; k++) spc[k] += att * powf(nh, T.mat.dvPower) * ((const float*)&l->dcvSpecular)[k];
        }
    }
    float oc[4], os[4];
    for (int k = 0; k < 3; k++) oc[k] = me[k] + ma[k] * amb[k] + md[k] * dif[k], os[k] = ms[k] * spc[k];
    oc[3] = md[3], os[3] = 0;
    memcpy(c, oc, sizeof oc), memcpy(s, os, sizeof os);
#undef FROM
}

/* Stage st's coordinates of vertex k: its set, or generated, then its matrix. */
static void coords(const dev_t* o, int st, const src_t* s, DWORD k, const float* ep, const float* en, float* uv) {
    DWORD idx = o->tss[st][D3DTSS_TEXCOORDINDEX], gen = idx & 0xFFFF0000u, xf = o->tss[st][D3DTSS_TEXTURETRANSFORMFLAGS];
    int set = (int)(idx & 7), n = 2;
    float c[4] = { 0, 0, 0, 0 };
    if (gen && ep) {
        n = 3;
        if (gen == D3DTSS_TCI_CAMERASPACENORMAL) memcpy(c, en, 12);
        else if (gen == D3DTSS_TCI_CAMERASPACEPOSITION) memcpy(c, ep, 12);
        else {
            float e[3] = { ep[0], ep[1], ep[2] };
            norm3(e);
            float d = 2 * dot3(e, en);
            for (int i = 0; i < 3; i++) c[i] = e[i] - d * en[i];
        }
    } else if (set < s->ntex) {
        n = s->tdim[set];
        memcpy(c, s->tex[set] + (size_t)k * s->stex[set], 4 * (size_t)n);
    }
    if ((xf & 0xFF) != D3DTTFF_DISABLE && !s->xyzrhw) {
        const D3DMATRIX* m = &T.tex[st];
        float r[4];
        if (n < 4) c[n] = 1;   /* a coordinate past the set's is 1 */
        for (int j = 0; j < 4; j++) r[j] = c[0] * ((const float*)m)[j] + c[1] * ((const float*)m)[4 + j] + c[2] * ((const float*)m)[8 + j] + c[3] * ((const float*)m)[12 + j];
        if (xf & D3DTTFF_PROJECTED) lg("a projected texture: divided per vertex"), r[0] /= r[(xf & 7) - 1], r[1] /= r[(xf & 7) - 1];
        memcpy(c, r, sizeof c);
    }
    uv[0] = c[0], uv[1] = c[1];
}

static int g_need2;   /* stage 1 reads a texture: it needs its coordinates */

/* n vertices into g_clip and g_v (or, transformed ones, into g_v alone). */
static void process(dev_t* o, const src_t* s, DWORD n) {
    const DWORD* rs = o->rs;
    g_nuv2 = 0;
    if (g_need2) g_nuv2 = (int)n;
    if (s->xyzrhw) {
        for (DWORD k = 0; k < n; k++) {
            gpu3d_vertex* d = &g_v[k];
            memcpy(d, s->pos + (size_t)k * s->spos, 16);
            d->color = s->col ? *(const uint32_t*)(s->col + (size_t)k * s->scol) : 0xFFFFFFFFu;
            d->specular = s->spec ? *(const uint32_t*)(s->spec + (size_t)k * s->sspec) : 0xFF000000u;
            coords(o, 0, s, k, NULL, NULL, &d->tu);
            if (g_need2) coords(o, 1, s, k, NULL, NULL, &g_uv2[k * 2]);
        }
        return;
    }
    if (T.dirty) mat_mul(&T.wv, &T.world, &T.view), mat_mul(&T.wvp, &T.wv, &T.proj), T.dirty = 0;
    int lit = rs[D3DRENDERSTATE_LIGHTING] != 0;
    int gen = ((o->tss[0][D3DTSS_TEXCOORDINDEX] | (g_need2 ? o->tss[1][D3DTSS_TEXCOORDINDEX] : 0)) & 0xFFFF0000u) != 0;
    int plain0 = !gen && (o->tss[0][D3DTSS_TEXTURETRANSFORMFLAGS] & 0xFF) == D3DTTFF_DISABLE;
    int set0 = (int)(o->tss[0][D3DTSS_TEXCOORDINDEX] & 7);
    const D3DMATRIX m = T.wvp;
    if (lit) eye_lights();
    for (DWORD k = 0; k < n; k++) {
        const float* p = (const float*)(s->pos + (size_t)k * s->spos);
        gpu3d_vertex* d = &g_v[k];
        float* c = g_clip[k];
        float ep[3], en[3] = { 0, 0, 0 };
        c[0] = p[0] * m._11 + p[1] * m._21 + p[2] * m._31 + m._41;
        c[1] = p[0] * m._12 + p[1] * m._22 + p[2] * m._32 + m._42;
        c[2] = p[0] * m._13 + p[1] * m._23 + p[2] * m._33 + m._43;
        c[3] = p[0] * m._14 + p[1] * m._24 + p[2] * m._34 + m._44;
        d->color = s->col ? *(const uint32_t*)(s->col + (size_t)k * s->scol) : 0xFFFFFFFFu;
        d->specular = s->spec ? *(const uint32_t*)(s->spec + (size_t)k * s->sspec) : 0;
        if (lit || gen) {
            xf_point(&T.wv, p, ep);
            if (s->nrm) xf_dir(&T.wv, (const float*)(s->nrm + (size_t)k * s->snrm), en);
            if (rs[D3DRENDERSTATE_NORMALIZENORMALS]) norm3(en);
        }
        if (lit) {
            float vc[4], vs[4];
            /* a vertex without the color its source names gives the material's */
            if (s->col) unpack(d->color, vc); else memcpy(vc, &T.mat.dcvDiffuse, sizeof vc);
            if (s->spec) unpack(d->specular, vs); else memcpy(vs, &T.mat.dcvSpecular, sizeof vs);
            light_vertex(o, ep, en, vc, vs);
            d->color = pack(vc), d->specular = pack(vs);
        }
        if (plain0) {
            if (set0 < s->ntex) memcpy(&d->tu, s->tex[set0] + (size_t)k * s->stex[set0], 8);
            else d->tu = d->tv = 0;
        } else coords(o, 0, s, k, gen ? ep : NULL, en, &d->tu);
        if (g_need2) coords(o, 1, s, k, gen ? ep : NULL, en, &g_uv2[k * 2]);
    }
}

/* ---- clip and project ---- */
enum { C_NEAR = 1, C_FAR = 2, C_L = 4, C_R = 8, C_T = 16, C_B = 32 };
static float plane(const float* c, int p) {   /* inside: 0 or more */
    return p == C_NEAR ? (c[2] < c[3] - 1e-5f ? c[2] : c[3] - 1e-5f) : p == C_FAR ? c[3] - c[2] : p == C_L ? c[3] + c[0] : p == C_R ? c[3] - c[0] :
           p == C_T ? c[3] - c[1] : c[3] + c[1];
}
static uint8_t g_code[65536];
static uint8_t mix8(uint32_t a, uint32_t b, int sh, float t) {
    float x = (float)(a >> sh & 255), y = (float)(b >> sh & 255);
    return (uint8_t)(x + (y - x) * t + 0.5f);
}
static uint32_t mix32(uint32_t a, uint32_t b, float t) {
    return (uint32_t)mix8(a, b, 24, t) << 24 | (uint32_t)mix8(a, b, 16, t) << 16 | (uint32_t)mix8(a, b, 8, t) << 8 | mix8(a, b, 0, t);
}
static int between(int a, int b, float t, int* nv) {
    if (*nv >= 65536) return a;
    int k = (*nv)++;
    for (int i = 0; i < 4; i++) g_clip[k][i] = g_clip[a][i] + (g_clip[b][i] - g_clip[a][i]) * t;
    g_v[k].color = mix32(g_v[a].color, g_v[b].color, t), g_v[k].specular = mix32(g_v[a].specular, g_v[b].specular, t);
    g_v[k].tu = g_v[a].tu + (g_v[b].tu - g_v[a].tu) * t, g_v[k].tv = g_v[a].tv + (g_v[b].tv - g_v[a].tv) * t;
    for (int i = 0; i < 2; i++) g_uv2[k * 2 + i] = g_uv2[a * 2 + i] + (g_uv2[b * 2 + i] - g_uv2[a * 2 + i]) * t;
    return k;
}
static uint16_t g_out[65536 * 3];
static int clip_tri(int a, int b, int c, int planes, int* nv, int m) {
    int in[12] = { a, b, c }, out[12], n = 3;
    for (int p = 1; p <= C_B && n; p <<= 1) {
        if (!(planes & p)) continue;
        int k = 0;
        for (int i = 0; i < n; i++) {
            int x = in[i], y = in[(i + 1) % n];
            float dx, dy;
            if (p == C_NEAR) {   /* two planes in one: z 0, and w a little over 0, whichever is nearer */
                dx = g_clip[x][2], dy = g_clip[y][2];
                if (g_clip[x][3] <= 1e-5f || g_clip[y][3] <= 1e-5f) { float ex = g_clip[x][3] - 1e-5f, ey = g_clip[y][3] - 1e-5f; if (ex < dx) dx = ex; if (ey < dy) dy = ey; }
            } else dx = plane(g_clip[x], p), dy = plane(g_clip[y], p);
            if (dx >= 0) out[k++] = x;
            if ((dx >= 0) != (dy >= 0)) out[k++] = between(x, y, dx / (dx - dy), nv);
        }
        memcpy(in, out, sizeof in);
        n = k;
    }
    for (int i = 1; i + 1 < n && m + 3 <= 65536 * 3; i++) g_out[m++] = (uint16_t)in[0], g_out[m++] = (uint16_t)in[i], g_out[m++] = (uint16_t)in[i + 1];
    return m;
}

/* The viewport's edges that are inside the target: what a draw is cut at. */
static int viewport_sides(void) {
    DDSURFACEDESC2 t;
    int sides = 0;
    const D3DVIEWPORT7* v = &T.vp;
    static IDirectDrawSurface4* was;     /* the target's size, asked once for each */
    static DWORD tw, th;
    if (g_target != was && desc_of(g_target, &t) >= 0) was = g_target, tw = t.dwWidth, th = t.dwHeight;
    if (v->dwX > 0) sides |= C_L;
    if (v->dwX + v->dwWidth < tw) sides |= C_R;
    if (v->dwY > 0) sides |= C_T;
    if (v->dwY + v->dwHeight < th) sides |= C_B;
    return sides;
}

/* The triangles of g_i, of vertices already on the screen, cut at a viewport smaller than the
 * target (Test Drive 6's map draws the road through one): g_out. */
static int cut_screen(int* nv, int ni, int sides) {
    int n = *nv, m = 0;
    float hw = T.vp.dwWidth * 0.5f, hh = T.vp.dwHeight * 0.5f, ox = T.vp.dwX + hw, oy = T.vp.dwY + hh;
    if (hw <= 0 || hh <= 0) return 0;
    for (int k = 0; k < n; k++) {
        float w = g_v[k].rhw > 1e-6f ? 1.0f / g_v[k].rhw : 1.0f, *c = g_clip[k];
        c[0] = (g_v[k].sx - ox) / hw * w, c[1] = (oy - g_v[k].sy) / hh * w, c[2] = g_v[k].sz * w, c[3] = w;
    }
    for (int i = 0; i + 2 < ni; i += 3) {
        int a = g_i[i], b = g_i[i + 1], e = g_i[i + 2], k = *nv;
        if (a >= n || b >= n || e >= n) continue;
        m = clip_tri(a, b, e, sides, nv, m);
        /* its depth to the bit, and so its rhw too (the shader multiplies by w): the map's corners hide the map by being as near */
        int flat = g_v[a].sz == g_v[b].sz && g_v[b].sz == g_v[e].sz, flatw = g_v[a].rhw == g_v[b].rhw && g_v[b].rhw == g_v[e].rhw;
        for (; k < *nv; k++) {
            const float* c = g_clip[k];
            g_v[k].sx = ox + c[0] / c[3] * hw, g_v[k].sy = oy - c[1] / c[3] * hh, g_v[k].rhw = flatw ? g_v[a].rhw : 1.0f / c[3];
            g_v[k].sz = flat ? g_v[a].sz : c[2] / c[3];
        }
    }
    return m;
}

/* The triangles of g_i (ni indices of the nv vertices of g_clip) cut and put on the screen: g_out. */
static int project(const dev_t* o, int* nv, int ni) {
    int sides = viewport_sides(), n = *nv, m = 0;
    const D3DVIEWPORT7* v = &T.vp;
    for (int k = 0; k < n; k++) {
        const float* c = g_clip[k];
        g_code[k] = (uint8_t)((c[2] < 0 || c[3] < 1e-5f ? C_NEAR : 0) | (c[2] > c[3] ? C_FAR : 0) | (c[0] < -c[3] ? C_L : 0) |
                              (c[0] > c[3] ? C_R : 0) | (c[1] > c[3] ? C_T : 0) | (c[1] < -c[3] ? C_B : 0));
    }
    int cut = C_NEAR | C_FAR | sides;
    for (int i = 0; i + 2 < ni; i += 3) {
        int a = g_i[i], b = g_i[i + 1], c = g_i[i + 2];
        if (a >= n || b >= n || c >= n) continue;
        if (g_code[a] & g_code[b] & g_code[c] & cut) continue;
        int any = (g_code[a] | g_code[b] | g_code[c]) & cut;
        if (any) m = clip_tri(a, b, c, any, nv, m);
        else if (m + 3 <= 65536 * 3) g_out[m++] = (uint16_t)a, g_out[m++] = (uint16_t)b, g_out[m++] = (uint16_t)c;
    }
    float hw = v->dwWidth * 0.5f, hh = v->dwHeight * 0.5f, ox = v->dwX + hw, oy = v->dwY + hh, zr = v->dvMaxZ - v->dvMinZ;
    float bias = (float)o->rs[D3DRENDERSTATE_ZBIAS] / 65536.0f;
    int fog = o->rs[D3DRENDERSTATE_FOGENABLE] != 0;
    DWORD mode = o->rs[D3DRENDERSTATE_FOGTABLEMODE] ? o->rs[D3DRENDERSTATE_FOGTABLEMODE] : o->rs[D3DRENDERSTATE_FOGVERTEXMODE];
    for (int k = 0; k < *nv; k++) {
        const float* c = g_clip[k];
        gpu3d_vertex* d = &g_v[k];
        float r = c[3] > 1e-6f ? 1.0f / c[3] : 1e6f;
        d->sx = ox + c[0] * r * hw - 0.5f, d->sy = oy - c[1] * r * hh - 0.5f;   /* gpu3d adds Direct3D 7's half pixel */
        d->sz = v->dvMinZ + c[2] * r * zr - bias, d->rhw = r;
        if (fog && mode) d->specular = (d->specular & 0xFFFFFF) | (uint32_t)fog_of(o->rs, mode, r) << 24;
    }
    return m;
}

static HRESULT draw7(dev_t* o, D3DPRIMITIVETYPE t, const src_t* s, DWORD nv, const WORD* idx, DWORD ni) {
    int64_t t0 = now_us();
    if (nv > 65536) nv = 65536, lg("a draw of over 65536 vertices: cut");
    const DWORD* t1 = o->tss[1];
    g_need2 = o->tss[0][D3DTSS_COLOROP] != D3DTOP_DISABLE && t1[D3DTSS_COLOROP] > D3DTOP_DISABLE && o->tex[1];
    int n = (int)nv;
    process(o, s, nv);
    int flat = t == D3DPT_LINELIST || t == D3DPT_LINESTRIP || t == D3DPT_POINTLIST, m;
    const uint16_t* ix = g_i;
    if (s->xyzrhw) {
        if (o->rs[D3DRENDERSTATE_FOGENABLE] && o->rs[D3DRENDERSTATE_FOGTABLEMODE])
            for (DWORD k = 0; k < nv; k++) g_v[k].specular = (g_v[k].specular & 0xFFFFFF) | (uint32_t)fog_of(o->rs, o->rs[D3DRENDERSTATE_FOGTABLEMODE], g_v[k].rhw) << 24;
        m = triangles(t, idx, idx ? ni : nv, &n);
        int sides = viewport_sides();
        if (sides) m = cut_screen(&n, m, sides), ix = g_out;
    } else if (flat) {
        lg("lines or points of untransformed vertices: not cut at the near plane");
        project(o, &n, 0);
        m = triangles(t, idx, idx ? ni : nv, &n);
    } else {
        m = triangles(t, idx, idx ? ni : nv, &n);
        m = project(o, &n, m), ix = g_out;
    }
    if (m && frame_3d()) {
        gpu3d_state st;
        state_of(o, &st);
        st.perspective = 1;                 /* Direct3D 7 has no other */
        st.uv2 = st.tex2 ? g_uv2 : NULL;
        if (flat) st.cull = D3DCULL_NONE;
        if (g_d3d6.log) {   /* each new combination of what a draw asks, once (96 at most) */
            static uint32_t seen[96];
            static int ns;
            const DWORD* s0 = o->tss[0];
            uint32_t q[] = { s0[1], s0[2], s0[3], s0[4], s0[5], s0[6], t1[1], t1[2], t1[3], t1[4], t1[5], t1[6], s0[11], t1[11], st.tex != 0, st.tex2 != 0,
                             st.blend, st.src, st.dst, st.ztest, st.zwrite, st.fog, st.atest, st.cull, (uint32_t)s->xyzrhw, s->nrm != 0, s->col != 0,
                             o->rs[D3DRENDERSTATE_LIGHTING], o->rs[D3DRENDERSTATE_ZBIAS] }, k = 2166136261u;
            int i;
            for (i = 0; i < (int)(sizeof q / 4); i++) k = (k ^ q[i]) * 16777619u;
            for (i = 0; i < ns && seen[i] != k; i++) ;
            if (i == ns && ns < 96) {
                seen[ns++] = k;
                fprintf(stderr, "[d3d7] draw: %s%s%s lit %lu; stage 0 color %lu(%lX,%lX) alpha %lu(%lX,%lX) uv %lX tex %d -> %d; stage 1 color %lu(%lX,%lX) alpha %lu(%lX,%lX) uv %lX tex %d; "
                        "blend %d %d/%d atest %d %d/%d z %d/%d/%d bias %lu fog %d cull %d tfactor %08lX\n", s->xyzrhw ? "rhw" : "xyz", s->nrm ? "+normal" : "", s->col ? "+color" : "",
                        o->rs[D3DRENDERSTATE_LIGHTING], s0[1], s0[2], s0[3], s0[4], s0[5], s0[6], s0[11], st.tex != 0, st.texop, t1[1], t1[2], t1[3], t1[4], t1[5], t1[6], t1[11], st.tex2 != 0,
                        st.blend, st.src, st.dst, st.atest, st.afunc, st.aref, st.ztest, st.zwrite, st.zfunc, o->rs[D3DRENDERSTATE_ZBIAS], st.fog, st.cull, o->rs[D3DRENDERSTATE_TEXTUREFACTOR]);
            }
        }
        TRACE("Draw7 type %d %lu vertices %d indices; tex %p z %d/%d blend %d; v0 %.1f,%.1f,%.4f rhw %g color %08X\n", (int)t, nv, m, (void*)st.tex, st.ztest, st.zwrite,
              st.blend, g_v[ix[0]].sx, g_v[ix[0]].sy, g_v[ix[0]].sz, g_v[ix[0]].rhw, g_v[ix[0]].color);
        gpu3d_triangles(g_v, n, ix, m, &st);
        g_d3d6_counts.draws++, g_d3d6_counts.tris += m / 3;
    }
    g_d3d6_counts.us += now_us() - t0;
    return D3D_OK;
}

/* ---- IDirect3DVertexBuffer7: memory ---- */
static HRESULT WINAPI b7_qi(vb7_t* b, REFIID r, void** out) {
    if (!memcmp(r, &IID_IDirect3DVertexBuffer7, sizeof(GUID))) { b->refs++; *out = b; return D3D_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI b7_addref(vb7_t* b) { return ++b->refs; }
static ULONG WINAPI b7_release(vb7_t* b) {
    LONG n = --b->refs;
    if (!n) free(b->p), free(b);
    return n;
}
static HRESULT WINAPI b7_lock(vb7_t* b, DWORD f, void** p, LPDWORD n) {
    (void)f;
    *p = b->p;
    if (n) *n = b->d.dwNumVertices * b->stride;
    return D3D_OK;
}
static HRESULT WINAPI b7_unlock(vb7_t* b) { (void)b; return D3D_OK; }
static HRESULT WINAPI b7_desc(vb7_t* b, LPD3DVERTEXBUFFERDESC d) { DWORD sz = d->dwSize; *d = b->d; d->dwSize = sz; return D3D_OK; }
static HRESULT WINAPI b7_opt(vb7_t* b, LPDIRECT3DDEVICE7 d, DWORD f) { (void)b; (void)d; (void)f; return D3D_OK; }
/* Transformed (and lit) into a buffer of the game's own, not cut: what its later draw shows. */
static HRESULT process_into(vb7_t* b, DWORD at, DWORD n, const src_t* s, dev_t* o) {
    fvf_t f;
    if (!fvf_read(b->d.dwFVF, &f) || !f.xyzrhw || at + n > b->d.dwNumVertices || n > 65536) return DDERR_INVALIDPARAMS;
    g_need2 = f.ntex > 1;
    process(o, s, n);
    int nv = (int)n;
    project(o, &nv, 0);
    for (DWORD k = 0; k < n; k++) {
        uint8_t* d = b->p + (size_t)(at + k) * b->stride;
        g_v[k].sx += 0.5f, g_v[k].sy += 0.5f;
        memcpy(d, &g_v[k], 16);
        if (f.col >= 0) memcpy(d + f.col, &g_v[k].color, 4);
        if (f.spec >= 0) memcpy(d + f.spec, &g_v[k].specular, 4);
        if (f.ntex > 0) memcpy(d + f.tex[0], &g_v[k].tu, 8);
        if (f.ntex > 1) memcpy(d + f.tex[1], &g_uv2[k * 2], 8);
    }
    return D3D_OK;
}
static HRESULT WINAPI b7_process(vb7_t* b, DWORD op, DWORD at, DWORD n, vb7_t* from, DWORD first, dev_t* o, DWORD f) {
    src_t s;
    (void)op; (void)f;
    if (!from || first + n > from->d.dwNumVertices || !src_of(from->d.dwFVF, from->p + (size_t)first * from->stride, &s)) return DDERR_INVALIDPARAMS;
    return process_into(b, at, n, &s, o);
}
static int src_strided(DWORD fvf, const D3DDRAWPRIMITIVESTRIDEDDATA* d, src_t* s) {
    fvf_t f;
    if (!fvf_read(fvf, &f)) return 0;
    memset(s, 0, sizeof *s);
    s->xyzrhw = f.xyzrhw, s->ntex = f.ntex;
    s->pos = (const uint8_t*)d->position.lpvData, s->spos = (int)d->position.dwStride;
    if (f.nrm >= 0) s->nrm = (const uint8_t*)d->normal.lpvData, s->snrm = (int)d->normal.dwStride;
    if (f.col >= 0) s->col = (const uint8_t*)d->diffuse.lpvData, s->scol = (int)d->diffuse.dwStride;
    if (f.spec >= 0) s->spec = (const uint8_t*)d->specular.lpvData, s->sspec = (int)d->specular.dwStride;
    for (int i = 0; i < f.ntex; i++)
        s->tex[i] = (const uint8_t*)d->textureCoords[i].lpvData, s->stex[i] = (int)d->textureCoords[i].dwStride, s->tdim[i] = f.tdim[i];
    return 1;
}
static HRESULT WINAPI b7_strided(vb7_t* b, DWORD op, DWORD at, DWORD n, LPD3DDRAWPRIMITIVESTRIDEDDATA d, DWORD fvf, dev_t* o, DWORD f) {
    src_t s;
    (void)op; (void)f;
    return src_strided(fvf, d, &s) ? process_into(b, at, n, &s, o) : DDERR_INVALIDPARAMS;
}

/* ---- IDirect3DDevice7 ---- */
static void caps7(D3DDEVICEDESC7* d) {
    memset(d, 0, sizeof *d);
    d->dwDevCaps = D3DDEVCAPS_FLOATTLVERTEX | D3DDEVCAPS_EXECUTESYSTEMMEMORY | D3DDEVCAPS_TLVERTEXSYSTEMMEMORY | D3DDEVCAPS_TLVERTEXVIDEOMEMORY |
                   D3DDEVCAPS_TEXTUREVIDEOMEMORY | D3DDEVCAPS_TEXTURENONLOCALVIDMEM | D3DDEVCAPS_DRAWPRIMTLVERTEX | D3DDEVCAPS_DRAWPRIMITIVES2 |
                   D3DDEVCAPS_DRAWPRIMITIVES2EX | D3DDEVCAPS_HWRASTERIZATION | D3DDEVCAPS_CANRENDERAFTERFLIP;
    D3DPRIMCAPS* p = &d->dpcTriCaps;
    p->dwSize = sizeof *p;
    p->dwMiscCaps = D3DPMISCCAPS_MASKZ | D3DPMISCCAPS_CULLNONE | D3DPMISCCAPS_CULLCW | D3DPMISCCAPS_CULLCCW;
    p->dwRasterCaps = D3DPRASTERCAPS_DITHER | D3DPRASTERCAPS_ZTEST | D3DPRASTERCAPS_SUBPIXEL | D3DPRASTERCAPS_FOGVERTEX | D3DPRASTERCAPS_FOGTABLE |
                      D3DPRASTERCAPS_MIPMAPLODBIAS | D3DPRASTERCAPS_ZBIAS | D3DPRASTERCAPS_ANISOTROPY | D3DPRASTERCAPS_WFOG | D3DPRASTERCAPS_ZFOG;
    p->dwZCmpCaps = p->dwAlphaCmpCaps = 0xFF;
    p->dwSrcBlendCaps = p->dwDestBlendCaps = 0x7FF;
    p->dwShadeCaps = D3DPSHADECAPS_COLORFLATRGB | D3DPSHADECAPS_COLORGOURAUDRGB | D3DPSHADECAPS_SPECULARFLATRGB | D3DPSHADECAPS_SPECULARGOURAUDRGB |
                     D3DPSHADECAPS_ALPHAFLATBLEND | D3DPSHADECAPS_ALPHAGOURAUDBLEND | D3DPSHADECAPS_FOGFLAT | D3DPSHADECAPS_FOGGOURAUD;
    p->dwTextureCaps = D3DPTEXTURECAPS_PERSPECTIVE | D3DPTEXTURECAPS_ALPHA | D3DPTEXTURECAPS_TRANSPARENCY;
    p->dwTextureFilterCaps = D3DPTFILTERCAPS_NEAREST | D3DPTFILTERCAPS_LINEAR | D3DPTFILTERCAPS_MIPNEAREST | D3DPTFILTERCAPS_MIPLINEAR |
                             D3DPTFILTERCAPS_LINEARMIPNEAREST | D3DPTFILTERCAPS_LINEARMIPLINEAR | D3DPTFILTERCAPS_MINFPOINT | D3DPTFILTERCAPS_MINFLINEAR |
                             D3DPTFILTERCAPS_MIPFPOINT | D3DPTFILTERCAPS_MIPFLINEAR | D3DPTFILTERCAPS_MAGFPOINT | D3DPTFILTERCAPS_MAGFLINEAR;
    p->dwTextureBlendCaps = 0xFF;
    p->dwTextureAddressCaps = D3DPTADDRESSCAPS_WRAP | D3DPTADDRESSCAPS_MIRROR | D3DPTADDRESSCAPS_CLAMP | D3DPTADDRESSCAPS_INDEPENDENTUV;
    d->dpcLineCaps = *p;
    d->dwDeviceRenderBitDepth = DDBD_16 | DDBD_32, d->dwDeviceZBufferBitDepth = DDBD_16;
    d->dwMinTextureWidth = d->dwMinTextureHeight = 1, d->dwMaxTextureWidth = d->dwMaxTextureHeight = 2048;
    d->dwMaxTextureRepeat = 2048, d->dwMaxTextureAspectRatio = 2048, d->dwMaxAnisotropy = 1;
    d->dvGuardBandLeft = d->dvGuardBandTop = -4096, d->dvGuardBandRight = d->dvGuardBandBottom = 4096;
    d->dwFVFCaps = 8;
    d->dwTextureOpCaps = D3DTEXOPCAPS_DISABLE | D3DTEXOPCAPS_SELECTARG1 | D3DTEXOPCAPS_SELECTARG2 | D3DTEXOPCAPS_MODULATE | D3DTEXOPCAPS_MODULATE2X |
                         D3DTEXOPCAPS_MODULATE4X | D3DTEXOPCAPS_ADD | D3DTEXOPCAPS_ADDSIGNED | D3DTEXOPCAPS_ADDSIGNED2X | D3DTEXOPCAPS_SUBTRACT |
                         D3DTEXOPCAPS_ADDSMOOTH | D3DTEXOPCAPS_BLENDDIFFUSEALPHA | D3DTEXOPCAPS_BLENDTEXTUREALPHA | D3DTEXOPCAPS_BLENDCURRENTALPHA;
    d->wMaxTextureBlendStages = d->wMaxSimultaneousTextures = 2;
    d->dwMaxActiveLights = 8, d->dvMaxVertexW = 1e10f;
    d->deviceGUID = IID_IDirect3DHALDevice;
    d->dwVertexProcessingCaps = D3DVTXPCAPS_TEXGEN | D3DVTXPCAPS_MATERIALSOURCE7 | D3DVTXPCAPS_VERTEXFOG | D3DVTXPCAPS_DIRECTIONALLIGHTS |
                                D3DVTXPCAPS_POSITIONALLIGHTS | D3DVTXPCAPS_LOCALVIEWER;
}
static const DDPIXELFORMAT k_fmt7[] = {
    { sizeof(DDPIXELFORMAT), DDPF_RGB, 0, { 16 }, { 0xF800 }, { 0x07E0 }, { 0x001F }, { 0 } },
    { sizeof(DDPIXELFORMAT), DDPF_RGB | DDPF_ALPHAPIXELS, 0, { 16 }, { 0x7C00 }, { 0x03E0 }, { 0x001F }, { 0x8000 } },
    { sizeof(DDPIXELFORMAT), DDPF_RGB | DDPF_ALPHAPIXELS, 0, { 16 }, { 0x0F00 }, { 0x00F0 }, { 0x000F }, { 0xF000 } },
    { sizeof(DDPIXELFORMAT), DDPF_RGB, 0, { 32 }, { 0xFF0000 }, { 0x00FF00 }, { 0x0000FF }, { 0 } },
    { sizeof(DDPIXELFORMAT), DDPF_RGB | DDPF_ALPHAPIXELS, 0, { 32 }, { 0xFF0000 }, { 0x00FF00 }, { 0x0000FF }, { 0xFF000000 } },
};
static HRESULT WINAPI d7_qi(dev_t* o, REFIID r, void** out) {
    if (!memcmp(r, &IID_IDirect3DDevice7, sizeof(GUID))) { o->refs++; *out = o; return D3D_OK; }
    lg("Device7::QueryInterface refused");
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI d7_caps(dev_t* o, LPD3DDEVICEDESC7 d) { (void)o; caps7(d); return D3D_OK; }
static HRESULT WINAPI d7_enumtex(dev_t* o, LPD3DENUMPIXELFORMATSCALLBACK cb, LPVOID ctx) {
    (void)o;
    for (int i = 0; i < 5; i++) { DDPIXELFORMAT f = k_fmt7[i]; if (cb(&f, ctx) == D3DENUMRET_CANCEL) break; }
    return D3D_OK;
}
static HRESULT WINAPI d7_getd3d(dev_t* o, void** d) { (void)o; g_d3d7.refs++; *d = &g_d3d7; return D3D_OK; }
static HRESULT WINAPI d7_clear(dev_t* o, DWORD n, LPD3DRECT r, DWORD f, D3DCOLOR c, D3DVALUE z, DWORD st) {
    const D3DVIEWPORT7* v = &T.vp;
    (void)o; (void)st;
    TRACE("Clear7 %lu rects flags %lX color %08lX z %g, viewport %lu,%lu %lux%lu\n", n, f, c, z, v->dwX, v->dwY, v->dwWidth, v->dwHeight);
    if (!(f & (D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER)) || !frame_3d()) return D3D_OK;
    D3DRECT all = { { (LONG)v->dwX }, { (LONG)v->dwY }, { (LONG)(v->dwX + v->dwWidth) }, { (LONG)(v->dwY + v->dwHeight) } };
    if (!n || !r) n = 1, r = &all;
    for (DWORD i = 0; i < n; i++)
        gpu3d_clear(r[i].x1, r[i].y1, r[i].x2, r[i].y2, (f & D3DCLEAR_TARGET) != 0, c & 0xFFFFFF, (f & D3DCLEAR_ZBUFFER) != 0, z);
    return D3D_OK;
}
static D3DMATRIX* matrix(D3DTRANSFORMSTATETYPE t) {
    return t == D3DTRANSFORMSTATE_WORLD ? &T.world : t == D3DTRANSFORMSTATE_VIEW ? &T.view : t == D3DTRANSFORMSTATE_PROJECTION ? &T.proj :
           t == D3DTRANSFORMSTATE_TEXTURE0 ? &T.tex[0] : t == D3DTRANSFORMSTATE_TEXTURE1 ? &T.tex[1] : NULL;
}
static HRESULT WINAPI d7_setxf(dev_t* o, D3DTRANSFORMSTATETYPE t, LPD3DMATRIX m) {
    D3DMATRIX* d = matrix(t);
    (void)o;
    if (d) *d = *m, T.dirty = 1; else lg("a matrix past stage 1's: not kept");
    return D3D_OK;
}
static HRESULT WINAPI d7_getxf(dev_t* o, D3DTRANSFORMSTATETYPE t, LPD3DMATRIX m) { const D3DMATRIX* d = matrix(t); (void)o; *m = d ? *d : k_ident; return D3D_OK; }
static HRESULT WINAPI d7_mulxf(dev_t* o, D3DTRANSFORMSTATETYPE t, LPD3DMATRIX m) {
    D3DMATRIX* d = matrix(t);
    (void)o;
    if (d) mat_mul(d, m, d), T.dirty = 1;
    return D3D_OK;
}
static HRESULT WINAPI d7_setvp(dev_t* o, LPD3DVIEWPORT7 v) { (void)o; T.vp = *v; return D3D_OK; }
static HRESULT WINAPI d7_getvp(dev_t* o, LPD3DVIEWPORT7 v) { (void)o; *v = T.vp; return D3D_OK; }
static HRESULT WINAPI d7_setmat(dev_t* o, LPD3DMATERIAL7 m) { (void)o; T.mat = *m; return D3D_OK; }
static HRESULT WINAPI d7_getmat(dev_t* o, LPD3DMATERIAL7 m) { (void)o; *m = T.mat; return D3D_OK; }
static HRESULT WINAPI d7_setlight(dev_t* o, DWORD i, LPD3DLIGHT7 l) { (void)o; if (i >= 64) { lg("a light past the 64th"); return DDERR_INVALIDPARAMS; } T.light[i] = *l; return D3D_OK; }
static HRESULT WINAPI d7_getlight(dev_t* o, DWORD i, LPD3DLIGHT7 l) { (void)o; if (i >= 64) return DDERR_INVALIDPARAMS; *l = T.light[i]; return D3D_OK; }
static HRESULT WINAPI d7_lightenable(dev_t* o, DWORD i, BOOL on) { (void)o; if (i >= 64) return DDERR_INVALIDPARAMS; T.lit[i] = on != 0; return D3D_OK; }
static HRESULT WINAPI d7_getlightenable(dev_t* o, DWORD i, BOOL* on) { (void)o; *on = i < 64 && T.lit[i]; return D3D_OK; }
static HRESULT WINAPI d7_setrs(dev_t* o, D3DRENDERSTATETYPE s, DWORD v) {
    if ((unsigned)s < 256) o->rs[s] = v;
    if (s == D3DRENDERSTATE_STENCILENABLE && v) lg("not drawn: stencil");
    if (s == D3DRENDERSTATE_CLIPPLANEENABLE && v) lg("not drawn: user clip planes");
    return D3D_OK;
}
static HRESULT WINAPI d7_dp(dev_t* o, D3DPRIMITIVETYPE t, DWORD f, LPVOID v, DWORD n, DWORD fl) {
    src_t s;
    (void)fl;
    return src_of(f, v, &s) ? draw7(o, t, &s, n, NULL, 0) : DDERR_INVALIDPARAMS;
}
static HRESULT WINAPI d7_dip(dev_t* o, D3DPRIMITIVETYPE t, DWORD f, LPVOID v, DWORD n, LPWORD ix, DWORD ni, DWORD fl) {
    src_t s;
    (void)fl;
    return src_of(f, v, &s) ? draw7(o, t, &s, n, ix, ni) : DDERR_INVALIDPARAMS;
}
static HRESULT WINAPI d7_dps(dev_t* o, D3DPRIMITIVETYPE t, DWORD f, LPD3DDRAWPRIMITIVESTRIDEDDATA v, DWORD n, DWORD fl) {
    src_t s;
    (void)fl;
    return src_strided(f, v, &s) ? draw7(o, t, &s, n, NULL, 0) : DDERR_INVALIDPARAMS;
}
static HRESULT WINAPI d7_dips(dev_t* o, D3DPRIMITIVETYPE t, DWORD f, LPD3DDRAWPRIMITIVESTRIDEDDATA v, DWORD n, LPWORD ix, DWORD ni, DWORD fl) {
    src_t s;
    (void)fl;
    return src_strided(f, v, &s) ? draw7(o, t, &s, n, ix, ni) : DDERR_INVALIDPARAMS;
}
static HRESULT WINAPI d7_dpvb(dev_t* o, D3DPRIMITIVETYPE t, vb7_t* b, DWORD first, DWORD n, DWORD fl) {
    src_t s;
    (void)fl;
    if (!b || first + n > b->d.dwNumVertices || !src_of(b->d.dwFVF, b->p + (size_t)first * b->stride, &s)) return DDERR_INVALIDPARAMS;
    return draw7(o, t, &s, n, NULL, 0);
}
static HRESULT WINAPI d7_dipvb(dev_t* o, D3DPRIMITIVETYPE t, vb7_t* b, DWORD first, DWORD n, LPWORD ix, DWORD ni, DWORD fl) {
    src_t s;
    (void)fl;
    if (!b || first + n > b->d.dwNumVertices || !src_of(b->d.dwFVF, b->p + (size_t)first * b->stride, &s)) return DDERR_INVALIDPARAMS;
    return draw7(o, t, &s, n, ix, ni);
}
/* Each sphere against the view's six sides: D3DSTATUS_CLIPINTERSECTION* bits as Direct3D gives them. */
static HRESULT WINAPI d7_sphere(dev_t* o, LPD3DVECTOR c, LPD3DVALUE r, DWORD n, DWORD f, LPDWORD res) {
    D3DMATRIX wv, m;
    (void)o; (void)f;
    mat_mul(&wv, &T.world, &T.view), mat_mul(&m, &wv, &T.proj);
    const float pl[6][4] = { { m._14 + m._11, m._24 + m._21, m._34 + m._31, m._44 + m._41 }, { m._14 - m._11, m._24 - m._21, m._34 - m._31, m._44 - m._41 },
                             { m._14 - m._12, m._24 - m._22, m._34 - m._32, m._44 - m._42 }, { m._14 + m._12, m._24 + m._22, m._34 + m._32, m._44 + m._42 },
                             { m._13, m._23, m._33, m._43 }, { m._14 - m._13, m._24 - m._23, m._34 - m._33, m._44 - m._43 } };
    for (DWORD i = 0; i < n; i++) {
        const float* p = (const float*)&c[i];
        res[i] = 0;
        for (int k = 0; k < 6; k++) {
            float d = dot3(pl[k], p) + pl[k][3], l = len3(pl[k]) * r[i];
            if (d < -l) res[i] |= (DWORD)(D3DSTATUS_CLIPUNIONLEFT | D3DSTATUS_CLIPINTERSECTIONLEFT) << k;
            else if (d < l) res[i] |= (DWORD)D3DSTATUS_CLIPUNIONLEFT << k;
        }
    }
    return D3D_OK;
}
static HRESULT WINAPI d7_gettex(dev_t* o, DWORD s, void** t) {
    IDirectDrawSurface4* x = s < 2 ? (IDirectDrawSurface4*)o->tex[s] : NULL;
    if (x) x->lpVtbl->AddRef(x);
    *t = x;
    return D3D_OK;
}
static HRESULT WINAPI d7_settss(dev_t* o, DWORD s, D3DTEXTURESTAGESTATETYPE t, DWORD v) {
    if (s < 2 && (unsigned)t < 32) o->tss[s][t] = v;
    if (s < 2 && t == D3DTSS_ADDRESS) o->tss[s][D3DTSS_ADDRESSU] = o->tss[s][D3DTSS_ADDRESSV] = v;
    if (s >= 2 && t == D3DTSS_COLOROP && v != D3DTOP_DISABLE) lg("not drawn: stage 2's color op or later");
    return D3D_OK;
}
static HRESULT WINAPI d7_block1(dev_t* o, void* a) { (void)o; (void)a; UNANSWERED("Device7's state blocks"); return DDERR_UNSUPPORTED; }
static HRESULT WINAPI d7_block0(dev_t* o) { (void)o; UNANSWERED("Device7's state blocks"); return DDERR_UNSUPPORTED; }
static HRESULT WINAPI d7_block2(dev_t* o, DWORD t, LPDWORD h) { (void)o; (void)t; (void)h; UNANSWERED("Device7's state blocks"); return DDERR_UNSUPPORTED; }
static HRESULT WINAPI d7_preload(dev_t* o, void* s) { (void)o; (void)s; return D3D_OK; }
static HRESULT WINAPI d7_load(dev_t* o, IDirectDrawSurface4* d, LPPOINT p, IDirectDrawSurface4* s, LPRECT r, DWORD f) {
    RECT to = { 0 };
    (void)o; (void)f;
    if (p && r) SetRect(&to, p->x, p->y, p->x + r->right - r->left, p->y + r->bottom - r->top);
    return d->lpVtbl->Blt(d, p && r ? &to : NULL, s, r, DDBLT_WAIT, NULL);   /* the top level; gpu3d makes the others */
}
static HRESULT WINAPI d7_plane(dev_t* o, DWORD i, D3DVALUE* p) { (void)o; (void)i; (void)p; return D3D_OK; }
static HRESULT WINAPI d7_info(dev_t* o, DWORD id, LPVOID p, DWORD n) { (void)o; (void)id; (void)p; (void)n; return S_FALSE; }

/* ---- IDirect3D7 ---- */
static HRESULT WINAPI x7_qi(void* o, REFIID r, void** out) {
    if (!memcmp(r, &IID_IDirect3D7, sizeof(GUID))) { g_d3d7.refs++; *out = o; return D3D_OK; }
    lg("IDirect3D7::QueryInterface refused");
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI x7_addref(void* o) { (void)o; return ++g_d3d7.refs; }
static ULONG WINAPI x7_release(void* o) { (void)o; return g_d3d7.refs > 0 ? --g_d3d7.refs : 0; }
static HRESULT WINAPI x7_enum(void* o, LPD3DENUMDEVICESCALLBACK7 cb, LPVOID ctx) {
    static char desc[] = "Direct3D HAL", name[] = "Direct3D HAL";
    D3DDEVICEDESC7 d;
    (void)o;
    caps7(&d);
    cb(desc, name, &d, ctx);
    return D3D_OK;
}
static HRESULT WINAPI x7_dev(void* o, REFCLSID id, LPDIRECTDRAWSURFACE7 s, LPDIRECT3DDEVICE7* out) {
    DDSURFACEDESC2 t;
    float one = 1;
    (void)o;
    dev_t* d = (dev_t*)calloc(1, sizeof *d);
    if (!d || !s) return DDERR_INVALIDPARAMS;
    d->vt = (const IDirect3DDevice3Vtbl*)&g_dev7_vt, d->refs = 1, d->guid = *id;
    d->rs[D3DRENDERSTATE_TEXTUREPERSPECTIVE] = 1;
    d->rs[D3DRENDERSTATE_ZENABLE] = 1, d->rs[D3DRENDERSTATE_ZWRITEENABLE] = 1, d->rs[D3DRENDERSTATE_ZFUNC] = D3DCMP_LESSEQUAL;
    d->rs[D3DRENDERSTATE_SHADEMODE] = D3DSHADE_GOURAUD, d->rs[D3DRENDERSTATE_CULLMODE] = D3DCULL_CCW;
    d->rs[D3DRENDERSTATE_SRCBLEND] = D3DBLEND_ONE, d->rs[D3DRENDERSTATE_DESTBLEND] = D3DBLEND_ZERO, d->rs[D3DRENDERSTATE_ALPHAFUNC] = D3DCMP_ALWAYS;
    d->rs[D3DRENDERSTATE_LIGHTING] = d->rs[D3DRENDERSTATE_COLORVERTEX] = d->rs[D3DRENDERSTATE_LOCALVIEWER] = d->rs[D3DRENDERSTATE_CLIPPING] = 1;
    d->rs[D3DRENDERSTATE_DIFFUSEMATERIALSOURCE] = D3DMCS_COLOR1, d->rs[D3DRENDERSTATE_SPECULARMATERIALSOURCE] = D3DMCS_COLOR2;
    d->rs[D3DRENDERSTATE_TEXTUREFACTOR] = 0xFFFFFFFF;
    memcpy(&d->rs[D3DRENDERSTATE_FOGTABLEEND], &one, 4), memcpy(&d->rs[D3DRENDERSTATE_FOGTABLEDENSITY], &one, 4);
    for (int i = 0; i < 2; i++) {
        d->tss[i][D3DTSS_COLOROP] = i ? D3DTOP_DISABLE : D3DTOP_MODULATE, d->tss[i][D3DTSS_ALPHAOP] = i ? D3DTOP_DISABLE : D3DTOP_SELECTARG1;
        d->tss[i][D3DTSS_COLORARG1] = d->tss[i][D3DTSS_ALPHAARG1] = D3DTA_TEXTURE;
        d->tss[i][D3DTSS_COLORARG2] = d->tss[i][D3DTSS_ALPHAARG2] = D3DTA_CURRENT;
        d->tss[i][D3DTSS_TEXCOORDINDEX] = (DWORD)i;
        d->tss[i][D3DTSS_ADDRESSU] = d->tss[i][D3DTSS_ADDRESSV] = D3DTADDRESS_WRAP;
        d->tss[i][D3DTSS_MAGFILTER] = D3DTFG_POINT, d->tss[i][D3DTSS_MINFILTER] = D3DTFN_POINT, d->tss[i][D3DTSS_MIPFILTER] = D3DTFP_NONE;
    }
    memset(&T, 0, sizeof T);
    T.world = T.view = T.proj = T.tex[0] = T.tex[1] = k_ident, T.dirty = 1;
    g_target = (IDirectDrawSurface4*)s;
    hook_surface(g_target);
    if (desc_of(g_target, &t) >= 0) T.vp.dwWidth = t.dwWidth, T.vp.dwHeight = t.dwHeight;
    T.vp.dvMaxZ = 1;
    fprintf(stderr, "[d3d7] Direct3D 7 on gpu3d: a device on a %lux%lu target\n", T.vp.dwWidth, T.vp.dwHeight);
    *out = (LPDIRECT3DDEVICE7)d;
    return D3D_OK;
}
static HRESULT WINAPI x7_vb(void* o, LPD3DVERTEXBUFFERDESC d, LPDIRECT3DVERTEXBUFFER7* out, DWORD f) {
    fvf_t v;
    (void)o; (void)f;
    if (!fvf_read(d->dwFVF, &v) || !d->dwNumVertices || d->dwNumVertices > 65535) return DDERR_INVALIDPARAMS;   /* Direct3D 7's most */
    vb7_t* b = (vb7_t*)calloc(1, sizeof *b);
    if (!b || !(b->p = (uint8_t*)calloc(d->dwNumVertices, (size_t)v.stride))) { free(b); return DDERR_OUTOFMEMORY; }
    b->vt = &g_vb7_vt, b->refs = 1, b->d = *d, b->stride = (DWORD)v.stride;
    *out = (LPDIRECT3DVERTEXBUFFER7)b;
    return D3D_OK;
}
static HRESULT WINAPI x7_zfmt(void* o, REFCLSID id, LPD3DENUMPIXELFORMATSCALLBACK cb, LPVOID ctx) {
    DDPIXELFORMAT f = { sizeof f, DDPF_ZBUFFER, 0, { 16 }, { 0 }, { 0xFFFF }, { 0 }, { 0 } };
    (void)o; (void)id;
    cb(&f, ctx);
    return D3D_OK;
}
static HRESULT WINAPI x7_evict(void* o) { (void)o; return D3D_OK; }

static void* d3d7_object(void) {
    IDirect3DVertexBuffer7Vtbl* b = &g_vb7_vt;
    b->QueryInterface = (void*)b7_qi, b->AddRef = (void*)b7_addref, b->Release = (void*)b7_release, b->Lock = (void*)b7_lock;
    b->Unlock = (void*)b7_unlock, b->ProcessVertices = (void*)b7_process, b->GetVertexBufferDesc = (void*)b7_desc;
    b->Optimize = (void*)b7_opt, b->ProcessVerticesStrided = (void*)b7_strided;

    IDirect3D7Vtbl* x = &g_x7_vt;
    x->QueryInterface = (void*)x7_qi, x->AddRef = (void*)x7_addref, x->Release = (void*)x7_release, x->EnumDevices = (void*)x7_enum;
    x->CreateDevice = (void*)x7_dev, x->CreateVertexBuffer = (void*)x7_vb, x->EnumZBufferFormats = (void*)x7_zfmt, x->EvictManagedTextures = (void*)x7_evict;

    IDirect3DDevice7Vtbl* d = &g_dev7_vt;
    d->QueryInterface = (void*)d7_qi, d->AddRef = (void*)d_addref, d->Release = (void*)d_release, d->GetCaps = (void*)d7_caps;
    d->EnumTextureFormats = (void*)d7_enumtex, d->BeginScene = (void*)d_begin, d->EndScene = (void*)d_end, d->GetDirect3D = (void*)d7_getd3d;
    d->SetRenderTarget = (void*)d_settarget, d->GetRenderTarget = (void*)d_gettarget, d->Clear = (void*)d7_clear;
    d->SetTransform = (void*)d7_setxf, d->GetTransform = (void*)d7_getxf, d->SetViewport = (void*)d7_setvp, d->MultiplyTransform = (void*)d7_mulxf;
    d->GetViewport = (void*)d7_getvp, d->SetMaterial = (void*)d7_setmat, d->GetMaterial = (void*)d7_getmat, d->SetLight = (void*)d7_setlight;
    d->GetLight = (void*)d7_getlight, d->SetRenderState = (void*)d7_setrs, d->GetRenderState = (void*)d_getrs;
    d->BeginStateBlock = (void*)d7_block0, d->EndStateBlock = (void*)d7_block1, d->PreLoad = (void*)d7_preload;
    d->DrawPrimitive = (void*)d7_dp, d->DrawIndexedPrimitive = (void*)d7_dip, d->SetClipStatus = (void*)d_setclip, d->GetClipStatus = (void*)d_getclip;
    d->DrawPrimitiveStrided = (void*)d7_dps, d->DrawIndexedPrimitiveStrided = (void*)d7_dips;
    d->DrawPrimitiveVB = (void*)d7_dpvb, d->DrawIndexedPrimitiveVB = (void*)d7_dipvb, d->ComputeSphereVisibility = (void*)d7_sphere;
    d->GetTexture = (void*)d7_gettex, d->SetTexture = (void*)d_settex, d->GetTextureStageState = (void*)d_gettss, d->SetTextureStageState = (void*)d7_settss;
    d->ValidateDevice = (void*)d_validate, d->ApplyStateBlock = (void*)d7_block1, d->CaptureStateBlock = (void*)d7_block1;
    d->DeleteStateBlock = (void*)d7_block1, d->CreateStateBlock = (void*)d7_block2, d->Load = (void*)d7_load;
    d->LightEnable = (void*)d7_lightenable, d->GetLightEnable = (void*)d7_getlightenable, d->SetClipPlane = (void*)d7_plane;
    d->GetClipPlane = (void*)d7_plane, d->GetInfo = (void*)d7_info;

    g_d3d7.vt = x, g_d3d7.refs++;
    return &g_d3d7;
}
