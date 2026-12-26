/*
 * gpu3d.c - gpu3d.h on Direct3D 11 (Windows).
 *
 * The device is made without a window (the presenter's way), on the
 * high-performance adapter when DXGI 1.6 can name one, else the default, else
 * WARP. A window gets a swap chain from the device's own factory (flip model,
 * Alt+Enter the title's); offscreen, the picture is a texture of our own.
 *
 * The 3D target is the size of the 3D on the back buffer (the picture, or
 * wider for Hor+), multisampled. Vertices come in the game's coordinates with
 * Direct3D 3-9's pixel centers (integer coordinates); the vertex shader adds
 * half a pixel and scales to the target, and divides by rhw so textures are
 * perspective-correct. Colors and depth are interpolated in screen space, as
 * the cards of the day did (and the software rasterizers titles had before).
 * The fixed-function pixel pipeline (texture blend, color key, specular,
 * vertex fog, alpha test) is one pixel shader; alpha blending and the depth
 * test are state objects made once per combination. The target's alpha stays
 * 1 (color writes only): a 16-bit target of the day had no alpha, so
 * D3DBLEND_DESTALPHA was 1.
 *
 * Textures are converted to BGRA8 as raster.c-style software paths did
 * (each channel to 0..255 by its mask), with a full mip chain for the
 * trilinear and anisotropic filters. A color-keyed texture without alpha
 * keeps the key in its alpha, and its keyed texels take their neighbors'
 * color, so bilinear filtering draws no dark fringe.
 *
 * The 2D (gpu3d_present) is premultiplied: a hole is (0,0,0,0), so filtered
 * scaling blends a HUD's edges into the 3D instead of into black. The shaders
 * are the presenter's (runtime/present/present_d3d.c, Gunman Chronicles'
 * sharp-bilinear and CRT), and X-Wing's gpu.c (xwing-recomp) is where the
 * layering began.
 */
#define COBJMACROS
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <windows.h>
#include <d3d11.h>
#include <dxgi1_6.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gpu3d.h"

gpu3d_settings g_gpu3d = { GPU3D_SHARP, GPU3D_FILTER_ANISOTROPIC, 4, 0, 0 };

typedef HRESULT (WINAPI *compile_fn)(LPCVOID, SIZE_T, LPCSTR, const void*, void*, LPCSTR, LPCSTR,
                                     UINT, UINT, ID3DBlob**, ID3DBlob**);

static const char k_hlsl[] =
/* ---- the 2D: a quad over the picture's rectangle ---- */
"Texture2D t0 : register(t0);\n"
"SamplerState s_lin : register(s0);\n"
"SamplerState s_pt : register(s1);\n"
"cbuffer Q : register(b0) { float2 src; float2 dst; int mode; int over; int2 qpad; };\n"
"struct QV { float4 pos : SV_Position; float2 uv : TEXCOORD0; };\n"
"QV vs_quad(uint id : SV_VertexID) {\n"
"  QV o; float2 p = float2((id << 1) & 2, id & 2);\n"
"  o.pos = float4(p * float2(2, -2) + float2(-1, 1), 0, 1); o.uv = p; return o;\n"
"}\n"
"float4 sharp(float2 uv) {\n"
"  float2 scale = max(dst / src, 1.0);\n"
"  float2 texel = uv * src, fl = floor(texel), c = frac(texel) - 0.5;\n"
"  float2 range = 0.5 - 0.5 / scale;\n"
"  float2 f = (c - clamp(c, -range, range)) * scale + 0.5;\n"
"  return t0.Sample(s_lin, (fl + f) / src);\n"
"}\n"
"float4 ps_quad(QV i) : SV_Target {\n"
"  float4 c = mode == 1 ? t0.Sample(s_lin, i.uv) : (mode >= 3 ? t0.Sample(s_pt, i.uv) : sharp(i.uv));\n"
"  if (mode == 2) {\n"                                  /* CRT: scanlines + an aperture grille, faded in 1.5x..3x */
"    float k = saturate((dst.y / src.y - 1.5) / 1.5);\n"
"    float d = frac(i.uv.y * src.y) - 0.5;\n"
"    float beam = lerp(1.0, exp(-d * d * 8.0) * 1.6, k);\n"
"    uint m = (uint)i.pos.x % 3u;\n"
"    float3 mask = m == 0u ? float3(1.25, 0.87, 0.87) : m == 1u ? float3(0.87, 1.25, 0.87) : float3(0.87, 0.87, 1.25);\n"
"    c.rgb *= beam * lerp(float3(1, 1, 1), mask, k);\n"
"  }\n"
"  return over ? c : float4(c.rgb, 1);\n"           /* over the 3D: premultiplied, holes 0 */
"}\n"
/* gpu3d_depth: the depth at the middle of each of the game's pixels (src: the
 * 3D's scale, dst: its offset, in the target's pixels) */
"Texture2D<float> z1 : register(t0);\n"
"Texture2DMS<float> zms : register(t0);\n"
"float ps_z1(QV i) : SV_Target { return z1.Load(int3(i.pos.xy * src + dst, 0)); }\n"
"float ps_zms(QV i) : SV_Target { return zms.Load(int2(i.pos.xy * src + dst), 0); }\n"
/* ---- the 3D: D3DTLVERTEX triangles, the fixed-function pixel pipeline ---- */
"Texture2D tex : register(t1);\n"
"SamplerState s_tex : register(s2);\n"
"Texture2D tex2 : register(t2);\n"
"SamplerState s_tex2 : register(s3);\n"
"cbuffer S : register(b1) {\n"
"  float4 fogcol; float4 xform;\n"
"  int texon; int texop; int texalpha; int ckey;\n"
"  int spec; int fog; int atest; int afunc;\n"
"  float aref; int flat; int persp; int gain;\n"
"  int op2; int a1_2; int a2_2; int aop2;\n"            /* stage 1: D3DTOP_*, D3DTA_* */
"  int aa1_2; int aa2_2; int texon2; int tex2alpha;\n"
"};\n"
"struct VI { float4 p : POSITION; float4 c : COLOR0; float4 s : COLOR1; float2 t : TEXCOORD0; float2 t2 : TEXCOORD1; };\n"
"struct VO {\n"
"  float4 p : SV_Position;\n"
"  noperspective float4 c : COLOR0; noperspective float4 s : COLOR1;\n"
"  nointerpolation float4 cf : COLOR2; nointerpolation float4 sf : COLOR3;\n"
"  float2 t : TEXCOORD0; noperspective float2 ta : TEXCOORD1;\n"
"  float2 t2 : TEXCOORD2; noperspective float2 ta2 : TEXCOORD3;\n"
"};\n"
"VO vs_tl(VI i) {\n"
"  VO o;\n"
"  float w = i.p.w > 1e-9 ? 1.0 / i.p.w : 1.0;\n"
"  o.p = float4(((i.p.x + 0.5) * xform.x + xform.y) * w, ((i.p.y + 0.5) * xform.z + xform.w) * w, saturate(i.p.z) * w, w);\n"
"  o.c = i.c; o.s = i.s; o.cf = i.c; o.sf = i.s; o.t = i.t; o.ta = i.t; o.t2 = i.t2; o.ta2 = i.t2;\n"
"  return o;\n"
"}\n"
/* a stage's argument (D3DTA_*: diffuse 0, current 1, texture 2, specular 4; complement 0x10, alpha 0x20) */
"float4 targ(int a, float4 d, float4 cur, float4 t, float4 sp) {\n"
"  int s = a & 15;\n"
"  float4 v = s == 0 ? d : s == 2 ? t : s == 4 ? sp : cur;\n"
"  if (a & 0x10) v = 1.0 - v;\n"
"  if (a & 0x20) v = v.aaaa;\n"
"  return v;\n"
"}\n"
/* a stage's operation (D3DTOP_*) on its two arguments */
"float4 top(int op, float4 a, float4 b, float4 d, float4 cur, float4 t) {\n"
"  if (op == 2) return a;\n"
"  if (op == 3) return b;\n"
"  if (op == 4) return a * b;\n"
"  if (op == 5) return 2 * a * b;\n"
"  if (op == 6) return 4 * a * b;\n"
"  if (op == 7) return a + b;\n"
"  if (op == 8) return a + b - 0.5;\n"
"  if (op == 9) return 2 * (a + b - 0.5);\n"
"  if (op == 10) return a - b;\n"
"  if (op == 11) return a + b - a * b;\n"
"  if (op == 12) return lerp(b, a, d.a);\n"
"  if (op == 13) return lerp(b, a, t.a);\n"
"  if (op == 15) return a + b * (1 - t.a);\n"
"  if (op == 16) return lerp(b, a, cur.a);\n"
"  return a * b;\n"
"}\n"
"bool cmp(int f, float a, float b) {\n"
"  return f == 1 ? false : f == 2 ? a < b : f == 3 ? a == b : f == 4 ? a <= b : f == 5 ? a > b :\n"
"         f == 6 ? a != b : f == 7 ? a >= b : true;\n"
"}\n"
"float4 ps_tl(VO i) : SV_Target {\n"
"  float4 c = flat ? i.cf : i.c, sp = flat ? i.sf : i.s;\n"
"  if (texon) {\n"
"    float4 t = tex.Sample(s_tex, persp ? i.t : i.ta);\n"
"    if (ckey && t.a < 0.5) discard;\n"
"    float ta = texalpha ? t.a : 1.0;\n"
"    if (texop == 1 || texop == 7) c = float4(t.rgb, ta);\n"           /* DECAL, COPY */
"    else if (texop == 3) c = float4(lerp(c.rgb, t.rgb, ta), c.a);\n"  /* DECALALPHA */
"    else if (texop == 4) c = c * float4(t.rgb, ta);\n"                 /* MODULATEALPHA */
"    else if (texop == 8) c = float4(saturate(c.rgb + t.rgb), c.a);\n"  /* ADD */
"    else c = float4(c.rgb * t.rgb, texalpha ? t.a : c.a);\n"          /* MODULATE */
"  }\n"
"  if (gain > 1) c.rgb = saturate(c.rgb * gain);\n"                  /* stage 0's MODULATE2X, 4X */
"  if (op2 > 1) {\n"                                                   /* stage 1 over stage 0's result */
"    float4 d = flat ? i.cf : i.c, s1 = flat ? i.sf : i.s;\n"
"    float4 t2 = texon2 ? tex2.Sample(s_tex2, persp ? i.t2 : i.ta2) : float4(1, 1, 1, 1);\n"
"    if (texon2 && !tex2alpha) t2.a = 1;\n"
"    float4 r = top(op2, targ(a1_2, d, c, t2, s1), targ(a2_2, d, c, t2, s1), d, c, t2);\n"
"    float ra = aop2 > 1 ? top(aop2, targ(aa1_2, d, c, t2, s1), targ(aa2_2, d, c, t2, s1), d, c, t2).a : c.a;\n"
"    c = saturate(float4(r.rgb, ra));\n"
"  }\n"
"  if (spec) c.rgb = saturate(c.rgb + sp.rgb);\n"
"  if (fog) c.rgb = lerp(fogcol.rgb, c.rgb, sp.a);\n"                  /* vertex fog: 1 is no fog */
"  if (atest && !cmp(afunc, round(c.a * 255.0), aref)) discard;\n"
"  return c;\n"
"}\n";

struct gpu3d_tex {
    ID3D11Texture2D* t;
    ID3D11ShaderResourceView* srv;
    uint32_t version;
    int w, h, alpha, keyed;
};

#define MAXV 65536
#define MAXI (65536 * 3)
#define NSAMP 5   /* by GPU3D_FILTER_* (GAME is resolved to NEAREST or BILINEAR) x 3 addressings */
enum { CULL_NONE = 1, CULL_CW, CULL_CCW };   /* D3DCULL_* */

static struct {
    int ok, failed, offscreen;
    HWND wnd;
    char adapter[128];
    ID3D11Device* dev;
    ID3D11DeviceContext* ctx;
    IDXGISwapChain* sc;
    ID3D11Texture2D* bb;                    /* the picture: the swap chain's buffer, or ours offscreen */
    ID3D11RenderTargetView* bb_rtv;
    int bw, bh;
    ID3D11VertexShader *vs_quad, *vs_tl;
    ID3D11PixelShader *ps_quad, *ps_tl;
    ID3D11InputLayout* layout;
    ID3D11Buffer *cb_q, *cb_s, *vb, *ib, *vb2;   /* vb2: stage 1's coordinates, beside vb's vertices */
    int vpos, ipos;                          /* the rings' next free vertex and index */
    ID3D11SamplerState *s_lin, *s_pt, *s_tex[NSAMP][3][3];   /* filter, across, down */
    ID3D11RasterizerState* rs[4][2];         /* cull mode (D3DCULL_*) x multisampled */
    ID3D11BlendState *bs_opaque, *bs_over, *bs_none;
    ID3D11BlendState* bs[2][16][16];
    ID3D11DepthStencilState *ds[2][2][9], *ds_off;
    /* the 2D: over the 3D, and under it */
    ID3D11Texture2D *t2d[2];
    ID3D11ShaderResourceView* s2d[2];
    int w2d[2], h2d[2];
    uint32_t* px;
    size_t px_n;
    uint8_t* hole[2];   /* a layer's rows that are all holes in its texture (upload_rows) */
    int hole_n[2];      /* how many rows that is known for; 0: nothing */
    /* the 3D target */
    ID3D11Texture2D *t3d, *t3d_res, *t3d_z;
    ID3D11RenderTargetView* rtv3d;
    ID3D11DepthStencilView* dsv3d;
    ID3D11ShaderResourceView* srv3d;         /* twice the size (ss): to scale it down */
    ID3D11ShaderResourceView* zsrv;
    ID3D11PixelShader* ps_z[2];              /* one sample, multisampled */
    /* gpu3d_depth: its target, the copy to read, and what was read */
    ID3D11Texture2D *tz, *tz_stage;
    ID3D11RenderTargetView* rtvz;
    float* z;
    int zw, zh, z_asked, z_in;
    int w3d, h3d, ms3d, ss3d;                /* its size (ss3d times the picture's), samples */
    int gw, gh;
    float wide;
    RECT pic, r3d;
    int began, last_began;
    float xform[4];
    /* reading the picture back */
    ID3D11Texture2D* stage;
    uint32_t* rb;
    int rbw, rbh;
    volatile LONG shot_due;
    char shot_path[MAX_PATH];
} G = { 0 };

#define RELEASE(p, kind) do { if (p) { kind##_Release(p); (p) = NULL; } } while (0)

static int fail(const char* what, HRESULT hr) {
    fprintf(stderr, "[gpu3d] Direct3D 11 unavailable (%s, 0x%08lX)\n", what, (unsigned long)hr);
    G.failed = 1;
    return 0;
}

int gpu3d_ready(void) { return G.ok; }
const char* gpu3d_adapter(void) { return G.adapter; }

/* ---- the device ------------------------------------------------------------ */

static void name_adapter(IDXGIAdapter* a) {
    DXGI_ADAPTER_DESC d;
    if (a && SUCCEEDED(IDXGIAdapter_GetDesc(a, &d)))
        WideCharToMultiByte(CP_UTF8, 0, d.Description, -1, G.adapter, sizeof G.adapter, NULL, NULL);
}

/* The high-performance adapter (a laptop's discrete GPU; a VM's passed-through
 * card rather than its virtual display), if DXGI 1.6 can name it. */
static IDXGIAdapter* fast_adapter(void) {
    typedef HRESULT (WINAPI *cf_fn)(REFIID, void**);
    HMODULE dx = GetModuleHandleA("dxgi.dll");
    cf_fn create = dx ? (cf_fn)GetProcAddress(dx, "CreateDXGIFactory1") : NULL;
    IDXGIFactory6* f6 = NULL;
    IDXGIAdapter* a = NULL;
    if (!create || FAILED(create(&IID_IDXGIFactory6, (void**)&f6))) return NULL;
    if (FAILED(IDXGIFactory6_EnumAdapterByGpuPreference(f6, 0, DXGI_GPU_PREFERENCE_HIGH_PERFORMANCE,
                                                        &IID_IDXGIAdapter, (void**)&a)))
        a = NULL;
    IDXGIFactory6_Release(f6);
    return a;
}

static int make_device(void) {
    D3D_FEATURE_LEVEL fl[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0 };
    const char* drv = getenv("GPU3D_DRIVER");
    int warp = drv && !_stricmp(drv, "warp");
    HRESULT hr = E_FAIL;
    LoadLibraryA("dxgi.dll");
    if (!warp) {
        IDXGIAdapter* a = drv && !_stricmp(drv, "default") ? NULL : fast_adapter();
        hr = D3D11CreateDevice(a, a ? D3D_DRIVER_TYPE_UNKNOWN : D3D_DRIVER_TYPE_HARDWARE, NULL, 0, fl, 3,
                               D3D11_SDK_VERSION, &G.dev, NULL, &G.ctx);
        if (FAILED(hr) && a)
            hr = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, fl, 3, D3D11_SDK_VERSION, &G.dev, NULL, &G.ctx);
        if (a) IDXGIAdapter_Release(a);
    }
    if (FAILED(hr))
        hr = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_WARP, NULL, 0, fl, 3, D3D11_SDK_VERSION, &G.dev, NULL, &G.ctx);
    if (FAILED(hr)) return fail("D3D11CreateDevice", hr);
    IDXGIDevice* xd = NULL;
    IDXGIAdapter* a = NULL;
    if (SUCCEEDED(ID3D11Device_QueryInterface(G.dev, &IID_IDXGIDevice, (void**)&xd))) {
        if (SUCCEEDED(IDXGIDevice_GetAdapter(xd, &a))) { name_adapter(a); IDXGIAdapter_Release(a); }
        IDXGIDevice_Release(xd);
    }
    return 1;
}

static ID3DBlob* compile(compile_fn fn, const char* entry, const char* target) {
    ID3DBlob *b = NULL, *err = NULL;
    HRESULT hr = fn(k_hlsl, sizeof k_hlsl - 1, "gpu3d", NULL, NULL, entry, target, 0, 0, &b, &err);
    if (FAILED(hr)) {
        fprintf(stderr, "[gpu3d] %s: %s\n", entry, err ? (const char*)ID3D10Blob_GetBufferPointer(err) : "?");
        if (err) ID3D10Blob_Release(err);
        return NULL;
    }
    return b;
}

static ID3D11SamplerState* sampler(D3D11_FILTER f, D3D11_TEXTURE_ADDRESS_MODE a, D3D11_TEXTURE_ADDRESS_MODE v, int aniso, float maxlod) {
    D3D11_SAMPLER_DESC d = { f, a, v, a, 0, (UINT)aniso, D3D11_COMPARISON_NEVER, { 0 }, 0, maxlod };
    ID3D11SamplerState* s = NULL;
    ID3D11Device_CreateSamplerState(G.dev, &d, &s);
    return s;
}

static ID3D11Buffer* buffer(UINT size, UINT bind) {
    D3D11_BUFFER_DESC d = { size, D3D11_USAGE_DYNAMIC, bind, D3D11_CPU_ACCESS_WRITE, 0, 0 };
    ID3D11Buffer* b = NULL;
    ID3D11Device_CreateBuffer(G.dev, &d, NULL, &b);
    return b;
}

static int make_pipeline(void) {
    HMODULE dc = LoadLibraryA("d3dcompiler_47.dll");
    compile_fn fn = dc ? (compile_fn)GetProcAddress(dc, "D3DCompile") : NULL;
    if (!fn) return fail("d3dcompiler_47.dll", 0);
    ID3DBlob *vq = compile(fn, "vs_quad", "vs_4_0"), *pq = compile(fn, "ps_quad", "ps_4_0"),
             *vt = compile(fn, "vs_tl", "vs_4_0"), *pt = compile(fn, "ps_tl", "ps_4_0"),
             *pz1 = compile(fn, "ps_z1", "ps_4_0"), *pzm = compile(fn, "ps_zms", "ps_4_1");
    if (!vq || !pq || !vt || !pt) return fail("shaders", 0);
    ID3D11Device_CreateVertexShader(G.dev, ID3D10Blob_GetBufferPointer(vq), ID3D10Blob_GetBufferSize(vq), NULL, &G.vs_quad);
    ID3D11Device_CreatePixelShader(G.dev, ID3D10Blob_GetBufferPointer(pq), ID3D10Blob_GetBufferSize(pq), NULL, &G.ps_quad);
    ID3D11Device_CreateVertexShader(G.dev, ID3D10Blob_GetBufferPointer(vt), ID3D10Blob_GetBufferSize(vt), NULL, &G.vs_tl);
    ID3D11Device_CreatePixelShader(G.dev, ID3D10Blob_GetBufferPointer(pt), ID3D10Blob_GetBufferSize(pt), NULL, &G.ps_tl);
    /* a level 10.0 device takes no ps_4_1: no depth to read there */
    if (pz1) ID3D11Device_CreatePixelShader(G.dev, ID3D10Blob_GetBufferPointer(pz1), ID3D10Blob_GetBufferSize(pz1), NULL, &G.ps_z[0]);
    if (pzm) ID3D11Device_CreatePixelShader(G.dev, ID3D10Blob_GetBufferPointer(pzm), ID3D10Blob_GetBufferSize(pzm), NULL, &G.ps_z[1]);
    if (pz1) ID3D10Blob_Release(pz1);
    if (pzm) ID3D10Blob_Release(pzm);
    D3D11_INPUT_ELEMENT_DESC il[] = {
        { "POSITION", 0, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 0, D3D11_INPUT_PER_VERTEX_DATA, 0 },
        { "COLOR", 0, DXGI_FORMAT_B8G8R8A8_UNORM, 0, 16, D3D11_INPUT_PER_VERTEX_DATA, 0 },
        { "COLOR", 1, DXGI_FORMAT_B8G8R8A8_UNORM, 0, 20, D3D11_INPUT_PER_VERTEX_DATA, 0 },
        { "TEXCOORD", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 24, D3D11_INPUT_PER_VERTEX_DATA, 0 },
        { "TEXCOORD", 1, DXGI_FORMAT_R32G32_FLOAT, 1, 0, D3D11_INPUT_PER_VERTEX_DATA, 0 },
    };
    ID3D11Device_CreateInputLayout(G.dev, il, 5, ID3D10Blob_GetBufferPointer(vt), ID3D10Blob_GetBufferSize(vt), &G.layout);
    ID3D10Blob_Release(vq); ID3D10Blob_Release(pq); ID3D10Blob_Release(vt); ID3D10Blob_Release(pt);
    G.cb_q = buffer(32, D3D11_BIND_CONSTANT_BUFFER);
    G.cb_s = buffer(112, D3D11_BIND_CONSTANT_BUFFER);
    G.vb = buffer(MAXV * sizeof(gpu3d_vertex), D3D11_BIND_VERTEX_BUFFER);
    G.vb2 = buffer(MAXV * 8, D3D11_BIND_VERTEX_BUFFER);
    G.ib = buffer(MAXI * 2, D3D11_BIND_INDEX_BUFFER);
    G.s_lin = sampler(D3D11_FILTER_MIN_MAG_MIP_LINEAR, D3D11_TEXTURE_ADDRESS_CLAMP, D3D11_TEXTURE_ADDRESS_CLAMP, 1, 0);
    G.s_pt = sampler(D3D11_FILTER_MIN_MAG_MIP_POINT, D3D11_TEXTURE_ADDRESS_CLAMP, D3D11_TEXTURE_ADDRESS_CLAMP, 1, 0);
    static const D3D11_TEXTURE_ADDRESS_MODE am[3] = { D3D11_TEXTURE_ADDRESS_WRAP, D3D11_TEXTURE_ADDRESS_MIRROR,
                                                      D3D11_TEXTURE_ADDRESS_CLAMP };
    for (int i = 0; i < 9; i++) {
        int a = i / 3, v = i % 3;
        G.s_tex[GPU3D_FILTER_NEAREST][a][v] = sampler(D3D11_FILTER_MIN_MAG_MIP_POINT, am[a], am[v], 1, 0);
        G.s_tex[GPU3D_FILTER_BILINEAR][a][v] = sampler(D3D11_FILTER_MIN_MAG_MIP_LINEAR, am[a], am[v], 1, 0);
        G.s_tex[GPU3D_FILTER_TRILINEAR][a][v] = sampler(D3D11_FILTER_MIN_MAG_MIP_LINEAR, am[a], am[v], 1, D3D11_FLOAT32_MAX);
        G.s_tex[GPU3D_FILTER_ANISOTROPIC][a][v] = sampler(D3D11_FILTER_ANISOTROPIC, am[a], am[v], 16, D3D11_FLOAT32_MAX);
    }
    for (int c = 0; c < 4; c++)
        for (int m = 0; m < 2; m++) {
            D3D11_RASTERIZER_DESC rd = { D3D11_FILL_SOLID, c == CULL_CW ? D3D11_CULL_FRONT : c == CULL_CCW ? D3D11_CULL_BACK
                                         : D3D11_CULL_NONE, FALSE, 0, 0, 0, TRUE, FALSE, m, FALSE };
            ID3D11Device_CreateRasterizerState(G.dev, &rd, &G.rs[c][m]);
        }
    D3D11_BLEND_DESC bd = { 0 };
    bd.RenderTarget[0].RenderTargetWriteMask = D3D11_COLOR_WRITE_ENABLE_ALL;
    ID3D11Device_CreateBlendState(G.dev, &bd, &G.bs_opaque);
    bd.RenderTarget[0].BlendEnable = TRUE;   /* premultiplied: the 2D over the 3D */
    bd.RenderTarget[0].SrcBlend = bd.RenderTarget[0].SrcBlendAlpha = D3D11_BLEND_ONE;
    bd.RenderTarget[0].DestBlend = bd.RenderTarget[0].DestBlendAlpha = D3D11_BLEND_INV_SRC_ALPHA;
    bd.RenderTarget[0].BlendOp = bd.RenderTarget[0].BlendOpAlpha = D3D11_BLEND_OP_ADD;
    ID3D11Device_CreateBlendState(G.dev, &bd, &G.bs_over);
    memset(&bd, 0, sizeof bd);               /* a depth-only clear: no color */
    ID3D11Device_CreateBlendState(G.dev, &bd, &G.bs_none);
    D3D11_DEPTH_STENCIL_DESC dd = { 0 };
    dd.DepthFunc = D3D11_COMPARISON_ALWAYS;
    ID3D11Device_CreateDepthStencilState(G.dev, &dd, &G.ds_off);
    return 1;
}

/* ---- where things go on the picture ---------------------------------------- */

static void release_3d(void) {
    RELEASE(G.zsrv, ID3D11ShaderResourceView); RELEASE(G.srv3d, ID3D11ShaderResourceView);
    RELEASE(G.rtv3d, ID3D11RenderTargetView); RELEASE(G.dsv3d, ID3D11DepthStencilView);
    RELEASE(G.t3d, ID3D11Texture2D); RELEASE(G.t3d_res, ID3D11Texture2D); RELEASE(G.t3d_z, ID3D11Texture2D);
    G.w3d = G.h3d = 0;
}

/* The 3D target, the size of the 3D on the picture, with the samples asked
 * for (fewer if the adapter can't). */
static void make_3d(int w, int h) {
    int ms = g_gpu3d.msaa < 1 ? 1 : g_gpu3d.msaa > 8 ? 8 : g_gpu3d.msaa;
    int ss = g_gpu3d.ss == 2 && 2 * w <= 16384 && 2 * h <= 16384 ? 2 : 1;
    UINT q = 0;
    w *= ss, h *= ss;
    while (ms > 1 && (FAILED(ID3D11Device_CheckMultisampleQualityLevels(G.dev, DXGI_FORMAT_B8G8R8A8_UNORM, ms, &q)) || !q))
        ms /= 2;
    if (w == G.w3d && h == G.h3d && ms == G.ms3d && ss == G.ss3d && G.t3d) return;
    release_3d();
    if (w <= 0 || h <= 0) return;
    D3D11_TEXTURE2D_DESC td = { (UINT)w, (UINT)h, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { (UINT)ms, 0 },
                                D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET, 0, 0 };
    if (ss > 1 && ms == 1) td.BindFlags |= D3D11_BIND_SHADER_RESOURCE;
    ID3D11Device_CreateTexture2D(G.dev, &td, NULL, &G.t3d);
    ID3D11Device_CreateRenderTargetView(G.dev, (ID3D11Resource*)G.t3d, NULL, &G.rtv3d);
    if (ms > 1) {
        td.SampleDesc.Count = 1;
        td.BindFlags = ss > 1 ? D3D11_BIND_SHADER_RESOURCE : 0;
        ID3D11Device_CreateTexture2D(G.dev, &td, NULL, &G.t3d_res);
    }
    if (ss > 1) ID3D11Device_CreateShaderResourceView(G.dev, (ID3D11Resource*)(ms > 1 ? G.t3d_res : G.t3d), NULL, &G.srv3d);
    td.Format = DXGI_FORMAT_R32_TYPELESS;
    td.SampleDesc.Count = ms;
    td.BindFlags = D3D11_BIND_DEPTH_STENCIL | D3D11_BIND_SHADER_RESOURCE;
    if (FAILED(ID3D11Device_CreateTexture2D(G.dev, &td, NULL, &G.t3d_z))) {   /* level 10.0, multisampled: no reading it */
        td.Format = DXGI_FORMAT_D32_FLOAT, td.BindFlags = D3D11_BIND_DEPTH_STENCIL;
        ID3D11Device_CreateTexture2D(G.dev, &td, NULL, &G.t3d_z);
    }
    D3D11_DEPTH_STENCIL_VIEW_DESC zd = { DXGI_FORMAT_D32_FLOAT, ms > 1 ? D3D11_DSV_DIMENSION_TEXTURE2DMS
                                         : D3D11_DSV_DIMENSION_TEXTURE2D };
    ID3D11Device_CreateDepthStencilView(G.dev, (ID3D11Resource*)G.t3d_z, &zd, &G.dsv3d);
    if (td.Format == DXGI_FORMAT_R32_TYPELESS) {
        D3D11_SHADER_RESOURCE_VIEW_DESC sd = { DXGI_FORMAT_R32_FLOAT, ms > 1 ? D3D11_SRV_DIMENSION_TEXTURE2DMS
                                               : D3D11_SRV_DIMENSION_TEXTURE2D };
        if (ms == 1) sd.Texture2D.MipLevels = 1;
        ID3D11Device_CreateShaderResourceView(G.dev, (ID3D11Resource*)G.t3d_z, &sd, &G.zsrv);
    }
    G.w3d = w, G.h3d = h, G.ms3d = ms, G.ss3d = ss;
}

/* The picture: the 2D's shape, as large as fits (whole multiples for integer
 * scaling); the 3D: as wide as Hor+ asks, up to the edges. */
static void layout(void) {
    int bw = G.bw, bh = G.bh, gw = G.gw, gh = G.gh;
    if (bw <= 0 || bh <= 0 || gw <= 0 || gh <= 0) return;
    int w = bw, h = (int)((long long)bw * gh / gw);
    if (h > bh) h = bh, w = (int)((long long)bh * gw / gh);
    if (g_gpu3d.scale == GPU3D_INTEGER && bw >= gw && bh >= gh) {
        int k = bw / gw < bh / gh ? bw / gw : bh / gh;
        w = gw * k, h = gh * k;
    }
    G.pic.left = (bw - w) / 2, G.pic.top = (bh - h) / 2, G.pic.right = G.pic.left + w, G.pic.bottom = G.pic.top + h;
    int w3 = (int)(w * (G.wide > 1 ? G.wide : 1) + 0.5f);
    if (w3 > bw) w3 = bw;
    if (w3 < w) w3 = w;
    G.r3d.left = (bw - w3) / 2, G.r3d.right = G.r3d.left + w3, G.r3d.top = G.pic.top, G.r3d.bottom = G.pic.bottom;
    /* game x -> the 3D target's NDC: the game's width is the picture's, in the middle */
    float gain = (float)w3 / w;
    G.xform[0] = 2.0f / (gw * gain), G.xform[1] = -1.0f / gain;
    G.xform[2] = -2.0f / gh, G.xform[3] = 1.0f;
    make_3d(w3, h);
}

float gpu3d_wide_max(void) {
    int w = G.pic.right - G.pic.left;
    return w > 0 ? (float)G.bw / w : 1.0f;
}

static void flush(void);   /* the triangles waiting in the batch */

void gpu3d_view(int w, int h, float wide) {
    if (w == G.gw && h == G.gh && wide == G.wide) return;
    flush();
    G.gw = w, G.gh = h, G.wide = wide;
    layout();
}

static void release_bb(void) {
    RELEASE(G.bb_rtv, ID3D11RenderTargetView);
    RELEASE(G.bb, ID3D11Texture2D);
    RELEASE(G.stage, ID3D11Texture2D);
}

static int get_bb(void) {
    if (G.sc && FAILED(IDXGISwapChain_GetBuffer(G.sc, 0, &IID_ID3D11Texture2D, (void**)&G.bb))) return 0;
    return SUCCEEDED(ID3D11Device_CreateRenderTargetView(G.dev, (ID3D11Resource*)G.bb, NULL, &G.bb_rtv));
}

void gpu3d_resize(void) {
    RECT r;
    if (!G.ok || G.offscreen || !GetClientRect(G.wnd, &r) || r.right <= 0 || r.bottom <= 0) return;
    flush();
    if (r.right != G.bw || r.bottom != G.bh) {
        ID3D11DeviceContext_OMSetRenderTargets(G.ctx, 0, NULL, NULL);
        release_bb();
        IDXGISwapChain_ResizeBuffers(G.sc, 0, r.right, r.bottom, DXGI_FORMAT_UNKNOWN, 0);
        G.bw = r.right, G.bh = r.bottom;
        get_bb();
    }
    layout();
}

int gpu3d_open(void* hwnd, int w, int h) {
    if (G.ok) return 1;
    if (G.failed) return 0;
    if (!make_device() || !make_pipeline()) return 0;
    G.wnd = (HWND)hwnd;
    G.offscreen = !hwnd;
    if (!G.gw) G.gw = 640, G.gh = 480, G.wide = 1;
    if (G.offscreen) {
        D3D11_TEXTURE2D_DESC td = { (UINT)w, (UINT)h, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT,
                                    D3D11_BIND_RENDER_TARGET, 0, 0 };
        if (FAILED(ID3D11Device_CreateTexture2D(G.dev, &td, NULL, &G.bb))) return fail("an offscreen picture", 0);
        G.bw = w, G.bh = h;
    } else {
        RECT r;
        IDXGIDevice* xd = NULL;
        IDXGIAdapter* a = NULL;
        IDXGIFactory* f = NULL;
        GetClientRect(G.wnd, &r);
        G.bw = r.right > 0 ? r.right : 640, G.bh = r.bottom > 0 ? r.bottom : 480;
        DXGI_SWAP_CHAIN_DESC sd = { 0 };
        sd.BufferDesc.Width = G.bw, sd.BufferDesc.Height = G.bh;
        sd.BufferDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        sd.SampleDesc.Count = 1;
        sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        sd.BufferCount = 2;
        sd.OutputWindow = G.wnd;
        sd.Windowed = TRUE;
        sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
        HRESULT hr = ID3D11Device_QueryInterface(G.dev, &IID_IDXGIDevice, (void**)&xd);
        if (SUCCEEDED(hr)) hr = IDXGIDevice_GetAdapter(xd, &a);
        if (SUCCEEDED(hr)) hr = IDXGIAdapter_GetParent(a, &IID_IDXGIFactory, (void**)&f);
        if (SUCCEEDED(hr)) {
            hr = IDXGIFactory_CreateSwapChain(f, (IUnknown*)G.dev, &sd, &G.sc);
            if (FAILED(hr)) {   /* before Windows 10: the old blit model */
                sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
                hr = IDXGIFactory_CreateSwapChain(f, (IUnknown*)G.dev, &sd, &G.sc);
            }
            if (SUCCEEDED(hr)) IDXGIFactory_MakeWindowAssociation(f, G.wnd, DXGI_MWA_NO_ALT_ENTER);
        }
        if (f) IDXGIFactory_Release(f);
        if (a) IDXGIAdapter_Release(a);
        if (xd) IDXGIDevice_Release(xd);
        if (FAILED(hr)) return fail("CreateSwapChain", hr);
    }
    if (!get_bb()) return fail("the picture's target", 0);
    G.ok = 1;
    layout();
    fprintf(stderr, "[gpu3d] Direct3D 11 on %s: %s %dx%d\n", G.adapter[0] ? G.adapter : "?",
            G.offscreen ? "offscreen" : "a window of", G.bw, G.bh);
    return 1;
}

/* ---- pictures in: the 2D's and the textures' -------------------------------- */

static uint32_t chan(uint32_t v, uint32_t m) {
    if (!m) return 255;
    int s = 0;
    while (!(m >> s & 1)) s++;
    return ((v & m) >> s) * 255u / (m >> s);
}

/* Room for n pixels in G.px. */
static int px_room(size_t n) {
    if (n > G.px_n) { free(G.px); G.px = (uint32_t*)malloc(n * 4); G.px_n = G.px ? n : 0; }
    return G.px != NULL;
}

/* 16 bits: every value's color from a table, made again when the masks
 * change (a channel by its mask was a loop and a divide a channel, ~30 ms
 * a frame for a 1920x1080 back buffer). */
static const uint32_t* lut16(const gpu3d_image* img, uint32_t am) {
    static uint32_t lut[65536], masks[4];
    static int made;
    if (!made || masks[0] != img->rmask || masks[1] != img->gmask || masks[2] != img->bmask || masks[3] != am) {
        for (uint32_t v = 0; v < 65536; v++)
            lut[v] = (am ? chan(v, am) : 255) << 24 | chan(v, img->rmask) << 16 | chan(v, img->gmask) << 8 |
                     chan(v, img->bmask);
        masks[0] = img->rmask, masks[1] = img->gmask, masks[2] = img->bmask, masks[3] = am;
        made = 1;
    }
    return lut;
}

/* img -> BGRA8 (0xAARRGGBB) in G.px, each channel to 0..255 by its mask as
 * the software rasterizers did. A pixel of value key, or a keyed one, becomes
 * `keyed` (a hole, or black). */
static uint32_t* convert(const gpu3d_image* img, int key, uint32_t keyed, int* alpha) {
    if (!px_room((size_t)img->w * img->h)) return NULL;
    uint32_t pal[256];
    int bpp = img->bpp, bp = bpp / 8;
    if (bpp == 8)
        for (int i = 0; i < 256; i++) pal[i] = 0xFF000000u | (img->pal ? img->pal[i] & 0xFFFFFFu : (uint32_t)i * 0x010101u);
    *alpha = bpp != 8 && img->amask;
    const uint32_t* lut = bpp == 16 ? lut16(img, *alpha ? img->amask : 0) : NULL;
    for (int y = 0; y < img->h; y++) {
        const uint8_t* row = (const uint8_t*)img->bits + (size_t)y * img->pitch;
        uint32_t* out = G.px + (size_t)y * img->w;
        for (int x = 0; x < img->w; x++) {
            uint32_t v = bp == 1 ? row[x] : bp == 2 ? ((const uint16_t*)row)[x] : ((const uint32_t*)row)[x], c;
            if ((key >= 0 && v == (uint32_t)key) || (img->keyed && v >= img->key_lo && v <= img->key_hi)) {
                out[x] = keyed;
                continue;
            }
            if (bpp == 8) c = pal[v];
            else if (bpp == 16) c = lut[v];
            else c = (*alpha ? chan(v, img->amask) : 255) << 24 | chan(v, img->rmask) << 16 | chan(v, img->gmask) << 8 |
                     chan(v, img->bmask);
            out[x] = c;
        }
    }
    return G.px;
}

/* A keyed texel takes its unkeyed neighbors' color (its alpha stays 0), so
 * a bilinear sample at a hole's edge is not darkened by it. */
static void bleed(uint32_t* p, int w, int h) {
    static const int dx[4] = { -1, 1, 0, 0 }, dy[4] = { 0, 0, -1, 1 };
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++) {
            if (p[y * w + x] >> 24) continue;
            unsigned r = 0, g = 0, b = 0, n = 0;
            for (int k = 0; k < 4; k++) {
                int u = x + dx[k], v = y + dy[k];
                if (u < 0 || v < 0 || u >= w || v >= h) continue;
                uint32_t q = p[v * w + u];
                if (!(q >> 24)) continue;
                r += q >> 16 & 255, g += q >> 8 & 255, b += q & 255, n++;
            }
            if (n) p[y * w + x] = (r / n) << 16 | (g / n) << 8 | (b / n);
        }
}

void gpu3d_texture(gpu3d_tex** pt, uint32_t version, const gpu3d_image* img) {
    gpu3d_tex* t = *pt;
    if (!G.ok || !img || !img->bits || img->w <= 0 || img->h <= 0) return;
    if (t && t->version == version && t->srv) return;
    flush();   /* what waits was drawn with the texture as it was */
    if (!t && !(t = *pt = (gpu3d_tex*)calloc(1, sizeof *t))) return;
    int alpha;
    uint32_t* px = convert(img, -1, 0, &alpha);
    if (!px) return;
    t->keyed = img->keyed && !alpha;   /* the key goes in the alpha; ponytail: a keyed texture with alpha keeps its own */
    if (t->keyed) bleed(px, img->w, img->h);
    if (!t->t || t->w != img->w || t->h != img->h) {
        RELEASE(t->srv, ID3D11ShaderResourceView);
        RELEASE(t->t, ID3D11Texture2D);
        D3D11_TEXTURE2D_DESC td = { (UINT)img->w, (UINT)img->h, 0, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 },
                                    D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET, 0,
                                    D3D11_RESOURCE_MISC_GENERATE_MIPS };
        if (FAILED(ID3D11Device_CreateTexture2D(G.dev, &td, NULL, &t->t))) return;
        ID3D11Device_CreateShaderResourceView(G.dev, (ID3D11Resource*)t->t, NULL, &t->srv);
        t->w = img->w, t->h = img->h;
    }
    ID3D11DeviceContext_UpdateSubresource(G.ctx, (ID3D11Resource*)t->t, 0, NULL, px, img->w * 4, 0);
    ID3D11DeviceContext_GenerateMips(G.ctx, t->srv);
    t->alpha = alpha;
    t->version = version;
}

void gpu3d_texture_free(gpu3d_tex** pt) {
    gpu3d_tex* t = *pt;
    if (!t) return;
    flush();
    RELEASE(t->srv, ID3D11ShaderResourceView);
    RELEASE(t->t, ID3D11Texture2D);
    free(t);
    *pt = NULL;
}

static int all_key(const uint16_t* p, int n, uint16_t key) {
    int x = 0;
    for (; x + 32 <= n; x += 32) {   /* 32 at a time, no branch inside: the compiler's SIMD */
        unsigned d = 0;
        for (int i = 0; i < 32; i++) d |= (unsigned)(p[x + i] ^ key);
        if (d) return 0;
    }
    for (; x < n; x++) if (p[x] != key) return 0;
    return 1;
}

/* A 16-bit layer by its rows. Under a 3D game's HUD the back buffer is the key
 * nearly everywhere, and converting and uploading all of it was most of the
 * present (about 9 ms a frame at 1920x1080). A row that is all holes, and was
 * when it last went up, stays as it is in the texture; the others go up in
 * runs. `keyed` is always 0 here: an opaque layer (the under
 * one's black holes) takes the whole path. */
static int upload_rows(int k, const gpu3d_image* img, int key) {
    if (G.hole_n[k] != img->h) {
        uint8_t* h = (uint8_t*)realloc(G.hole[k], img->h);
        if (!h) return 0;
        G.hole[k] = h, G.hole_n[k] = img->h;
        memset(h, 0, img->h);
    }
    if (!px_room((size_t)img->w * img->h)) return 0;
    const uint32_t* lut = lut16(img, 0);
    int from = -1;   /* the run's first row */
    for (int y = 0; y <= img->h; y++) {
        int send = 0;
        if (y < img->h) {
            const uint16_t* row = (const uint16_t*)((const uint8_t*)img->bits + (size_t)y * img->pitch);
            uint8_t hole = (uint8_t)all_key(row, img->w, (uint16_t)key);
            send = !hole || !G.hole[k][y];
            G.hole[k][y] = hole;
            uint32_t* out = G.px + (size_t)y * img->w;
            if (send) for (int x = 0; x < img->w; x++) out[x] = row[x] == key ? 0 : lut[row[x]];
        }
        if (send && from < 0) from = y;
        if (!send && from >= 0) {
            D3D11_BOX b = { 0, (UINT)from, 0, (UINT)img->w, (UINT)y, 1 };
            ID3D11DeviceContext_UpdateSubresource(G.ctx, (ID3D11Resource*)G.t2d[k], 0, &b,
                                                  G.px + (size_t)from * img->w, img->w * 4, 0);
            from = -1;
        }
    }
    return 1;
}

/* The 2D into layer k (0 over, 1 under): premultiplied, holes (0,0,0,0). */
static int upload_2d(int k, const gpu3d_image* img, int key, uint32_t keyed) {
    int alpha;
    if (!G.t2d[k] || G.w2d[k] != img->w || G.h2d[k] != img->h) {
        RELEASE(G.s2d[k], ID3D11ShaderResourceView);
        RELEASE(G.t2d[k], ID3D11Texture2D);
        D3D11_TEXTURE2D_DESC td = { (UINT)img->w, (UINT)img->h, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 },
                                    D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE, 0, 0 };
        if (FAILED(ID3D11Device_CreateTexture2D(G.dev, &td, NULL, &G.t2d[k]))) return 0;
        ID3D11Device_CreateShaderResourceView(G.dev, (ID3D11Resource*)G.t2d[k], NULL, &G.s2d[k]);
        G.w2d[k] = img->w, G.h2d[k] = img->h;
        G.hole_n[k] = 0;
    }
    if (img->bpp == 16 && key >= 0 && !keyed && !img->keyed && !img->amask && upload_rows(k, img, key)) return 1;
    G.hole_n[k] = 0;   /* all of it changes */
    uint32_t* px = convert(img, key, keyed, &alpha);
    if (!px) return 0;
    if (alpha)   /* a 2D with its own alpha: premultiplied, as the holes are */
        for (size_t i = 0, n = (size_t)img->w * img->h; i < n; i++) {
            uint32_t c = px[i], a = c >> 24;
            px[i] = a << 24 | ((c >> 16 & 255) * a / 255) << 16 | ((c >> 8 & 255) * a / 255) << 8 | (c & 255) * a / 255;
        }
    ID3D11DeviceContext_UpdateSubresource(G.ctx, (ID3D11Resource*)G.t2d[k], 0, NULL, px, img->w * 4, 0);
    return 1;
}

static void* map(ID3D11Buffer* b, D3D11_MAP how) {
    D3D11_MAPPED_SUBRESOURCE m;
    return SUCCEEDED(ID3D11DeviceContext_Map(G.ctx, (ID3D11Resource*)b, 0, how, 0, &m)) ? m.pData : NULL;
}
static void unmap(ID3D11Buffer* b) { ID3D11DeviceContext_Unmap(G.ctx, (ID3D11Resource*)b, 0); }

/* 2D layer k drawn into rect r of rt: the over layer with the scaling chosen
 * (integer's whole multiples are the rect's), the under one smoothly.
 * Layer 2: the 3D at twice the size, each pixel the middle of its four (the
 * under layer keeps its pixels whole in it: averaged again, it would blur). */
static void quad(int k, const RECT* r, ID3D11RenderTargetView* rt, int over) {
    ID3D11ShaderResourceView* from = k == 2 ? G.srv3d : G.s2d[k];
    struct { float src[2], dst[2]; int mode, over, pad[2]; } cb = {
        { (float)(k == 2 ? G.w3d : G.w2d[k]), (float)(k == 2 ? G.h3d : G.h2d[k]) },
        { (float)(r->right - r->left), (float)(r->bottom - r->top) },
        k == 2 || (k && !over && G.ss3d < 2) ? GPU3D_SMOOTH : k && !over ? GPU3D_SHARP : g_gpu3d.scale == GPU3D_INTEGER ? GPU3D_NEAREST : g_gpu3d.scale, over, { 0, 0 } };
    void* m = map(G.cb_q, D3D11_MAP_WRITE_DISCARD);
    if (!m) return;
    memcpy(m, &cb, sizeof cb);
    unmap(G.cb_q);
    D3D11_VIEWPORT vp = { (float)r->left, (float)r->top, (float)(r->right - r->left), (float)(r->bottom - r->top), 0, 1 };
    ID3D11DeviceContext_RSSetViewports(G.ctx, 1, &vp);
    ID3D11DeviceContext_OMSetRenderTargets(G.ctx, 1, &rt, NULL);
    ID3D11DeviceContext_OMSetBlendState(G.ctx, over ? G.bs_over : G.bs_opaque, NULL, 0xFFFFFFFF);
    ID3D11DeviceContext_OMSetDepthStencilState(G.ctx, G.ds_off, 0);
    ID3D11DeviceContext_RSSetState(G.ctx, G.rs[CULL_NONE][0]);
    ID3D11DeviceContext_IASetInputLayout(G.ctx, NULL);
    ID3D11DeviceContext_IASetPrimitiveTopology(G.ctx, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    ID3D11DeviceContext_VSSetShader(G.ctx, G.vs_quad, NULL, 0);
    ID3D11DeviceContext_PSSetShader(G.ctx, G.ps_quad, NULL, 0);
    ID3D11DeviceContext_PSSetConstantBuffers(G.ctx, 0, 1, &G.cb_q);
    ID3D11SamplerState* ss[2] = { G.s_lin, G.s_pt };
    ID3D11DeviceContext_PSSetSamplers(G.ctx, 0, 2, ss);
    ID3D11DeviceContext_PSSetShaderResources(G.ctx, 0, 1, &from);
    ID3D11DeviceContext_Draw(G.ctx, 3, 0);
    ID3D11ShaderResourceView* none = NULL;
    ID3D11DeviceContext_PSSetShaderResources(G.ctx, 0, 1, &none);
}

/* ---- the 3D ------------------------------------------------------------------ */

/* The picture's part of the 3D target. */
static RECT pic_3d(void) {
    RECT r = { (G.pic.left - G.r3d.left) * G.ss3d, 0, (G.pic.right - G.r3d.left) * G.ss3d, G.h3d };
    return r;
}

void gpu3d_begin(const gpu3d_image* under, int key) {
    if (!G.ok || !G.t3d) return;
    flush();
    float black[4] = { 0, 0, 0, 1 };
    ID3D11DeviceContext_ClearRenderTargetView(G.ctx, G.rtv3d, black);
    ID3D11DeviceContext_ClearDepthStencilView(G.ctx, G.dsv3d, D3D11_CLEAR_DEPTH, 1.0f, 0);
    if (under && upload_2d(1, under, key, 0xFF000000u)) {
        RECT r = pic_3d();
        quad(1, &r, G.rtv3d, 0);
    }
    G.began = 1;
}

/* 2D the game drew between two parts of its 3D: over the 3D so far, at the
 * scaling chosen, its pixels of value key holes; the 3D drawn after it goes
 * over it. The first of a frame is its under layer. */
void gpu3d_overlay(const gpu3d_image* img, int key) {
    if (!G.ok || !G.t3d || !img) return;
    flush();
    if (!G.began) { gpu3d_begin(img, key); return; }
    if (upload_2d(1, img, key, 0)) {
        RECT r = pic_3d();
        quad(1, &r, G.rtv3d, 1);
    }
}

static ID3D11BlendState* blend_for(const gpu3d_state* s) {
    int on = s->blend != 0, a = s->src & 15, b = s->dst & 15;
    if (!on) a = b = 0;
    ID3D11BlendState** slot = &G.bs[on][a][b];
    if (!*slot) {
        D3D11_BLEND_DESC bd = { 0 };
        D3D11_RENDER_TARGET_BLEND_DESC* r = &bd.RenderTarget[0];
        /* D3DBLEND_ZERO..SRCALPHASAT are D3D11's 1..11; BOTH(INV)SRCALPHA set both ends */
        D3D11_BLEND sa = a >= 1 && a <= 11 ? (D3D11_BLEND)a : D3D11_BLEND_ONE;
        D3D11_BLEND da = b >= 1 && b <= 11 ? (D3D11_BLEND)b : D3D11_BLEND_ZERO;
        if (a == 12) sa = D3D11_BLEND_SRC_ALPHA, da = D3D11_BLEND_INV_SRC_ALPHA;
        if (a == 13) sa = D3D11_BLEND_INV_SRC_ALPHA, da = D3D11_BLEND_SRC_ALPHA;
        r->BlendEnable = on;
        r->SrcBlend = sa, r->DestBlend = da;
        r->BlendOp = r->BlendOpAlpha = D3D11_BLEND_OP_ADD;
        r->SrcBlendAlpha = D3D11_BLEND_ONE, r->DestBlendAlpha = D3D11_BLEND_ZERO;
        r->RenderTargetWriteMask = D3D11_COLOR_WRITE_ENABLE_RED | D3D11_COLOR_WRITE_ENABLE_GREEN | D3D11_COLOR_WRITE_ENABLE_BLUE;
        ID3D11Device_CreateBlendState(G.dev, &bd, slot);
    }
    return *slot;
}

static ID3D11DepthStencilState* depth_for(const gpu3d_state* s) {
    int en = s->ztest != 0, wr = en && s->zwrite, fn = s->zfunc >= 1 && s->zfunc <= 8 ? s->zfunc : 4;
    ID3D11DepthStencilState** slot = &G.ds[en][wr][fn];
    if (!en) return G.ds_off;   /* Direct3D's ZENABLE off: no test and no write */
    if (!*slot) {
        D3D11_DEPTH_STENCIL_DESC d = { 0 };
        d.DepthEnable = TRUE;
        d.DepthWriteMask = wr ? D3D11_DEPTH_WRITE_MASK_ALL : D3D11_DEPTH_WRITE_MASK_ZERO;
        d.DepthFunc = (D3D11_COMPARISON_FUNC)fn;   /* D3DCMP_NEVER..ALWAYS are D3D11's 1..8 */
        ID3D11Device_CreateDepthStencilState(G.dev, &d, slot);
    }
    return *slot;
}

static ID3D11SamplerState* sampler_of(int linear, int clamp, int clampv) {
    int f = g_gpu3d.filter;
    if (f <= GPU3D_FILTER_GAME || f >= NSAMP) f = linear ? GPU3D_FILTER_BILINEAR : GPU3D_FILTER_NEAREST;
    static const int at[3] = { 0, 2, 1 };                     /* wrap, clamp, mirror -> the sampler table's order */
    return G.s_tex[f][at[clamp]][at[clampv ? clampv - 1 : clamp]];
}
static ID3D11SamplerState* sampler_for(const gpu3d_state* s) { return sampler_of(s->linear, s->clamp, s->clampv); }

/* Vertices and indices go into rings, so a draw doesn't wait on the GPU until one wraps. */
static int put(const gpu3d_vertex* v, int nv, const uint16_t* idx, int ni, const float* uv2, int* base_v, int* base_i) {
    D3D11_MAP how = D3D11_MAP_WRITE_NO_OVERWRITE;
    if (G.vpos + nv > MAXV || G.ipos + ni > MAXI) G.vpos = G.ipos = 0, how = D3D11_MAP_WRITE_DISCARD;
    gpu3d_vertex* vb = (gpu3d_vertex*)map(G.vb, how);
    if (!vb) return 0;
    memcpy(vb + G.vpos, v, (size_t)nv * sizeof *v);
    unmap(G.vb);
    if (uv2) {   /* at the same place in its ring, so the draw's base vertex is right for both */
        float* b2 = (float*)map(G.vb2, how);
        if (!b2) return 0;
        memcpy(b2 + (size_t)G.vpos * 2, uv2, (size_t)nv * 8);
        unmap(G.vb2);
    }
    uint16_t* ib = (uint16_t*)map(G.ib, how);
    if (!ib) return 0;
    memcpy(ib + G.ipos, idx, (size_t)ni * 2);
    unmap(G.ib);
    *base_v = G.vpos, *base_i = G.ipos;
    G.vpos += nv, G.ipos += ni;
    return 1;
}

static void draw(const gpu3d_vertex* v, int nv, const uint16_t* idx, int ni, const gpu3d_state* st,
                 ID3D11BlendState* bs, ID3D11DepthStencilState* ds) {
    if (!G.ok || !G.t3d || nv <= 0 || ni <= 0 || nv > MAXV || ni > MAXI) return;
    if (!G.began) gpu3d_begin(NULL, -1);
    int bv, bi;
    if (!put(v, nv, idx, ni, st->op2 > 1 ? st->uv2 : NULL, &bv, &bi)) return;
    gpu3d_tex* t = st->tex && st->tex->srv ? st->tex : NULL;
    struct { float fog[4], xform[4]; int texon, texop, texalpha, ckey, spec, fog_on, atest, afunc; float aref; int flat, persp, gain;
             int op2, a1, a2, aop2, aa1, aa2, texon2, tex2alpha; } cb;
    gpu3d_tex* t2 = st->op2 > 1 && st->tex2 && st->tex2->srv ? st->tex2 : NULL;
    cb.fog[0] = (st->fogcolor >> 16 & 255) / 255.0f, cb.fog[1] = (st->fogcolor >> 8 & 255) / 255.0f;
    cb.fog[2] = (st->fogcolor & 255) / 255.0f, cb.fog[3] = 1;
    memcpy(cb.xform, G.xform, sizeof cb.xform);
    cb.texon = t != NULL, cb.texop = st->texop ? st->texop : 2, cb.texalpha = t && t->alpha;
    cb.ckey = t && st->colorkey && t->keyed;
    cb.spec = st->specular, cb.fog_on = st->fog, cb.atest = st->atest, cb.afunc = st->afunc;
    cb.aref = (float)st->aref, cb.flat = st->flat, cb.persp = st->perspective, cb.gain = st->gain;
    cb.op2 = st->op2, cb.a1 = st->arg1_2, cb.a2 = st->arg2_2, cb.aop2 = st->aop2, cb.aa1 = st->aarg1_2, cb.aa2 = st->aarg2_2;
    cb.texon2 = t2 != NULL, cb.tex2alpha = t2 && t2->alpha;
    void* m = map(G.cb_s, D3D11_MAP_WRITE_DISCARD);
    if (!m) return;
    memcpy(m, &cb, sizeof cb);
    unmap(G.cb_s);
    D3D11_VIEWPORT vp = { 0, 0, (float)G.w3d, (float)G.h3d, 0, 1 };
    ID3D11DeviceContext_RSSetViewports(G.ctx, 1, &vp);
    ID3D11DeviceContext_OMSetRenderTargets(G.ctx, 1, &G.rtv3d, G.dsv3d);
    UINT stride = sizeof(gpu3d_vertex), off = 0;
    ID3D11DeviceContext_IASetVertexBuffers(G.ctx, 0, 1, &G.vb, &stride, &off);
    {   /* stage 1's coordinates: its own, or the first set again (vb's u, v) */
        int own = st->op2 > 1 && st->uv2;
        UINT s2 = own ? 8 : sizeof(gpu3d_vertex), o2 = own ? 0 : 24;
        ID3D11DeviceContext_IASetVertexBuffers(G.ctx, 1, 1, own ? &G.vb2 : &G.vb, &s2, &o2);
    }
    ID3D11DeviceContext_IASetIndexBuffer(G.ctx, G.ib, DXGI_FORMAT_R16_UINT, 0);
    ID3D11DeviceContext_IASetInputLayout(G.ctx, G.layout);
    ID3D11DeviceContext_IASetPrimitiveTopology(G.ctx, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    ID3D11DeviceContext_VSSetShader(G.ctx, G.vs_tl, NULL, 0);
    ID3D11DeviceContext_PSSetShader(G.ctx, G.ps_tl, NULL, 0);
    ID3D11DeviceContext_VSSetConstantBuffers(G.ctx, 1, 1, &G.cb_s);
    ID3D11DeviceContext_PSSetConstantBuffers(G.ctx, 1, 1, &G.cb_s);
    if (t) {
        ID3D11SamplerState* s = sampler_for(st);
        ID3D11DeviceContext_PSSetShaderResources(G.ctx, 1, 1, &t->srv);
        ID3D11DeviceContext_PSSetSamplers(G.ctx, 2, 1, &s);
    }
    if (t2) {
        ID3D11SamplerState* s = sampler_of(st->linear2, st->clamp2, st->clampv2);
        ID3D11DeviceContext_PSSetShaderResources(G.ctx, 2, 1, &t2->srv);
        ID3D11DeviceContext_PSSetSamplers(G.ctx, 3, 1, &s);
    }
    int cull = st->cull >= CULL_NONE && st->cull <= CULL_CCW ? st->cull : CULL_NONE;
    ID3D11DeviceContext_RSSetState(G.ctx, G.rs[cull][G.ms3d > 1]);
    ID3D11DeviceContext_OMSetBlendState(G.ctx, bs ? bs : blend_for(st), NULL, 0xFFFFFFFF);
    ID3D11DeviceContext_OMSetDepthStencilState(G.ctx, ds ? ds : depth_for(st), 0);
    ID3D11DeviceContext_DrawIndexed(G.ctx, ni, bi, bv);
}

/* A game of Direct3D 1 to 6 draws a sprite or a polygon at a time, and to
 * Direct3D 11 a draw costs the same for one triangle as for hundreds. Draws in
 * a row with the same state wait here and go as one, in their order; anything
 * else asked of gpu3d sends them first. */
#define BATCHV 4096
#define BATCHI (BATCHV * 3)
static struct { gpu3d_vertex v[BATCHV]; uint16_t i[BATCHI]; int nv, ni; gpu3d_state st; } B;

static void flush(void) {
    int nv = B.nv, ni = B.ni;
    B.nv = B.ni = 0;   /* first: the draw may begin the frame, which comes back here */
    if (ni) draw(B.v, nv, B.i, ni, &B.st, NULL, NULL);
}

void gpu3d_triangles(const gpu3d_vertex* v, int nv, const uint16_t* idx, int ni, const gpu3d_state* st) {
    if (nv <= 0 || ni <= 0) return;
    if (B.ni && (B.nv + nv > BATCHV || B.ni + ni > BATCHI || memcmp(&B.st, st, sizeof *st))) flush();
    if (nv > BATCHV || ni > BATCHI || st->uv2) { draw(v, nv, idx, ni, st, NULL, NULL); return; }   /* uv2 is the caller's */
    memcpy(B.v + B.nv, v, (size_t)nv * sizeof *v);
    for (int k = 0; k < ni; k++) B.i[B.ni + k] = (uint16_t)(B.nv + idx[k]);
    B.st = *st;
    B.nv += nv, B.ni += ni;
}

/* A clear of the whole view is the whole target (Hor+'s sides too); of a part
 * of it, two triangles at depth z with the color or the depth masked off. */
void gpu3d_clear(int x0, int y0, int x1, int y1, int target, uint32_t rgb, int depth, float z) {
    static ID3D11DepthStencilState* ds_write;
    if (!G.ok || !G.t3d || (!target && !depth)) return;
    flush();
    if (!G.began) gpu3d_begin(NULL, -1);
    if (x0 <= 0 && y0 <= 0 && x1 >= G.gw && y1 >= G.gh) {
        float c[4] = { (rgb >> 16 & 255) / 255.0f, (rgb >> 8 & 255) / 255.0f, (rgb & 255) / 255.0f, 1 };
        if (target) ID3D11DeviceContext_ClearRenderTargetView(G.ctx, G.rtv3d, c);
        if (depth) ID3D11DeviceContext_ClearDepthStencilView(G.ctx, G.dsv3d, D3D11_CLEAR_DEPTH, z, 0);
        return;
    }
    if (!ds_write) {
        D3D11_DEPTH_STENCIL_DESC d = { TRUE, D3D11_DEPTH_WRITE_MASK_ALL, D3D11_COMPARISON_ALWAYS };
        ID3D11Device_CreateDepthStencilState(G.dev, &d, &ds_write);
    }
    float l = x0 - 0.5f, t = y0 - 0.5f, r = x1 - 0.5f, b = y1 - 0.5f;   /* pixel edges, in Direct3D 3-9's terms */
    uint32_t c = 0xFF000000u | rgb;
    gpu3d_vertex v[4] = { { l, t, z, 1, c, 0, 0, 0 }, { r, t, z, 1, c, 0, 0, 0 }, { r, b, z, 1, c, 0, 0, 0 },
                          { l, b, z, 1, c, 0, 0, 0 } };
    uint16_t idx[6] = { 0, 1, 2, 0, 2, 3 };
    gpu3d_state st;
    memset(&st, 0, sizeof st);
    st.cull = CULL_NONE;
    draw(v, 4, idx, 6, &st, target ? blend_for(&st) : G.bs_none, depth ? ds_write : G.ds_off);
}

/* ---- the picture --------------------------------------------------------------- */

static void read_back(void) {
    D3D11_TEXTURE2D_DESC td;
    D3D11_MAPPED_SUBRESOURCE m;
    ID3D11Texture2D_GetDesc(G.bb, &td);
    if (!G.stage) {
        td.Usage = D3D11_USAGE_STAGING, td.BindFlags = 0, td.CPUAccessFlags = D3D11_CPU_ACCESS_READ, td.MiscFlags = 0;
        HRESULT hr = ID3D11Device_CreateTexture2D(G.dev, &td, NULL, &G.stage);
        if (FAILED(hr)) { fprintf(stderr, "[gpu3d] no staging copy (0x%08lX)\n", (unsigned long)hr); return; }
    }
    ID3D11DeviceContext_CopyResource(G.ctx, (ID3D11Resource*)G.stage, (ID3D11Resource*)G.bb);
    HRESULT hm = ID3D11DeviceContext_Map(G.ctx, (ID3D11Resource*)G.stage, 0, D3D11_MAP_READ, 0, &m);
    if (FAILED(hm)) { fprintf(stderr, "[gpu3d] reading the picture back failed (0x%08lX)\n", (unsigned long)hm); return; }
    if (G.rbw != (int)td.Width || G.rbh != (int)td.Height) {
        free(G.rb);
        G.rb = (uint32_t*)malloc((size_t)td.Width * td.Height * 4);
        G.rbw = G.rb ? (int)td.Width : 0, G.rbh = G.rb ? (int)td.Height : 0;
    }
    for (int y = 0; G.rb && y < G.rbh; y++) {
        const uint32_t* s = (const uint32_t*)((const uint8_t*)m.pData + (size_t)y * m.RowPitch);
        for (int x = 0; x < G.rbw; x++) G.rb[(size_t)y * G.rbw + x] = s[x] & 0xFFFFFFu;
    }
    ID3D11DeviceContext_Unmap(G.ctx, (ID3D11Resource*)G.stage, 0);
}

const float* gpu3d_depth(int w, int h) {
    flush();   /* first: it may begin the frame */
    if (!G.ok || !(G.began || G.last_began) || !G.zsrv || !G.ps_z[G.ms3d > 1] || w <= 0 || h <= 0) return NULL;
    if (w != G.zw || h != G.zh) {
        RELEASE(G.rtvz, ID3D11RenderTargetView); RELEASE(G.tz, ID3D11Texture2D); RELEASE(G.tz_stage, ID3D11Texture2D);
        free(G.z);
        G.z = (float*)malloc((size_t)w * h * 4);
        G.zw = w, G.zh = h, G.z_asked = G.z_in = 0;
        D3D11_TEXTURE2D_DESC td = { (UINT)w, (UINT)h, 1, 1, DXGI_FORMAT_R32_FLOAT, { 1, 0 }, D3D11_USAGE_DEFAULT,
                                    D3D11_BIND_RENDER_TARGET, 0, 0 };
        if (SUCCEEDED(ID3D11Device_CreateTexture2D(G.dev, &td, NULL, &G.tz)))
            ID3D11Device_CreateRenderTargetView(G.dev, (ID3D11Resource*)G.tz, NULL, &G.rtvz);
        td.Usage = D3D11_USAGE_STAGING, td.BindFlags = 0, td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        ID3D11Device_CreateTexture2D(G.dev, &td, NULL, &G.tz_stage);
    }
    if (!G.z || !G.rtvz || !G.tz_stage) return NULL;
    D3D11_MAPPED_SUBRESOURCE m;
    if (G.z_asked && SUCCEEDED(ID3D11DeviceContext_Map(G.ctx, (ID3D11Resource*)G.tz_stage, 0, D3D11_MAP_READ,
                                                       D3D11_MAP_FLAG_DO_NOT_WAIT, &m))) {
        for (int y = 0; y < h; y++) memcpy(G.z + (size_t)y * w, (const uint8_t*)m.pData + (size_t)y * m.RowPitch, (size_t)w * 4);
        ID3D11DeviceContext_Unmap(G.ctx, (ID3D11Resource*)G.tz_stage, 0);
        G.z_asked = 0, G.z_in = 1;
    }
    if (!G.z_asked) {
        float kx = (float)(G.pic.right - G.pic.left) * G.ss3d / w, ky = (float)G.h3d / h;
        float cb[8] = { kx, ky, (float)(G.pic.left - G.r3d.left) * G.ss3d, 0 };
        void* p = map(G.cb_q, D3D11_MAP_WRITE_DISCARD);
        if (!p) return G.z_in ? G.z : NULL;
        memcpy(p, cb, sizeof cb);
        unmap(G.cb_q);
        D3D11_VIEWPORT vp = { 0, 0, (float)w, (float)h, 0, 1 };
        ID3D11ShaderResourceView* none = NULL;
        ID3D11DeviceContext_OMSetRenderTargets(G.ctx, 1, &G.rtvz, NULL);   /* lets go of the depth buffer */
        ID3D11DeviceContext_RSSetViewports(G.ctx, 1, &vp);
        ID3D11DeviceContext_OMSetBlendState(G.ctx, G.bs_opaque, NULL, 0xFFFFFFFF);
        ID3D11DeviceContext_OMSetDepthStencilState(G.ctx, G.ds_off, 0);
        ID3D11DeviceContext_RSSetState(G.ctx, G.rs[CULL_NONE][0]);
        ID3D11DeviceContext_IASetInputLayout(G.ctx, NULL);
        ID3D11DeviceContext_IASetPrimitiveTopology(G.ctx, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        ID3D11DeviceContext_VSSetShader(G.ctx, G.vs_quad, NULL, 0);
        ID3D11DeviceContext_PSSetShader(G.ctx, G.ps_z[G.ms3d > 1], NULL, 0);
        ID3D11DeviceContext_PSSetConstantBuffers(G.ctx, 0, 1, &G.cb_q);
        ID3D11DeviceContext_PSSetShaderResources(G.ctx, 0, 1, &G.zsrv);
        ID3D11DeviceContext_Draw(G.ctx, 3, 0);
        ID3D11DeviceContext_PSSetShaderResources(G.ctx, 0, 1, &none);
        ID3D11DeviceContext_CopyResource(G.ctx, (ID3D11Resource*)G.tz_stage, (ID3D11Resource*)G.tz);
        G.z_asked = 1;
    }
    return G.z_in ? G.z : NULL;
}

static void write_bmp(const char* path) {
    FILE* f = G.rb ? fopen(path, "wb") : NULL;
    if (!f) { fprintf(stderr, "[gpu3d] cannot write %s\n", path); return; }
    uint32_t size = (uint32_t)G.rbw * G.rbh * 4;
    BITMAPFILEHEADER fh = { 0x4D42, (DWORD)(sizeof fh + sizeof(BITMAPINFOHEADER) + size), 0, 0,
                            (DWORD)(sizeof fh + sizeof(BITMAPINFOHEADER)) };
    BITMAPINFOHEADER ih = { sizeof ih, G.rbw, -G.rbh, 1, 32, BI_RGB };
    fwrite(&fh, sizeof fh, 1, f);
    fwrite(&ih, sizeof ih, 1, f);
    fwrite(G.rb, size, 1, f);
    fclose(f);
    fprintf(stderr, "[gpu3d] %dx%d -> %s\n", G.rbw, G.rbh, path);
}

void gpu3d_present(const gpu3d_image* over, int key) {
    if (!G.ok || !G.bb_rtv) return;
    flush();
    float black[4] = { 0, 0, 0, 1 };
    ID3D11DeviceContext_ClearRenderTargetView(G.ctx, G.bb_rtv, black);
    if (G.began && G.t3d) {
        ID3D11Texture2D* src = G.t3d;
        if (G.ms3d > 1) {
            ID3D11DeviceContext_ResolveSubresource(G.ctx, (ID3D11Resource*)G.t3d_res, 0, (ID3D11Resource*)G.t3d, 0,
                                                   DXGI_FORMAT_B8G8R8A8_UNORM);
            src = G.t3d_res;
        }
        ID3D11DeviceContext_OMSetRenderTargets(G.ctx, 0, NULL, NULL);
        if (G.srv3d) quad(2, &G.r3d, G.bb_rtv, 0);
        else ID3D11DeviceContext_CopySubresourceRegion(G.ctx, (ID3D11Resource*)G.bb, 0, G.r3d.left, G.r3d.top, 0,
                                                  (ID3D11Resource*)src, 0, NULL);
    }
    if (over && upload_2d(0, over, G.began ? key : -1, 0)) quad(0, &G.pic, G.bb_rtv, G.began);
    if (G.shot_due) {   /* before the swap: a flip-model buffer is gone after it */
        read_back();
        write_bmp(G.shot_path);
        InterlockedExchange(&G.shot_due, 0);
    }
    if (G.sc) IDXGISwapChain_Present(G.sc, g_gpu3d.vsync ? 1 : 0, 0);
    else {
        /* Offscreen nothing presents, so nothing kept the CPU from queueing
         * frame after frame for the GPU: the Radeon's driver gave up after
         * ~800 (DXGI_ERROR_DRIVER_INTERNAL_ERROR). Like a swap chain, wait
         * for the frame three back. */
        static ID3D11Query* q[3];
        static int k;
        D3D11_QUERY_DESC qd = { D3D11_QUERY_EVENT, 0 };
        if (!q[k]) ID3D11Device_CreateQuery(G.dev, &qd, &q[k]);
        if (q[k]) ID3D11DeviceContext_End(G.ctx, (ID3D11Asynchronous*)q[k]);
        ID3D11DeviceContext_Flush(G.ctx);
        k = (k + 1) % 3;
        if (q[k]) {
            BOOL done = FALSE;
            DWORD t0 = GetTickCount();
            while (ID3D11DeviceContext_GetData(G.ctx, (ID3D11Asynchronous*)q[k], &done, sizeof done, 0) == S_FALSE &&
                   GetTickCount() - t0 < 500)
                Sleep(0);
        }
    }
    G.last_began = G.began;
    G.began = 0;
    {   /* a lost device draws nothing from then on: say so, once */
        static long presents;
        static int told;
        HRESULT r;
        if (!told && ++presents % 30 == 0 && FAILED(r = ID3D11Device_GetDeviceRemovedReason(G.dev)))
            told = 1, fprintf(stderr, "[gpu3d] the device was lost (0x%08lX) by present %ld\n", (unsigned long)r, presents);
    }
}

void gpu3d_present_again(const gpu3d_image* over, int key) {
    flush();
    G.began = G.last_began;   /* the 3D target holds it until the next frame's begins */
    gpu3d_present(over, key);
}

/* Offscreen the picture stays in G.bb until the next present: read it now.
 * In a window, the last shot's. */
const uint32_t* gpu3d_pixels(int* w, int* h) {
    if (G.ok && G.offscreen) read_back();
    *w = G.rbw, *h = G.rbh;
    return G.rb;
}

void gpu3d_shot(const char* path) {
    for (int i = 0; G.shot_due && i < 400; i++) Sleep(5);   /* one at a time */
    lstrcpynA(G.shot_path, path, MAX_PATH);
    InterlockedExchange(&G.shot_due, 1);
}
int gpu3d_shot_pending(void) { return G.shot_due != 0; }

int gpu3d_to_game(int* x, int* y) {
    int w = G.pic.right - G.pic.left, h = G.pic.bottom - G.pic.top;
    if (!G.ok || w <= 0 || h <= 0) return 1;
    int in = *x >= G.pic.left && *x < G.pic.right && *y >= G.pic.top && *y < G.pic.bottom;
    int gx = (int)((long long)(*x - G.pic.left) * G.gw / w), gy = (int)((long long)(*y - G.pic.top) * G.gh / h);
    *x = gx < 0 ? 0 : gx >= G.gw ? G.gw - 1 : gx;
    *y = gy < 0 ? 0 : gy >= G.gh ? G.gh - 1 : gy;
    return in;
}
