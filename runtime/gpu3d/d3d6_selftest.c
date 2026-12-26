/*
 * d3d6_selftest.c - d3d6's DirectX 3 path, with no game: a full screen in a
 * window on the real DirectDraw, IDirect3D asked of it, a device asked of the
 * back buffer, one execute buffer (vertices copied, a state, two triangles) and
 * a Flip; then a film player's screen, a 32-bit primary with no back buffer
 * locked and written. gpu3d draws offscreen; the picture is read back.
 *
 *   clang-cl -m32 /I. d3d6_selftest.c d3d6.c gpu3d.c ddraw.lib d3d11.lib dxgi.lib dxguid.lib user32.lib gdi32.lib
 *   d3d6_selftest                  (GPU3D_DRIVER=warp: on WARP)
 *
 * Needs a desktop (DirectDraw's cooperative level wants a window, never shown).
 * Prints one line per check and exits with the number that failed.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define DIRECTDRAW_VERSION 0x0600
#define DIRECT3D_VERSION 0x0600
#include <windows.h>
#include <ddraw.h>
#include <d3d.h>
#include <stdio.h>
#include <string.h>

#include "gpu3d.h"
#include "d3d6.h"

static int fails;
static void check(const char* what, int ok) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    fflush(stdout);
    fails += !ok;
    if (!ok) exit(fails);              /* each step stands on the one before */
}
static void expect(const char* what, int x, int y, uint32_t want) {
    char buf[160];
    int w, h, ok;
    const uint32_t* p = gpu3d_pixels(&w, &h);
    uint32_t got = p ? p[y * w + x] & 0xFFFFFF : 0xDEADBEEF;
    ok = p != NULL;
    for (int s = 0; s < 24; s += 8) ok &= abs((int)(got >> s & 255) - (int)(want >> s & 255)) <= 8;
    snprintf(buf, sizeof buf, "%s: (%d,%d) %06X, want %06X", what, x, y, got, want);
    check(buf, ok);
}
static GUID g_dev;
static HRESULT CALLBACK on_device(GUID* id, LPSTR d, LPSTR n, LPD3DDEVICEDESC hal, LPD3DDEVICEDESC hel, void* c) {
    (void)d; (void)n; (void)hal; (void)hel; (void)c;
    g_dev = *id;
    return D3DENUMRET_OK;
}

static float halve(float x0, float x1) { return x0 == 100 && x1 == 300 ? 0.5f : 1; }
int main(void) {
    IDirectDraw *dd, *dd2, *ddf;
    IDirectDrawSurface *front, *back, *film;
    IDirect3D* d3d;
    IDirect3DDevice* dev;
    IDirect3DExecuteBuffer* eb;
    DDSURFACEDESC d;
    HWND w = CreateWindowA("STATIC", "d3d6 selftest", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    g_d3d6.offscreen_w = 640, g_d3d6.offscreen_h = 480;
    g_gpu3d.msaa = 1;

    check("DirectDraw", DirectDrawCreate(NULL, &dd, NULL) == DD_OK);
    d3d6_attach(dd);
    check("exclusive, 640x480x16", IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK &&
                                   IDirectDraw_SetDisplayMode(dd, 640, 480, 16) == DD_OK);
    check("IDirect3D", IDirectDraw_QueryInterface(dd, &IID_IDirect3D, (void**)&d3d) == S_OK);
    check("a device listed", IDirect3D_EnumDevices(d3d, on_device, NULL) == D3D_OK && g_dev.Data1);
    struct { DWORD size; GUID guid; uint8_t desc[2][204]; DWORD after; } fr = { sizeof fr - 4 };   /* as a DirectX 5 game lays it out */
    D3DFINDDEVICESEARCH fs = { sizeof fs };
    fs.dwFlags = D3DFDS_HARDWARE | D3DFDS_COLORMODEL, fs.bHardware = TRUE, fs.dcmColorModel = D3DCOLOR_RGB;
    int win = g_d3d6.windowed;
    g_d3d6.windowed = 1;                /* the hardware device is listed for a window only */
    HRESULT found = IDirect3D_FindDevice(d3d, &fs, (D3DFINDDEVICERESULT*)&fr);
    check("FindDevice, hardware", found == D3D_OK && *(DWORD*)fr.desc[0] == 204 && *(DWORD*)fr.desc[1] == 204 && ((DWORD*)fr.desc[0])[1] && !fr.after);
    g_d3d6.windowed = win;

    memset(&d, 0, sizeof d);
    d.dwSize = sizeof d, d.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT, d.dwBackBufferCount = 1;
    d.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_FLIP | DDSCAPS_COMPLEX | DDSCAPS_3DDEVICE;
    DDSCAPS bb = { DDSCAPS_BACKBUFFER };
    /* A DirectX 3 game keeps IDirectDraw2; d3d6's hooks are on its CreateSurface. */
    check("IDirectDraw2", IDirectDraw_QueryInterface(dd, &IID_IDirectDraw2, (void**)&dd2) == S_OK);
    check("a flip chain", IDirectDraw_CreateSurface(dd2, &d, &front, NULL) == DD_OK &&
                          IDirectDrawSurface_GetAttachedSurface(front, &bb, &back) == DD_OK);
    check("the device, from the back buffer", IDirectDrawSurface_QueryInterface(back, &g_dev, (void**)&dev) == S_OK);

    D3DEXECUTEBUFFERDESC e = { sizeof e, D3DDEB_BUFSIZE, 0, 4096, NULL };
    check("an execute buffer", IDirect3DDevice_CreateExecuteBuffer(dev, &e, &eb, NULL) == D3D_OK &&
                               IDirect3DExecuteBuffer_Lock(eb, &e) == D3D_OK && e.lpData);
    /* a red square, 100..300 by 100..200; culling off, so either winding draws */
    D3DTLVERTEX* v = (D3DTLVERTEX*)e.lpData;
    for (int i = 0; i < 4; i++) {
        memset(&v[i], 0, sizeof v[i]);
        v[i].sx = i & 1 ? 300.0f : 100.0f, v[i].sy = i & 2 ? 200.0f : 100.0f;
        v[i].sz = 0.5f, v[i].rhw = 1, v[i].color = 0xFFFF0000;
    }
    DWORD at = 4 * sizeof *v;
    char* p = (char*)e.lpData + at;
#define OP(o, size, n) (*(D3DINSTRUCTION*)p = (D3DINSTRUCTION){ (o), (BYTE)(size), (n) }, p += sizeof(D3DINSTRUCTION))
    OP(D3DOP_STATERENDER, sizeof(D3DSTATE), 1);
    D3DSTATE* st = (D3DSTATE*)p;
    st->drstRenderStateType = D3DRENDERSTATE_CULLMODE, st->dwArg[0] = D3DCULL_NONE, p += sizeof *st;
    OP(D3DOP_PROCESSVERTICES, sizeof(D3DPROCESSVERTICES), 1);
    D3DPROCESSVERTICES* pv = (D3DPROCESSVERTICES*)p;
    memset(pv, 0, sizeof *pv);
    pv->dwFlags = D3DPROCESSVERTICES_COPY, pv->dwCount = 4, p += sizeof *pv;
    OP(D3DOP_TRIANGLE, sizeof(D3DTRIANGLE), 2);
    D3DTRIANGLE* t = (D3DTRIANGLE*)p;
    t[0].v1 = 0, t[0].v2 = 1, t[0].v3 = 2, t[0].wFlags = 0;
    t[1].v1 = 1, t[1].v2 = 3, t[1].v3 = 2, t[1].wFlags = 0, p += 2 * sizeof *t;
    OP(D3DOP_EXIT, 0, 0);
    D3DEXECUTEDATA x = { sizeof x, 0, 4, at, (DWORD)(p - (char*)e.lpData) - at };
    IDirect3DExecuteBuffer_Unlock(eb);
    IDirect3DExecuteBuffer_SetExecuteData(eb, &x);
    check("Execute", IDirect3DDevice_BeginScene(dev) == D3D_OK &&
                     IDirect3DDevice_Execute(dev, eb, NULL, D3DEXECUTE_UNCLIPPED) == D3D_OK &&
                     IDirect3DDevice_EndScene(dev) == D3D_OK);
    check("Flip", IDirectDrawSurface_Flip(front, NULL, DDFLIP_WAIT) == DD_OK);
    expect("the square", 200, 150, 0xFF0000);
    expect("beside it", 400, 150, 0x000000);
    g_d3d6.stretch = halve;   /* 210..310 */
    check("again, stretched", IDirect3DDevice_BeginScene(dev) == D3D_OK &&
                              IDirect3DDevice_Execute(dev, eb, NULL, D3DEXECUTE_UNCLIPPED) == D3D_OK &&
                              IDirect3DDevice_EndScene(dev) == D3D_OK && IDirectDrawSurface_Flip(front, NULL, DDFLIP_WAIT) == DD_OK);
    expect("stretch: its middle", 260, 150, 0xFF0000);
    expect("stretch: left of it", 200, 150, 0x000000);
    g_d3d6.stretch = NULL;

    /* TEXTUREADDRESS sets both ways: an 8x8 green texture, its last column and row blue, drawn from 0 to 2 */
    IDirectDrawSurface* ts;
    IDirect3DTexture* tx;
    D3DTEXTUREHANDLE th = 0;
    memset(&d, 0, sizeof d);
    d.dwSize = sizeof d, d.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT, d.dwWidth = d.dwHeight = 8;
    d.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_SYSTEMMEMORY;
    d.ddpfPixelFormat = (DDPIXELFORMAT){ .dwSize = sizeof(DDPIXELFORMAT), .dwFlags = DDPF_RGB, .dwRGBBitCount = 16,
                                         .dwRBitMask = 0xF800, .dwGBitMask = 0x07E0, .dwBBitMask = 0x001F };
    check("a texture", IDirectDraw_CreateSurface(dd2, &d, &ts, NULL) == DD_OK && IDirectDrawSurface_Lock(ts, NULL, &d, DDLOCK_WAIT, NULL) == DD_OK);
    for (int y = 0; y < 8; y++) for (int i = 0; i < 8; i++) ((WORD*)((char*)d.lpSurface + y * d.lPitch))[i] = i == 7 || y == 7 ? 0x001F : 0x07E0;
    check("its handle", IDirectDrawSurface_Unlock(ts, NULL) == DD_OK && IDirectDrawSurface_QueryInterface(ts, &IID_IDirect3DTexture, (void**)&tx) == S_OK &&
                        IDirect3DTexture_GetHandle(tx, dev, &th) == D3D_OK && th);
    IDirect3DExecuteBuffer_Lock(eb, &e);
    v = (D3DTLVERTEX*)e.lpData;
    for (int i = 0; i < 4; i++) v[i].color = 0xFFFFFFFF, v[i].tu = i & 1 ? 2.0f : 0, v[i].tv = i & 2 ? 2.0f : 0;
    p = (char*)e.lpData + at;
    OP(D3DOP_STATERENDER, sizeof(D3DSTATE), 2);
    st = (D3DSTATE*)p;
    st[0].drstRenderStateType = D3DRENDERSTATE_TEXTUREHANDLE, st[0].dwArg[0] = th;
    st[1].drstRenderStateType = D3DRENDERSTATE_TEXTUREADDRESS, st[1].dwArg[0] = D3DTADDRESS_CLAMP, p += 2 * sizeof *st;
    OP(D3DOP_PROCESSVERTICES, sizeof(D3DPROCESSVERTICES), 1);
    pv = (D3DPROCESSVERTICES*)p;
    memset(pv, 0, sizeof *pv);
    pv->dwFlags = D3DPROCESSVERTICES_COPY, pv->dwCount = 4, p += sizeof *pv;
    OP(D3DOP_TRIANGLE, sizeof(D3DTRIANGLE), 2);
    t = (D3DTRIANGLE*)p;
    memset(t, 0, 2 * sizeof *t);
    t[0].v1 = 0, t[0].v2 = 1, t[0].v3 = 2, t[1].v1 = 1, t[1].v2 = 3, t[1].v3 = 2, p += 2 * sizeof *t;
    OP(D3DOP_EXIT, 0, 0);
    x.dwInstructionLength = (DWORD)(p - (char*)e.lpData) - at;
    IDirect3DExecuteBuffer_Unlock(eb);
    IDirect3DExecuteBuffer_SetExecuteData(eb, &x);
    check("a textured square", IDirect3DDevice_BeginScene(dev) == D3D_OK && IDirect3DDevice_Execute(dev, eb, NULL, D3DEXECUTE_UNCLIPPED) == D3D_OK &&
                               IDirect3DDevice_EndScene(dev) == D3D_OK && IDirectDrawSurface_Flip(front, NULL, DDFLIP_WAIT) == DD_OK);
    expect("the texture", 125, 112, 0x00FF00);
    expect("clamped across", 250, 112, 0x0000FF);
    expect("clamped down", 125, 175, 0x0000FF);

    /* DirectX 6's D3DTSS_ADDRESS does the same */
    IDirectDrawSurface4* b4;
    IDirect3D3* d3;
    IDirect3DDevice3* dev3;
    DWORD au = 0, av = 0;
    check("a DirectX 6 device", IDirectDrawSurface_QueryInterface(back, &IID_IDirectDrawSurface4, (void**)&b4) == S_OK &&
                                IDirectDraw_QueryInterface(dd, &IID_IDirect3D3, (void**)&d3) == S_OK &&
                                IDirect3D3_CreateDevice(d3, &g_dev, b4, &dev3, NULL) == D3D_OK);
    IDirect3DDevice3_SetTextureStageState(dev3, 0, D3DTSS_ADDRESS, D3DTADDRESS_MIRROR);
    IDirect3DDevice3_GetTextureStageState(dev3, 0, D3DTSS_ADDRESSU, &au), IDirect3DDevice3_GetTextureStageState(dev3, 0, D3DTSS_ADDRESSV, &av);
    check("D3DTSS_ADDRESS sets both ways", au == D3DTADDRESS_MIRROR && av == D3DTADDRESS_MIRROR);
    IDirectDrawSurface4_Release(b4);

    /* the film: a DirectDraw of its own (Overboard!), another mode, a primary alone */
    IDirectDrawSurface_Release(back), IDirectDrawSurface_Release(front);
    memset(&d, 0, sizeof d);
    d.dwSize = sizeof d, d.dwFlags = DDSD_CAPS, d.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
    check("the film's DirectDraw", DirectDrawCreate(NULL, &ddf, NULL) == DD_OK);
    d3d6_attach(ddf);
    check("640x480x32, a front alone", IDirectDraw_SetCooperativeLevel(ddf, w, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK &&
                                       IDirectDraw_SetDisplayMode(ddf, 640, 480, 32) == DD_OK &&
                                       IDirectDraw_CreateSurface(ddf, &d, &film, NULL) == DD_OK);
    memset(&d, 0, sizeof d), d.dwSize = sizeof d;
    check("locked in 32 bits", IDirectDrawSurface_Lock(film, NULL, &d, DDLOCK_WAIT, NULL) == DD_OK &&
                               d.ddpfPixelFormat.dwRGBBitCount == 32 && d.dwWidth == 640 && d.dwHeight == 480);
    for (int y = 0; y < 480; y++) for (int i = 0; i < 640; i++) ((uint32_t*)((char*)d.lpSurface + y * d.lPitch))[i] = i < 320 ? 0x00C000 : 0x0000C0;
    check("unlocked", IDirectDrawSurface_Unlock(film, NULL) == DD_OK);
    expect("the film's left", 100, 240, 0x00C000);
    expect("the film's right", 500, 240, 0x0000C0);
    printf("d3d6 selftest: %s\n", fails ? "FAILED" : "ok");
    return fails;
}
