# runtime/gpu3d: a DirectX 3-7 game's 3D on Direct3D 11

The games of 1995-1999 hand Direct3D screen-space triangles: `D3DTLVERTEX`, transformed, lit and
clipped by the game itself, drawn with the fixed-function state of the cards of the day. A lifted
game has to answer that Direct3D somehow. Today's DirectDraw has no hardware 3D at all (a 3D-device
surface in video memory fails with `DDERR_NODIRECTDRAWHW`), so titles have answered it with a
software rasterizer of their own (GTA2's `raster.c`, MechWarrior 2's copy of it) or Direct3D's RGB
device (Shogo's `+RGBRast`): 640x480, and slow. MechWarrior 2 ran at 2.2 frames a second, 95% of
each frame in the rasterizer.

`gpu3d` draws those triangles with Direct3D 11 instead, at the window's size. Whatever a title's
Direct3D shim is (execute buffers or `DrawPrimitive`, on whichever DirectDraw shim it has), it hands
gpu3d the vertices with a state block in Direct3D's own values, and gpu3d does the rest.

If your game is on `native32` and uses Direct3D 5, 6 or 7 through Windows' own DirectDraw, you may not
need to write a shim at all: go to [d3d6](#direct3d-6-over-the-real-directdraw-d3d6). `gpu3d` is Windows
only. Off Windows, `win32hle` has [its own Direct3D](../runtime/win32hle/README.md).

| File | What |
|---|---|
| `gpu3d.h` | the interface |
| `gpu3d.c` | Direct3D 11: the device, the pipeline, the layers, the window or offscreen picture |
| `gpu3d_selftest.c` | the checks, offscreen: no window and no game |
| `d3d6_selftest.c` | d3d6's DirectX 3 path, on the real DirectDraw, with no game |
| `d3d6.h`, `d3d6.c` | Direct3D 6 on gpu3d for a game on the real DirectDraw (a native32 title): see below |
| `d3d7.c` | Direct3D 7, part of `d3d6.c`: see [Direct3D 7](#direct3d-7-d3d7_attach) |
| `cmake/pcrecomp_gpu3d.cmake` | `pcrecomp_gpu3d(<target>)`: the file and its libraries |

## Why its own module, and why not the whole of Direct3D

The part every title of this era shares is the rasterizing: screen-space triangles and the
fixed-function pipeline. X-Wing's `gpu.c` (xwing-recomp) is that part for execute buffers, and it has
been copied into TIE Fighter, X-Wing vs. TIE Fighter and X-Wing Alliance, where a fix made in one
(XWA's texture cache) never reached the others. gpu3d is that renderer once, generalized, so a title
keeps only its shim.

The COM side stays with the title. A Direct3D shim is built on the title's DirectDraw shim (softdd
and its copies), and those differ per game; the interfaces differ by DirectX generation too (X-Wing's
`IDirect3DDevice` executes buffers, MechWarrior 2's `IDirect3DDevice2` calls `DrawPrimitive`,
Shogo's LithTech renderer passes `D3DDP_DONOTCLIP`). MechWarrior 2's `src/runtime/d3d5.c` is the
worked example for DirectX 5; X-Wing's `d3d.c` for execute buffers.

## The picture

Three layers, composited at each present:

| Layer | What | From |
|---|---|---|
| under | what the game drew before its 3D (a starfield, a backdrop), scaled up | `gpu3d_begin(image, key)` |
| 3D | the triangles, in the game's coordinates, drawn at the size of the picture on screen | `gpu3d_clear`, `gpu3d_triangles` |
| over | what the game drew after its 3D (a cockpit, a HUD, text); pixels of the key value are holes | `gpu3d_present(image, key)` |

`gpu3d_triangles` calls in a row with an equal `gpu3d_state` go to Direct3D 11 as one draw, in their
order; anything else asked of gpu3d sends the waiting ones first. A title draws as the game did,
a sprite at a time, and need not gather them itself.

A frame without `gpu3d_begin` is the 2D alone (menus). The way a shim gets the layers apart is
X-Wing's: when a frame's 3D begins it gives gpu3d the back buffer as the under layer and fills the
3D's viewport with a key value (0x0001 in 5-6-5); whatever the game draws there afterwards is the
over layer, and the key's pixels are the holes the 3D shows through. The 2D is scaled with the
presenter's shaders (sharp-bilinear by default, smooth, CRT, nearest, integer), premultiplied, so a
filtered HUD edge blends into the 3D and not into black.

**Coordinates.** Vertices come in the game's coordinates (`gpu3d_view(640, 480, wide)`) with
Direct3D 3-9's pixel centers, integer coordinates; the vertex shader adds half a pixel and scales to
the target, and divides by `rhw`, so textures are perspective-correct while colors, fog and depth
are interpolated in screen space, as the cards (and the software rasterizers titles had) did.

**Hor+.** `wide` above 1 makes the 3D target wider than the picture, up to the window's edges, with
the game's view in its middle (`gpu3d_wide_max()` says how wide the window allows). It shows
something only if the title makes its game draw past the edges of its screen: the game must emit
vertices with x below 0 and above 640, and not cull what lies wholly outside its 4:3 view. MechWarrior
2's host widens the renderer plugin's 2D clip rectangle, runs the sim's object culling with a zoom
`wide` times wider, and stretches the sky-color fill it draws over exactly 0..640 to the wider edges.
The game's 2D layers stay 4:3.

**The depth buffer, read back.** Some engines lock their depth buffer to see whether the sun is behind
something (a racing game does, for its suns and lens flares). `gpu3d_depth(w, h)` gives the 3D's depth in the
game's coordinates, a frame or two old so nothing waits for the card; `d3d6.c` fills a locked depth
buffer of the render target's size with it. It costs nothing for a game that never locks one. What the
game asks about left and right of its own view (Hor+) is not in it.

**The fixed-function state** (`gpu3d_state`, Direct3D's values): `D3DTBLEND_` DECAL, MODULATE,
DECALALPHA, MODULATEALPHA, COPY and ADD, and MODULATE's 2X and 4X (`gain`); the color key (a keyed texture without alpha keeps the key
in its alpha, its keyed texels take their neighbors' color so bilinear filtering draws no fringe);
specular; vertex fog (the specular's alpha); the alpha test; alpha blending (`D3DBLEND_` ZERO to
SRCALPHASAT are Direct3D 11's own numbers, BOTHSRCALPHA and BOTHINVSRCALPHA set both ends); the depth
test (`ZENABLE` off is no test and no write); flat shading (a triangle's first vertex, the provoking
vertex); culling; and a second texture stage over the first (`op2` .. `uv2`: Direct3D 6's
`D3DTOP_` SELECTARG1 to BLENDCURRENTALPHA on `D3DTA_` DIFFUSE, CURRENT, TEXTURE and SPECULAR with
the complement and alpha-replicate modifiers, the stage's own filter and addressing, and its own
coordinates or the first set). The target's alpha stays 1: a 16-bit target of the day had none, so
`DESTALPHA` was 1. Lines and points are d3d6's: each a quad one pixel wide (a point a pixel square), not culled.

**Textures** are made from the game's surface (8 bits with a palette, 16 or 32 with masks), each
channel to 0..255 by its mask as the software rasterizers did (16 bits through a 64K-entry table
made once for the masks: the 2D of a 1920x1080 back buffer went from about 30 ms to 4; and of a
16-bit 2D over a 3D only the rows that are not all key, or were not last time, are converted and
uploaded: under a HUD about 0.3 ms), with a full
mip chain. The title keeps
the handle (`gpu3d_tex*`) with its surface and frees it with it, so a new surface at a freed one's
address never draws the old one's picture (XWA's bug, fixed there by a version serial).

**Filtering** (`g_gpu3d.filter`): what the game asks (`D3DFILTER_LINEAR` or nearest, one level, as the
cards of the day), or nearest, bilinear, trilinear or anisotropic 16x over the mips. **MSAA**:
`g_gpu3d.msaa`, 1 to 8, fewer if the adapter can't.

**2D between the 3D.** Some games blit their 2D between scenes, not only before and after them
(LithTech draws a 2D surface in 3D mode by ending the scene, blitting, and beginning it again).
`gpu3d_overlay(image, key)` puts what the game drew so far over the 3D target as a layer, its key
pixels holes, so the 3D drawn after it goes over it: the order on screen is the order the game
drew in. The first layer of a frame is its under layer.

## The window, or none

`gpu3d_open(hwnd, 0, 0)` draws into the title's window with a swap chain of its own (flip model,
Alt+Enter left to the title). runtime/present's `present_attach` gives that window the F10 menu,
borderless fullscreen, its place, the ini and the pad; the title calls `gpu3d_resize()` from
`WM_SIZE`. `gpu3d_to_game` maps a client point to the game's coordinates for the mouse.

`gpu3d_open(NULL, w, h)` draws offscreen: over ssh, in session 0, where a swap chain can't present,
for screenshots and measurements, and in the self-test. Offscreen nothing presents, and nothing
paced the CPU against the GPU: on the Radeon RX 6700 the driver gave up after about 800 frames of
queued uploads (`DXGI_ERROR_DRIVER_INTERNAL_ERROR`). Offscreen presents now wait for the frame two
back, as a swap chain would.

The adapter is the high-performance one when DXGI 1.6 can name it (a laptop's discrete GPU; on a VM
with a passed-through card, the card rather than the virtual display, whose Direct3D is the
"Microsoft Basic Render Driver"), else the default, else WARP. `GPU3D_DRIVER=warp` or `default` asks
for one. The log names it.

`gpu3d_shot(path)` writes the next picture presented as a 32-bit BMP at its full size;
`gpu3d_pixels` reads an offscreen picture back.

## Checking it

```
clang-cl /I. gpu3d_selftest.c gpu3d.c d3d11.lib dxgi.lib dxguid.lib user32.lib
gpu3d_selftest [out.bmp]          (GPU3D_DRIVER=warp: on WARP)
```

40 checks, offscreen at 960x480: a solid triangle, a 2x2 texture's four texels through the game's
nearest filter, the color key (its hole shows what is under), half-white alpha blending over black,
vertex fog, flat shading, Gouraud, the 2D over the 3D and its holes, the 2D moving, staying and
going from frame to frame (only its changed rows go up), the bars outside the picture,
Hor+ drawing left of the picture, a texture made again for a new version, the under layer and its
key, 2D between two parts of the 3D (over the 3D before it, under the 3D after), a second texture
stage (a lightmap `MODULATE2X` over the base texture with coordinates of its own, and the base alone
with it off), the mouse's way back to the game's coordinates, and textures freed. They pass on the Radeon
RX 6700 and on WARP.

## Direct3D 6 over the real DirectDraw: d3d6

A native32 title runs its game against Windows' own DirectDraw, whose surfaces end up in system
memory (there is no HAL), so Direct3D's RGB software device is the only one that draws into them.
`d3d6.c` is a Direct3D 6 for such a game with nothing else to write: after its `DirectDrawCreate`,
`d3d6_attach(ddraw)` patches DirectDraw's own vtables (each patch remembers what it replaced and
calls it, so it chains with native32's DirectDraw fixes in either order). Windows' compatibility
shims hook some slots again over ours on a desktop with a display (not on native32_headless's), so
a hook goes in again whenever it finds another function in its slot, and one level down it calls
the function it found first, which ends a chain that would call itself.

| Patched | What it does |
|---|---|
| `IDirectDraw`, `IDirectDraw2`, `IDirectDraw4` QueryInterface | `IDirect3D3` is d3d6's, and `IDirect3D2` (DirectX 5) and `IDirect3D` (DirectX 3) |
| `IDirectDraw2`, `IDirectDraw4` CreateSurface | a surface made without a pixel format, the primary aside, is 5-6-5 (`force16`): windowed, it would take the desktop's 32 bits, which the games of the day could not draw; the primary is noted |
| `IDirectDraw`, `IDirectDraw2`, `IDirectDraw4` EnumDisplayModes | each mode also as 16-bit, and `mode_w` x `mode_h`: a game that takes a windowed size only from the list (LithTech) can draw at any |
| `IDirectDrawSurface4` QueryInterface | which surface an `IDirect3DTexture2` is; for a DirectX 5 game, the `IDirectDrawSurface` to `3` it keeps |
| `IDirect3DTexture2` GetHandle, Load | for a DirectX 5 game: a handle d3d6's device knows; a new version of the texture |
| `IDirectDrawSurface4` Blt, BltFast, GetDC, Lock | 2D into the back buffer; a new version of a texture; a blit of the back buffer to the primary is the present |
| `IDirect3DTexture` GetHandle, Load | the same for a DirectX 3 game |
| `IDirectDraw2`, `IDirectDraw4` GetAvailableVidMem | `windowed`: 64 MB where the driver says none; `vidmem_max`: never more than that |
| `IDirectDrawSurface4` GetSurfaceDesc | `windowed`: the flip chain, and a depth buffer asked for in video memory, say video memory (they are in system memory) |
| `IDirectDrawPalette` SetEntries | 8-bit textures made again |
| `IDirectDraw`, `IDirectDraw2`, `IDirectDraw4` SetCooperativeLevel, SetDisplayMode, GetDisplayMode, RestoreDisplayMode, TestCooperativeLevel (4) | `windowed`: a full-screen game stays in its window (below) |
| `IDirectDrawSurface4` Flip, GetAttachedSurface, Unlock | `windowed`: the flip chain's back buffer is d3d6's, Flip is the present |

**Full screen in a window** (`g_d3d6.windowed`, on by default). A game of the day takes the
screen: exclusive cooperative level, `SetDisplayMode(640, 480, 16)`, a primary with a back buffer
it flips. Today that changes the desktop's mode (on a VM or over RDP, one it may not have), and a
flip chain lives in video memory, where there is no Direct3D 6 HAL any more. Windowed, d3d6 keeps
the game in its window instead: the exclusive level is asked for as the normal one, the display
mode is only remembered (and `GetDisplayMode` answers it, 16-bit 5-6-5), and the flip chain is the
primary alone and a back buffer of the mode's size in system memory, which the primary's
`GetAttachedSurface` hands out and its `Flip` presents through gpu3d, in the window the game gave
`SetCooperativeLevel`. `TestCooperativeLevel` says yes whether the window is in front or not. The
Zipper GameZ games (Crimson Skies, MechWarrior 3, Recoil) are the pilots.

What else a GameZ game needed, windowed: the primary is a sysmem surface too (GameZ locks it at
init; a real primary is lost and the game loops on `Restore`), and a `Lock`/`Unlock`, `Blt` or
`BltFast` to it presents it; a z-buffer asked for in video memory is made in system memory (it
would not attach to the sysmem back buffer); a `Blt` with `DDBLT_DEPTHFILL` (GameZ's only depth
clear, `dwFillDepth` 0, as its depth test is reversed) is also a `gpu3d_clear` of the depth; and
when Windows lists no device with HAL caps (GameZ skips the RGB one as "not hardware"), d3d6
lists a "Direct3D HAL" of its own with the RGB device's caps, whose z formats are the RGB
device's. `D3D6_TRACE=N` prints every call of frames N to N+2, one line each: the order a game
draws a frame in.

`IDirect3D3` wraps the real one, so the devices the game enumerates and their caps are Windows'
(the RGB device's), and a real RGB device is made once to list its texture formats: the game takes
the paths it took in software (Shogo: 8-bit and 4-4-4-4 textures, two-pass lightmapping). Its
`CreateDevice` makes d3d6's device, whatever device was asked for. The device draws
`DrawPrimitive` and `DrawIndexedPrimitive` of pre-transformed vertices (`D3DFVF_XYZRHW`, any
colors, up to two texture coordinate sets) as lists, strips and fans with stage 0's texture and ops
(`SetTextureStageState`, or the older `TEXTUREMAPBLEND`) and stage 1's (its texture, color and alpha
ops and arguments, its coordinate set; `gpu3d_state.op2` .. `uv2`); table fog becomes vertex fog
from w.
Textures stay the game's real surfaces and are uploaded when a lock, blit or palette changed them.
What d3d6 does not answer logs once (`D3D6_LOG=1`) and fails: lights, vertex
buffers, untransformed vertices, stage 2 and later. Which stages a game uses
follows the RGB device's caps and `ValidateDevice` (one pass here; `g_d3d6.stages = 1` or
`D3D6_STAGES=1` fails a second stage, for the game's one-stage paths): Shogo (LithTech 1) lightmaps
in two passes with blending, KISS Psycho Circus (LithTech 2) in one, with the lightmap on stage 1.
`GetCaps` answers the real device's caps even for a game that never enumerated the devices through
d3d6 (KISS did it before it asked for `IDirect3D3`): with empty caps it saw no blend modes and drew
no lightmaps at all. `D3D6_LOG=1` also prints the devices, the caps a game asked for and each new
combination of draw state once (its vertex format, both stages, blending and depth): the census a
title starts from.

**DirectX 5** (Recoil, on GameZ before MechWarrior 3). The game asks `IDirectDraw` for
`IDirectDraw2` and that for `IDirect3D2`, makes its surfaces with a `DDSURFACEDESC` and keeps their
`IDirectDrawSurface3`. `IDirectDraw2` takes the same hooks (its CreateSurface is `IDirectDraw4`'s: a
`DDSURFACEDESC` is the start of a `DDSURFACEDESC2`, and the surfaces d3d6 makes for it are as long),
and a surface the game asks for an `IDirectDrawSurface` 1 to 3 takes the surface hooks (the slots
d3d6 hooks are the same), the primary, back buffer and target following it. `IDirect3D2` is
`IDirect3D3`'s first slots over the real one; its `CreateDevice` makes d3d6's device with an
`IDirect3DDevice2` vtable: `DrawPrimitive` with a `D3DVERTEXTYPE`, textures by handle
(`IDirect3DTexture2::GetHandle` on d3d6's device, then `D3DRENDERSTATE_TEXTUREHANDLE`), the formats
enumerated as `DDSURFACEDESC`s, and `TEXTUREMAPBLEND` `MODULATE` to start with, DirectX 5's default.
`SwapTextureHandles` is not answered.

**DirectX 3** (Overboard!, 1997). The game asks `IDirectDraw` for `IDirect3D` and its *back buffer*
for the device, by the device's GUID; the device draws execute buffers. `IDirect3D` is `IDirect3D3`'s
slots over a real `IDirect3D3` asked for beside it (the devices and formats are that one's). An
execute buffer is memory the game fills: `Execute` copies its vertices where `PROCESSVERTICES` says
(`COPY` only, so transformed ones: a game that has Direct3D transform or light them is told once,
under `D3D6_LOG=1`), sets its states and draws its triangles and lines, one draw for each run between
states. Textures are `IDirect3DTexture`s by handle, loaded from another surface with `Load` or
`TEXTURELOAD`; one asked for as `ALLOCONLOAD` in video memory is made in system memory at once.
Its films may come with a player of their own, that makes a second `IDirectDraw`, sets a 32-bit mode
and writes into a primary with no back buffer: that primary is a surface of d3d6's in that mode, and
each `Unlock` shows it. `d3d6_selftest.c` does all of this without a game.

The 2D: the game's blits and locks go into its real back buffer. When it next draws 3D, d3d6 puts
the back buffer in as a layer (`gpu3d_overlay`) and fills it with the key, so the 2D lands where it
was drawn in the order. The game's present (a blit of the back buffer to the primary) becomes
`gpu3d_present`. With `g_d3d6.gpu` 0 the real device draws as before and only the present goes
through gpu3d: the original picture in gpu3d's window. `g_d3d6_counts` has the draws, uploads,
layers and time a frame for a title's frame-rate line. Pilot: Shogo (shogo-recomp); stage 1 came
with KISS Psycho Circus (kiss-recomp).

## Direct3D 7: d3d7_attach

After the game's `DirectDrawCreateEx`, `d3d7_attach(ddraw7)`. The surfaces, `windowed`, `force16` and the present are
`d3d6_attach`'s own hooks (`IDirectDrawSurface7` keeps their slots); `IDirect3D7`, its device and its vertex buffers are
`d3d7.c`'s and need nothing of Windows' Direct3D. The device says "Direct3D HAL", a card of 1999 without transform and
lighting of its own. A game that leaves those to Direct3D has them done on the CPU: matrices, materials and up to eight
lights, fog by distance, generated and transformed texture coordinates, and triangles cut at the near plane. Left out,
and logged once each: state blocks, vertex blending, user clip planes, stencil, a third texture stage. A game may probe
the card through the older `DirectDrawCreate` first (Test Drive 6 does): attach `d3d6_attach` there too.

There is no self-test of its own yet; Test Drive 6 is the one title on it.

## Adopting it

```cmake
include(${PCRECOMP}/cmake/pcrecomp_gpu3d.cmake)
pcrecomp_gpu3d(mygame)   # #include "gpu3d/gpu3d.h"
```

In the title's Direct3D shim: open gpu3d on the first frame (`gpu3d_open`), call `gpu3d_view` with
the game's mode, `gpu3d_begin` at a frame's first 3D (with the back buffer as the under layer, then
key the viewport), `gpu3d_texture` for the texture a draw binds, `gpu3d_triangles` for its
triangles (strips and fans as lists), and `gpu3d_present` at the flip with the back buffer as the
over layer. MechWarrior 2 (`src/runtime/d3d5.c`, `src/runtime/softdd.c`) is the worked example; its
same-frame comparison (`cmp=`) draws one frame with both its software rasterizer and gpu3d.
