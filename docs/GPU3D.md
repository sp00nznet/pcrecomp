# runtime/gpu3d: a DirectX 3-6 game's 3D on Direct3D 11

The games of 1995-1999 hand Direct3D screen-space triangles: `D3DTLVERTEX`, transformed, lit and
clipped by the game itself, drawn with the fixed-function state of the cards of the day. A lifted
game has to answer that Direct3D somehow. Today's DirectDraw has no hardware 3D at all (a 3D-device
surface in video memory fails with `DDERR_NODIRECTDRAWHW`), so titles have answered it with a
software rasteriser of their own (GTA2's `raster.c`, MechWarrior 2's copy of it) or Direct3D's RGB
device (Shogo's `+RGBRast`): 640x480, and slow. MechWarrior 2 ran at 2.2 frames a second, 95% of
each frame in the rasteriser.

`gpu3d` draws those triangles with Direct3D 11 instead, at the window's size. Whatever a title's
Direct3D shim is (execute buffers or `DrawPrimitive`, on whichever DirectDraw shim it has), it hands
gpu3d the vertices with a state block in Direct3D's own values, and gpu3d does the rest.

| File | What |
|---|---|
| `gpu3d.h` | the interface |
| `gpu3d.c` | Direct3D 11: the device, the pipeline, the layers, the window or offscreen picture |
| `gpu3d_selftest.c` | the checks, offscreen: no window and no game |
| `cmake/pcrecomp_gpu3d.cmake` | `pcrecomp_gpu3d(<target>)`: the file and its libraries |

## Why its own module, and why not the whole of Direct3D

The part every title of this era shares is the rasterising: screen-space triangles and the
fixed-function pipeline. X-Wing's `gpu.c` (xwing-recomp) is that part for execute buffers, and it has
been copied into TIE Fighter, X-Wing vs. TIE Fighter and X-Wing Alliance, where a fix made in one
(XWA's texture cache) never reached the others. gpu3d is that renderer once, generalised, so a title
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

A frame without `gpu3d_begin` is the 2D alone (menus). The way a shim gets the layers apart is
X-Wing's: when a frame's 3D begins it gives gpu3d the back buffer as the under layer and fills the
3D's viewport with a key value (0x0001 in 5-6-5); whatever the game draws there afterwards is the
over layer, and the key's pixels are the holes the 3D shows through. The 2D is scaled with the
presenter's shaders (sharp-bilinear by default, smooth, CRT, nearest, integer), premultiplied, so a
filtered HUD edge blends into the 3D and not into black.

**Coordinates.** Vertices come in the game's coordinates (`gpu3d_view(640, 480, wide)`) with
Direct3D 3-9's pixel centres, integer coordinates; the vertex shader adds half a pixel and scales to
the target, and divides by `rhw`, so textures are perspective-correct while colours, fog and depth
are interpolated in screen space, as the cards (and the software rasterisers titles had) did.

**Hor+.** `wide` above 1 makes the 3D target wider than the picture, up to the window's edges, with
the game's view in its middle (`gpu3d_wide_max()` says how wide the window allows). It shows
something only if the title makes its game draw past the edges of its screen: the game must emit
vertices with x below 0 and above 640, and not cull what lies wholly outside its 4:3 view.
MechWarrior 2's host widens the renderer plugin's 2D clip rectangle, and runs the sim's culling with
a zoom `wide` times wider. The under layer is the game's 2D, 4:3 only: past it the margins are black,
or with `g_gpu3d.under_wide` its edge columns carry on out to the margins, for a sky that changes
only down the screen (MechWarrior 2's).

**The fixed-function state** (`gpu3d_state`, Direct3D's values): `D3DTBLEND_` DECAL, MODULATE,
DECALALPHA, MODULATEALPHA, COPY and ADD; the colour key (a keyed texture without alpha keeps the key
in its alpha, its keyed texels take their neighbours' colour so bilinear filtering draws no fringe);
specular; vertex fog (the specular's alpha); the alpha test; alpha blending (`D3DBLEND_` ZERO to
SRCALPHASAT are Direct3D 11's own numbers, BOTHSRCALPHA and BOTHINVSRCALPHA set both ends); the depth
test (`ZENABLE` off is no test and no write); flat shading (a triangle's first vertex, the provoking
vertex); culling. The target's alpha stays 1: a 16-bit target of the day had none, so `DESTALPHA` was
1. Lines and points are not drawn yet (no title has needed them).

**Textures** are made from the game's surface (8 bits with a palette, 16 or 32 with masks), each
channel to 0..255 by its mask as the software rasterisers did, with a full mip chain. The title keeps
the handle (`gpu3d_tex*`) with its surface and frees it with it, so a new surface at a freed one's
address never draws the old one's picture (XWA's bug, fixed there by a version serial).

**Filtering** (`g_gpu3d.filter`): what the game asks (`D3DFILTER_LINEAR` or nearest, one level, as the
cards of the day), or nearest, bilinear, trilinear or anisotropic 16x over the mips. **MSAA**:
`g_gpu3d.msaa`, 1 to 8, fewer if the adapter can't.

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

25 checks, offscreen at 960x480: a solid triangle, a 2x2 texture's four texels through the game's
nearest filter, the colour key (its hole shows what is under), half-white alpha blending over black,
vertex fog, flat shading, Gouraud, the 2D over the 3D and its holes, the bars outside the picture,
Hor+ drawing left of the picture, a texture made again for a new version, the under layer and its
key, the under layer's edges in the Hor+ margins (`under_wide`) or not, the mouse's way back to the game's coordinates, and textures freed. They pass on the Radeon
RX 6700 and on WARP.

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
same-frame comparison (`cmp=`) draws one frame with both its software rasteriser and gpu3d.
