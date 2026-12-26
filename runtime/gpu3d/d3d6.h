/*
 * d3d6 - Direct3D 6 (IDirect3D3 and its device, viewports and materials) for
 * a game on the real DirectDraw, drawn by gpu3d.
 *
 * native32 runs a 1998-1999 game against Windows' own DirectDraw, whose
 * surfaces end up in system memory (no HAL today), and Direct3D's RGB
 * software rasterizer is the only device that draws into them: 640x480, a
 * few frames a second. d3d6 answers the game's QueryInterface for
 * IDirect3D3 with its own, whose device hands the triangles (D3DTLVERTEX
 * DrawPrimitive and DrawIndexedPrimitive) to gpu3d. Everything else stays
 * real: the surfaces, the textures (their IDirect3DTexture2 interfaces are
 * Windows'), the palettes, the clipper. The devices the game sees, and
 * their caps, are the real ones, so it takes the same paths it took on the
 * RGB device.
 *
 * The 2D: the game blits and locks into its back buffer (a real surface)
 * between and around its scenes. Each time it goes back to 3D after drawing
 * 2D, the 2D so far goes into the 3D target as a layer (gpu3d_overlay) and
 * the back buffer is filled with the key, so the order on screen is the
 * order it drew in. Its present (a blit of the back buffer to the primary)
 * becomes gpu3d_present.
 *
 * With gpu off, the real Direct3D draws as before and only the present goes
 * through gpu3d: the original software picture, in gpu3d's window.
 * docs/GPU3D.md has the reasoning.
 */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int gpu;              /* 1: gpu3d draws the 3D; 0: the real device draws, gpu3d presents */
    float wide;           /* gpu3d_view's: Hor+ for a game made to draw past its edges */
    int offscreen_w, offscreen_h;   /* gpu3d offscreen at this size (no window), else the game's window */
    int log;              /* each call that d3d6 does not answer, once; D3D6_LOG=1 too */
    int force16;          /* surfaces made without a pixel format are 5-6-5, not the desktop's */
    void* hwnd;           /* the window to draw into, if the primary has no clipper to say */
    int mode_w, mode_h;   /* a display mode IDirectDraw::EnumDisplayModes adds (16-bit): the size a
                           * windowed game must find listed to draw at (with force16, which also
                           * lists every mode as 16-bit) */
    int stages;           /* texture stages ValidateDevice passes: 2 (0 is 2), or 1 for a game that
                           * should take its one-stage paths (D3D6_STAGES=1 too) */
    int windowed;         /* 1: a full-screen game stays in its window. Its exclusive mode is the
                           * normal one, its display mode is only remembered (the desktop's never
                           * changes), and its flip chain is a primary and a back buffer of the
                           * mode's size, which Flip presents through gpu3d (with gpu only). 0: as Windows does */
    unsigned vidmem_max;  /* the most GetAvailableVidMem answers, in bytes (windowed; 0: what the driver
                           * says), for a game a card of today's size breaks: a card of the day had 64 MB */
    unsigned texture_caps; /* D3DPTEXTURECAPS_* bits GetCaps adds to the device's. The RGB device's, given for a
                           * hardware one's, are without D3DPTEXTURECAPS_ALPHA, which every card of the day had:
                           * Extreme-G 2 then took clamping for missing too and asked for textures 264 wide */
    float (*stretch)(float x0, float x1);   /* asked for each draw, with where it lies across: its x's about the
                           * view's middle times the answer. Hor+ for a game whose view was made wider by its
                           * projection, which squeezes it into the screen: `wide` for those draws, 1 for a panel's */
} d3d6_settings;
extern d3d6_settings g_d3d6;   /* { 1, 1.0, 0, 0, 0, 1, NULL, 0, 0, 0, 1 } */

/* After the game's DirectDrawCreate: ddraw is the IDirectDraw it got. Its
 * QueryInterface (and IDirectDraw4's) then answers IDirect3D3 with d3d6's,
 * and a surface the game makes without a pixel format (windowed: the
 * desktop's, 32-bit today), the primary aside, is made 16-bit 5-6-5, the
 * depth the games of the day drew in (force16). */
void d3d6_attach(void* ddraw);

/* After the game's DirectDrawCreateEx, with the IDirectDraw7 it got: Direct3D 7
 * the same way (d3d7.c), its transform and lighting done here. */
void d3d7_attach(void* ddraw7);

/* The game's window (its primary's clipper's), known from the first
 * present; NULL before. gpu3d draws into it unless offscreen. For
 * present_attach, and a harness's posted input. */
void* d3d6_window(void);

/* The window's client area changed (its WM_SIZE, any thread): gpu3d follows
 * at the next present, on the game's thread. */
void d3d6_resized(void);

/* Frames presented through gpu3d so far. */
long d3d6_frames(void);

/* What d3d6 did, counted from the start (a title's frame-rate line takes
 * differences): presents, draws, triangles, textures uploaded, 2D layers put
 * between 3D, blits by the game, and microseconds spent in draws and
 * presents, and in DirectDraw's blits. */
typedef struct { long frames, draws, tris, uploads, layers, blits; long long us, blit_us; } d3d6_counts;
extern d3d6_counts g_d3d6_counts;

#ifdef __cplusplus
}
#endif
