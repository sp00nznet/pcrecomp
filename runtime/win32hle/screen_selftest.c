/*
 * screen_selftest.c - SetCursorPos moves the host's pointer to where the
 * mouse maps back from, on the picture shown: with no DirectDraw mode (a
 * Direct3D game's window), with one, and across a mode change, when the game
 * centres its cursor before the new mode's first frame. On Windows the
 * presenter must also be able to open its menu with a system font.
 */
#include <stdint.h>
#include <stdio.h>
#include <SDL.h>
#include "win32hle.h"
#include "host.h"

static int fails;
static void ok(const char *what, int cond) { if (!cond) { printf("FAIL %s\n", what); fails++; } }
static uint32_t call(const char *name, int n, const uint32_t *a) { return hle_call_guest(hle_resolve(name), n, a); }

const recomp_dispatch_entry_t recomp_dispatch_table[1];
const uint32_t recomp_dispatch_count = 0;

static uint32_t fb[1024 * 768];

static void set_cursor(int x, int y) { uint32_t a[2] = { (uint32_t)x, (uint32_t)y }; call("SetCursorPos", 2, a); }
/* The host's own motion event brings the pointer back into the game. */
static int cursor_at(int x, int y) {
    int px, py, gx, gy;
    SDL_PumpEvents();
    SDL_GetMouseState(&px, &py);
    SDL_FlushEvent(SDL_MOUSEMOTION);
    SDL_Event e;
    SDL_zero(e); e.type = SDL_MOUSEMOTION; e.motion.x = px; e.motion.y = py;
    SDL_PushEvent(&e);
    hle_screen_pump();
    hle_input_position(&gx, &gy);
    if (gx != x || gy != y) printf("     the pointer at %d,%d is %d,%d in the game, not %d,%d\n", px, py, gx, gy, x, y);
    return gx == x && gy == y;
}
static uint32_t g_dd;
static void mode(int w, int h) { uint32_t a[4] = { g_dd, (uint32_t)w, (uint32_t)h, 16 }; ok("SetDisplayMode", call("IDirectDraw::SetDisplayMode", 4, a) == 0); }
static void primary(void) {                               /* DDSURFACEDESC: 108 bytes, DDSD_CAPS, DDSCAPS_PRIMARYSURFACE */
    uint32_t *d = (uint32_t *)hle_alloc(108), *out = (uint32_t *)hle_alloc(4);
    d[0] = 108, d[1] = 1, d[26] = 0x200;
    uint32_t a[4] = { g_dd, hle_va(d), hle_va(out), 0 };
    ok("CreateSurface", call("IDirectDraw::CreateSurface", 4, a) == 0 && *out);
}

int main(int argc, char **argv) {
    (void)argc, (void)argv;
    recomp_host_init();
    ok("the window", hle_screen_open("screen_selftest", 0, 0) == 0);
    hle_screen_confine(0);

    hle_gdi_window_surface((uint8_t *)fb, 1024, 768, 1024 * 4, 32);
    hle_screen_flip();
    set_cursor(512, 384);
    ok("a 1024x768 picture and no DirectDraw mode", cursor_at(512, 384));

    uint32_t *out = (uint32_t *)hle_alloc(4), a[3] = { 0, hle_va(out), 0 };
    ok("DirectDrawCreate", call("DirectDrawCreate", 3, a) == 0);
    g_dd = *out;
    mode(640, 480), primary(), hle_screen_flip();
    set_cursor(320, 240);
    ok("a 640x480 mode", cursor_at(320, 240));

    mode(800, 600), set_cursor(400, 300), primary(), hle_screen_flip();
    ok("800x600, the cursor set before its first frame", cursor_at(400, 300));

#ifdef _WIN32
    /* The menu only opens if SDL_ttf can load the MS Sans Serif substitute. */
    static const hle_menu_item_t menu[] = { { .label = "Test", .id = 1 } };
    hle_screen_menu(menu, 1, NULL);
    ok("popup menu with a Windows font", hle_screen_menu_open());
#endif

    if (fails == 0) printf("screen_selftest: all checks passed\n");
    return fails != 0;
}
