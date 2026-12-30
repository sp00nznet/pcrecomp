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

/* Hellbender binds the scan code in lParam. Read the guest message so the
 * virtual key, extended bit and key-up bits are tested along with the map. */
static void keyboard(void) {
    static const struct { SDL_Scancode sc; uint32_t vk, scan; } keys[] = {
        { SDL_SCANCODE_KP_0, 0x60, 0x52 }, { SDL_SCANCODE_KP_1, 0x61, 0x4F },
        { SDL_SCANCODE_KP_2, 0x62, 0x50 }, { SDL_SCANCODE_KP_3, 0x63, 0x51 },
        { SDL_SCANCODE_KP_4, 0x64, 0x4B }, { SDL_SCANCODE_KP_5, 0x65, 0x4C },
        { SDL_SCANCODE_KP_6, 0x66, 0x4D }, { SDL_SCANCODE_KP_7, 0x67, 0x47 },
        { SDL_SCANCODE_KP_8, 0x68, 0x48 }, { SDL_SCANCODE_KP_9, 0x69, 0x49 },
        { SDL_SCANCODE_KP_MINUS, 0x6D, 0x4A }, { SDL_SCANCODE_KP_PLUS, 0x6B, 0x4E },
        { SDL_SCANCODE_KP_MULTIPLY, 0x6A, 0x37 }, { SDL_SCANCODE_KP_DIVIDE, 0x6F, 0x135 },
        { SDL_SCANCODE_KP_ENTER, 0x0D, 0x11C }, { SDL_SCANCODE_RETURN, 0x0D, 0x1C },
        { SDL_SCANCODE_KP_PERIOD, 0x6E, 0x53 }, { SDL_SCANCODE_DELETE, 0x2E, 0x153 },
        { SDL_SCANCODE_LEFT, 0x25, 0x14B }, { SDL_SCANCODE_PAUSE, 0x13, 0x45 },
        { SDL_SCANCODE_LCTRL, 0x11, 0x1D }, { SDL_SCANCODE_RCTRL, 0x11, 0x11D },
        { SDL_SCANCODE_LALT, 0x12, 0x38 }, { SDL_SCANCODE_RALT, 0x12, 0x138 }
    };
    uint32_t create[12] = { 0, hle_guest_strdup("STATIC"), 0, 0x10000000u, 0, 0, 100, 100 };
    uint32_t h = call("CreateWindowExA", 12, create);
    ok("keyboard window", h != 0);
    uint32_t *msg = hle_alloc(28), peek[] = { hle_va(msg), h, 0x100, 0x105, 1 };
    for (unsigned i = 0; i < SDL_arraysize(keys); ++i) {
        for (unsigned up = 0; up < 2; ++up) {
            SDL_Event e;
            SDL_zero(e);
            e.type = up ? SDL_KEYUP : SDL_KEYDOWN;
            e.key.state = up ? SDL_RELEASED : SDL_PRESSED;
            e.key.keysym.scancode = keys[i].sc;
            ok("inject key", SDL_PushEvent(&e) == 1);
            hle_screen_pump();
            uint32_t message = (keys[i].vk == 0x12 ? 0x104u : 0x100u) + up;
            ok(SDL_GetScancodeName(keys[i].sc), call("PeekMessageA", 5, peek) &&
               msg[0] == h && msg[1] == message && msg[2] == keys[i].vk &&
               ((msg[3] >> 16) & 0x1FFu) == keys[i].scan && (msg[3] >> 30) == 3 * up);
        }
    }
    call("DestroyWindow", 1, &h);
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

    keyboard();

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
