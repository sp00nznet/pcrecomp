/*
 * screen.c - the display and input for a DirectDraw game on win32hle: an SDL2
 * window showing the primary surface (ddraw.c), scaled to the window with its
 * aspect kept, and SDL's mouse and keyboard turned into the window messages
 * a game's windows get (user32.c's hle_input_*).
 *
 * It runs as user32's pump hook, on the thread that runs the game (SDL wants
 * its video calls on one thread, and the game's thread is the one that pumps
 * messages). A frame is shown when the primary has changed, at most 60 times
 * a second: from the pump, and as the game draws into the primary (ddraw.c's
 * hle_dd_primary_hook), since on Windows the primary is the screen. A game
 * that draws without pumping (a loading screen, a menu's transition) is seen
 * as it draws, as on Windows.
 *
 * Headless (hle_screen_open(..., headless)), there is no window: the pump
 * only paces, and input comes from a host's script.
 */
#define _GNU_SOURCE
#include <math.h>
#include <time.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <SDL2/SDL.h>
#include <SDL2/SDL_ttf.h>
#include <SDL2/SDL_vulkan.h>
#ifdef __APPLE__
#include <SDL2/SDL_syswm.h>
#include <objc/runtime.h>
#include <objc/message.h>
#endif
#include "win32hle.h"
#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#endif

#define WM_MOUSEMOVE   0x0200u
#define WM_LBUTTONDOWN 0x0201u
#define WM_LBUTTONUP   0x0202u
#define WM_RBUTTONDOWN 0x0204u
#define WM_RBUTTONUP   0x0205u
#define WM_MBUTTONDOWN 0x0207u
#define WM_MBUTTONUP   0x0208u
#define WM_CLOSE       0x0010u

static SDL_Window *g_win;
static SDL_Renderer *g_ren;
static SDL_Texture *g_tex;
static int g_tex_w, g_tex_h, g_tex_fmt;
static unsigned g_shown_seq = ~0u;
static uint32_t g_last_present;
static uint32_t g_hold_until;                        /* hle_screen_hold: the host presents until then */
static int held(void) { return g_hold_until && (int32_t)(hle_ticks_ms() - g_hold_until) < 0; }
static int g_headless, g_fullscreen;
static SDL_Rect g_dst;                                   /* where the picture is in the window */
/* GL mode (hle_screen_gl set before hle_screen_open): the window is made for
 * OpenGL (1) or Vulkan (2) and has no SDL renderer; a host's 3D layer (a Direct3D 8 on GL) draws
 * into it and says where its picture is (hle_screen_gl_picture), so the
 * mouse maps as it does onto a scaled DirectDraw frame. */
int hle_screen_gl;
SDL_Window *hle_screen_sdl_window(void) { return g_win; }
static int g_src_w, g_src_h;                            /* the picture last shown: what the window maps to */
void hle_screen_gl_picture(int src_w, int src_h, int x, int y, int w, int h) {
    g_src_w = src_w, g_src_h = src_h;
    g_dst.x = x, g_dst.y = y, g_dst.w = w, g_dst.h = h;
}
static pthread_t g_video_thread;                         /* SDL's video calls stay on the thread that opened it */
static SDL_Texture *g_pre, *g_small;                     /* sharp's integer prescale; the bars' blur */
static int g_pre_w, g_pre_h;

/* How the picture is scaled, as the Windows presenter offers (F12 cycles):
 * sharp-bilinear (an integer prescale, nearest, then the rest bilinear),
 * smooth (bilinear), crt (sharp with scanlines), nearest, integer (whole
 * multiples only). The bars beside a letterboxed picture are a dark blur of
 * it, or black. */
static const char *const k_modes[] = { "sharp", "smooth", "crt", "nearest", "integer" };
static int g_mode, g_bars = 1;
void (*hle_screen_settings_hook)(const char *scale, int bars, int fullscreen);   /* to remember them */
int hle_screen_scale(const char *name) {
    for (int i = 0; i < 5; i++) if (name && !strcmp(name, k_modes[i])) return g_mode = i, 1;
    return 0;
}
void hle_screen_bars(int blur) { g_bars = blur != 0; }
static void settings_changed(void) {
    g_shown_seq = ~0u;
    if (hle_screen_settings_hook) hle_screen_settings_hook(k_modes[g_mode], g_bars, g_fullscreen);
}
static void menu_draw(void);
static int g_menu_depth;                                 /* hle_screen_menu's levels open; 0: closed */
/* macOS full screen (a window over the display, not a Space of its own):
 * the Dock and the menu bar hidden while the game is the active app
 * (NSApplicationPresentationHideDock | HideMenuBar), not only covered by the
 * window, as a full-screen game has them. */
static void mac_presentation(int full) {
#ifdef __APPLE__
    id app = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSApplication"), sel_registerName("sharedApplication"));
    if (app) ((void (*)(id, SEL, unsigned long))objc_msgSend)(app, sel_registerName("setPresentationOptions:"), full ? 10ul : 0ul);
#else
    (void)full;
#endif
}
static void set_fullscreen(int on) {
    g_fullscreen = on, g_menu_depth = 0;
#ifdef __EMSCRIPTEN__
    (void)on;                                              /* the page does it, on the key itself (a gesture) */
#else
    if (g_win) SDL_SetWindowFullscreen(g_win, on ? SDL_WINDOW_FULLSCREEN_DESKTOP : 0);
    if (g_win) mac_presentation(on);
#endif
    settings_changed();
}
void hle_screen_fullscreen(int on) { set_fullscreen(on != 0); }
const char *hle_screen_settings(int *bars, int *fullscreen) {
    if (bars) *bars = g_bars;
    if (fullscreen) *fullscreen = g_fullscreen;
    return k_modes[g_mode];
}
static uint32_t *g_conv;                                 /* 8-bit frames converted */
static size_t g_conv_n;
void (*hle_screen_frame_hook)(const uint8_t *px, int w, int h, int pitch, int bpp);   /* a recorder, a checksum */
/* A host's own picture at twice the size (an HD layer): fills out with 2w x
 * 2h XRGB from the 16-bit frame and returns 1, or returns 0 for the 1x. */
int (*hle_screen_compose_hook)(const uint8_t *px16, int pitch, int w, int h, uint32_t *out);
static uint32_t *g_hd;
static size_t g_hd_n;
/* The HD overlay (hle_screen_overlay_hook): a 2x ARGB layer blended over the
 * scaled 1x picture, so the CPU does not upscale the whole frame. */
int (*hle_screen_overlay_hook)(const uint8_t *px16, int pitch, int w, int h,
                               uint32_t *ov, int *dx, int *dy, int *dw, int *dh);
static uint32_t *g_ov;
static size_t g_ov_n;
static SDL_Texture *g_ov_tex;
static int g_ov_tw, g_ov_th;

static int vk_of(SDL_Scancode s) {
    if (s >= SDL_SCANCODE_A && s <= SDL_SCANCODE_Z) return 'A' + (s - SDL_SCANCODE_A);
    if (s >= SDL_SCANCODE_1 && s <= SDL_SCANCODE_9) return '1' + (s - SDL_SCANCODE_1);
    if (s >= SDL_SCANCODE_F1 && s <= SDL_SCANCODE_F12) return 0x70 + (s - SDL_SCANCODE_F1);
    if (s >= SDL_SCANCODE_KP_1 && s <= SDL_SCANCODE_KP_9) return 0x61 + (s - SDL_SCANCODE_KP_1);
    switch (s) {
    case SDL_SCANCODE_0: return '0';
    case SDL_SCANCODE_KP_0: return 0x60;
    case SDL_SCANCODE_RETURN: case SDL_SCANCODE_KP_ENTER: return 0x0D;
    case SDL_SCANCODE_ESCAPE: return 0x1B;
    case SDL_SCANCODE_BACKSPACE: return 0x08;
    case SDL_SCANCODE_TAB: return 0x09;
    case SDL_SCANCODE_SPACE: return 0x20;
    case SDL_SCANCODE_LSHIFT: case SDL_SCANCODE_RSHIFT: return 0x10;
    case SDL_SCANCODE_LCTRL: case SDL_SCANCODE_RCTRL: return 0x11;
    case SDL_SCANCODE_LALT: case SDL_SCANCODE_RALT: return 0x12;
    case SDL_SCANCODE_PAUSE: return 0x13;
    case SDL_SCANCODE_CAPSLOCK: return 0x14;
    case SDL_SCANCODE_PAGEUP: return 0x21;
    case SDL_SCANCODE_PAGEDOWN: return 0x22;
    case SDL_SCANCODE_END: return 0x23;
    case SDL_SCANCODE_HOME: return 0x24;
    case SDL_SCANCODE_LEFT: return 0x25;
    case SDL_SCANCODE_UP: return 0x26;
    case SDL_SCANCODE_RIGHT: return 0x27;
    case SDL_SCANCODE_DOWN: return 0x28;
    case SDL_SCANCODE_INSERT: return 0x2D;
    case SDL_SCANCODE_DELETE: return 0x2E;
    case SDL_SCANCODE_KP_MULTIPLY: return 0x6A;
    case SDL_SCANCODE_KP_PLUS: return 0x6B;
    case SDL_SCANCODE_KP_MINUS: return 0x6D;
    case SDL_SCANCODE_KP_PERIOD: return 0x6E;
    case SDL_SCANCODE_KP_DIVIDE: return 0x6F;
    case SDL_SCANCODE_SEMICOLON: return 0xBA;
    case SDL_SCANCODE_EQUALS: return 0xBB;
    case SDL_SCANCODE_COMMA: return 0xBC;
    case SDL_SCANCODE_MINUS: return 0xBD;
    case SDL_SCANCODE_PERIOD: return 0xBE;
    case SDL_SCANCODE_SLASH: return 0xBF;
    case SDL_SCANCODE_GRAVE: return 0xC0;
    case SDL_SCANCODE_LEFTBRACKET: return 0xDB;
    case SDL_SCANCODE_BACKSLASH: return 0xDC;
    case SDL_SCANCODE_RIGHTBRACKET: return 0xDD;
    case SDL_SCANCODE_APOSTROPHE: return 0xDE;
    default: return 0;
    }
}
/* PC/AT set-1 scan code in lParam bits 16..23. Carry bit 24 as well
 * where the virtual key alone cannot tell us which physical key it was
 * (main or keypad Enter, left or right Ctrl/Alt). */
static uint32_t scan_of(SDL_Scancode s) {
    static const uint16_t t[SDL_NUM_SCANCODES] = {
        [SDL_SCANCODE_ESCAPE] = 0x01, [SDL_SCANCODE_1] = 2, [SDL_SCANCODE_2] = 3, [SDL_SCANCODE_3] = 4, [SDL_SCANCODE_4] = 5,
        [SDL_SCANCODE_5] = 6, [SDL_SCANCODE_6] = 7, [SDL_SCANCODE_7] = 8, [SDL_SCANCODE_8] = 9, [SDL_SCANCODE_9] = 10,
        [SDL_SCANCODE_0] = 11, [SDL_SCANCODE_MINUS] = 12, [SDL_SCANCODE_EQUALS] = 13, [SDL_SCANCODE_BACKSPACE] = 14,
        [SDL_SCANCODE_TAB] = 15, [SDL_SCANCODE_Q] = 16, [SDL_SCANCODE_W] = 17, [SDL_SCANCODE_E] = 18, [SDL_SCANCODE_R] = 19,
        [SDL_SCANCODE_T] = 20, [SDL_SCANCODE_Y] = 21, [SDL_SCANCODE_U] = 22, [SDL_SCANCODE_I] = 23, [SDL_SCANCODE_O] = 24,
        [SDL_SCANCODE_P] = 25, [SDL_SCANCODE_LEFTBRACKET] = 26, [SDL_SCANCODE_RIGHTBRACKET] = 27, [SDL_SCANCODE_RETURN] = 28,
        [SDL_SCANCODE_LCTRL] = 29, [SDL_SCANCODE_A] = 30, [SDL_SCANCODE_S] = 31, [SDL_SCANCODE_D] = 32, [SDL_SCANCODE_F] = 33,
        [SDL_SCANCODE_G] = 34, [SDL_SCANCODE_H] = 35, [SDL_SCANCODE_J] = 36, [SDL_SCANCODE_K] = 37, [SDL_SCANCODE_L] = 38,
        [SDL_SCANCODE_SEMICOLON] = 39, [SDL_SCANCODE_APOSTROPHE] = 40, [SDL_SCANCODE_GRAVE] = 41, [SDL_SCANCODE_LSHIFT] = 42,
        [SDL_SCANCODE_BACKSLASH] = 43, [SDL_SCANCODE_Z] = 44, [SDL_SCANCODE_X] = 45, [SDL_SCANCODE_C] = 46, [SDL_SCANCODE_V] = 47,
        [SDL_SCANCODE_B] = 48, [SDL_SCANCODE_N] = 49, [SDL_SCANCODE_M] = 50, [SDL_SCANCODE_COMMA] = 51, [SDL_SCANCODE_PERIOD] = 52,
        [SDL_SCANCODE_SLASH] = 53, [SDL_SCANCODE_RSHIFT] = 54, [SDL_SCANCODE_LALT] = 56, [SDL_SCANCODE_SPACE] = 57,
        [SDL_SCANCODE_CAPSLOCK] = 58, [SDL_SCANCODE_F1] = 59, [SDL_SCANCODE_F2] = 60, [SDL_SCANCODE_F3] = 61, [SDL_SCANCODE_F4] = 62,
        [SDL_SCANCODE_F5] = 63, [SDL_SCANCODE_F6] = 64, [SDL_SCANCODE_F7] = 65, [SDL_SCANCODE_F8] = 66, [SDL_SCANCODE_F9] = 67,
        [SDL_SCANCODE_F10] = 68, [SDL_SCANCODE_F11] = 87, [SDL_SCANCODE_F12] = 88, [SDL_SCANCODE_HOME] = 71, [SDL_SCANCODE_UP] = 72,
        [SDL_SCANCODE_PAGEUP] = 73, [SDL_SCANCODE_LEFT] = 75, [SDL_SCANCODE_RIGHT] = 77, [SDL_SCANCODE_END] = 79,
        [SDL_SCANCODE_DOWN] = 80, [SDL_SCANCODE_PAGEDOWN] = 81, [SDL_SCANCODE_INSERT] = 82, [SDL_SCANCODE_DELETE] = 83,
        [SDL_SCANCODE_RCTRL] = 0x11D, [SDL_SCANCODE_RALT] = 0x138, [SDL_SCANCODE_PAUSE] = 0x45,
        [SDL_SCANCODE_KP_ENTER] = 0x11C, [SDL_SCANCODE_KP_DIVIDE] = 0x35, [SDL_SCANCODE_KP_MULTIPLY] = 0x37,
        [SDL_SCANCODE_KP_7] = 71, [SDL_SCANCODE_KP_8] = 72, [SDL_SCANCODE_KP_9] = 73, [SDL_SCANCODE_KP_MINUS] = 74,
        [SDL_SCANCODE_KP_4] = 75, [SDL_SCANCODE_KP_5] = 76, [SDL_SCANCODE_KP_6] = 77, [SDL_SCANCODE_KP_PLUS] = 78,
        [SDL_SCANCODE_KP_1] = 79, [SDL_SCANCODE_KP_2] = 80, [SDL_SCANCODE_KP_3] = 81, [SDL_SCANCODE_KP_0] = 82,
        [SDL_SCANCODE_KP_PERIOD] = 83 };
    return (unsigned)s < SDL_NUM_SCANCODES ? t[s] : 0;
}

/* window points -> game pixels, clamped to the picture. The last point
 * inside the picture is the game's last pixel: the mouse is held to the
 * points wholly inside it (confine_update, to_points), and unless the
 * picture is a whole number of pixels a point, that point's pixel maps a
 * pixel or two short of the right and bottom edges, so a game that scrolls
 * at its screen's last pixel (Red Alert 2) never scrolled right or down. */
/* macOS full screen: the mouse is held one point inside the screen's edges,
 * so that it never reaches a corner (a hot corner would open Mission
 * Control or a Quick Note in the middle of a battle). The points it can
 * reach, in window points; the outermost of them count as the picture's
 * edge. w 0: not held that way. */
static SDL_Rect g_held_inset;
static void to_game(int x, int y, int *gx, int *gy) {
    int w = g_src_w, h = g_src_h, bpp, pw = 0, ph = 0, ww = 0, wh = 0;
    int px = x, py = y;                                 /* in points, as events count */
    if (w <= 0 || h <= 0) hle_dd_mode(&w, &h, &bpp);
    if (g_ren && g_win) {                                /* HiDPI: the renderer counts pixels, events points */
        SDL_GetRendererOutputSize(g_ren, &pw, &ph);
        SDL_GetWindowSize(g_win, &ww, &wh);
        if (ww > 0 && wh > 0) x = x * pw / ww, y = y * ph / wh;
    }
    else if (hle_screen_gl && g_win) {                  /* GL mode: the drawable counts pixels */
        if (hle_screen_gl == 2) SDL_Vulkan_GetDrawableSize(g_win, &pw, &ph);
        else SDL_GL_GetDrawableSize(g_win, &pw, &ph);
        SDL_GetWindowSize(g_win, &ww, &wh);
        if (ww > 0 && wh > 0) x = x * pw / ww, y = y * ph / wh;
    }
    if (g_dst.w <= 0 || g_dst.h <= 0) { *gx = x, *gy = y; return; }
    *gx = (int)((long long)(x - g_dst.x) * w / g_dst.w);
    *gy = (int)((long long)(y - g_dst.y) * h / g_dst.h);
    if (pw > 0 && ph > 0 && ww > 0 && wh > 0) {         /* the picture's last point, as to_points rounds it */
        if (px >= (int)((long long)(g_dst.x + g_dst.w) * ww / pw) - 1) *gx = w - 1;
        if (py >= (int)((long long)(g_dst.y + g_dst.h) * wh / ph) - 1) *gy = h - 1;
    }
    if (*gx < 0) *gx = 0;
    if (*gy < 0) *gy = 0;
    if (*gx >= w) *gx = w - 1;
    if (*gy >= h) *gy = h - 1;
    if (g_held_inset.w > 0) {
        const SDL_Rect *k = &g_held_inset;
        if (px <= k->x) *gx = 0;
        if (px >= k->x + k->w - 1) *gx = w - 1;
        if (py <= k->y) *gy = 0;
        if (py >= k->y + k->h - 1) *gy = h - 1;
    }
}

#ifdef __EMSCRIPTEN__
static void web_present(const uint16_t *fb, int w, int h, int dx, int dy, int dw, int dh, int mode, int cw, int ch) {
    MAIN_THREAD_ASYNC_EM_ASM({ if (Module['ra2Present']) Module['ra2Present']($0, $1, $2, $3, $4, $5, $6, $7, $8, $9); },
                             fb, w, h, dx, dy, dw, dh, mode, cw, ch);
}
static void web_menu(int open) {
    static int was = -1;
    if (open == was) return;
    was = open;
    MAIN_THREAD_ASYNC_EM_ASM({ if (Module['ra2Menu']) Module['ra2Menu']($0); }, open);
}
#endif
/* Frame pacing, for flips: each frame stays on screen for the same number of
 * the display's refreshes. A game making 70 frames a second on a 175 Hz
 * display would otherwise show them for 2 or 3 refreshes in turn, which
 * judders; held to 3 it moves evenly at 58.3. The number is the fewest the
 * game's own time a frame fits in (60% of a refresh over is let go: those
 * frames are shown a refresh late now and then, where holding every frame a
 * refresh longer would halve a 60 Hz display's rate while a game streams its
 * textures in; gaps of a tenth of a second and more are loads, not frames),
 * taken up at once and down only after a second of fitting, and never more
 * than a twentieth of a second. It is never fewer than keeps the game near 60
 * frames a second (HLE_MAX_FPS): a game of 1999 flips as fast as it can, as
 * its monitor's refresh let it on Windows, and on a 120 Hz display it would
 * otherwise draw twice the frames for the same picture. So 2 refreshes on a
 * 120 Hz display, 3 on a 175, 1 on a 60, 75 or 90.
 * The wait gives the machine up, so the game's other threads run; it sleeps
 * to within 0.2 ms of the refresh and spins only the rest (it slept whole
 * milliseconds and spun up to one, a sixteenth of the CPU at 60 a second). */
static uint64_t g_paced_back;                              /* when the last paced frame went out */
static int g_pace_k = 1, g_pace_hz;                         /* each frame held for k of the display's hz */
static void pace(void) {
    static uint64_t last_call;
    static double ema;
    static int lower;
    int k = g_pace_k;
    SDL_DisplayMode dm;
    int hz = SDL_GetCurrentDisplayMode(SDL_GetWindowDisplayIndex(g_win), &dm) == 0 && dm.refresh_rate > 0 ? dm.refresh_rate : 60;
    double freq = (double)SDL_GetPerformanceFrequency(), period = 1.0 / hz;
    uint64_t now = SDL_GetPerformanceCounter();
    if (g_paced_back) {
        double work = (double)(now - g_paced_back) / freq;  /* the game's time since the last frame went out */
        if (work < 0.1) ema = ema > 0 ? 0.9 * ema + 0.1 * work : work;   /* longer: a load, not a frame */
        int want = (int)ceil(ema / period - 0.6), most = hz / 20 > 1 ? hz / 20 : 1;   /* never under 20 a second */
        static int max_fps = -1;
        if (max_fps < 0) { const char *e = getenv("HLE_MAX_FPS"); max_fps = e ? atoi(e) : 60; }
        int least = max_fps > 0 ? (int)(hz / (double)max_fps + 0.25) : 1;
        if (least < 1) least = 1;
        if (want < least) want = least;
        if (want > most) want = most;
        if (want > k) k = want, lower = 0;
        else if (want < k && ++lower * k >= hz) k = want, lower = 0;  /* a second of frames that fit */
        else if (want >= k) lower = 0;
        uint64_t due = last_call + (uint64_t)(k * period * freq);
        if (now < due && due - now < (uint64_t)freq) {
            hle_block_begin();
            uint64_t spin = (uint64_t)(0.0002 * freq);   /* sleep to 0.2 ms short, then spin: sleeps overshoot */
            if (due - now > spin) {
                double s = (double)(due - now - spin) / freq;
                struct timespec ts = { (time_t)s, (long)((s - (double)(time_t)s) * 1e9) };
                nanosleep(&ts, NULL);
            }
            while (SDL_GetPerformanceCounter() < due) {}
            hle_block_end();
            now = due;
        }
    }
    last_call = now;
    g_pace_k = k, g_pace_hz = hz;
}
/* The picture's size the guest's last SetCursorPos was placed by, until a
 * frame is shown (warp, present). */
static int g_warp_w, g_warp_h;
static void warp_to_cursor(void);
/* flip: the game flipped, and this frame is shown, paced (pace). */
static void present(int flip) {
    const uint8_t *px;
    const uint32_t *pal;
    int w, h, pitch, bpp;
    unsigned seq;
    pal = NULL;
    if (!hle_dd_frame(&px, &w, &h, &pitch, &bpp, &pal, &seq)) {
        if (!hle_gdi_window_frame(&px, &w, &h, &pitch, &bpp, &seq)) return;
        if (bpp == 8) pal = hle_gdi_system_palette();
    }
    uint32_t now = hle_ticks_ms();
    g_src_w = w, g_src_h = h;
    if (!flip && seq == g_shown_seq && now - g_last_present < 250) return;
    if (!flip && now - g_last_present < 15) return;
    g_shown_seq = seq, g_last_present = now;
    if (hle_screen_frame_hook) hle_screen_frame_hook(px, w, h, pitch, bpp);
    if (!g_ren) return;
#ifdef __EMSCRIPTEN__
    /* The page draws the frame with WebGL on its own thread (index.html's
     * ra2Present): SDL's software renderer scaled it on this thread and
     * handed the whole window's pixels over, which took longer than the
     * game's frame, so the game never went idle. The frame goes as RGB565
     * in one of two buffers (the page reads it later); the place in the
     * window is this thread's, so the mouse maps the same way. SDL still
     * draws the host's menu (F10), over which the page's canvas hides. */
    if (bpp == 16) {
        int ww, wh;
        SDL_GetRendererOutputSize(g_ren, &ww, &wh);
        if ((long long)ww * h > (long long)wh * w) g_dst.h = wh, g_dst.w = (int)((long long)wh * w / h);
        else g_dst.w = ww, g_dst.h = (int)((long long)ww * h / w);
        if (g_mode == 4) {
            int k = ww / w < wh / h ? ww / w : wh / h;
            if (k < 1) k = 1;
            g_dst.w = w * k, g_dst.h = h * k;
        }
        g_dst.x = (ww - g_dst.w) / 2, g_dst.y = (wh - g_dst.h) / 2;
        if (g_menu_depth) {                              /* SDL's picture and menu: the page's canvas steps aside */
            web_menu(1);
        } else {
            static uint16_t *fb[2];
            static size_t fbn;
            static int which;
            if (fbn < (size_t)w * h) {
                free(fb[0]); free(fb[1]);
                fbn = (size_t)w * h;
                fb[0] = (uint16_t *)malloc(fbn * 2), fb[1] = (uint16_t *)malloc(fbn * 2);
            }
            which ^= 1;
            uint16_t *dst = fb[which];
            if (dst) {
                for (int y = 0; y < h; y++) memcpy(dst + (size_t)y * w, px + (size_t)y * pitch, (size_t)w * 2);
                web_menu(0);
                web_present(dst, w, h, g_dst.x, g_dst.y, g_dst.w, g_dst.h, g_mode, ww, wh);
            }
            return;
        }
    }
#endif
    int hd = 0, ov = 0, ovx = 0, ovy = 0, ovw = 0, ovh = 0;
    if (bpp == 16 && hle_screen_overlay_hook) {        /* 1x base scaled on the GPU + an Nx overlay */
        if (g_ov_n < (size_t)w * h * 9) {              /* sized for the largest scale (3x) */
            free(g_ov); g_ov_n = (size_t)w * h * 9; g_ov = (uint32_t *)calloc(g_ov_n, 4);
            if (g_ov_tex) { SDL_DestroyTexture(g_ov_tex); g_ov_tex = NULL; }
        }
        ov = g_ov ? hle_screen_overlay_hook(px, pitch, w, h, g_ov, &ovx, &ovy, &ovw, &ovh) : 0;
    }
    if (!ov && bpp == 16 && hle_screen_compose_hook) { /* the old full 2x compose (other titles) */
        if (g_hd_n < (size_t)w * h * 4) { free(g_hd); g_hd_n = (size_t)w * h * 4; g_hd = (uint32_t *)malloc(g_hd_n * 4); }
        hd = g_hd && hle_screen_compose_hook(px, pitch, w, h, g_hd);
    }
    int fmt = bpp == 16 && !hd ? SDL_PIXELFORMAT_RGB565 : SDL_PIXELFORMAT_RGB888;
    int tw = hd ? 2 * w : w, th = hd ? 2 * h : h;
    if (!g_tex || g_tex_w != tw || g_tex_h != th || g_tex_fmt != fmt) {
        if (g_tex) SDL_DestroyTexture(g_tex);
        g_tex = SDL_CreateTexture(g_ren, (Uint32)fmt, SDL_TEXTUREACCESS_STREAMING, tw, th);
        g_tex_w = tw, g_tex_h = th, g_tex_fmt = fmt;
    }
    if (hd) {
        SDL_UpdateTexture(g_tex, NULL, g_hd, tw * 4);
    } else if (bpp == 8) {
        if (g_conv_n < (size_t)w * h) { free(g_conv); g_conv_n = (size_t)w * h; g_conv = (uint32_t *)malloc(g_conv_n * 4); }
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++) {
                uint32_t e = pal ? pal[px[(size_t)y * pitch + x]] : 0;   /* PALETTEENTRY r, g, b */
                g_conv[(size_t)y * w + x] = 0xFF000000u | (e & 0xFF) << 16 | (e & 0xFF00) | (e >> 16 & 0xFF);
            }
        SDL_UpdateTexture(g_tex, NULL, g_conv, w * 4);
    } else {
        SDL_UpdateTexture(g_tex, NULL, px, pitch);
    }
    int ww, wh;
    SDL_GetRendererOutputSize(g_ren, &ww, &wh);
    if ((long long)ww * h > (long long)wh * w) g_dst.h = wh, g_dst.w = (int)((long long)wh * w / h);
    else g_dst.w = ww, g_dst.h = (int)((long long)ww * h / w);
    if (g_mode == 4) {                                   /* integer: whole multiples of the game's size */
        int k = ww / w < wh / h ? ww / w : wh / h;
        if (k < 1) k = 1;
        g_dst.w = w * k, g_dst.h = h * k;
    }
    g_dst.x = (ww - g_dst.w) / 2, g_dst.y = (wh - g_dst.h) / 2;
    {   /* a crop (hle_screen_crop_hook): that part fills the window, the rest of the picture past its edges */
        int cx, cy, cw, ch;
        if (hle_screen_crop_hook && hle_screen_crop_hook(w, h, &cx, &cy, &cw, &ch) && cw > 0 && ch > 0
            && cx >= 0 && cy >= 0 && cx + cw <= w && cy + ch <= h && (cw < w || ch < h)) {
            double k = (double)ww / cw < (double)wh / ch ? (double)ww / cw : (double)wh / ch;
            g_dst.w = (int)(w * k + 0.5), g_dst.h = (int)(h * k + 0.5);
            g_dst.x = (int)((ww - cw * k) / 2 - cx * k), g_dst.y = (int)((wh - ch * k) / 2 - cy * k);
        }
    }
    /* SetCursorPos after SetDisplayMode, before the new mode's first frame:
     * the pointer was placed on the old picture, so place it on this one */
    if (g_warp_w && (g_warp_w != w || g_warp_h != h)) warp_to_cursor();
    g_warp_w = 0;
    SDL_SetRenderDrawColor(g_ren, 0, 0, 0, 255);
    SDL_RenderClear(g_ren);
    if (g_bars && (g_dst.w < ww || g_dst.h < wh)) {     /* the bars: the picture, tiny then stretched, dark */
        if (!g_small) g_small = SDL_CreateTexture(g_ren, SDL_PIXELFORMAT_RGB888, SDL_TEXTUREACCESS_TARGET, 24, 15);
        if (g_small) {
            SDL_SetTextureScaleMode(g_tex, SDL_ScaleModeLinear);
            SDL_SetRenderTarget(g_ren, g_small);
            SDL_RenderCopy(g_ren, g_tex, NULL, NULL);
            SDL_SetRenderTarget(g_ren, NULL);
            SDL_SetTextureScaleMode(g_small, SDL_ScaleModeLinear);
            SDL_SetTextureColorMod(g_small, 90, 90, 90);
            SDL_RenderCopy(g_ren, g_small, NULL, NULL);
        }
    }
    int sharp = g_mode == 0 || g_mode == 2;
    int k = g_dst.w / tw < g_dst.h / th ? g_dst.w / tw : g_dst.h / th;
    if (sharp && k >= 1 && (tw * k != g_dst.w || th * k != g_dst.h)) {
        if (!g_pre || g_pre_w != tw * k || g_pre_h != th * k) {
            if (g_pre) SDL_DestroyTexture(g_pre);
            g_pre = SDL_CreateTexture(g_ren, SDL_PIXELFORMAT_RGB888, SDL_TEXTUREACCESS_TARGET, tw * k, th * k);
            g_pre_w = tw * k, g_pre_h = th * k;
        }
    }
    if (sharp && k >= 1 && g_pre && (tw * k != g_dst.w || th * k != g_dst.h)) {
        SDL_SetTextureScaleMode(g_tex, SDL_ScaleModeNearest);
        SDL_SetRenderTarget(g_ren, g_pre);
        SDL_RenderCopy(g_ren, g_tex, NULL, NULL);
        SDL_SetRenderTarget(g_ren, NULL);
        SDL_SetTextureScaleMode(g_pre, SDL_ScaleModeLinear);
        SDL_RenderCopy(g_ren, g_pre, NULL, &g_dst);
    } else {
        SDL_SetTextureScaleMode(g_tex, g_mode == 1 ? SDL_ScaleModeLinear : SDL_ScaleModeNearest);
        SDL_RenderCopy(g_ren, g_tex, NULL, &g_dst);
    }
    if (ov) {                                            /* the Nx HD overlay (ov = N), over the scaled 1x picture */
        int ow = ov * w, oh = ov * h;
        if (!g_ov_tex || g_ov_tw != ow || g_ov_th != oh) {
            if (g_ov_tex) SDL_DestroyTexture(g_ov_tex);
            g_ov_tex = SDL_CreateTexture(g_ren, SDL_PIXELFORMAT_ARGB8888, SDL_TEXTUREACCESS_STREAMING, ow, oh);
            g_ov_tw = ow, g_ov_th = oh;
            if (g_ov_tex) SDL_SetTextureBlendMode(g_ov_tex, SDL_BLENDMODE_BLEND);
            ovx = 0, ovy = 0, ovw = ow, ovh = oh;        /* a new texture: upload all of it */
        }
        if (g_ov_tex && ovw > 0 && ovh > 0) {
            SDL_Rect ur = { ovx, ovy, ovw, ovh };
            SDL_UpdateTexture(g_ov_tex, &ur, g_ov + (size_t)ovy * ow + ovx, ow * 4);
        }
        if (g_ov_tex) {
            SDL_SetTextureScaleMode(g_ov_tex, SDL_ScaleModeNearest);
            SDL_RenderCopy(g_ren, g_ov_tex, NULL, &g_dst);
        }
    }
    if (g_mode == 2 && g_dst.h >= 2 * h) {                /* crt: the lower third of every game row darker */
        SDL_SetRenderDrawBlendMode(g_ren, SDL_BLENDMODE_BLEND);
        SDL_SetRenderDrawColor(g_ren, 0, 0, 0, 96);
        for (int y = 0; y < h; y++) {
            int y0 = g_dst.y + (int)((long long)(3 * y + 2) * g_dst.h / (3 * h)), y1 = g_dst.y + (int)((long long)(y + 1) * g_dst.h / h);
            SDL_Rect r = { g_dst.x, y0, g_dst.w, y1 > y0 ? y1 - y0 : 1 };
            SDL_RenderFillRect(g_ren, &r);
        }
        SDL_SetRenderDrawBlendMode(g_ren, SDL_BLENDMODE_NONE);
    }
    if (g_menu_depth) menu_draw();
    if (flip) pace();
    SDL_RenderPresent(g_ren);
    if (flip) g_paced_back = SDL_GetPerformanceCounter();
    static int trace = -1;
    static uint32_t t0, prev, shown, flips, worst, late;
    if (trace < 0) trace = getenv("HLE_PRESENTTRACE") != NULL;
    if (trace) {                                         /* HLE_PRESENTTRACE: frames shown a second, and the longest wait */
        uint32_t t = hle_ticks_ms();
        if (prev && t - prev > worst) worst = t - prev;
        if (prev && flip && g_pace_hz && (t - prev) * (uint32_t)g_pace_hz > 1500u * (uint32_t)g_pace_k) late++;   /* held a refresh or more too long */
        prev = t, shown++, flips += flip != 0;
        if (!t0) t0 = t;
        else if (t - t0 >= 5000) {
            fprintf(stderr, "[screen] %.1f frames shown/s (%u of them flips), longest gap %u ms; flips held %d of %d Hz, %u late\n",
                    shown * 1000.0 / (t - t0), flips, worst, g_pace_k, g_pace_hz, late);
            t0 = t, shown = flips = worst = late = 0;
        }
    }
}

/* Who shows the cursor. A DirectDraw game draws its own into the picture, so
 * by default the window has none. A game whose menus are Win32 dialogs (Red
 * Alert 2) uses the Windows cursor there: its host's hook says when, and the
 * window shows the cursor the game set, built from its resources. */
int (*hle_screen_cursor_hook)(void);
/* A cursor from the guest's resources (Red Alert 2's menu arrow, a copy of
 * Windows 95's) shown as it is, or, for a player who wants the desktop's
 * own, the host's pointer as for a system cursor. */
static int g_host_cursor;
void hle_screen_host_cursor(int on) { g_host_cursor = on; }
int (*hle_screen_crop_hook)(int, int, int *, int *, int *, int *);
int (*hle_screen_key_hook)(int sdl_scancode, int down);
void (*hle_screen_poll_hook)(void);

/* The window's title, for a host that shows what is playing (a mod). */
void hle_screen_title(const char *title) { if (g_win) SDL_SetWindowTitle(g_win, title); }

static SDL_Cursor *sdl_cursor_from(const hle_cursor_image_t *img) {
    /* Windows' AND/XOR masks to SDL's mask/data: AND 0 is opaque (XOR 0 black,
     * 1 white); AND 1 is transparent (XOR 1 inverts). */
    uint8_t data[128], mask[128];
    for (int i = 0; i < 128; i++) {
        mask[i] = (uint8_t)~img->and_mask[i];
        data[i] = (uint8_t)((~img->xor_mask[i] & mask[i]) | (img->xor_mask[i] & img->and_mask[i]));
    }
    return SDL_CreateCursor(data, mask, 32, 32, img->hot_x, img->hot_y);
}

static void update_cursor(void) {
    static int was_shown = 0;
    static uint32_t was_handle;
    static SDL_Cursor *made;
    int show = g_menu_depth || (hle_screen_cursor_hook && hle_screen_cursor_hook());
    uint32_t handle = g_menu_depth ? 0 : hle_current_cursor();   /* over a menu, the system arrow */
    if (show == was_shown && (!show || handle == was_handle)) return;
    if (show && handle != was_handle) {
        const hle_cursor_image_t *img = g_host_cursor ? NULL : hle_cursor_image(handle);
        SDL_Cursor *c = img ? sdl_cursor_from(img) : NULL;
        SDL_SetCursor(c ? c : SDL_GetDefaultCursor());
        if (made) SDL_FreeCursor(made);
        made = c;
        was_handle = handle;
    }
    if (show != was_shown) SDL_ShowCursor(show ? SDL_ENABLE : SDL_DISABLE);
    fprintf(stderr, "[screen] cursor: %s\n", !show ? "drawn by the game" : made ? "the game's, from its resources" : "the system arrow");
    was_shown = show;
}

/* ---- the popup menu (hle_screen_menu) ----
 * Drawn over the picture in the renderer's pixels, in a desktop menu's look:
 * light rows, a blue highlight, a check mark, a submenu's arrow. */
#define MENU_LEVELS 4
static struct { const hle_menu_item_t *items; int n, x, y, w, h, sel; } g_menu[MENU_LEVELS];
static void (*g_menu_chosen)(int id);
static TTF_Font *g_menu_font;
static int g_menu_scale, g_menu_eat_up;                  /* renderer pixels per window point; the closing click's release */

static int menu_ok(const hle_menu_item_t *it) { return it->label && (it->sub || it->id); }
static int menu_item_h(const hle_menu_item_t *it) {
    return it->label ? TTF_FontHeight(g_menu_font) + 8 * g_menu_scale : 7 * g_menu_scale;
}
static int menu_text_w(const char *s) {
    int w = 0, h;
    if (s && *s) TTF_SizeUTF8(g_menu_font, s, &w, &h);
    return w;
}
static void menu_dirty(void) { g_shown_seq = ~0u; }
static void menu_close(void) { g_menu_depth = 0; menu_dirty(); }

/* Level l at (x, y), kept inside the window: a submenu that would leave it
 * on the right opens to its parent's left instead. */
static void menu_place(int l, int x, int y) {
    int pw, ph, s = g_menu_scale, w = 0, h = 2 * s;
    SDL_GetRendererOutputSize(g_ren, &pw, &ph);
    for (int i = 0; i < g_menu[l].n; i++) {
        const hle_menu_item_t *it = &g_menu[l].items[i];
        int iw = menu_text_w(it->label) + (it->hint ? menu_text_w(it->hint) + 32 * s : 0);
        if (iw > w) w = iw;
        h += menu_item_h(it);
    }
    w += 2 * 26 * s;                                     /* the check's column and the arrow's */
    if (x + w > pw) x = l ? g_menu[l - 1].x - w : pw - w;
    if (y + h > ph) y = ph - h;
    g_menu[l].x = x < 0 ? 0 : x, g_menu[l].y = y < 0 ? 0 : y, g_menu[l].w = w, g_menu[l].h = h, g_menu[l].sel = -1;
}
static int menu_row_y(int l, int row) {
    int y = g_menu[l].y + g_menu_scale;
    for (int i = 0; i < row; i++) y += menu_item_h(&g_menu[l].items[i]);
    return y;
}
static int menu_first(int l, int from, int step) {      /* the next item that can be chosen, or -1 */
    for (int k = 0, i = from; k < g_menu[l].n; k++) {
        i = (i + step + g_menu[l].n) % g_menu[l].n;
        if (menu_ok(&g_menu[l].items[i])) return i;
    }
    return -1;
}
/* Row `row` of level l is highlighted: its submenu opens, any deeper closes. */
static void menu_select(int l, int row) {
    const hle_menu_item_t *it = &g_menu[l].items[row];
    g_menu[l].sel = row, g_menu_depth = l + 1;
    if (it->sub && it->nsub > 0 && l + 1 < MENU_LEVELS) {
        g_menu[l + 1].items = it->sub, g_menu[l + 1].n = it->nsub;
        menu_place(l + 1, g_menu[l].x + g_menu[l].w - 2 * g_menu_scale, menu_row_y(l, row) - g_menu_scale);
        g_menu_depth = l + 2;
    }
    menu_dirty();
}
static void menu_choose(int l, int row) {
    const hle_menu_item_t *it = &g_menu[l].items[row];
    if (!menu_ok(it)) return;
    if (it->sub) {                                       /* into the submenu, its first item */
        menu_select(l, row);
        if (g_menu_depth == l + 2) g_menu[l + 1].sel = menu_first(l + 1, -1, 1);
        return;
    }
    void (*chosen)(int) = g_menu_chosen;
    menu_close();
    fprintf(stderr, "[screen] menu: %s\n", it->label);
    if (chosen) chosen(it->id);
}
static int menu_hit(int x, int y, int *row) {           /* the deepest level under (x, y), or -1 */
    for (int l = g_menu_depth - 1; l >= 0; l--) {
        if (x < g_menu[l].x || x >= g_menu[l].x + g_menu[l].w || y < g_menu[l].y || y >= g_menu[l].y + g_menu[l].h) continue;
        int ry = g_menu[l].y + g_menu_scale;
        *row = -1;
        for (int i = 0; i < g_menu[l].n && *row < 0; i++) {
            ry += menu_item_h(&g_menu[l].items[i]);
            if (y < ry) *row = i;
        }
        return l;
    }
    return -1;
}
static void menu_key(SDL_Scancode sc) {
    int l = g_menu_depth - 1, sel = g_menu[l].sel;
    if (sc == SDL_SCANCODE_ESCAPE) { if (l) g_menu_depth = l, menu_dirty(); else menu_close(); }
    else if (sc == SDL_SCANCODE_F10) menu_close();
    else if (sc == SDL_SCANCODE_UP || sc == SDL_SCANCODE_DOWN) {
        int to = menu_first(l, sel < 0 && sc == SDL_SCANCODE_UP ? 0 : sel, sc == SDL_SCANCODE_UP ? -1 : 1);
        if (to >= 0) g_menu[l].sel = to, g_menu_depth = l + 1, menu_dirty();
    }
    else if (sc == SDL_SCANCODE_LEFT && l) g_menu_depth = l, menu_dirty();
    else if (sel >= 0 && ((sc == SDL_SCANCODE_RIGHT && g_menu[l].items[sel].sub) ||
                          sc == SDL_SCANCODE_RETURN || sc == SDL_SCANCODE_KP_ENTER || sc == SDL_SCANCODE_SPACE))
        menu_choose(l, sel);
}
/* An event while the menu is open: the menu's, never the game's. */
static int menu_event(const SDL_Event *e) {
    int x, y, row = -1, l, pw, ph, ww, wh;
    switch (e->type) {
    case SDL_MOUSEMOTION: case SDL_MOUSEBUTTONDOWN: case SDL_MOUSEBUTTONUP:
        x = e->type == SDL_MOUSEMOTION ? e->motion.x : e->button.x;
        y = e->type == SDL_MOUSEMOTION ? e->motion.y : e->button.y;
        SDL_GetRendererOutputSize(g_ren, &pw, &ph);
        SDL_GetWindowSize(g_win, &ww, &wh);
        if (ww > 0 && wh > 0) x = x * pw / ww, y = y * ph / wh;
        l = menu_hit(x, y, &row);
        if (e->type == SDL_MOUSEMOTION) { if (l >= 0 && row >= 0 && g_menu[l].sel != row) menu_select(l, row); }
        else if (e->type == SDL_MOUSEBUTTONDOWN) {
            g_menu_eat_up = 1;                           /* a click that closes the menu: its release isn't the game's */
            if (l < 0) menu_close(); else if (row >= 0) menu_choose(l, row);
        } else g_menu_eat_up = 0;
        return 1;
    case SDL_KEYDOWN: menu_key(e->key.keysym.scancode); return 1;
    case SDL_KEYUP: case SDL_TEXTINPUT: case SDL_MOUSEWHEEL: return 1;
    default: return 0;
    }
}

static void menu_text(const char *s, int x, int y, SDL_Color c) {
    SDL_Surface *t = s && *s ? TTF_RenderUTF8_Blended(g_menu_font, s, c) : NULL;
    if (!t) return;
    SDL_Texture *tx = SDL_CreateTextureFromSurface(g_ren, t);   /* ponytail: made each frame; a cache if a menu ever grows long */
    SDL_Rect r = { x, y, t->w, t->h };
    if (tx) SDL_RenderCopy(g_ren, tx, NULL, &r), SDL_DestroyTexture(tx);
    SDL_FreeSurface(t);
}
static void menu_lines(const int *pts, int n, int dx, int dy) {   /* a stroke two pixels wide per scale */
    for (int t = 0; t < 2 * g_menu_scale; t++)
        for (int i = 0; i + 3 < 2 * n; i += 2)
            SDL_RenderDrawLine(g_ren, dx + pts[i] * g_menu_scale, dy + pts[i + 1] * g_menu_scale + t,
                               dx + pts[i + 2] * g_menu_scale, dy + pts[i + 3] * g_menu_scale + t);
}
static void menu_draw(void) {
    int s = g_menu_scale, fh = TTF_FontHeight(g_menu_font);
    for (int l = 0; l < g_menu_depth; l++) {
        SDL_Rect box = { g_menu[l].x, g_menu[l].y, g_menu[l].w, g_menu[l].h };
        SDL_SetRenderDrawColor(g_ren, 242, 242, 242, 255);
        SDL_RenderFillRect(g_ren, &box);
        SDL_SetRenderDrawColor(g_ren, 150, 150, 150, 255);
        SDL_RenderDrawRect(g_ren, &box);
        int y = g_menu[l].y + s;
        for (int i = 0; i < g_menu[l].n; i++) {
            const hle_menu_item_t *it = &g_menu[l].items[i];
            int h = menu_item_h(it), x = g_menu[l].x;
            if (!it->label) {
                SDL_SetRenderDrawColor(g_ren, 200, 200, 200, 255);
                SDL_Rect sep = { x + 8 * s, y + h / 2, g_menu[l].w - 16 * s, s };
                SDL_RenderFillRect(g_ren, &sep);
                y += h;
                continue;
            }
            int lit = i == g_menu[l].sel && menu_ok(it);
            SDL_Color c = lit ? (SDL_Color){ 255, 255, 255, 255 } : menu_ok(it) ? (SDL_Color){ 20, 20, 20, 255 }
                                                                               : (SDL_Color){ 150, 150, 150, 255 };
            if (lit) {
                SDL_Rect r = { x + 2 * s, y, g_menu[l].w - 4 * s, h };
                SDL_SetRenderDrawColor(g_ren, 0, 103, 192, 255);
                SDL_RenderFillRect(g_ren, &r);
            }
            SDL_SetRenderDrawColor(g_ren, c.r, c.g, c.b, 255);
            int mid = y + h / 2;
            if (it->checked) { static const int tick[] = { 9, 0, 12, 3, 18, -4 }; menu_lines(tick, 3, x, mid - s); }
            if (it->sub) { static const int arrow[] = { 0, -4, 4, 0, 0, 4 }; menu_lines(arrow, 3, x + g_menu[l].w - 16 * s, mid - s); }
            menu_text(it->label, x + 26 * s, y + (h - fh) / 2, c);
            if (it->hint) menu_text(it->hint, x + g_menu[l].w - 26 * s - menu_text_w(it->hint), y + (h - fh) / 2, c);
            y += h;
        }
    }
}

#ifndef __EMSCRIPTEN__
int hle_screen_menu_open(void) { return g_menu_depth > 0; }
#endif

/* The size of the display the window is on (the first, before it opens):
 * SDL's desktop mode, in points, so a Retina Mac's logical size. */
int hle_screen_desktop(int *w, int *h) {
    SDL_DisplayMode m;
    int i = g_win ? SDL_GetWindowDisplayIndex(g_win) : 0;
    if (!SDL_WasInit(SDL_INIT_VIDEO) || SDL_GetDesktopDisplayMode(i < 0 ? 0 : i, &m) != 0) return 0;
    *w = m.w, *h = m.h;
    return 1;
}
#ifdef __EMSCRIPTEN__
/* In a browser the page draws the menu (index.html's ra2PopupMenu), as HTML
 * at the mouse: SDL's own, drawn with its software renderer, took longer
 * than a frame to show, and the game then never went idle to read a key.
 * The items go over as JSON; the page writes the choice (0: none yet, -1:
 * closed) into g_web_choice, and the pump calls chosen() on this thread. */
static volatile int g_web_choice;
static void (*g_web_chosen)(int id);
static char g_web_menu_json[16384];
static size_t json_item(char *out, size_t n, const hle_menu_item_t *it) {
    size_t k = 0;
    if (!it->label) return (size_t)snprintf(out, n, "null");
    k += (size_t)snprintf(out + k, n - k, "{\"label\":\"");
    for (const char *p = it->label; *p && k + 8 < n; p++) {
        if (*p == '"' || *p == '\\') out[k++] = '\\';
        out[k++] = *p;
    }
    k += (size_t)snprintf(out + k, n - k, "\",\"hint\":\"%s\",\"id\":%d,\"checked\":%d", it->hint ? it->hint : "", it->id, it->checked ? 1 : 0);
    if (it->sub && it->nsub > 0) {
        k += (size_t)snprintf(out + k, n - k, ",\"sub\":[");
        for (int i = 0; i < it->nsub && k + 64 < n; i++) {
            if (i) out[k++] = ',';
            k += json_item(out + k, n - k, &it->sub[i]);
        }
        k += (size_t)snprintf(out + k, n - k, "]");
    }
    k += (size_t)snprintf(out + k, n - k, "}");
    return k;
}
void hle_screen_menu(const hle_menu_item_t *items, int n, void (*chosen)(int id)) {
    if (!items || n <= 0) return;
    size_t k = 0;
    g_web_menu_json[k++] = '[';
    for (int i = 0; i < n && k + 64 < sizeof g_web_menu_json; i++) {
        if (i) g_web_menu_json[k++] = ',';
        k += json_item(g_web_menu_json + k, sizeof g_web_menu_json - k, &items[i]);
    }
    g_web_menu_json[k++] = ']';
    g_web_menu_json[k] = 0;
    g_web_choice = 0, g_web_chosen = chosen;
    MAIN_THREAD_ASYNC_EM_ASM({ if (Module['ra2PopupMenu']) Module['ra2PopupMenu'](UTF8ToString($0), $1); else HEAP32[$1 >> 2] = -1; },
                             g_web_menu_json, &g_web_choice);
}
int hle_screen_menu_open(void) { return g_web_chosen != NULL; }
static void web_menu_poll(void) {
    if (!g_web_chosen || !g_web_choice) return;
    int id = g_web_choice;
    void (*cb)(int) = g_web_chosen;
    g_web_choice = 0, g_web_chosen = NULL;
    if (id > 0) cb(id);
}
#endif
#ifndef __EMSCRIPTEN__
void hle_screen_menu(const hle_menu_item_t *items, int n, void (*chosen)(int id)) {
    int pw, ph, ww, wh, mx, my;
    if (!g_ren || !items || n <= 0) return;
    SDL_GetRendererOutputSize(g_ren, &pw, &ph);
    SDL_GetWindowSize(g_win, &ww, &wh);
    int scale = ww > 0 && pw >= 2 * ww ? 2 : 1;          /* ponytail: 1x or 2x; a fractional HiDPI scale gets 1x */
    if (!g_menu_font || scale != g_menu_scale) {
        const char *path = TTF_WasInit() || TTF_Init() == 0 ? hle_font_file("MS Sans Serif", 0, 0) : NULL;
        if (g_menu_font) TTF_CloseFont(g_menu_font);
        g_menu_font = path ? TTF_OpenFont(path, 16 * scale) : NULL;
        g_menu_scale = scale;
        if (!g_menu_font) {
#ifdef _WIN32
            fprintf(stderr, "[screen] could not load a menu font from Windows Fonts\n");
#else
            fprintf(stderr, "[screen] no font for the menu: install fonts-liberation\n");
#endif
            return;
        }
    }
    SDL_GetMouseState(&mx, &my);
    if (ww > 0 && wh > 0) mx = mx * pw / ww, my = my * ph / wh;
    g_menu[0].items = items, g_menu[0].n = n;
    menu_place(0, mx, my);
    g_menu_depth = 1, g_menu_chosen = chosen, g_menu_eat_up = 0;
    menu_dirty();
}
#endif

/* A rectangle of the renderer's pixels (g_dst) in the window's points, which
 * mouse calls take: they differ on a HiDPI display. */
static SDL_Rect to_points(SDL_Rect r) {
    int pw, ph, ww, wh;
    SDL_GetRendererOutputSize(g_ren, &pw, &ph);
    SDL_GetWindowSize(g_win, &ww, &wh);
    if (pw <= 0 || ph <= 0) return r;
    int x0 = (int)(((long long)r.x * ww + pw - 1) / pw), y0 = (int)(((long long)r.y * wh + ph - 1) / ph);
    int x1 = (int)((long long)(r.x + r.w) * ww / pw), y1 = (int)((long long)(r.y + r.h) * wh / ph);
    return (SDL_Rect){ x0, y0, x1 - x0, y1 - y0 };
}

/* The mouse is held inside the picture while the window has focus, as a
 * full-screen DirectDraw game's is held on the screen on Windows. The game
 * draws its own cursor, from its messages or DirectInput, and those stop at
 * the window's edge; the desktop's pointer would go on past it, and a click
 * there would land on another window. It is let go when the window loses
 * focus, while the popup menu is open, or on Ctrl+Cmd (Ctrl+Win, Ctrl+Super);
 * a click in the window takes it back. A host turns it off with
 * hle_screen_confine. */
#if defined(__APPLE__)
#define RELEASE_KEYS "Ctrl+Cmd"
#elif defined(_WIN32)
#define RELEASE_KEYS "Ctrl+Win"
#else
#define RELEASE_KEYS "Ctrl+Super"
#endif
static int g_confine = 1, g_released, g_regrab_up;
/* The window moved or changed size: the hold is set again a moment later,
 * for the window where it stands then. */
static uint32_t g_reconfine_at;
/* 0 never, 1 always while focused, 2 only while the game draws its own cursor
 * (a battle: hle_screen_cursor_hook says the menus' Windows cursor is not up) */
void hle_screen_confine(int on) { g_confine = on; }
/* A game holding the mouse for its movement alone (dinput.c): while the
 * mouse is held, the window gives that (SDL's relative mode), so the game's
 * cursor goes on where the desktop's pointer would stop at the edge. */
static int g_want_rel, g_rel;
static double g_rel_fx, g_rel_fy;                          /* game pixels not yet whole */
static void want_relative(int on) { g_want_rel = on; }
int hle_screen_relative(void) { return g_rel; }
static void warp(int x, int y);
static void warp_to_cursor(void) { int x, y; hle_input_position(&x, &y); warp(x, y); }
#ifdef __APPLE__
/* macOS: the mouse held by the window's mouseConfinementRect, set here rather
 * than through SDL's mouse rectangle and grab. SDL (3.4's Cocoa, under
 * sdl2-compat) turns its rectangle over with the content layout rectangle's
 * height, which after a trip from full screen to a window and back was taller
 * than the window: the rectangle sat 15 points up, and the mouse never got to
 * the bottom row, where a battle scrolls down. */
typedef struct { double x, y, w, h; } ns_rect;
static SDL_Rect g_mac_held;                              /* the picture's rectangle while held; w 0: let go */
static id mac_window(void) {
    SDL_SysWMinfo info;
    SDL_VERSION(&info.version);
    if (!g_win || !SDL_GetWindowWMInfo(g_win, &info) || info.subsystem != SDL_SYSWM_COCOA) return NULL;
    return (id)info.info.cocoa.window;
}
static ns_rect mac_rect(void) {                          /* window points, from the bottom left */
    /* turned over with the content view's own height: SDL's window size
     * follows a switch to or from full screen only an event later */
    double wh = 0;
    id w = mac_window(), v = w ? ((id (*)(id, SEL))objc_msgSend)(w, sel_registerName("contentView")) : NULL;
    if (v) wh = ((ns_rect (*)(id, SEL))objc_msgSend)(v, sel_registerName("bounds")).h;
    if (wh <= 0) { int iw, ih; SDL_GetWindowSize(g_win, &iw, &ih); wh = ih; }
    SDL_Rect k = g_mac_held;
    g_held_inset.w = 0;
    if (k.w <= 0) return (ns_rect){ 0, 0, 0, 0 };
    if (g_fullscreen && k.w > 2 && k.h > 2) k.x++, k.y++, k.w -= 2, k.h -= 2, g_held_inset = k;
    return (ns_rect){ k.x, wh - k.y - k.h, k.w, k.h };
}
/* The window server keeps a rectangle set while a switch to full screen is
 * still settling where the window was then (15 points short of the bottom,
 * after the pointer sat on the window's bottom edge), and a clear and a set in
 * the same moment do not replace it; letting go for a while (Ctrl+Cmd) does.
 * So a rectangle is cleared now and set a moment later, and set once more when
 * a switch has settled. */
static ns_rect g_mac_pending, g_mac_frame;               /* ...and the window when it was set */
static uint32_t g_mac_pending_at, g_mac_settle_at;
static ns_rect mac_frame(id w) { return ((ns_rect (*)(id, SEL))objc_msgSend)(w, sel_registerName("frame")); }
static void mac_set_rect(id w, ns_rect n) {
    ((void (*)(id, SEL, ns_rect))objc_msgSend)(w, sel_registerName("setMouseConfinementRect:"), (ns_rect){ 0, 0, 0, 0 });
    g_mac_pending = n, g_mac_frame = mac_frame(w);
    g_mac_pending_at = n.w > 0 ? (SDL_GetTicks() + 200) | 1 : 0;
}
static void mac_confine(const SDL_Rect *r) {
    id w = mac_window();
    g_mac_held = r ? *r : (SDL_Rect){ 0, 0, 0, 0 };
    if (!w) return;
    mac_set_rect(w, mac_rect());
    g_mac_settle_at = r ? (SDL_GetTicks() + 1500) | 1 : 0;
}
/* While the mouse is held: the pending rectangle in, the settled one again,
 * and twice a second, ours back if AppKit or SDL replaced it or the window
 * moved since. */
static void mac_confine_check(void) {
    static uint32_t next;
    id w = mac_window();
    if (!w) return;
    if (g_mac_pending_at) {
        if ((int32_t)(SDL_GetTicks() - g_mac_pending_at) < 0) return;
        g_mac_pending_at = 0;
        ((void (*)(id, SEL, ns_rect))objc_msgSend)(w, sel_registerName("setMouseConfinementRect:"), g_mac_pending);
        return;
    }
    if (!g_mac_held.w || (int32_t)(SDL_GetTicks() - next) < 0) return;
    next = SDL_GetTicks() + 500;
    ns_rect have = ((ns_rect (*)(id, SEL))objc_msgSend)(w, sel_registerName("mouseConfinementRect")), want = mac_rect();
    ns_rect fr = mac_frame(w);
    if (g_mac_settle_at && (int32_t)(SDL_GetTicks() - g_mac_settle_at) >= 0) {
        g_mac_settle_at = 0;
        mac_set_rect(w, want);
        return;
    }
    if (!memcmp(&have, &want, sizeof have) && !memcmp(&fr, &g_mac_frame, sizeof fr)) return;
    fprintf(stderr, "[screen] mouse rectangle was %.0f,%.0f %.0fx%.0f, set again to %.0f,%.0f %.0fx%.0f (window %.0f,%.0f %.0fx%.0f)\n",
            have.x, have.y, have.w, have.h, want.x, want.y, want.w, want.h, fr.x, fr.y, fr.w, fr.h);
    mac_set_rect(w, want);
}
#endif
static void confine_update(void) {
#if !defined(__EMSCRIPTEN__) && SDL_VERSION_ATLEAST(2, 0, 18)
    static int held;
    static SDL_Rect at;
    if (!g_win || !g_ren) return;
    int want = g_confine && !g_released && !g_menu_depth && g_dst.w > 0 && g_dst.h > 0
               && !(g_confine == 2 && hle_screen_cursor_hook && hle_screen_cursor_hook())
               && (SDL_GetWindowFlags(g_win) & SDL_WINDOW_INPUT_FOCUS);
    SDL_Rect r = want ? to_points(g_dst) : (SDL_Rect){ 0, 0, 0, 0 };
    if (want) {                                          /* a crop puts the picture past the window's edges */
        int ww, wh;
        SDL_GetWindowSize(g_win, &ww, &wh);
        if (r.x < 0) r.w += r.x, r.x = 0;
        if (r.y < 0) r.h += r.y, r.y = 0;
        if (r.x + r.w > ww) r.w = ww - r.x;
        if (r.y + r.h > wh) r.h = wh - r.y;
    }
    int rel = want && g_want_rel, rel_changed = rel != g_rel;
    if (rel_changed) {
        SDL_SetRelativeMouseMode(rel ? SDL_TRUE : SDL_FALSE);
        g_rel = rel, g_rel_fx = g_rel_fy = 0;
        if (!rel && want) warp_to_cursor();              /* the desktop's pointer where the game's cursor is */
        fprintf(stderr, "[screen] mouse %s\n", rel ? "relative: the game has its movement" : "absolute");
    }
    int again = g_reconfine_at && (int32_t)(SDL_GetTicks() - g_reconfine_at) >= 0;
#ifdef __APPLE__
    if (rel_changed) again = 1;                          /* SDL clears the rectangle when it changes mode */
#else
    (void)rel_changed;
#endif
    if (again) g_reconfine_at = 0;
#ifdef __APPLE__
    if (want && held && !again) mac_confine_check();
#endif
    if (!(again && want && held) && want == held && (!want || !memcmp(&r, &at, sizeof r))) return;
#ifdef __APPLE__
    mac_confine(want ? &r : NULL);
#else
    /* Not under gamescope: SDL holds the mouse in a rectangle with XFixes
     * pointer barriers, which gamescope's Xwayland refuses (BadValue from
     * CreatePointerBarrier), and Xlib's default error handler ends the game
     * as a battle starts. gamescope gives the game the whole screen anyway;
     * the grab below still keeps the mouse in the window. */
    static int gamescope = -1;
    if (gamescope < 0) gamescope = getenv("GAMESCOPE_WAYLAND_DISPLAY") != NULL;
    if (!gamescope) {
        if (again && want && held) SDL_SetWindowMouseRect(g_win, NULL);   /* else SDL sees no change */
        SDL_SetWindowMouseRect(g_win, want ? &r : NULL);
    }
    SDL_SetWindowMouseGrab(g_win, want ? SDL_TRUE : SDL_FALSE);
#endif
    if (want) fprintf(stderr, "[screen] mouse held in the picture: %dx%d at %d,%d\n", r.w, r.h, r.x, r.y);
    else fprintf(stderr, "[screen] mouse let go\n");
    held = want, at = r;
#endif
}

#ifdef __EMSCRIPTEN__
#include <emscripten/threading.h>
#endif
int g_input_trace;                                         /* a host's --inputtrace */
void hle_screen_pump(void) {
#ifdef __EMSCRIPTEN__
    /* the browser's main thread queues this thread's input callbacks */
    emscripten_current_thread_process_queued_calls();
    web_menu_poll();
#endif
    SDL_Event e;
    if (g_win) update_cursor();
    while (g_win && SDL_PollEvent(&e)) {
#ifdef __EMSCRIPTEN__
        if (getenv("RA2_INPUT_TRACE") || g_input_trace) {
            if (e.type == SDL_KEYDOWN || e.type == SDL_KEYUP) fprintf(stderr, "[input] key %s scancode %d repeat %d\n", e.type == SDL_KEYDOWN ? "down" : "up", e.key.keysym.scancode, e.key.repeat);
            else if (e.type == SDL_MOUSEBUTTONDOWN || e.type == SDL_MOUSEBUTTONUP) fprintf(stderr, "[input] button %d %s at %d,%d\n", e.button.button, e.type == SDL_MOUSEBUTTONDOWN ? "down" : "up", e.button.x, e.button.y);
        }
#endif
        if (g_menu_depth && menu_event(&e)) continue;
        if (g_menu_eat_up && e.type == SDL_MOUSEBUTTONUP) { g_menu_eat_up = 0; continue; }
        switch (e.type) {
        case SDL_QUIT: {
            uint32_t h = hle_first_hwnd();
            if (h) hle_post_message(h, WM_CLOSE, 0, 0); else hle_exit(0);
            break;
        }
        case SDL_KEYDOWN: case SDL_KEYUP: {
            SDL_Scancode sc = e.key.keysym.scancode;
            /* a key the host keeps for itself (a mod switch): the game never sees it */
            if (hle_screen_key_hook && hle_screen_key_hook((int)sc, e.type == SDL_KEYDOWN)) break;
            /* Ctrl+Cmd (Ctrl+Win, Ctrl+Super), as a virtual machine's: let the mouse go */
            if (e.type == SDL_KEYDOWN && (e.key.keysym.mod & KMOD_CTRL) && (e.key.keysym.mod & KMOD_GUI)
                && (sc == SDL_SCANCODE_LCTRL || sc == SDL_SCANCODE_RCTRL || sc == SDL_SCANCODE_LGUI || sc == SDL_SCANCODE_RGUI)) {
                if (!g_released) fprintf(stderr, "[screen] mouse let go (" RELEASE_KEYS "); click the window to hold it again\n");
                g_released = 1;
                break;
            }
            /* the presenter's keys, the Windows build's: they do not reach the game */
            if ((sc == SDL_SCANCODE_RETURN && (e.key.keysym.mod & KMOD_ALT)) || sc == SDL_SCANCODE_F11) {
                if (e.type == SDL_KEYDOWN) set_fullscreen(!g_fullscreen);
                break;
            }
            if (sc == SDL_SCANCODE_F12) {
                if (e.type == SDL_KEYDOWN) {
                    g_mode = (g_mode + 1) % 5;
                    fprintf(stderr, "[screen] scaling: %s\n", k_modes[g_mode]);
                    settings_changed();
                }
                break;
            }
            int vk = vk_of(e.key.keysym.scancode);
            if (vk) hle_input_key(e.type == SDL_KEYDOWN, (uint32_t)vk, scan_of(e.key.keysym.scancode));
            break;
        }
        case SDL_MOUSEMOTION: {
            if (g_rel) {                                 /* movement alone, in game pixels as the picture shows them */
                SDL_Rect pd = to_points(g_dst);
                int w = g_src_w, h = g_src_h, bpp;
                if (w <= 0 || h <= 0) hle_dd_mode(&w, &h, &bpp);
                if (pd.w <= 0 || pd.h <= 0) break;
                g_rel_fx += (double)e.motion.xrel * w / pd.w, g_rel_fy += (double)e.motion.yrel * h / pd.h;
                int dx = (int)g_rel_fx, dy = (int)g_rel_fy;
                g_rel_fx -= dx, g_rel_fy -= dy;
                if (dx || dy) hle_input_motion(dx, dy);
                break;
            }
            int gx, gy;
            to_game(e.motion.x, e.motion.y, &gx, &gy);
            hle_input_mouse(WM_MOUSEMOVE, gx, gy);
            break;
        }
        case SDL_MOUSEBUTTONDOWN: case SDL_MOUSEBUTTONUP: {
            if (g_released && g_confine && e.type == SDL_MOUSEBUTTONDOWN) {   /* the click that takes the mouse back */
                g_released = 0, g_regrab_up = 1;
                break;
            }
            if (g_regrab_up && e.type == SDL_MOUSEBUTTONUP) { g_regrab_up = 0; break; }
            int gx, gy, down = e.type == SDL_MOUSEBUTTONDOWN;
            if (g_rel) hle_input_position(&gx, &gy);       /* where the movement has put the cursor */
            else to_game(e.button.x, e.button.y, &gx, &gy);
            uint32_t m = e.button.button == SDL_BUTTON_RIGHT ? (down ? WM_RBUTTONDOWN : WM_RBUTTONUP)
                       : e.button.button == SDL_BUTTON_MIDDLE ? (down ? WM_MBUTTONDOWN : WM_MBUTTONUP)
                       : (down ? WM_LBUTTONDOWN : WM_LBUTTONUP);
            hle_input_mouse(m, gx, gy);
            break;
        }
        case SDL_MOUSEWHEEL: {                           /* a notch is 120, as Windows counts it */
            int y = e.wheel.direction == SDL_MOUSEWHEEL_FLIPPED ? -e.wheel.y : e.wheel.y;
            if (y) hle_input_wheel(y * 120);
            break;
        }
        case SDL_WINDOWEVENT:
            if (e.window.event == SDL_WINDOWEVENT_SIZE_CHANGED) g_menu_depth = 0;   /* placed for the old size */
            if (e.window.event == SDL_WINDOWEVENT_SIZE_CHANGED || e.window.event == SDL_WINDOWEVENT_MOVED)
                g_reconfine_at = (SDL_GetTicks() + 300) | 1;
            if (e.window.event == SDL_WINDOWEVENT_SIZE_CHANGED || e.window.event == SDL_WINDOWEVENT_EXPOSED) g_shown_seq = ~0u;
            break;
        default: break;
        }
    }
    if (hle_screen_poll_hook) hle_screen_poll_hook();
    if (!held()) present(0);
    confine_update();
}

void hle_screen_hold(uint32_t ms) { g_hold_until = hle_ticks_ms() + (ms ? ms : 1); }
void hle_screen_present(void) {
    if (g_ren && !pthread_equal(pthread_self(), g_video_thread)) return;
    present(1);
}

static void present_gdi(void) { present(0); }

/* A host whose own renderer draws the game's frames into the window surface
 * (a Direct3D 9 device's back buffer, copied down: stl-recomp) ends each with
 * this, as a DirectDraw game flips: the frame is shown now, and paced as a
 * flip is (pace: held to the display's refresh, near 60 a second), where a
 * touched surface is shown as soon as it changes and the game, never made to
 * wait, draws as many frames as the machine allows. On the window's thread;
 * anywhere else (or with no window) it is only shown, unpaced, as before. */
void hle_screen_flip(void) {
    if (!g_ren || !pthread_equal(pthread_self(), g_video_thread)) { present(0); return; }
    present(1);
}

/* The guest moved the cursor (SetCursorPos): move the real one with it. */
static void warp(int x, int y) {
    /* the picture's size, as to_game takes the mouse back by: a Direct3D game
     * has no DirectDraw mode, and its picture is the window surface's */
    int w = g_src_w, h = g_src_h, bpp;
    if (w <= 0 || h <= 0) hle_dd_mode(&w, &h, &bpp);
    if (!g_win || !g_ren || g_rel || g_dst.w <= 0 || w <= 0 || h <= 0) return;   /* relative: there is no pointer to move */
    SDL_Rect p = to_points((SDL_Rect){ g_dst.x + x * g_dst.w / w, g_dst.y + y * g_dst.h / h, 0, 0 });
    SDL_WarpMouseInWindow(g_win, p.x, p.y);
    g_warp_w = w, g_warp_h = h;
}

/* The game drew into the primary. On the window's thread, show it (present
 * keeps to 60 a second, except a flip, which is always shown), and keep the
 * window's own events moving: a load
 * that does not pump for seconds would otherwise look hung to the desktop
 * (macOS's spinning cursor). The events wait in SDL's queue for the pump. */
static void primary_changed(void) {
    static uint32_t last_events;
    if (!g_ren || !pthread_equal(pthread_self(), g_video_thread) || held()) return;
    uint32_t now = hle_ticks_ms();
    int flip = hle_dd_flipping();
    if (!flip && now - g_last_present < 15) return;
    if (now - last_events >= 100) SDL_PumpEvents(), last_events = now;
    present(flip);
}

int hle_screen_open(const char *title, int fullscreen, int headless) {
    g_headless = headless, g_fullscreen = fullscreen;
    hle_set_pump_hook(hle_screen_pump);
    hle_input_relative_hook = want_relative;
    hle_gdi_window_hook = present_gdi;                   /* a GDI game's blit shows, pumping or not (a loading bar) */
    if (headless) return 0;
    SDL_SetHint(SDL_HINT_NO_SIGNAL_HANDLERS, "1");      /* SIGINT and SIGTERM end the process: SDL would make them a close the game can refuse */
    /* macOS: full screen as a borderless window over the whole display, not in
     * its own Space: a Space's full screen slides the menu bar and the Dock in
     * when the mouse reaches the top or bottom edge, which is where a battle
     * scrolls. (F11 or Option+Return toggles it; the title bar's green button
     * no longer offers the Space.) */
    SDL_SetHint(SDL_HINT_VIDEO_MAC_FULLSCREEN_SPACES, "0");
    if (SDL_InitSubSystem(SDL_INIT_VIDEO) != 0) { fprintf(stderr, "[screen] SDL: %s\n", SDL_GetError()); return -1; }
    g_win = SDL_CreateWindow(title, SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED, 1280, 960,
                             SDL_WINDOW_RESIZABLE | SDL_WINDOW_ALLOW_HIGHDPI | (fullscreen ? SDL_WINDOW_FULLSCREEN_DESKTOP : 0)
                             | (hle_screen_gl == 2 ? SDL_WINDOW_VULKAN : hle_screen_gl ? SDL_WINDOW_OPENGL : 0));
    if (!g_win) { fprintf(stderr, "[screen] window: %s\n", SDL_GetError()); return -1; }
    if (fullscreen) mac_presentation(1);
    {   /* the game's own icon for the window (on macOS, the Dock's) */
        uint8_t *px; int iw, ih;
#ifdef __APPLE__
        uint32_t psz = 0;
        const uint8_t *png = hle_main_icon_png(&psz);
        id data = png ? ((id (*)(id, SEL, const void *, unsigned long))objc_msgSend)((id)objc_getClass("NSData"),
                            sel_registerName("dataWithBytes:length:"), png, (unsigned long)psz) : NULL;
        id img = data ? ((id (*)(id, SEL, id))objc_msgSend)(((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSImage"),
                            sel_registerName("alloc")), sel_registerName("initWithData:"), data) : NULL;
        if (img) {
            id app = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSApplication"), sel_registerName("sharedApplication"));
            ((void (*)(id, SEL, id))objc_msgSend)(app, sel_registerName("setApplicationIconImage:"), img);
            fprintf(stderr, "[screen] icon: the game's (%u-byte PNG)\n", psz);
        } else
#endif
        if (hle_main_icon_rgba(&px, &iw, &ih)) {
            SDL_Surface *ic = SDL_CreateRGBSurfaceWithFormatFrom(px, iw, ih, 32, iw * 4, SDL_PIXELFORMAT_RGBA32);
            if (ic) SDL_SetWindowIcon(g_win, ic), SDL_FreeSurface(ic);
            free(px);
            fprintf(stderr, "[screen] icon: the game's, %dx%d\n", iw, ih);
        }
    }
    if (hle_screen_gl) {                                 /* the host's GL layer draws; no SDL renderer */
        SDL_ShowCursor(SDL_DISABLE);
        hle_cursor_hook = warp;
        g_video_thread = pthread_self();
        fprintf(stderr, "[screen] %s, %s window (the host draws), fullscreen F11\n", SDL_GetCurrentVideoDriver(),
                hle_screen_gl == 2 ? "Vulkan" : "OpenGL");
        return 0;
    }
#ifdef __EMSCRIPTEN__
    /* In a browser the game runs on a worker thread and the canvas belongs
     * to the page's: SDL's GL renderer would need the WebGL context made
     * current on this thread, which its EGL path (proxied to the page's
     * thread) does not do. The software renderer draws into the window's
     * framebuffer, which SDL hands to the canvas from the page's thread. */
    g_ren = SDL_CreateRenderer(g_win, -1, SDL_RENDERER_SOFTWARE);
#else
    g_ren = SDL_CreateRenderer(g_win, -1, SDL_RENDERER_PRESENTVSYNC);
    if (!g_ren) g_ren = SDL_CreateRenderer(g_win, -1, SDL_RENDERER_SOFTWARE);
#endif
    if (!g_ren) { fprintf(stderr, "[screen] renderer: %s\n", SDL_GetError()); return -1; }
    SDL_SetHint(SDL_HINT_RENDER_SCALE_QUALITY, "0");
    SDL_ShowCursor(SDL_DISABLE);                         /* the game draws its own */
    hle_cursor_hook = warp;
    SDL_RendererInfo ri;
    SDL_GetRendererInfo(g_ren, &ri);
    g_video_thread = pthread_self();
    hle_dd_primary_hook = primary_changed;
    fprintf(stderr, "[screen] %s, renderer %s, scaling %s (F12), fullscreen F11%s\n", SDL_GetCurrentVideoDriver(), ri.name,
            k_modes[g_mode], g_confine ? ", mouse held in the picture (" RELEASE_KEYS " lets go)" : "");
    return 0;
}
