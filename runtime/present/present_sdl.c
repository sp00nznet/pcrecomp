/*
 * present_sdl.c - the presenter on SDL2 (Linux, macOS, the browser): what
 * present_win.c and present_d3d.c do on Windows, with the same keys, settings
 * and ini. Theme Park's present_sdl.c (same author, MIT).
 *
 * Scaling is SDL's renderer: nearest or linear, sharp-bilinear as a whole-
 * multiple nearest prescale then linear the rest of the way, CRT as a
 * multiply overlay of scanlines and an aperture grille on that, with the
 * formulas of present_d3d.c's shader; vivid is done on the CPU. The mouse is
 * captured with SDL's relative mode (present_title.mouse_move), and the
 * settings menu is a row of dialogs. A game's own window (present_show) is
 * Windows only.
 */
#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#endif
#include <SDL.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "present_int.h"

static SDL_Window* wnd;
static SDL_Renderer* ren;
static present_frame s_frame = { NULL, 320, 200, 32, 0, NULL, 4, 3 };
static SDL_Rect dst;                 /* where the picture lands in the window */
static present_rect s_dst;
static int s_cw, s_ch, s_buttons, s_enter_taken, s_ax, s_ay;   /* s_a*: the game's pointer, not captured */
static volatile int s_closing;
static uint32_t* vivid_buf;
int g_present_owns_window;

void present_dpi_aware(void) {}
void* present_window(void) { return wnd; }
void present_client(int* w, int* h) { *w = s_cw; *h = s_ch; }

static void layout(void) {
    present_fit(s_cw, s_ch, &s_frame, g_present.scale, &s_dst);
    dst.x = s_dst.left; dst.y = s_dst.top; dst.w = s_dst.right - s_dst.left; dst.h = s_dst.bottom - s_dst.top;
}

static void changed(void) {
    present_save_settings();
    present_changed_at = SDL_GetTicks();
}

static void caption(void) {
    static char shown[256];
    char t[256];
    present_caption(t, sizeof t, SDL_GetTicks());
    if (strcmp(t, shown)) { SDL_SetWindowTitle(wnd, t); strcpy(shown, t); }
}

void present_set_fullscreen(int on) {
    if (wnd) SDL_SetWindowFullscreen(wnd, on ? SDL_WINDOW_FULLSCREEN_DESKTOP : 0);
    g_present.fullscreen = on;
}

static void capture(int on) {
    if (on == present_captured || !present_title.mouse_move) return;
    present_captured = on;
    SDL_SetRelativeMouseMode(on ? SDL_TRUE : SDL_FALSE);
    if (on) present_hint_until = SDL_GetTicks() + 4000;
    else { s_buttons = 0; present_title.mouse_move(0, 0, 0); }
}

/* Not captured: the buttons the game holds, let go. */
static void release_mouse(void) {
    if (present_title.mouse_move || !s_buttons) return;
    s_buttons = 0;
    if (present_title.mouse) present_title.mouse(s_ax, s_ay, 0);
}

static void remember_place(void) {
    int x, y, w, h;
    if (!wnd || g_present.fullscreen || (SDL_GetWindowFlags(wnd) & (SDL_WINDOW_MINIMIZED | SDL_WINDOW_MAXIMIZED))) return;
    SDL_GetWindowPosition(wnd, &x, &y);
    SDL_GetWindowSize(wnd, &w, &h);   /* the client area: SDL's window size */
    present_save_place(x, y, w, h);
}

void present_resize(int w, int h) {
    if (!wnd) return;
    if (g_present.fullscreen) present_set_fullscreen(0);
    SDL_RestoreWindow(wnd);
    SDL_SetWindowSize(wnd, w, h);
    int d = SDL_GetWindowDisplayIndex(wnd);
    SDL_SetWindowPosition(wnd, SDL_WINDOWPOS_CENTERED_DISPLAY(d), SDL_WINDOWPOS_CENTERED_DISPLAY(d));
    remember_place();
}

/* ---- drawing --------------------------------------------------------------- */

typedef struct {
    SDL_Renderer* r;
    SDL_Texture *tex, *mid, *crt;
    int tw, th, mw, mh, crt_x, crt_w, crt_h, crt_sh;
} target;
static target win;

static SDL_Texture* sized(SDL_Renderer* r, SDL_Texture** t, int* w0, int* h0, int w, int h, int access) {
    if (!*t || *w0 != w || *h0 != h) {
        if (*t) SDL_DestroyTexture(*t);
        *t = SDL_CreateTexture(r, SDL_PIXELFORMAT_RGB888, access, w, h);
        SDL_SetTextureBlendMode(*t, SDL_BLENDMODE_NONE);
        *w0 = w; *h0 = h;
    }
    return *t;
}

/* present_d3d.c's vivid: 1.3x saturation, a little contrast. */
static const uint32_t* vivid(const uint32_t* f, int n) {
    static int cap;
    if (cap < n) { free(vivid_buf); vivid_buf = malloc((size_t)n * 4); cap = vivid_buf ? n : 0; }
    if (!vivid_buf) return f;
    for (int i = 0; i < n; i++) {
        float c[3] = { (f[i] >> 16 & 255) / 255.0f, (f[i] >> 8 & 255) / 255.0f, (f[i] & 255) / 255.0f };
        float l = c[0] * 0.299f + c[1] * 0.587f + c[2] * 0.114f;
        uint32_t o = 0xFF000000u;
        for (int k = 0; k < 3; k++) {
            float v = ((l + (c[k] - l) * 1.3f) - 0.5f) * 1.08f + 0.5f;
            o |= (uint32_t)(v < 0 ? 0 : v > 1 ? 255 : v * 255.0f + 0.5f) << (16 - 8 * k);
        }
        vivid_buf[i] = o;
    }
    return vivid_buf;
}

/* CRT: present_d3d.c's beam and mask as a multiply overlay over the picture,
 * halved so the blend's 2 x src x dst can brighten as the shader does. Made
 * again when the picture moves sideways too: the grille's columns are the
 * window's (Epic Pinball's). */
static void crt_overlay(target* p, const SDL_Rect* d, int src_h) {
    if (!p->crt || p->crt_x != d->x || p->crt_w != d->w || p->crt_h != d->h || p->crt_sh != src_h) {
        if (p->crt) SDL_DestroyTexture(p->crt);
        p->crt = SDL_CreateTexture(p->r, SDL_PIXELFORMAT_RGB888, SDL_TEXTUREACCESS_STATIC, d->w, d->h);
        p->crt_x = d->x; p->crt_w = d->w; p->crt_h = d->h; p->crt_sh = src_h;
        SDL_BlendMode twice = SDL_ComposeCustomBlendMode(SDL_BLENDFACTOR_DST_COLOR, SDL_BLENDFACTOR_SRC_COLOR,
                                                         SDL_BLENDOPERATION_ADD, SDL_BLENDFACTOR_ZERO,
                                                         SDL_BLENDFACTOR_ONE, SDL_BLENDOPERATION_ADD);
        float scale = SDL_SetTextureBlendMode(p->crt, twice) == 0 ? 0.5f : 1.0f;
        if (scale == 1.0f) SDL_SetTextureBlendMode(p->crt, SDL_BLENDMODE_MOD);   /* darken only */
        float k = ((float)d->h / src_h - 1.5f) / 1.5f;
        k = k < 0 ? 0 : k > 1 ? 1 : k;
        uint32_t* px = malloc((size_t)d->w * d->h * 4);
        for (int y = 0; px && y < d->h; y++) {
            float sy = (y + 0.5f) * src_h / d->h, dd = sy - floorf(sy) - 0.5f;
            float beam = 1.0f + (expf(-dd * dd * 8.0f) * 1.6f - 1.0f) * k;
            for (int x = 0; x < d->w; x++) {
                uint32_t o = 0xFF000000u;
                for (int c = 0; c < 3; c++) {
                    float m = 1.0f + ((x + d->x) % 3 == c ? 0.25f : -0.13f) * k;
                    float v = beam * m * scale;
                    o |= (uint32_t)(v > 1 ? 255 : v * 255.0f + 0.5f) << (16 - 8 * c);
                }
                px[(size_t)y * d->w + x] = o;
            }
        }
        if (px) SDL_UpdateTexture(p->crt, NULL, px, d->w * 4);
        free(px);
    }
    SDL_RenderCopy(p->r, p->crt, NULL, d);
}

static void draw(target* p, const SDL_Rect* d, int mode, int look) {
    SDL_Renderer* r = p->r;
    const uint32_t* px = present_xrgb(&s_frame);
    int fw = s_frame.w, fh = s_frame.h;
    if (!px) return;
    SDL_Texture* t = sized(r, &p->tex, &p->tw, &p->th, fw, fh, SDL_TEXTUREACCESS_STREAMING);
    SDL_UpdateTexture(t, NULL, look ? vivid(px, fw * fh) : px, fw * 4);
    if (mode == PRESENT_SHARP || mode == PRESENT_CRT) {   /* whole multiple, nearest; then linear the rest */
        int kx = d->w / fw > 1 ? d->w / fw : 1, ky = d->h / fh > 1 ? d->h / fh : 1;
        SDL_Texture* m = sized(r, &p->mid, &p->mw, &p->mh, fw * kx, fh * ky, SDL_TEXTUREACCESS_TARGET);
        SDL_SetTextureScaleMode(t, SDL_ScaleModeNearest);
        SDL_SetRenderTarget(r, m);
        SDL_RenderCopy(r, t, NULL, NULL);
        SDL_SetRenderTarget(r, NULL);
        SDL_SetTextureScaleMode(m, SDL_ScaleModeLinear);
        t = m;
    } else SDL_SetTextureScaleMode(t, mode == PRESENT_SMOOTH ? SDL_ScaleModeLinear : SDL_ScaleModeNearest);
    SDL_SetRenderDrawColor(r, 0, 0, 0, 255);
    SDL_RenderClear(r);
    SDL_RenderCopy(r, t, NULL, d);
    if (mode == PRESENT_CRT) crt_overlay(p, d, fh);
}

/* ---- the settings menu ------------------------------------------------- */

typedef struct { char text[1024]; const char* labels[24]; int ids[24]; int n; } sdl_menu;

void present_menu_add(void* mv, int id, const char* label) {
    sdl_menu* m = mv;
    if (!id) {   /* a line of text above the buttons */
        size_t l = strlen(m->text);
        snprintf(m->text + l, sizeof m->text - l, "%s\n", label);
    } else if (m->n < 22) {
        m->labels[m->n] = label;
        m->ids[m->n++] = id;
    }
}

int present_ask(const char* text, const char* const* labels, int n) {
    SDL_MessageBoxButtonData b[24];
    if (n > 24) n = 24;
    for (int i = 0; i < n; i++) { b[i].flags = 0; b[i].buttonid = i; b[i].text = labels[i]; }
    b[n - 1].flags = SDL_MESSAGEBOX_BUTTON_ESCAPEKEY_DEFAULT;   /* the last is always Close or Cancel */
    const SDL_MessageBoxData d = { SDL_MESSAGEBOX_INFORMATION | SDL_MESSAGEBOX_BUTTONS_LEFT_TO_RIGHT, wnd,
                                   present_title.name ? present_title.name : "", text, n, b, NULL };
    int id = -1;
    if (SDL_ShowMessageBox(&d, &id) < 0) return -1;
    return id == n - 1 ? -1 : id;
}

static void display_menu(void) {
    const char* l[PRESENT_SCALES + 4];
    int n = PRESENT_SCALES;
    for (int i = 0; i < PRESENT_SCALES; i++) l[i] = present_scale_labels[i];
    l[n++] = g_present.look ? "Natural color" : "Vivid color";
    l[n++] = g_present.fullscreen ? "Windowed" : "Fullscreen";
    if (present_title.mute) l[n++] = g_present.muted ? "Sound on" : "Mute";
    l[n++] = "Close";
    int c = present_ask("Scaling. Sharp keeps pixels crisp at any size; integer multiplies them whole.", l, n);
    if (c >= 0 && c < PRESENT_SCALES) { g_present.scale = c; layout(); }
    else if (c == PRESENT_SCALES) g_present.look ^= 1;
    else if (c == PRESENT_SCALES + 1) present_set_fullscreen(!g_present.fullscreen);
    else if (c == PRESENT_SCALES + 2) present_toggle_mute();
    if (c >= 0) changed();
}

/* F10, or a right-click on the bars: Display, then the title's own pages. */
static void settings_menu_1(void) {
    sdl_menu m;
    capture(0);
    release_mouse();
    present_release_held();   /* the dialog takes the key-ups */
    memset(&m, 0, sizeof m);
    snprintf(m.text, sizeof m.text, "Scaling: %s\nColor: %s%s\n", present_scale_name(g_present.scale),
             g_present.look ? "vivid" : "natural", present_title.mute && g_present.muted ? "\nSound: muted" : "");
    if (present_title.menu_key)   /* the game's own menu, whose key (F10) is the settings' */
        present_menu_add(&m, -2, present_title.menu_label ? present_title.menu_label : "The game's menu");
    present_menu_add(&m, -1, "Display");
    if (present_title.menu) present_title.menu(&m);
    {
        size_t l = strlen(m.text);
        snprintf(m.text + l, sizeof m.text - l, "\nF12 scaling, F9 color, F11 fullscreen");
    }
    m.labels[m.n] = "Close";
    m.ids[m.n++] = 0;
    int c = present_ask(m.text, m.labels, m.n);
    if (c < 0) return;
    if (m.ids[c] == -2) {           /* the game's key, pressed and let go */
        present_key(present_title.menu_key, 1);
        SDL_Delay(60);
        present_key(present_title.menu_key, 0);
    }
    else if (m.ids[c] == -1) display_menu();
    else if (present_title.command) { present_title.command(m.ids[c]); changed(); }
}
static void settings_menu(void) {
    present_menu_open = 1;
    if (present_title.tick) present_title.tick();   /* the dialog stops the ticks: one to read the pads as let go */
    settings_menu_1();
    present_menu_open = 0;
}

/* ---- input ------------------------------------------------------------------ */

/* SDL scancodes (USB HID usages) to PC set-1 make codes; 0xE0xx extended. */
static int pc_scancode(SDL_Scancode s) {
    static const uint16_t hid[0x66] = {
        [0x04] = 0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31,
        0x18, 0x19, 0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C,          /* a-z */
        [0x1E] = 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,          /* 1-0 */
        [0x28] = 0x1C, 0x01, 0x0E, 0x0F, 0x39, 0x0C, 0x0D, 0x1A, 0x1B, 0x2B, 0x2B, 0x27, 0x28, 0x29,
        0x33, 0x34, 0x35, 0x3A,                                                      /* Enter..Caps */
        [0x3A] = 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x57, 0x58,   /* F1-F12 */
        [0x46] = 0xE037, 0x46, 0,
        [0x49] = 0xE052, 0xE047, 0xE049, 0xE053, 0xE04F, 0xE051, 0xE04D, 0xE04B, 0xE050, 0xE048,
        [0x53] = 0x45, 0xE035, 0x37, 0x4A, 0x4E, 0xE01C, 0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47,
        0x48, 0x49, 0x52, 0x53, 0x56,                                                /* keypad */
    };
    switch (s) {
    case SDL_SCANCODE_LCTRL: return 0x1D;
    case SDL_SCANCODE_LSHIFT: return 0x2A;
    case SDL_SCANCODE_LALT: return 0x38;
    case SDL_SCANCODE_RCTRL: return 0xE01D;
    case SDL_SCANCODE_RSHIFT: return 0x36;
    case SDL_SCANCODE_RALT: return 0xE038;
    default: return (unsigned)s < 0x66 ? hid[s] : 0;
    }
}

/* A key of the presenter's that the title left to its game reads as no key of
 * ours (SDLK_UNKNOWN), so it goes to the game. */
static SDL_Keycode game_key(SDL_Keycode k, int mod) {
    int gk = present_title.game_keys;
    if ((k == SDLK_F9 && gk & PRESENT_KEY_F9) || (k == SDLK_F11 && gk & PRESENT_KEY_F11) || (k == SDLK_F12 && gk & PRESENT_KEY_F12) ||
        (k == SDLK_F10 && gk & PRESENT_KEY_F10 && !((mod & KMOD_CTRL) && (mod & KMOD_SHIFT))))   /* Ctrl+Shift+F10 stays the menu */
        return SDLK_UNKNOWN;
    return k;
}

static int in_dst(int x, int y) { return x >= dst.x && y >= dst.y && x < dst.x + dst.w && y < dst.y + dst.h; }

/* The frame pixel under the middle of the window's, the one drawn there. */
static void to_frame(int x, int y, int* fx, int* fy) {
    *fx = dst.w > 0 ? (int)((2 * (long long)(x - dst.x) + 1) * s_frame.w / (2 * dst.w)) : 0;
    *fy = dst.h > 0 ? (int)((2 * (long long)(y - dst.y) + 1) * s_frame.h / (2 * dst.h)) : 0;
    *fx = *fx < 0 ? 0 : *fx >= s_frame.w ? s_frame.w - 1 : *fx;
    *fy = *fy < 0 ? 0 : *fy >= s_frame.h ? s_frame.h - 1 : *fy;
}

static void event(const SDL_Event* e) {
    switch (e->type) {
    case SDL_QUIT: s_closing = 1; break;
    case SDL_WINDOWEVENT:
        if (e->window.event == SDL_WINDOWEVENT_FOCUS_LOST) { capture(0); release_mouse(); present_release_held(); }
        break;
    case SDL_KEYDOWN: {
        int mod = e->key.keysym.mod;
        SDL_Keycode k = game_key(e->key.keysym.sym, mod);
        int alt_enter = k == SDLK_RETURN && (mod & KMOD_ALT);
        if (alt_enter || k == SDLK_F11) {
            if (!e->key.repeat) { present_set_fullscreen(!g_present.fullscreen); changed(); }
            s_enter_taken |= alt_enter;
            return;
        }
        if (k == SDLK_F10) { if (!e->key.repeat) settings_menu(); return; }
        if (k == SDLK_F12) {
            if (!e->key.repeat) { g_present.scale = (g_present.scale + 1) % PRESENT_SCALES; layout(); changed(); }
            return;
        }
        if (k == SDLK_F9) { if (!e->key.repeat) { g_present.look ^= 1; changed(); } return; }
        int sc = pc_scancode(e->key.keysym.scancode);
        if (sc) present_key(sc, 1);   /* repeats too, as on a PC keyboard */
        break; }
    case SDL_KEYUP: {
        SDL_Keycode k = game_key(e->key.keysym.sym, e->key.keysym.mod);
        if (k == SDLK_F9 || k == SDLK_F10 || k == SDLK_F11 || k == SDLK_F12) return;
        if (k == SDLK_RETURN && s_enter_taken) { s_enter_taken = 0; return; }
        int sc = pc_scancode(e->key.keysym.scancode);
        if (sc) present_key(sc, 0);
        break; }
    case SDL_MOUSEMOTION:
        if (present_title.mouse_move) {
            if (present_captured && dst.w > 0 && dst.h > 0)
                present_title.mouse_move((double)e->motion.xrel * s_frame.w / dst.w,
                                         (double)e->motion.yrel * s_frame.h / dst.h, s_buttons);
        } else if (present_title.mouse) {
            to_frame(e->motion.x, e->motion.y, &s_ax, &s_ay);
            present_title.mouse(s_ax, s_ay, s_buttons);
            SDL_ShowCursor(in_dst(e->motion.x, e->motion.y) ? SDL_DISABLE : SDL_ENABLE);   /* the game draws its own */
        }
        break;
    case SDL_MOUSEBUTTONDOWN: case SDL_MOUSEBUTTONUP: {
        int bit = e->button.button == SDL_BUTTON_LEFT ? 1 : e->button.button == SDL_BUTTON_RIGHT ? 2
                : e->button.button == SDL_BUTTON_MIDDLE ? 4 : 0;
        int down = e->type == SDL_MOUSEBUTTONDOWN;
        if (!present_captured && bit == 2 && (present_title.menu_anywhere || !in_dst(e->button.x, e->button.y))) {
            if (!down) settings_menu();
            return;
        }
        if (present_title.mouse_move && !present_captured) {      /* the click that takes the mouse is not the game's */
            if (down && bit == 1 && in_dst(e->button.x, e->button.y)) capture(1);
            return;
        }
        if (present_title.mouse && !present_title.mouse_move && down && !s_buttons && !in_dst(e->button.x, e->button.y))
            return;                                                /* a press on the bars is not the game's */
        s_buttons = down ? s_buttons | bit : s_buttons & ~bit;
        if (present_title.mouse_move) present_title.mouse_move(0, 0, s_buttons);
        else if (present_title.mouse) {                            /* SDL holds the mouse while a button is down */
            to_frame(e->button.x, e->button.y, &s_ax, &s_ay);
            present_title.mouse(s_ax, s_ay, s_buttons);
        }
        break; }
    }
}

/* One frame: events, the title's tick and picture, the picture to the window. */
static void tick(void) {
    SDL_Event e;
    present_frame f;
    int ow, oh;
    while (SDL_PollEvent(&e)) event(&e);
    if (SDL_GetWindowFlags(wnd) & SDL_WINDOW_MINIMIZED) { SDL_Delay(50); return; }
    if (present_title.tick) present_title.tick();
    if (present_title.frame && present_title.frame(&f)) {
        int moved = f.w != s_frame.w || f.h != s_frame.h || f.aspect_w != s_frame.aspect_w || f.aspect_h != s_frame.aspect_h;
        s_frame = f;
        if (moved) layout();
    }
    SDL_GetRendererOutputSize(ren, &ow, &oh);
    if (ow != s_cw || oh != s_ch) { s_cw = ow; s_ch = oh; layout(); }
    caption();
    if (s_frame.px) draw(&win, &dst, g_present.scale, g_present.look);
    SDL_RenderPresent(ren);
}

static void first_size(int* w, int* h) {
    int x, y, cw = 0, ch = 0;
    SDL_Rect wa;
    if (present_title.start) present_title.start(&cw, &ch);
    if (present_saved_place(&x, &y, w, h)) return;
    if (SDL_GetDisplayUsableBounds(SDL_GetWindowDisplayIndex(wnd), &wa)) { wa.w = 1024; wa.h = 768; }
    if (cw > 0 && ch > 0 && cw <= wa.w && ch <= wa.h) { *w = cw; *h = ch; return; }
    int sw = present_title.shape_w > 0 ? present_title.shape_w : 4, sh = present_title.shape_h > 0 ? present_title.shape_h : 3;
    *h = wa.h * 85 / 100;
    *w = *h * sw / sh;
}

void present_run(void) {
    int w, h;
    /* Relative motion from the pointer as the desktop moves it (its speed and
     * acceleration), warped back to the middle, as present_win.c does. */
    SDL_SetHint(SDL_HINT_MOUSE_RELATIVE_MODE_WARP, "1");
    SDL_SetHint(SDL_HINT_VIDEO_X11_NET_WM_BYPASS_COMPOSITOR, "0");
    if (SDL_InitSubSystem(SDL_INIT_VIDEO)) { fprintf(stderr, "[present] no display (%s)\n", SDL_GetError()); return; }
    wnd = SDL_CreateWindow(present_title.name ? present_title.name : "", SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
                           640, 480, SDL_WINDOW_RESIZABLE | SDL_WINDOW_HIDDEN);
    if (!wnd) { fprintf(stderr, "[present] no window (%s)\n", SDL_GetError()); return; }
    first_size(&w, &h);   /* the start hook may ask the window about its display and borders */
    if (present_title.mute && g_present.muted) present_title.mute(1);   /* the ini's, or PCRECOMP_MUTE */
    SDL_SetWindowSize(wnd, w, h);
    SDL_SetWindowPosition(wnd, SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED);
    Uint32 rf = g_present.gdi ? SDL_RENDERER_SOFTWARE : SDL_RENDERER_ACCELERATED | SDL_RENDERER_TARGETTEXTURE;
    if (g_present.vsync && !g_present.gdi) rf |= SDL_RENDERER_PRESENTVSYNC;
    ren = SDL_CreateRenderer(wnd, -1, rf);
    if (!ren) ren = SDL_CreateRenderer(wnd, -1, SDL_RENDERER_SOFTWARE);
    if (!ren) { fprintf(stderr, "[present] no renderer (%s)\n", SDL_GetError()); return; }
    win.r = ren;
    {
        SDL_RendererInfo i;
        SDL_GetRendererInfo(ren, &i);
        fprintf(stderr, "[present] SDL %s\n", i.name);
    }
    {
        int x, y, sw, sh;   /* where it last was, if that is still on a display */
        if (present_saved_place(&x, &y, &sw, &sh)) {
            SDL_Point p = { x + sw / 2, y + sh / 2 };
            for (int d = 0; d < SDL_GetNumVideoDisplays(); d++) {
                SDL_Rect b;
                if (!SDL_GetDisplayBounds(d, &b) && SDL_PointInRect(&p, &b)) { SDL_SetWindowPosition(wnd, x, y); break; }
            }
        }
    }
    SDL_ShowWindow(wnd);
    if (g_present.fullscreen) present_set_fullscreen(1);
    SDL_ShowCursor(SDL_DISABLE);   /* the game draws its own */
#ifdef __EMSCRIPTEN__
    /* The browser owns the loop: one frame per animation frame, and main()
     * never returns (the game thread is a worker). */
    emscripten_set_main_loop(tick, 0, 1);
#else
    while (!s_closing) {
        tick();
        if (!g_present.vsync || g_present.gdi) SDL_Delay(g_present.gdi ? 16 : 1);
    }
    remember_place();
    SDL_DestroyWindow(wnd);
#endif
}

/* The game ended: stop the loop. */
void present_close(void) {
    s_closing = 1;
    SDL_Event e;
    memset(&e, 0, sizeof e);
    e.type = SDL_QUIT;
    SDL_PushEvent(&e);
}

/* The title's picture through each scaling at 1440x1080, with SDL's software
 * renderer into memory: no window, no display. */
int present_test(const char* dir) {
    enum { W = 1440, H = 1080 };
    present_frame f;
    int bad = 0;
    if (!present_title.frame || !present_title.frame(&f)) { fprintf(stderr, "present-test: no picture to draw\n"); return PRESENT_SCALES; }
    s_frame = f;
    s_cw = W; s_ch = H;
    for (int m = 0; m < PRESENT_SCALES; m++) {
        char path[4096];
        snprintf(path, sizeof path, "%s/%s.bmp", dir, present_scale_name(m));
        SDL_Surface* sf = SDL_CreateRGBSurfaceWithFormat(0, W, H, 32, SDL_PIXELFORMAT_RGB888);
        target t;
        memset(&t, 0, sizeof t);
        t.r = sf ? SDL_CreateSoftwareRenderer(sf) : NULL;
        g_present.scale = m;
        layout();
        if (t.r) { draw(&t, &dst, m, 0); SDL_RenderPresent(t.r); }
        if (!t.r || present_write_bmp(path, sf->pixels, W, H, sf->pitch)) bad++;
        else fprintf(stderr, "present-test: %s\n", path);
        if (t.r) SDL_DestroyRenderer(t.r);   /* and its textures */
        SDL_FreeSurface(sf);
    }
    return bad;
}

/* ---- the pad ------------------------------------------------------------------ */

int present_pad_read(present_pad* p) { return present_pad_read_n(0, p); }

int present_pad_read_n(int n, present_pad* p) {
    static SDL_GameController* gcs[PRESENT_PADS];   /* pad n; one that leaves frees its number */
    static int tried;
    memset(p, 0, sizeof *p);
    if (n < 0 || n >= PRESENT_PADS || present_menu_open || !wnd || !(SDL_GetWindowFlags(wnd) & SDL_WINDOW_INPUT_FOCUS)) return 0;
    if (!gcs[n]) {
        if (!tried++) SDL_InitSubSystem(SDL_INIT_GAMECONTROLLER);
        for (int i = 0; !gcs[n] && i < SDL_NumJoysticks(); i++) {
            SDL_GameController* c = SDL_IsGameController(i) ? SDL_GameControllerOpen(i) : NULL;
            int taken = 0;
            for (int k = 0; k < PRESENT_PADS; k++) taken |= c && gcs[k] == c;
            if (taken) SDL_GameControllerClose(c);   /* opening one again only counts it */
            else gcs[n] = c;
        }
        if (!gcs[n]) return 0;
    }
    SDL_GameController* gc = gcs[n];
    if (!SDL_GameControllerGetAttached(gc)) { SDL_GameControllerClose(gc); gcs[n] = NULL; return 0; }
    SDL_GameControllerUpdate();
    p->lx = SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_LEFTX) / 32767.0f;
    p->ly = SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_LEFTY) / 32767.0f;
    p->rx = SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_RIGHTX) / 32767.0f;
    p->ry = SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_RIGHTY) / 32767.0f;
    p->lt = SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_TRIGGERLEFT) / 32767.0f;
    p->rt = SDL_GameControllerGetAxis(gc, SDL_CONTROLLER_AXIS_TRIGGERRIGHT) / 32767.0f;
    static const struct { SDL_GameControllerButton b; unsigned bit; } map[] = {
        { SDL_CONTROLLER_BUTTON_DPAD_UP, PRESENT_PAD_UP }, { SDL_CONTROLLER_BUTTON_DPAD_DOWN, PRESENT_PAD_DOWN },
        { SDL_CONTROLLER_BUTTON_DPAD_LEFT, PRESENT_PAD_LEFT }, { SDL_CONTROLLER_BUTTON_DPAD_RIGHT, PRESENT_PAD_RIGHT },
        { SDL_CONTROLLER_BUTTON_START, PRESENT_PAD_START }, { SDL_CONTROLLER_BUTTON_BACK, PRESENT_PAD_BACK },
        { SDL_CONTROLLER_BUTTON_LEFTSTICK, PRESENT_PAD_LSTICK }, { SDL_CONTROLLER_BUTTON_RIGHTSTICK, PRESENT_PAD_RSTICK },
        { SDL_CONTROLLER_BUTTON_LEFTSHOULDER, PRESENT_PAD_LB }, { SDL_CONTROLLER_BUTTON_RIGHTSHOULDER, PRESENT_PAD_RB },
        { SDL_CONTROLLER_BUTTON_A, PRESENT_PAD_A }, { SDL_CONTROLLER_BUTTON_B, PRESENT_PAD_B },
        { SDL_CONTROLLER_BUTTON_X, PRESENT_PAD_X }, { SDL_CONTROLLER_BUTTON_Y, PRESENT_PAD_Y },
    };
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++)
        if (SDL_GameControllerGetButton(gc, map[i].b)) p->buttons |= map[i].bit;
    return 1;
}

/* Windows only: a game's own window, and the pad as posted keys. */
int present_pad_ms = 8, present_pad_sendinput;
int (*present_pad_filter)(int vk);
void (*present_pad_joystick)(const present_pad* p, unsigned buttons);
int present_show(void* hwnd, const present_frame* f) { (void)hwnd; (void)f; return 0; }
void present_attach(void* hwnd) { (void)hwnd; }
int present_takes_message(const void* msg) { (void)msg; return 0; }
void* present_swap_game_proc(void* proc) { return proc; }
void present_pad_keys(const char* defaults) { (void)defaults; fprintf(stderr, "[pad] present_pad_keys is Windows only\n"); }
