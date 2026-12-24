/*
 * present_selftest.c - the presenter's checks, with no window and no game:
 * where the picture goes, the pixel formats, the ini, the command line, the
 * title bar, the BMP header, the pad's controller.ini (Windows), and
 * present_test drawing a made-up picture through every scaling offscreen
 * (Direct3D 11 or WARP on Windows, SDL's software renderer elsewhere).
 *
 *   Windows: clang-cl /I. present_selftest.c present.c present_win.c present_d3d.c pad.c
 *              user32.lib gdi32.lib shell32.lib d3d11.lib dxgi.lib dxguid.lib
 *   Linux:   cc -I. present_selftest.c present.c present_sdl.c $(sdl2-config --cflags --libs) -lm
 *   then:    present_selftest [DIR]     (DIR: where the BMPs go; default the temp folder)
 *
 * Prints one line per check and exits with the number that failed.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <SDL.h>
#endif

#include "present_int.h"
#include "scale2x.h"

static int fails;
static void check(const char* what, int ok) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    fails += !ok;
}

/* A 320x200 picture in 8 bits: a white frame round a red field, a blue square. */
static uint8_t pic[320 * 200];
static uint32_t pal[256];

static int frame(present_frame* f) {
    memset(f, 0, sizeof *f);
    f->px = pic; f->w = 320; f->h = 200; f->bpp = 8; f->pal = pal; f->aspect_w = 4; f->aspect_h = 3;
    return 1;
}

static const char* note_text;
static const char* note(void) { return note_text; }

static int keys_down, mute_calls;
static void key(int sc, int down) { (void)sc; keys_down += down ? 1 : -1; }
static void mute(int on) { (void)on; mute_calls++; }
#ifdef _WIN32
static int game_down, menus;        /* keys down, less those let go; settings menus opened */
static int game_keys;               /* what reached a present_attach'd window's own procedure */
static LPARAM game_mouse;
static char game_said[64];          /* its mouse messages: m, D or U, and the last one's flags in game_mk */
static WPARAM game_mk;
static int game_held;               /* it still had the mouse when the button came up */
static LRESULT CALLBACK game_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    if (m == WM_KEYDOWN) game_keys++;
    if (m == WM_KEYDOWN || m == WM_SYSKEYDOWN) game_down++;
    if (m == WM_KEYUP) game_down--;
    if (m == WM_INITMENUPOPUP) menus += present_menu_open, EndMenu();   /* the settings menu, gone before it is seen */
    if (m >= WM_MOUSEMOVE && m <= WM_LBUTTONUP) {
        game_mouse = lp, game_mk = wp;
        if (m == WM_LBUTTONUP) game_held = GetCapture() == h;
        if (strlen(game_said) < sizeof game_said - 1) strcat(game_said, m == WM_MOUSEMOVE ? "m" : m == WM_LBUTTONDOWN ? "D" : "U");
    }
    return DefWindowProcA(h, m, wp, lp);
}
#endif

present_hooks present_title = { .name = "Selftest", .section = "display", .scale = PRESENT_INTEGER,
                                .frame = frame, .key = key, .note = note, .mute = mute };

static int rect_is(const present_rect* r, int l, int t, int w, int h) {
    return r->left == l && r->top == t && r->right - r->left == w && r->bottom - r->top == h;
}

static uint32_t bmp_px(const char* path, int x, int y, int* w, int* h) {
    uint8_t hd[54];
    uint32_t v = 0xDEADBEEF;
    FILE* f = fopen(path, "rb");
    if (!f) return v;
    if (fread(hd, 1, 54, f) == 54) {
        *w = hd[18] | hd[19] << 8 | hd[20] << 16 | hd[21] << 24;
        *h = -(int)(hd[22] | hd[23] << 8 | hd[24] << 16 | (uint32_t)hd[25] << 24);
        fseek(f, 54 + ((long)y * *w + x) * 4, SEEK_SET);
        if (fread(&v, 4, 1, f) != 1) v = 0xDEADBEEF;
    }
    fclose(f);
    return v;
}

#ifndef _WIN32
/* present_run with SDL's dummy driver, whose dialogs return at once */
static int run_tick, run_buttons, run_held, run_up = -1;
static void run_mouse(int x, int y, int b) { (void)x; (void)y; run_buttons = b; }
static void run_push(int type, SDL_Scancode sc, SDL_Keycode k) {
    SDL_Event e;
    memset(&e, 0, sizeof e);
    e.type = (Uint32)type;
    if (type == SDL_MOUSEBUTTONDOWN) e.button.button = SDL_BUTTON_LEFT, e.button.x = 400, e.button.y = 300;
    else e.key.keysym.scancode = sc, e.key.keysym.sym = k;
    SDL_PushEvent(&e);
}
static int pad_ids[PRESENT_PADS], pads_own, pads_held, pads_up = 1;
static unsigned pads(void) {        /* a nibble a pad: the buttons A B X Y */
    unsigned b = 0;
    for (int n = 0; n < PRESENT_PADS; n++) {
        present_pad p;
        if (present_pad_read_n(n, &p)) b |= (p.buttons >> 12) << 4 * n;
    }
    return b;
}
static void run_ticked(void) {
    if (present_menu_open) { pads_up &= pads() == 0; pads_up |= 2; return; }   /* the menu's own tick */
    if (++run_tick == 3) {
        run_push(SDL_KEYDOWN, SDL_SCANCODE_LCTRL, SDLK_LCTRL);
        run_push(SDL_KEYDOWN, SDL_SCANCODE_UP, SDLK_UP);
        run_push(SDL_MOUSEBUTTONDOWN, 0, 0);
    } else if (run_tick == 5) {
        run_held = keys_down == 2 && run_buttons == 1;
        pads_own = pads() == 0x8421;   /* pad n holds button n alone */
        run_push(SDL_KEYDOWN, SDL_SCANCODE_F10, SDLK_F10);
    } else if (run_tick == 7) {
        run_up = keys_down == 0 && run_buttons == 0;
        pads_held = pads() == 0x8421;
        present_close();
    }
}
#endif

int main(int argc, char** argv) {
    present_rect r;
    present_frame f;
    char dir[1024], path[1100], t[256];

    /* Scale2x: a step's inside corner is cut, and nothing else in its pixel */
    {
        static const uint32_t in[9] = { 0, 1, 1,  0, 0, 1,  0, 0, 0 };
        uint32_t out[36];
        scale2x(in, 3, 3, out);
        check("scale2x: the corner between two like neighbours takes their color",
              out[2 * 6 + 2] == 0 && out[2 * 6 + 3] == 1 && out[3 * 6 + 2] == 0 && out[3 * 6 + 3] == 0);
    }

    /* where the picture goes */
    frame(&f);
    present_fit(1440, 1080, &f, PRESENT_SHARP, &r);
    check("320x200 at 4:3 fills 1440x1080", rect_is(&r, 0, 0, 1440, 1080));
    present_fit(1440, 1080, &f, PRESENT_INTEGER, &r);
    check("320x200 integer in 1440x1080: 4x, 1280x800 centered", rect_is(&r, 80, 140, 1280, 800));
    present_fit(1920, 1080, &f, PRESENT_SMOOTH, &r);
    check("320x200 at 4:3 in 1920x1080: bars at the sides", rect_is(&r, 240, 0, 1440, 1080));
    f.w = 640; f.h = 480; f.aspect_w = f.aspect_h = 0;
    present_fit(1440, 1080, &f, PRESENT_NEAREST, &r);
    check("640x480 square in 1440x1080", rect_is(&r, 0, 0, 1440, 1080));
    present_fit(856, 600, &f, PRESENT_SHARP, &r);
    check("640x480 in 856x600: bars at the sides", rect_is(&r, 28, 0, 800, 600));
    f.w = 1920; f.h = 1080;
    present_fit(1280, 720, &f, PRESENT_INTEGER, &r);
    check("integer, larger than the window: shrunk to fit, not cut", rect_is(&r, 0, 0, 1280, 720));

    /* the pixel formats */
    {
        static const uint16_t p16[4] = { 0xFFFF, 0xF800, 0x07E0, 0x001F };
        static const uint32_t p32[4] = { 0x123456, 0, 0x654321, 0 };
        static const uint8_t p8[3] = { 0, 1, 2 };
        uint32_t pl[256] = { 0x000000, 0xFF8000, 0xFFFFFF };
        present_frame a = { p16, 4, 1, 16, 0, NULL, 0, 0 }, b = { p32, 1, 2, 32, 8, NULL, 0, 0 }, c = { p8, 3, 1, 8, 0, pl, 0, 0 };
        const uint32_t* o = present_xrgb(&a);
        check("5-6-5: white is FFFFFF, each primary full", o && o[0] == 0xFFFFFF && o[1] == 0xFF0000 && o[2] == 0x00FF00 && o[3] == 0x0000FF);
        o = present_xrgb(&b);
        check("32-bit rows with a pitch are packed", o && o[0] == 0x123456 && o[1] == 0x654321);
        o = present_xrgb(&c);
        check("8-bit through the palette", o && o[0] == 0 && o[1] == 0xFF8000 && o[2] == 0xFFFFFF);
    }

    /* the ini, the settings and the command line */
    remove(present_ini());
    present_load_settings();
    check("no ini: the title's scaling, vsync on", g_present.scale == PRESENT_INTEGER && g_present.vsync == 1 && !g_present.look);
    g_present.scale = PRESENT_CRT; g_present.look = 1;
    present_save_settings();
    present_save_place(10, 20, 640, 480);
    present_ini_set("game", "fps", "25");
    g_present.scale = 0; g_present.look = 0;
    present_load_settings();
    {
        int x, y, w, h;
        check("settings round trip", g_present.scale == PRESENT_CRT && g_present.look == 1);
        check("the window's place round trip", present_saved_place(&x, &y, &w, &h) && x == 10 && y == 20 && w == 640 && h == 480);
        check("another section beside it", present_ini_int("game", "fps", 0) == 25 && present_ini_int("game", "x", 7) == 7);
    }
    {
        char* av[] = { "x", "--scale", "nearest", "--fullscreen", "--look", "vivid", "--gdi", "--other" };
        int i = 1, taken = 0;
        for (; i < 8; i++) taken += present_arg(8, av, &i);
        check("--scale --fullscreen --look --gdi taken, --other not", taken == 4 && g_present.scale == PRESENT_NEAREST &&
              g_present.fullscreen && g_present.look && g_present.gdi);
        g_present.gdi = 0; g_present.fullscreen = 0;
    }
    remove(present_ini());

    /* the title bar (PCRECOMP_MUTE=1 in the environment would add ", muted") */
    g_present.muted = 0;
    present_changed_at = 0;
    present_caption(t, sizeof t, 5000);
    check("title: the name", !strcmp(t, "Selftest"));
    present_changed_at = 4000; g_present.scale = PRESENT_SHARP; g_present.look = 1;
    present_caption(t, sizeof t, 5000);
    check("title: a change shows the scaling", !strcmp(t, "Selftest - sharp, vivid"));
    note_text = "Saved slot 1";
    present_caption(t, sizeof t, 5000);
    check("title: the title's note first", !strcmp(t, "Selftest - Saved slot 1"));
    note_text = NULL; present_changed_at = 0; g_present.look = 0;

    /* keys held when the window loses the keyboard; mute */
    present_key(0x38, 1); present_key(0xE038, 1); present_key(0x1E, 1); present_key(0x1E, 0);
    present_release_held();
    check("the focus lost: every key the game holds is let go", keys_down == 0);
    remove(present_ini());
#ifdef _WIN32
    _putenv("PCRECOMP_MUTE=1");
#else
    setenv("PCRECOMP_MUTE", "1", 1);
#endif
    present_load_settings();
    check("PCRECOMP_MUTE=1 mutes the run", g_present.muted == 1);
    present_toggle_mute();
    check("Mute: the title's hook and [sound] mute", mute_calls == 1 && !g_present.muted && present_ini_int("sound", "mute", 7) == 0);
    remove(present_ini());

#ifdef _WIN32
    /* the pad's mapping file */
    {
        char ini[MAX_PATH];
        GetTempPathA(MAX_PATH, ini);
        strcat(ini, "present_selftest_controller.ini");
        remove(ini);
        present_pad_load(ini, "a = ENTER ; select\r\nrt = CTRL\r\nstick_up = UPARROW\r\nlb = z\r\nx = F5\r\n");
        check("controller.ini written and read", present_pad_mapped("a") == VK_RETURN && present_pad_mapped("rt") == VK_CONTROL &&
              present_pad_mapped("stick_up") == VK_UP && present_pad_mapped("lb") == 'Z' && present_pad_mapped("x") == VK_F5);
        char l1[] = "b = SEMICOLON   ; a comment", l2[] = "y = nonsense";
        check("a comment, and a bad key refused", present_pad_line(l1, 1) && present_pad_mapped("b") == VK_OEM_1 &&
              !present_pad_line(l2, 2));
        int a = present_pad_press(VK_UP, 1), b = present_pad_press(VK_UP, 1), c = present_pad_press(VK_UP, 0),
            d = present_pad_press(VK_UP, 0);
        check("two inputs on one key: down with the first, up with the last", a && !b && !c && d);
        char l3[] = "pointer = left_stick", l4[] = "a = MOUSE1", l5[] = "pointer = middle";
        char l6[] = "y = JOY16", l7[] = "y = JOY17";
        check("present_pad_ms: 0 and -1 neither spin nor stall", present_pad_period(0) == 1 && present_pad_period(-1) == 1 &&
              present_pad_period(2) == 2 && present_pad_period(1 << 30) == 100);
        {   /* a second of pointer at 2, 8 and 16 ms: Sleep(n) takes n + 1, or 15.6 a tick on a coarse timer */
            float f2 = present_pad_step(3, 2) / 3, f8 = present_pad_step(9, 8) / 9, f16 = present_pad_step(17, 16) / 17;
            float c2 = present_pad_step(15.6, 2), c8 = present_pad_step(15.6, 8), c16 = present_pad_step(31.2, 16) / 2;
            check("present_pad_ms: the pointer's speed is the same at 2, 8 and 16", f2 > f8 * 0.99f && f2 < f8 * 1.01f &&
                  f16 > f8 * 0.99f && f16 < f8 * 1.01f && c2 == c8 && c16 == c8);
        }
        check("a joystick button, and one past the last", present_pad_line(l6, 6) && present_pad_mapped("y") == 0x100 + 15 && !present_pad_line(l7, 7));
        check("the pointer: a stick, the mouse's buttons", present_pad_line(l3, 3) && present_pad_pointer == 1 &&
              present_pad_line(l4, 4) && present_pad_mapped("a") == VK_LBUTTON && !present_pad_line(l5, 5));
        present_pad p = { 0 };         /* which JOYn buttons a pad presses, any pad */
        char l8[] = "rt = JOY1", l9[] = "stick_left = JOY3";
        p.rt = 1; p.lx = -1; p.buttons = PRESENT_PAD_Y | PRESENT_PAD_A;
        check("a pad's joystick buttons", present_pad_line(l8, 8) && present_pad_line(l9, 9) && present_pad_joy_buttons(&p) == 0x8005);
        remove(ini);
    }
    /* present_show: the game's window, its mouse in frame pixels: every pixel of
     * the picture is reached, and is the one drawn under the pointer */
    {
        static uint8_t big[640 * 480];
        present_frame g = { big, 640, 480, 8, 640, pal, 0, 0 };
        static const int sizes[][2] = { { 640, 480 }, { 853, 640 }, { 1000, 517 }, { 1440, 1080 }, { 1921, 1003 } };
        WNDCLASSA wc = { 0 };
        wc.lpfnWndProc = game_proc;
        wc.lpszClassName = "present_selftest_game";
        RegisterClassA(&wc);
        HWND h = CreateWindowExA(0, wc.lpszClassName, "game", WS_POPUP, 0, 0, 640, 480, NULL, NULL, NULL, NULL);
        int bad = 0, i, scale;
        g_present.fullscreen = 0, g_present.gdi = 1;
        present_show(h, &g);
        ShowWindow(h, SW_HIDE);
        for (scale = 0; scale < PRESENT_SCALES; scale++)
            for (i = 0; i < (int)(sizeof sizes / sizeof sizes[0]); i++) {
                RECT c;
                present_rect d;
                g_present.scale = scale;
                SetWindowLongA(h, GWL_STYLE, WS_POPUP);
                SetWindowPos(h, NULL, 0, 0, sizes[i][0], sizes[i][1], SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
                GetClientRect(h, &c);
                present_show(h, &g);
                present_fit(c.right, c.bottom, &g, scale, &d);
                int dw = d.right - d.left, was = -1;
                for (int x = d.left; x < d.right; x++) {
                    int want = (int)((x - d.left + 0.5) * 640 / dw);
                    SendMessageA(h, WM_MOUSEMOVE, 0, MAKELPARAM(x, d.top));
                    if (LOWORD(game_mouse) != want || (dw >= 640 && want > was + 1)) bad++;
                    was = want;
                }
                if (was != 639) bad++;
            }
        check("show: at every scaling and size the mouse is on the pixel drawn there, first to last", !bad);
        RECT c;
        present_rect d;
        g_present.scale = PRESENT_INTEGER;
        SetWindowPos(h, NULL, 0, 0, 1000, 600, SWP_NOZORDER | SWP_NOACTIVATE);
        present_show(h, &g);
        GetClientRect(h, &c);
        present_fit(c.right, c.bottom, &g, PRESENT_INTEGER, &d);
        game_said[0] = 0;
        SendMessageA(h, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(2, 2));
        SendMessageA(h, WM_LBUTTONUP, 0, MAKELPARAM(2, 2));
        check("show: a press on the bars is not the game's", !game_said[0]);
        SendMessageA(h, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(d.left + 10, d.top + 20));
        int held = GetCapture() == h;
        SendMessageA(h, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(-50, d.top + 30));
        int edge = game_mouse == MAKELPARAM(0, 30);
        SendMessageA(h, WM_LBUTTONUP, 0, MAKELPARAM(-60, d.top + 30));
        check("show: a drag that leaves the picture is held to it and ends", held && edge && game_held && !strcmp(game_said, "DmU") && GetCapture() != h);
        /* the pad's pointer (pad.c posts these): 1/1000 pixels of a 320-wide picture */
        SendMessageA(h, WM_MOUSEMOVE, 0, MAKELPARAM(d.left + 100, d.top + 100));
        game_said[0] = 0;
        SendMessageA(h, PRESENT_WM_PAD_POINTER, 5000, (LPARAM)-10000);
        int moved = game_mouse == MAKELPARAM(110, 80);
        SendMessageA(h, WM_MOUSEMOVE, 0, MAKELPARAM(d.left + 100, d.top + 100));   /* Windows', with no motion */
        SendMessageA(h, PRESENT_WM_PAD_BUTTON, 1, 1);
        int down = game_mouse == MAKELPARAM(110, 80) && game_mk == MK_LBUTTON;
        SendMessageA(h, PRESENT_WM_PAD_POINTER, 1000, 0);
        int drag = game_mk == MK_LBUTTON;
        SendMessageA(h, PRESENT_WM_PAD_BUTTON, 1, 0);
        check("show: the pad's pointer and button reach the game's procedure as the mouse's", moved && down && drag &&
              !strcmp(game_said, "mDmU") && game_mk == 0);
        SendMessageA(h, PRESENT_WM_PAD_BUTTON, 1, 1);
        SendMessageA(h, WM_ACTIVATE, WA_INACTIVE, 0);
        check("show: a button held when the window loses the focus is let go", !strcmp(game_said, "mDmUDU"));
        present_release();
        g_present.gdi = 0;
        DestroyWindow(h);
    }
    /* present_attach: a window the game draws itself (hidden, as a --headless run's is) */
    {
        HWND h = CreateWindowExA(0, "present_selftest_game", "game", WS_POPUP, 0, 0, 640, 480, NULL, NULL, NULL, NULL);
        g_present.fullscreen = 0;
        present_attach(h);
        check("attach: the presenter's window, its style a window's, still hidden",
              present_window() == h && (GetWindowLongA(h, GWL_STYLE) & WS_OVERLAPPEDWINDOW) == WS_OVERLAPPEDWINDOW &&
              !IsWindowVisible(h));
        MSG f11 = { h, WM_KEYDOWN, VK_F11, 0 }, f12 = { h, WM_KEYDOWN, VK_F12, 0 }, f9 = { h, WM_KEYDOWN, VK_F9, 0 };
        check("attach: F11 is ours, F9 and F12 the game's", present_takes_message(&f11) && !present_takes_message(&f12) &&
              !present_takes_message(&f9));
        {   /* F10 is the menu unless the title leaves it to its game; then Ctrl+Shift+F10 is */
            MSG f10 = { h, WM_KEYDOWN, VK_F10, 0 };
            BYTE ks[256], held[256];
            int own = present_takes_message(&f10);
            present_title.game_keys |= PRESENT_KEY_F10;
            int game = !present_takes_message(&f10);
            GetKeyboardState(ks); memcpy(held, ks, sizeof held);
            held[VK_CONTROL] = held[VK_SHIFT] = 0x80; SetKeyboardState(held);
            int chord = present_takes_message(&f10);
            SetKeyboardState(ks);
            present_title.game_keys &= ~PRESENT_KEY_F10;
            check("attach: F10 the menu; with PRESENT_KEY_F10 the game's, Ctrl+Shift+F10 still the menu", own && game && chord);
        }
        SendMessageA(h, WM_KEYDOWN, VK_F12, 0);
        SendMessageA(h, WM_MOUSEMOVE, 0, MAKELPARAM(600, 400));
        check("attach: F12 and the mouse reach the game's procedure, the mouse unmapped",
              game_keys == 1 && game_mouse == MAKELPARAM(600, 400));
        SendMessageA(h, WM_KEYUP, VK_F12, 0);
        game_down = menus = 0, game_said[0] = 0;
        SendMessageA(h, WM_KEYDOWN, VK_CONTROL, 0x001D0001);
        SendMessageA(h, WM_SYSKEYDOWN, VK_MENU, 0x20380001);
        SendMessageA(h, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(5, 5));
        SendMessageA(h, WM_KEYDOWN, VK_F10, 0);
        check("attach: keys and a button held when the menu opens are let go", menus && !present_menu_open && !game_down && !strcmp(game_said, "DU"));
        SetWindowLongA(h, GWL_STYLE, WS_POPUP);   /* as a game's own fullscreen toggle (the SDK's) makes it */
        present_set_fullscreen(1);
        present_set_fullscreen(0);
        RECT wr;
        GetWindowRect(h, &wr);
        check("attach: F11 twice from the game's popup gives back a window, at a size",
              (GetWindowLongA(h, GWL_STYLE) & WS_OVERLAPPEDWINDOW) == WS_OVERLAPPEDWINDOW &&
              wr.right - wr.left >= 320 && wr.bottom - wr.top >= 240);
        DestroyWindow(h);
    }
#endif

    /* present_test: the picture through every scaling, offscreen */
    for (int y = 0; y < 200; y++)
        for (int x = 0; x < 320; x++)
            pic[y * 320 + x] = (x < 4 || y < 4 || x >= 316 || y >= 196) ? 2 : (x >= 140 && x < 180 && y >= 80 && y < 120) ? 3 : 1;
    pal[1] = 0xC00000; pal[2] = 0xFFFFFF; pal[3] = 0x0000C0;
    if (argc > 1) snprintf(dir, sizeof dir, "%s", argv[1]);
#ifdef _WIN32
    else GetTempPathA(sizeof dir, dir);
#else
    else snprintf(dir, sizeof dir, "/tmp");
#endif
    {
        size_t n = strlen(dir);
        while (n && (dir[n - 1] == '\\' || dir[n - 1] == '/')) dir[--n] = 0;
    }
#ifndef _WIN32
    SDL_Init(0);
    setenv("SDL_VIDEODRIVER", "dummy", 1);
    setenv("SDL_RENDER_DRIVER", "software", 1);
    keys_down = 0;
    present_title.key = key, present_title.mouse = run_mouse, present_title.frame = frame, present_title.tick = run_ticked;
    SDL_InitSubSystem(SDL_INIT_GAMECONTROLLER);
    for (int n = 0; n < PRESENT_PADS; n++) {
        pad_ids[n] = SDL_JoystickAttachVirtual(SDL_JOYSTICK_TYPE_GAMECONTROLLER, SDL_CONTROLLER_AXIS_MAX, SDL_CONTROLLER_BUTTON_MAX, 0);
        SDL_JoystickSetVirtualButton(SDL_JoystickOpen(pad_ids[n]), SDL_CONTROLLER_BUTTON_A + n, 1);
    }
    present_run();
    check("run: keys and a button held when the menu opens are let go", run_held && run_up == 1);
    check("run: four pads, each its own, let go while the menu is open", pads_own && pads_up == 3 && pads_held);
    present_title.mouse = NULL, present_title.tick = NULL;
#endif
    int bad = present_test(dir);
    check("present_test drew all five", bad == 0);
    if (!bad) {
        int w = 0, h = 0;
        snprintf(path, sizeof path, "%s/integer.bmp", dir);
        uint32_t bar = bmp_px(path, 2, 2, &w, &h), mid = bmp_px(path, 720, 540, &w, &h), edge = bmp_px(path, 81, 141, &w, &h);
        check("integer.bmp: 1440x1080, black bars, the blue square in the middle, white edge",
              w == 1440 && h == 1080 && bar == 0xFF000000u && mid == 0xFF0000C0u && edge == 0xFFFFFFFFu);
        snprintf(path, sizeof path, "%s/nearest.bmp", dir);
        uint32_t red = bmp_px(path, 300, 300, &w, &h);
        check("nearest.bmp: the red field fills to the window's edge", red == 0xFFC00000u && bmp_px(path, 2, 2, &w, &h) == 0xFFFFFFFFu);
        snprintf(path, sizeof path, "%s/crt.bmp", dir);
        uint32_t c = bmp_px(path, 300, 301, &w, &h);
        check("crt.bmp: scanlines darken and brighten the red, and only the red",
              c != 0xFFC00000u && (c & 0xFF0000) && !(c & 0xFFFF));
    }
    printf("%d failed\n", fails);
    return fails;
}
