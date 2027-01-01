/*
 * present_win.c - the presenter's window on Windows: a window of its own
 * (present_run, Theme Park's), or the game's, taken over (present_show,
 * GTA's). The settings menu, borderless fullscreen, the keys and the mouse,
 * and GDI when Direct3D (present_d3d.c) can't draw.
 *
 * A window of our own maps the mouse two ways. A game that reads where the
 * mouse is gets that, in frame pixels. A game that reads how far it moved
 * (present_title.mouse_move) gets the motion: a click in the picture captures
 * the mouse, the Windows pointer is hidden and held to the picture (with the
 * player's own speed and acceleration), and is put back in the middle before
 * it reaches an edge, so motion past the edge still counts. Alt+Tab, the
 * Windows key and F10 give it back.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <windowsx.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "present_int.h"

static HWND s_wnd;                  /* our own, or the game's */
static int s_adopted;               /* the game's (present_show, present_attach) */
static int s_attached;              /* ... which the game draws itself (present_attach) */
static WNDPROC s_game_proc;         /* ... and its own procedure, under ours */
int g_present_owns_window;
static present_frame s_frame = { NULL, 320, 200, 32, 0, NULL, 4, 3 };
static present_rect s_dst;          /* where the picture is drawn in the client area */
static int s_cw, s_ch;
static WINDOWPLACEMENT s_placed = { sizeof s_placed };   /* the window before fullscreen */
static int s_have_placed;                                 /* ... if it was a window then */
static int s_buttons, s_enter_taken;
static int s_captured;              /* the game's window: we took the mouse for a held button */
static POINT s_last;                /* captured: where the pointer was, client pixels */
static volatile int s_closing;

enum { ID_SCALE = 0x7F00, ID_VIVID = 0x7F10, ID_FULL, ID_PAD, ID_PADINI, ID_MUTE, ID_GAMEMENU };
static POINT s_at;                  /* not captured: where the game's pointer is, frame pixels */
static int s_pad_has;               /* the pad moved the pointer last (the game's window) */
static double s_pad_x, s_pad_y;     /* the pad's pointer (pad.c), frame pixels, to the fraction */
static LPARAM s_mouse_lp = -1;      /* not captured: the last WM_MOUSEMOVE's client point */

void* present_window(void) { return s_wnd; }
void present_client(int* w, int* h) { *w = s_cw; *h = s_ch; }

void present_dpi_aware(void) {
    typedef BOOL (WINAPI *ctx_fn)(HANDLE);
    static int done;
    if (done++) return;
    ctx_fn set = (ctx_fn)GetProcAddress(GetModuleHandleA("user32.dll"), "SetProcessDpiAwarenessContext");
    if (!set || !set((HANDLE)(intptr_t)-4))   /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */
        SetProcessDPIAware();                 /* before Windows 10 1703: aware of the system's */
}

static void to_screen(RECT* r) {
    r->left = s_dst.left; r->top = s_dst.top; r->right = s_dst.right; r->bottom = s_dst.bottom;
    MapWindowPoints(s_wnd, NULL, (POINT*)r, 2);
}

static void clip(void) {
    RECT r;
    to_screen(&r);
    ClipCursor(&r);
}

static void layout(void) {
    present_fit(s_cw, s_ch, &s_frame, g_present.scale, &s_dst);
    if (present_captured) clip();
}

static void capture(int on) {
    if (on == present_captured || !present_title.mouse_move) return;
    present_captured = on;
    if (on) {
        clip();
        GetCursorPos(&s_last);
        ScreenToClient(s_wnd, &s_last);
        present_hint_until = GetTickCount() + 4000;
    } else {
        ClipCursor(NULL);
        s_buttons = 0;
        present_title.mouse_move(0, 0, 0);
    }
}

/* Not captured: the buttons the game holds, let go (the menu, the focus lost). */
static void game_button(int bit, int down);
static void release_mouse(void) {
    if (s_attached || (!s_adopted && present_title.mouse_move) || !s_buttons) return;
    if (s_adopted) {
        for (int b = 1; b <= 4; b <<= 1) game_button(b, 0);
        if (s_captured) s_captured = 0, ReleaseCapture();
        return;
    }
    s_buttons = 0;
    ReleaseCapture();
    if (present_title.mouse) present_title.mouse(s_at.x, s_at.y, 0);
}

/* Windows drops a clip on its own (another program's ClipCursor, a desktop
 * switch): put it back while the mouse is ours (Red Alert 2's). */
static void reclip(void) {
    RECT want, now;
    if (!present_captured) return;
    to_screen(&want);
    if (!GetClipCursor(&now) || !EqualRect(&now, &want)) ClipCursor(&want);
}

static void pointer_moved(int x, int y) {
    int dw = s_dst.right - s_dst.left, dh = s_dst.bottom - s_dst.top;
    if (dw <= 0 || dh <= 0) return;
    if (x != s_last.x || y != s_last.y)
        present_title.mouse_move((double)(x - s_last.x) * s_frame.w / dw, (double)(y - s_last.y) * s_frame.h / dh,
                                 s_buttons);
    s_last.x = x; s_last.y = y;
    if (x < s_dst.left + dw / 4 || x >= s_dst.right - dw / 4 || y < s_dst.top + dh / 4 || y >= s_dst.bottom - dh / 4) {
        POINT c = { (s_dst.left + s_dst.right) / 2, (s_dst.top + s_dst.bottom) / 2 };
        s_last = c;                 /* the move SetCursorPos makes is then no motion */
        ClientToScreen(s_wnd, &c);
        SetCursorPos(c.x, c.y);
    }
}

/* A client point in frame pixels, held to the picture: in the bars it is the
 * picture's edge, where a game's edge scrolling expects a player at the
 * screen's edge. It is the frame pixel under the middle of the client's, the
 * one drawn there. */
static POINT to_frame(int x, int y) {
    POINT p = { 0, 0 };
    int dw = s_dst.right - s_dst.left, dh = s_dst.bottom - s_dst.top;
    if (dw <= 0 || dh <= 0) return p;
    p.x = (LONG)((2 * (long long)(x - s_dst.left) + 1) * s_frame.w / (2 * dw));
    p.y = (LONG)((2 * (long long)(y - s_dst.top) + 1) * s_frame.h / (2 * dh));
    p.x = p.x < 0 ? 0 : p.x >= s_frame.w ? s_frame.w - 1 : p.x;
    p.y = p.y < 0 ? 0 : p.y >= s_frame.h ? s_frame.h - 1 : p.y;
    return p;
}

static int on_bars(LPARAM lp) {
    POINT p = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
    RECT d = { s_dst.left, s_dst.top, s_dst.right, s_dst.bottom };
    return !PtInRect(&d, p);
}

/* A drawn-by-the-game window has no bars: its right-click is the game's. */
static int menu_click(LPARAM lp) {
    return !present_captured && (present_title.menu_anywhere || (!s_attached && on_bars(lp)));
}

/* ---- the window's place -------------------------------------------------- */

static void work_area(RECT* wa) {
    MONITORINFO mi = { sizeof mi };
    if (s_wnd && GetMonitorInfoA(MonitorFromWindow(s_wnd, MONITOR_DEFAULTTONEAREST), &mi)) *wa = mi.rcWork;
    else SystemParametersInfoA(SPI_GETWORKAREA, 0, wa, 0);
}

/* The window for a client of cw x ch, centered on its monitor's work area. */
static RECT centered(int cw, int ch) {
    RECT wa, r = { 0, 0, cw, ch };
    work_area(&wa);
    AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, GetMenu(s_wnd) != NULL);
    OffsetRect(&r, -r.left, -r.top);
    OffsetRect(&r, wa.left + (wa.right - wa.left - r.right) / 2, wa.top + (wa.bottom - wa.top - r.bottom) / 2);
    return r;
}

/* Where the window opens: where it last was, if that is still on a screen;
 * else the title's size (cw x ch) if it fits, else its shape at 85% of the
 * work area's height (sharp-bilinear keeps texels crisp at any scale). */
static RECT first_place(int cw, int ch) {
    int x, y, w, h;
    RECT r, wa;
    if (present_saved_place(&x, &y, &w, &h)) {
        SetRect(&r, x, y, x + w, y + h);
        if (MonitorFromRect(&r, MONITOR_DEFAULTTONULL)) return r;
    }
    work_area(&wa);
    if (cw > 0 && ch > 0) {
        r = centered(cw, ch);
        if (r.right - r.left <= wa.right - wa.left && r.bottom - r.top <= wa.bottom - wa.top) return r;
    }
    int sw = present_title.shape_w > 0 ? present_title.shape_w : 4, sh = present_title.shape_h > 0 ? present_title.shape_h : 3;
    h = (wa.bottom - wa.top) * 85 / 100;
    return centered(h * sw / sh, h);
}

static void remember_place(void) {
    RECT r;
    if (!s_wnd || g_present.fullscreen || IsIconic(s_wnd) || IsZoomed(s_wnd) || !GetWindowRect(s_wnd, &r)) return;
    present_save_place(r.left, r.top, r.right - r.left, r.bottom - r.top);
}

void present_set_fullscreen(int on) {
    if (!s_wnd) { g_present.fullscreen = on; return; }
    DWORD st = GetWindowLongA(s_wnd, GWL_STYLE);
    if (on) {   /* on the window's own monitor */
        MONITORINFO mi = { sizeof mi };
        if (st & WS_OVERLAPPEDWINDOW) s_have_placed = GetWindowPlacement(s_wnd, &s_placed);
        GetMonitorInfoA(MonitorFromWindow(s_wnd, MONITOR_DEFAULTTONEAREST), &mi);
        SetWindowLongA(s_wnd, GWL_STYLE, st & ~WS_OVERLAPPEDWINDOW);
        SetWindowPos(s_wnd, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top, mi.rcMonitor.right - mi.rcMonitor.left,
                     mi.rcMonitor.bottom - mi.rcMonitor.top, SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
    } else if (!(st & WS_OVERLAPPEDWINDOW)) {
        SetWindowLongA(s_wnd, GWL_STYLE, st | WS_OVERLAPPEDWINDOW);
        if (s_have_placed) SetWindowPlacement(s_wnd, &s_placed);
        else {   /* it went fullscreen from a style of the game's own: its last place, else centered */
            RECT r = first_place(0, 0);
            SetWindowPos(s_wnd, NULL, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOOWNERZORDER);
        }
        SetWindowPos(s_wnd, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
    }
    g_present.fullscreen = on;
    fprintf(stderr, "[present] %s\n", on ? "borderless fullscreen" : "windowed");
}

void present_resize(int cw, int ch) {
    if (!s_wnd) return;
    if (g_present.fullscreen) present_set_fullscreen(0);
    ShowWindow(s_wnd, SW_RESTORE);
    RECT r = centered(cw, ch);
    SetWindowPos(s_wnd, NULL, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER);
    remember_place();
}

/* ---- drawing ------------------------------------------------------------- */

static void caption(void) {
    static char shown[256];
    char t[256];
    present_caption(t, sizeof t, GetTickCount());
    if (strcmp(t, shown)) { SetWindowTextA(s_wnd, t); strcpy(shown, t); }
}

static void gdi_draw(void) {
    const uint32_t* px = present_xrgb(&s_frame);
    if (!px) return;
    HDC dc = GetDC(s_wnd);
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), s_frame.w, -s_frame.h, 1, 32, BI_RGB } };
    RECT bars[4] = { { 0, 0, s_cw, s_dst.top }, { 0, s_dst.bottom, s_cw, s_ch },
                     { 0, s_dst.top, s_dst.left, s_dst.bottom }, { s_dst.right, s_dst.top, s_cw, s_dst.bottom } };
    for (int i = 0; i < 4; i++) FillRect(dc, &bars[i], (HBRUSH)GetStockObject(BLACK_BRUSH));
    SetStretchBltMode(dc, g_present.scale == PRESENT_SMOOTH ? HALFTONE : COLORONCOLOR);
    SetBrushOrgEx(dc, 0, 0, NULL);  /* as HALFTONE requires */
    StretchDIBits(dc, s_dst.left, s_dst.top, s_dst.right - s_dst.left, s_dst.bottom - s_dst.top,
                  0, 0, s_frame.w, s_frame.h, px, &bi, DIB_RGB_COLORS, SRCCOPY);
    ReleaseDC(s_wnd, dc);
}

/* PRESENT_SHOT=file.bmp: the window's picture once, PRESENT_SHOT_AT seconds
 * (30) after the first (GTA's GTA_PRESENT_SHOT). */
static void shot_due(void) {
    static DWORD t0;
    static int done;
    char path[MAX_PATH], at[16];
    if (done) return;
    if (!t0) t0 = GetTickCount();
    if (!GetEnvironmentVariableA("PRESENT_SHOT", path, sizeof path)) { done = 1; return; }
    int secs = GetEnvironmentVariableA("PRESENT_SHOT_AT", at, sizeof at) ? atoi(at) : 30;
    if ((int)(GetTickCount() - t0) < secs * 1000) return;
    if (g_present.gdi) fprintf(stderr, "[present] PRESENT_SHOT: no shot with GDI\n");
    else present_d3d_shot(path);
    done = 1;
}

static void draw(void) {
    if (!s_frame.px || s_cw <= 0 || s_ch <= 0) return;
    shot_due();
    if (g_present.gdi || !present_d3d_draw(s_wnd, &s_frame, &s_dst, s_cw, s_ch, g_present.scale, g_present.look,
                                           g_present.vsync, NULL)) {
        g_present.gdi = 1;
        gdi_draw();
        if (!s_adopted) Sleep(16);
    } else if (!g_present.vsync && !s_adopted) Sleep(1);
}

/* ---- the settings menu ------------------------------------------------- */

static void changed(void) {
    present_save_settings();
    present_changed_at = GetTickCount();
}

static void next_scale(void) {
    g_present.scale = (g_present.scale + 1) % PRESENT_SCALES;
    layout();
    changed();
    fprintf(stderr, "[present] scaling: %s\n", present_scale_name(g_present.scale));
}

/* What is down in the game's own window: its keys reach its procedure without
 * present_key (and an attached one's mouse without s_buttons), so they are let
 * go here (by WM_KEYUP: an Alt's WM_SYSKEYUP is
 * the window's menu). A game that takes its keys off the queue itself is not
 * seen. */
static LPARAM s_game_down[256];
static void game_key(WPARAM vk, LPARAM lp, int down) { if (vk < 256) s_game_down[vk] = down ? lp | 1 : 0; }
static void release_game_keys(void) {
    POINT p;
    GetCursorPos(&p);
    ScreenToClient(s_wnd, &p);
    for (int vk = 0; vk < 256; vk++) {
        LPARAM lp = s_game_down[vk];
        s_game_down[vk] = 0;
        if (!lp || !s_adopted) continue;
        if (vk > VK_MBUTTON) CallWindowProcA(s_game_proc, s_wnd, WM_KEYUP, vk, (lp & 0x01FF0000) | (LPARAM)0xC0000001);
        else CallWindowProcA(s_game_proc, s_wnd, vk == VK_LBUTTON ? WM_LBUTTONUP : vk == VK_RBUTTON ? WM_RBUTTONUP : WM_MBUTTONUP,
                             0, MAKELPARAM(p.x, p.y));
    }
}

static void menu_at(int sx, int sy) {
    present_menu_open = 1;
    capture(0);
    release_mouse();
    present_release_held();   /* the menu takes the key-ups: Ctrl and Shift of its own chord stayed down */
    release_game_keys();
    HMENU m = CreatePopupMenu(), sc = CreatePopupMenu();
    int gk = present_title.game_keys;
    for (int i = 0; i < PRESENT_SCALES; i++)
        AppendMenuA(sc, MF_STRING | (g_present.scale == i ? MF_CHECKED : 0), ID_SCALE + i, present_scale_labels[i]);
    if (present_title.menu_key) {   /* the game's own menu, whose key (F10) is the settings' */
        AppendMenuA(m, MF_STRING, ID_GAMEMENU, present_title.menu_label ? present_title.menu_label : "The game's menu");
        AppendMenuA(m, MF_SEPARATOR, 0, NULL);
    }
    if (s_attached) DestroyMenu(sc);   /* the game draws: no picture of ours to scale or color */
    else {
        AppendMenuA(m, MF_POPUP, (UINT_PTR)sc, gk & PRESENT_KEY_F12 ? "Scaling" : "Scaling\tF12");
        AppendMenuA(m, MF_STRING | (g_present.look ? MF_CHECKED : 0), ID_VIVID, gk & PRESENT_KEY_F9 ? "Vivid color" : "Vivid color\tF9");
    }
    AppendMenuA(m, MF_STRING | (g_present.fullscreen ? MF_CHECKED : 0), ID_FULL,
                gk & PRESENT_KEY_F11 ? "Fullscreen\tAlt+Enter" : "Fullscreen\tF11");
    if (present_title.mute) AppendMenuA(m, MF_STRING | (g_present.muted ? MF_CHECKED : 0), ID_MUTE, "Mute");
    if (present_pad_keys_running()) {
        AppendMenuA(m, MF_SEPARATOR, 0, NULL);
        AppendMenuA(m, MF_STRING | (present_pad_on ? MF_CHECKED : 0), ID_PAD, "Xbox controller");
        AppendMenuA(m, MF_STRING, ID_PADINI, "Edit controller.ini...");
    }
    if (present_title.menu) {
        int n = GetMenuItemCount(m);
        AppendMenuA(m, MF_SEPARATOR, 0, NULL);
        present_title.menu(m);
        if (GetMenuItemCount(m) == n + 1) DeleteMenu(m, n, MF_BYPOSITION);   /* it added nothing */
    }
    int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, sx, sy, 0, s_wnd, NULL);
    present_menu_open = 0;
    DestroyMenu(m);   /* and its submenus */
    if (cmd == ID_GAMEMENU) {        /* the game's key, pressed and let go */
        present_key(present_title.menu_key, 1);
        Sleep(60);
        present_key(present_title.menu_key, 0);
        return;
    }
    if (cmd >= ID_SCALE && cmd < ID_SCALE + PRESENT_SCALES) { g_present.scale = cmd - ID_SCALE; layout(); }
    else if (cmd == ID_VIVID) g_present.look ^= 1;
    else if (cmd == ID_MUTE) present_toggle_mute();
    else if (cmd == ID_FULL) present_set_fullscreen(!g_present.fullscreen);
    else if (cmd == ID_PAD) { present_pad_on ^= 1; present_ini_set_int(present_title.section ? present_title.section : "present", "controller", present_pad_on); }
    else if (cmd == ID_PADINI) present_pad_keys_edit();
    else if (cmd && present_title.command) present_title.command(cmd);
    if (cmd) changed();
}

static void menu_at_picture(void) {
    POINT p = { (s_dst.left + s_dst.right) / 2, (s_dst.top + s_dst.bottom) / 2 };
    RECT c;
    if (s_attached && GetClientRect(s_wnd, &c)) p.x = c.right / 2, p.y = c.bottom / 2;
    ClientToScreen(s_wnd, &p);
    menu_at(p.x, p.y);
}

static void menu_at_mouse(void) {
    POINT p;
    GetCursorPos(&p);
    menu_at(p.x, p.y);
}

/* F10 left to the game (PRESENT_KEY_F10): the menu is Ctrl+Shift+F10. */
static int settings_chord(void) { return (GetKeyState(VK_CONTROL) & 0x8000) && (GetKeyState(VK_SHIFT) & 0x8000); }
static const char* settings_key(void) { return present_title.game_keys & PRESENT_KEY_F10 ? "Ctrl+Shift+F10" : "F10"; }

/* The presenter's keys: F9, F10, F11, F12 and Alt+Enter, less any the title
 * leaves to its game (Warcraft's F9; G-Nome's F9 and F10, two of its F1-F10
 * orders), and the picture's (F9, F12) when the game draws its window itself. */
static int is_ours(WPARAM vk, LPARAM lp) {
    int gk = present_title.game_keys | (s_attached ? PRESENT_KEY_F9 | PRESENT_KEY_F12 : 0);
    return (vk == VK_F9 && !(gk & PRESENT_KEY_F9)) || (vk == VK_F10 && (!(gk & PRESENT_KEY_F10) || settings_chord())) ||
           (vk == VK_F11 && !(gk & PRESENT_KEY_F11)) || (vk == VK_F12 && !(gk & PRESENT_KEY_F12)) ||
           (vk == VK_RETURN && (lp & (1 << 29)));
}

/* One of them on its first press (holding F12 no longer runs through the
 * modes); F10 is the menu. 1 if vk is one of them. */
static int our_key(WPARAM vk, LPARAM lp, int down) {
    int alt_enter = vk == VK_RETURN && (lp & (1 << 29));
    if (!is_ours(vk, lp)) return 0;
    if (!down || (lp & (1 << 30))) return 1;                       /* a release, or auto-repeat */
    if (vk == VK_F11 || alt_enter) { present_set_fullscreen(!g_present.fullscreen); changed(); }
    else if (vk == VK_F12) next_scale();
    else if (vk == VK_F9) { g_present.look ^= 1; changed(); }
    else menu_at_picture();
    return 1;
}

/* ---- our own window -------------------------------------------------------- */

static void key(LPARAM lp, int down) {
    present_key(((lp >> 16) & 0xFF) | ((lp & (1 << 24)) ? 0xE000 : 0), down);
}

/* The game's window: the mouse as it was handed on last, to its procedure. */
static LRESULT game_mouse(UINT m) {
    WPARAM mk = (s_buttons & 1 ? MK_LBUTTON : 0) | (s_buttons & 2 ? MK_RBUTTON : 0) | (s_buttons & 4 ? MK_MBUTTON : 0);
    return CallWindowProcA(s_game_proc, s_wnd, m, mk, MAKELPARAM(s_at.x, s_at.y));
}
static void game_button(int bit, int down) {
    if (!(s_buttons & bit) == !down) return;
    s_buttons ^= bit;
    game_mouse(bit == 1 ? down ? WM_LBUTTONDOWN : WM_LBUTTONUP : bit == 2 ? down ? WM_RBUTTONDOWN : WM_RBUTTONUP
             : down ? WM_MBUTTONDOWN : WM_MBUTTONUP);
}

/* The pad as the mouse (pad.c's mapper): a move, in 1/1000 pixel of a
 * 320-wide picture, or a button (bit, down). The pointer starts where the
 * mouse left it. */
static void pad_mouse(double dx, double dy, int bit, int down) {
    double k = s_frame.w / 320.0 / 1000;
    if (s_adopted ? s_attached || !s_frame.w : !present_title.mouse && !present_title.mouse_move) return;
    if (bit && !s_adopted) s_buttons = down ? s_buttons | bit : s_buttons & ~bit;
    if (!s_adopted && present_title.mouse_move) { present_title.mouse_move(dx * k, dy * k, s_buttons); return; }
    if ((int)s_pad_x != s_at.x || (int)s_pad_y != s_at.y) { s_pad_x = s_at.x; s_pad_y = s_at.y; }
    s_pad_x += dx * k; s_pad_y += dy * k;
    s_pad_x = s_pad_x < 0 ? 0 : s_pad_x > s_frame.w - 1 ? s_frame.w - 1 : s_pad_x;
    s_pad_y = s_pad_y < 0 ? 0 : s_pad_y > s_frame.h - 1 ? s_frame.h - 1 : s_pad_y;
    s_at.x = (LONG)s_pad_x; s_at.y = (LONG)s_pad_y;
    s_pad_has = 1;
    if (s_adopted) { if (bit) game_button(bit, down); else game_mouse(WM_MOUSEMOVE); return; }
    present_title.mouse(s_at.x, s_at.y, s_buttons);
}

static LRESULT CALLBACK own_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_SIZE: s_cw = LOWORD(lp); s_ch = HIWORD(lp); layout(); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: ValidateRect(h, NULL); return 0;
    case WM_EXITSIZEMOVE: remember_place(); break;
    case WM_SYSKEYDOWN:
        if (wp == VK_F4 && (lp & (1 << 29))) break;              /* Alt+F4 closes the window (civ3's) */
        /* fall through: Alt is a game key */
    case WM_KEYDOWN:
        if (our_key(wp, lp, 1)) { s_enter_taken |= wp == VK_RETURN; return 0; }
        key(lp, 1);   /* repeats too: a held key types again, as on a PC keyboard */
        return 0;
    case WM_SYSKEYUP: case WM_KEYUP:
        if (wp == VK_RETURN && s_enter_taken) { s_enter_taken = 0; return 0; }
        if (wp != VK_RETURN && our_key(wp, lp, 0)) return 0;
        key(lp, 0);
        return 0;
    case WM_SYSCHAR:
        if (wp != ' ') return 0;   /* no beep for Alt and a game key; Alt+Space is the window menu */
        break;
    case WM_MOUSEMOVE:
        if (present_title.mouse_move) { if (present_captured) pointer_moved(GET_X_LPARAM(lp), GET_Y_LPARAM(lp)); }
        else if (present_title.mouse && lp != s_mouse_lp) {   /* Windows sends one where nothing moved too (a window
                                                               * above changed): it took the pad's pointer back */
            s_mouse_lp = lp;
            s_at = to_frame(GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
            present_title.mouse(s_at.x, s_at.y, s_buttons);
        }
        return 0;
    case WM_ACTIVATE:   /* Alt+Tab, the Windows key: the mouse goes free, and nothing stays held */
        if (LOWORD(wp) == WA_INACTIVE) { capture(0); release_mouse(); present_release_held(); }
        break;
    case WM_MOVE: if (present_captured) clip(); return 0;
    case WM_RBUTTONDOWN: case WM_RBUTTONUP:
        if (menu_click(lp)) { if (m == WM_RBUTTONUP) menu_at_mouse(); return 0; }
        /* fall through */
    case WM_LBUTTONDOWN: case WM_MBUTTONDOWN: case WM_LBUTTONUP: case WM_MBUTTONUP: {
        int down = m == WM_LBUTTONDOWN || m == WM_RBUTTONDOWN || m == WM_MBUTTONDOWN;
        if (present_title.mouse_move && !present_captured) {      /* the click that takes the mouse is not the game's */
            if (m == WM_LBUTTONDOWN && !on_bars(lp)) capture(1);
            return 0;
        }
        int b = (wp & MK_LBUTTON ? 1 : 0) | (wp & MK_RBUTTON ? 2 : 0) | (wp & MK_MBUTTON ? 4 : 0);
        if (present_title.mouse_move) { s_buttons = b; present_title.mouse_move(0, 0, b); }
        else if (present_title.mouse) {
            if (down && !s_buttons && on_bars(lp)) return 0;      /* a press on the bars is not the game's */
            if (b && !s_buttons) SetCapture(h);                   /* held while a button is, so a drag */
            else if (!b) ReleaseCapture();                         /* that leaves the picture still ends */
            s_buttons = b;
            s_at = to_frame(GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
            present_title.mouse(s_at.x, s_at.y, b);
        }
        return 0;
    }
    case WM_SETCURSOR:   /* over the picture the game draws its own; over the bars, Windows' */
        if (LOWORD(lp) == HTCLIENT) {
            POINT p;
            GetCursorPos(&p);
            ScreenToClient(h, &p);
            SetCursor(on_bars(MAKELPARAM(p.x, p.y)) ? LoadCursor(NULL, IDC_ARROW) :
                      present_title.cursor && !present_captured ? (HCURSOR)present_title.cursor() : NULL);
            return TRUE;
        }
        break;
    case PRESENT_WM_PAD_POINTER: pad_mouse((int)wp, (int)lp, 0, 0); return 0;
    case PRESENT_WM_PAD_BUTTON: pad_mouse(0, 0, (int)wp, (int)lp); return 0;
    case WM_CLOSE: remember_place(); break;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static void render(void) {
    present_frame f;
    if (present_title.tick) present_title.tick();
    if (present_title.frame && present_title.frame(&f)) {
        int moved = f.w != s_frame.w || f.h != s_frame.h || f.aspect_w != s_frame.aspect_w || f.aspect_h != s_frame.aspect_h;
        s_frame = f;
        if (moved) layout();
    }
    caption();
    reclip();
    draw();
}

void present_run(void) {
    present_dpi_aware();
    HINSTANCE hi = GetModuleHandleA(NULL);
    WNDCLASSA wc = { CS_HREDRAW | CS_VREDRAW, own_proc, 0, 0, hi, NULL, LoadCursor(NULL, IDC_ARROW), NULL, NULL,
                     "pcrecomp_present" };
    wc.hIcon = LoadIconA(hi, MAKEINTRESOURCEA(1));   /* the program's own, if it has one */
    if (!wc.hIcon) wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
    RegisterClassA(&wc);
    int cw = 0, ch = 0;
    if (present_title.start) present_title.start(&cw, &ch);
    if (present_title.mute && g_present.muted) present_title.mute(1);   /* the ini's, or PCRECOMP_MUTE */
    RECT r = first_place(cw, ch);
    s_wnd = CreateWindowA(wc.lpszClassName, present_title.name ? present_title.name : "", WS_OVERLAPPEDWINDOW,
                          r.left, r.top, r.right - r.left, r.bottom - r.top, NULL, NULL, hi, NULL);
    if (!s_wnd) { fprintf(stderr, "[present] no window (%lu)\n", GetLastError()); return; }
    ShowWindow(s_wnd, SW_SHOW);
    if (g_present.fullscreen) present_set_fullscreen(1);
    while (!s_closing) {
        MSG msg;
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) return;
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
        if (IsIconic(s_wnd)) { Sleep(50); continue; }
        render();
    }
    remember_place();   /* present_close: the game ended first */
    DestroyWindow(s_wnd);
}

void present_close(void) {
    s_closing = 1;
    if (s_wnd && !s_adopted) PostMessageA(s_wnd, WM_CLOSE, 0, 0);
}

/* ---- the game's window -------------------------------------------------- */

/* A mouse message of the game's window, before it is handed on: where it is in
 * frame pixels, a button held keeps the mouse (a drag that leaves the window
 * still ends), a press on the bars is not the game's. 1 to drop it. */
static int adopted_mouse(HWND h, UINT m, LPARAM* lp) {
    int bit = m >= WM_LBUTTONDOWN && m <= WM_LBUTTONDBLCLK ? 1 : m >= WM_RBUTTONDOWN && m <= WM_RBUTTONDBLCLK ? 2
            : m >= WM_MBUTTONDOWN && m <= WM_MBUTTONDBLCLK ? 4 : 0;
    int up = m == WM_LBUTTONUP || m == WM_RBUTTONUP || m == WM_MBUTTONUP;
    if (m == WM_MOUSEMOVE) {
        int same = *lp == s_mouse_lp;
        s_mouse_lp = *lp;
        if (same && s_pad_has) return 1;   /* nothing moved: the pointer stays where the pad has it */
        s_pad_has = 0;
    }
    if (bit && on_bars(*lp) && !(s_buttons & (up ? bit : 7))) return 1;
    if (bit && !up) {
        if (!s_buttons && GetCapture() != h) SetCapture(h), s_captured = 1;
        s_buttons |= bit;
    } else if (bit) {
        s_buttons &= ~bit;
    }
    s_at = to_frame(GET_X_LPARAM(*lp), GET_Y_LPARAM(*lp));
    *lp = MAKELPARAM(s_at.x, s_at.y);
    return 0;
}

/* Ahead of the game's own procedure: our keys, the menu's right-click, and
 * its mouse in frame pixels. */
static LRESULT CALLBACK adopted_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_KEYDOWN: case WM_SYSKEYDOWN:
        if (our_key(wp, lp, 1)) return 0;
        game_key(wp, lp, 1);
        break;
    case WM_KEYUP: case WM_SYSKEYUP:
        if (our_key(wp, lp, 0)) return 0;
        game_key(wp, lp, 0);
        break;
    case WM_SYSCHAR:
        if (wp == VK_RETURN) return 0;                            /* no beep on Alt+Enter */
        break;
    case WM_RBUTTONDOWN: case WM_RBUTTONUP:
        if (menu_click(lp)) { if (m == WM_RBUTTONUP) menu_at_mouse(); return 0; }
        break;
    case WM_EXITSIZEMOVE:
        remember_place();
        break;
    case PRESENT_WM_PAD_POINTER: pad_mouse((int)wp, (int)lp, 0, 0); return 0;
    case PRESENT_WM_PAD_BUTTON: pad_mouse(0, 0, (int)wp, (int)lp); return 0;
    case WM_ACTIVATE:   /* Alt+Tab in a drag: the button's release goes elsewhere */
        if (LOWORD(wp) == WA_INACTIVE) release_mouse();
        break;
    case WM_SIZE:
        if (s_attached) s_cw = LOWORD(lp), s_ch = HIWORD(lp);   /* present_client's */
        break;
    }
    if (s_attached) switch (m) {
    case WM_LBUTTONDOWN: case WM_LBUTTONUP: game_key(VK_LBUTTON, 0, m == WM_LBUTTONDOWN); break;
    case WM_RBUTTONDOWN: case WM_RBUTTONUP: game_key(VK_RBUTTON, 0, m == WM_RBUTTONDOWN); break;
    case WM_MBUTTONDOWN: case WM_MBUTTONUP: game_key(VK_MBUTTON, 0, m == WM_MBUTTONDOWN); break;
    }
    if (!s_attached && m >= WM_MOUSEFIRST && m <= WM_XBUTTONDBLCLK && m != WM_MOUSEWHEEL) {
        if (adopted_mouse(h, m, &lp)) return 0;
        LRESULT r = CallWindowProcA(s_game_proc, h, m, wp, lp);
        /* after the game has its button's release: losing the capture first cancels a drag */
        if (!s_buttons && s_captured) s_captured = 0, ReleaseCapture();
        return r;
    }
    return CallWindowProcA(s_game_proc, h, m, wp, lp);
}

static LONG s_game_style, s_game_exstyle;   /* the game's window before adopt() */
static RECT s_game_rect;

static void adopt(HWND h) {
    s_game_style = GetWindowLongA(h, GWL_STYLE), s_game_exstyle = GetWindowLongA(h, GWL_EXSTYLE);
    GetWindowRect(h, &s_game_rect);
    s_wnd = h;
    s_adopted = 1;
    g_present_owns_window = 1;
    SetWindowLongA(h, GWL_EXSTYLE, GetWindowLongA(h, GWL_EXSTYLE) & ~WS_EX_TOPMOST);   /* a fullscreen game's popup is */
    SetWindowLongA(h, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);
    RECT r = first_place(0, 0);
    SetWindowPos(h, HWND_NOTOPMOST, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_FRAMECHANGED | SWP_SHOWWINDOW);
    s_game_proc = (WNDPROC)SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)adopted_proc);
    fprintf(stderr, "[present] the game's window: scaling %s (%s settings, F11 fullscreen, F12 scaling, F9 color)\n",
            present_scale_name(g_present.scale), settings_key());
    if (g_present.fullscreen) present_set_fullscreen(1);
}

void present_attach(void* hwnd) {
    HWND h = (HWND)hwnd;
    RECT cr = { 0, 0, 0, 0 };
    if (!h || h == s_wnd) return;
    s_wnd = h;
    s_adopted = s_attached = 1;
    g_present_owns_window = 1;
    GetClientRect(h, &cr);
    s_cw = cr.right, s_ch = cr.bottom;
    SetWindowLongA(h, GWL_EXSTYLE, GetWindowLongA(h, GWL_EXSTYLE) & ~WS_EX_TOPMOST);
    SetWindowLongA(h, GWL_STYLE, WS_OVERLAPPEDWINDOW | (GetWindowLongA(h, GWL_STYLE) & WS_VISIBLE));
    RECT r = first_place(cr.right, cr.bottom);   /* its last place, else its own size, centered */
    /* Not activated: the game may attach its window before it is ready to be told so. */
    SetWindowPos(h, HWND_NOTOPMOST, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_FRAMECHANGED | SWP_NOACTIVATE);
    s_game_proc = (WNDPROC)SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)adopted_proc);
    fprintf(stderr, "[present] the game's window, drawn by the game (%s settings, F11 fullscreen)\n", settings_key());
    if (g_present.fullscreen) present_set_fullscreen(1);
}

int present_show(void* hwnd, const present_frame* f) {
    HWND hw = (HWND)hwnd;
    RECT cr;
    if (!hw || !f || !f->px) return 0;
    if (hw != s_wnd) adopt(hw);
    s_frame = *f;
    if (!GetClientRect(hw, &cr) || cr.right <= 0 || cr.bottom <= 0) return 1;   /* minimized */
    s_cw = cr.right; s_ch = cr.bottom;
    layout();
    caption();
    draw();
    return 1;
}

void present_release(void) {
    HWND h = s_wnd;
    if (!s_adopted || s_attached || !h) return;
    release_mouse();
    present_release_held();
    if ((WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC) == adopted_proc) SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)s_game_proc);
    present_d3d_forget();
    s_wnd = NULL, s_adopted = 0, s_game_proc = NULL, s_have_placed = 0;
    g_present_owns_window = 0;
    SetWindowLongA(h, GWL_STYLE, s_game_style);
    SetWindowLongA(h, GWL_EXSTYLE, s_game_exstyle);
    SetWindowPos(h, NULL, s_game_rect.left, s_game_rect.top, s_game_rect.right - s_game_rect.left,
                 s_game_rect.bottom - s_game_rect.top, SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    RedrawWindow(h, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_FRAME);
    fprintf(stderr, "[present] the game's window given back\n");
}

int present_takes_message(const void* msg) {
    const MSG* m = (const MSG*)msg;
    if (!s_wnd || m->hwnd != s_wnd) return 0;
    switch (m->message) {
    case WM_KEYDOWN: case WM_KEYUP: case WM_SYSKEYDOWN: case WM_SYSKEYUP:
        return is_ours(m->wParam, m->lParam);
    case WM_RBUTTONDOWN: case WM_RBUTTONUP:
        return menu_click(m->lParam);
    }
    return 0;
}

void* present_swap_game_proc(void* proc) {
    WNDPROC old = s_game_proc;
    s_game_proc = (WNDPROC)proc;
    return (void*)old;
}

/* ---- present_test ------------------------------------------------------- */

int present_test(const char* dir) {
    enum { W = 1440, H = 1080 };
    present_frame f;
    int bad = 0;
    uint32_t* out = malloc((size_t)W * H * 4);
    if (!out || !present_title.frame || !present_title.frame(&f)) {
        fprintf(stderr, "present-test: no picture to draw\n");
        free(out);
        return PRESENT_SCALES;
    }
    for (int m = 0; m < PRESENT_SCALES; m++) {
        char path[MAX_PATH];
        present_rect r;
        snprintf(path, sizeof path, "%s\\%s.bmp", dir, present_scale_name(m));
        present_fit(W, H, &f, m, &r);
        if (!present_d3d_draw(NULL, &f, &r, W, H, m, 0, 0, out) || present_write_bmp(path, out, W, H, W * 4)) bad++;
        else fprintf(stderr, "present-test: %s\n", path);
    }
    free(out);
    return bad;
}

/* SDL's menu helpers, for a title that uses them on both systems. */
void present_menu_add(void* m, int id, const char* label) {
    AppendMenuA((HMENU)m, id ? MF_STRING : MF_STRING | MF_GRAYED, (UINT_PTR)id, label);   /* 0: a line of text */
}

int present_ask(const char* text, const char* const* labels, int n) {
    (void)labels; (void)n;
    MessageBoxA(s_wnd, text, present_title.name, MB_OK);
    return -1;
}
