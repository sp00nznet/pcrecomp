/* win16_present.c - see win16_present.h. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "win16_present.h"
#include "win16_remote.h"
#include "present/scale2x.h"

static HWND g_frame;                 /* the game's main window */
static DWORD g_tid;                  /* its thread */
static volatile LONG g_smooth;

/* ---- the picture ---- */

int win16_present_frame(present_frame* f) {
    static HDC dc;
    static HBITMAP bmp;
    static uint32_t *px, *twice;
    static int w, h;
    HWND g = g_frame;
    RECT r;
    if (g && IsWindowVisible(g) && GetClientRect(g, &r) && r.right > 0 && r.bottom > 0) {
        if (r.right != w || r.bottom != h) {
            BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), r.right, -r.bottom, 1, 32, BI_RGB } };
            void* bits;
            HBITMAP n = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
            uint32_t* t = realloc(twice, (size_t)r.right * r.bottom * 16);
            if (t) twice = t;
            if (!n || !t) { if (n) DeleteObject(n); return 0; }
            if (!dc) dc = CreateCompatibleDC(NULL);
            SelectObject(dc, n);
            if (bmp) DeleteObject(bmp);
            bmp = n; px = bits; w = r.right; h = r.bottom;
        }
        /* The window's own surface, its children included: never the screen. */
        HDC s = GetDCEx(g, NULL, DCX_CACHE);
        if (s) { BitBlt(dc, 0, 0, w, h, s, 0, 0, SRCCOPY); ReleaseDC(g, s); GdiFlush(); }
    }
    if (!px) return 0;
    int k = g_smooth ? 2 : 1;
    if (k == 2) scale2x(px, w, h, twice);
    memset(f, 0, sizeof *f);
    f->px = k == 2 ? twice : px;
    f->w = w * k; f->h = h * k; f->bpp = 32;
    return 1;
}

/* ---- input: posted to the window it would have reached ---- */

static HWND gui(int capture) {
    GUITHREADINFO gi = { sizeof gi };
    return GetGUIThreadInfo(g_tid, &gi) ? capture ? gi.hwndCapture : gi.hwndFocus : NULL;
}

static int g_x, g_y, g_btn, g_moved;

static void post_mouse(UINT msg) {
    if (!g_frame) return;
    HWND c = gui(1), w = c ? c : win16_window_at(g_frame, g_x, g_y);
    POINT p = { g_x, g_y };
    ClientToScreen(g_frame, &p);
    win16_pointer(p.x, p.y, g_btn);
    if (!w) return;
    if (msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN)      /* a click activates the pop-up it is in */
        for (HWND a = w; a && a != g_frame; a = GetAncestor(a, GA_PARENT))
            if (GetPropA(a, "recomp.popup")) { PostMessageA(a, WM_MOUSEACTIVATE, (WPARAM)g_frame, MAKELPARAM(HTCLIENT, msg)); break; }
    ScreenToClient(w, &p);
    WPARAM k = (g_btn & 1 ? MK_LBUTTON : 0) | (g_btn & 2 ? MK_RBUTTON : 0)
             | (win16_remote.mods & REMOTE_SHIFT ? MK_SHIFT : 0) | (win16_remote.mods & REMOTE_CTRL ? MK_CONTROL : 0);
    PostMessageA(w, msg, k, MAKELPARAM(p.x, p.y));
}

static void mods_now(void) {
    win16_remote.mods = (GetKeyState(VK_SHIFT) < 0 ? REMOTE_SHIFT : 0) | (GetKeyState(VK_CONTROL) < 0 ? REMOTE_CTRL : 0)
                      | (GetKeyState(VK_MENU) < 0 ? REMOTE_ALT : 0) | (GetKeyState(VK_CAPITAL) & 1 ? REMOTE_CAPS : 0)
                      | (GetKeyState(VK_NUMLOCK) & 1 ? REMOTE_NUM : 0);
}

void win16_present_mouse(int x, int y, int buttons) {
    int k = g_smooth ? 2 : 1, was = g_btn;
    g_x = x / k; g_y = y / k; g_btn = buttons & 3;
    mods_now();
    if (was == g_btn) { g_moved = 1; return; }                /* moves: one a refresh, from the tick */
    post_mouse(WM_MOUSEMOVE); g_moved = 0;
    if ((was ^ g_btn) & 1) post_mouse(g_btn & 1 ? WM_LBUTTONDOWN : WM_LBUTTONUP);
    if ((was ^ g_btn) & 2) post_mouse(g_btn & 2 ? WM_RBUTTONDOWN : WM_RBUTTONUP);
}

void win16_present_key(int sc, int down) {
    static uint8_t held[512];
    int ext = (sc >> 8) != 0, code = sc & 0x7F, i = code | (ext ? 256 : 0);
    UINT vk = MapVirtualKeyA(code | (ext ? 0xE000 : 0), MAPVK_VSC_TO_VK_EX);
    mods_now();
    /* The keypad's digits, with Num Lock on. */
    static const uint8_t pad[13] = { 7, 8, 9, 0xFF, 4, 5, 6, 0xFF, 1, 2, 3, 0, 0xFE };
    if (!ext && code >= 0x47 && code <= 0x53 && (win16_remote.mods & REMOTE_NUM) && pad[code - 0x47] != 0xFF)
        vk = pad[code - 0x47] == 0xFE ? VK_DECIMAL : VK_NUMPAD0 + pad[code - 0x47];
    if (vk == VK_LSHIFT || vk == VK_RSHIFT) vk = VK_SHIFT;
    if (vk == VK_LCONTROL || vk == VK_RCONTROL) vk = VK_CONTROL;
    if (vk == VK_LMENU || vk == VK_RMENU) vk = VK_MENU;
    if (!vk || !g_frame) return;
    HWND f = gui(0);
    LPARAM lp = 1 | (LPARAM)code << 16 | (LPARAM)ext << 24;
    int alt = (win16_remote.mods & REMOTE_ALT) && !(win16_remote.mods & REMOTE_CTRL), sys = alt || vk == VK_F10 || vk == VK_MENU;
    if (alt) lp |= 1L << 29;
    if (down) { if (held[i]) lp |= 1L << 30; } else lp |= (LPARAM)(LONG)0xC0000000;
    held[i] = (uint8_t)down;
    PostMessageA(f ? f : g_frame, sys ? down ? WM_SYSKEYDOWN : WM_SYSKEYUP : down ? WM_KEYDOWN : WM_KEYUP, vk, lp);
}

void* win16_present_cursor(void) {
    static HCURSOR arrow;
    if (!arrow) arrow = LoadCursorA(NULL, IDC_ARROW);
    return win16_remote.cursor ? (void*)win16_remote.cursor : (void*)arrow;
}

/* ---- the game's pop-up menu, on the player's window (its thread only may) ---- */

static struct { HMENU m; int x, y, cmd; HANDLE want, done; } g_menu;

static int remote_menu(HMENU m, int x, int y) {
    g_menu.m = m; g_menu.x = x; g_menu.y = y; g_menu.cmd = 0;
    SetEvent(g_menu.want);
    /* The game's windows still hear from others while it waits. */
    while (MsgWaitForMultipleObjects(1, &g_menu.done, FALSE, INFINITE, QS_SENDMESSAGE) == WAIT_OBJECT_0 + 1) {
        MSG msg;
        PeekMessageA(&msg, NULL, 0, 0, PM_NOREMOVE | PM_QS_SENDMESSAGE);
    }
    return g_menu.cmd;
}

/* On top of the presenter's own procedure: the game's menu bar, whose messages
 * go to the game (told before a menu opens, so its check marks are right), and
 * the X, which asks the game, which may ask the player (CivNet: "Are you sure
 * you want to Quit?"). The window goes when the game does; a game that no
 * longer answers just ends. */
static WNDPROC g_proc;
static LRESULT CALLBACK game_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    static int in_bar;                       /* and not the settings menu */
    HMENU bar = win16_remote.bar;
    DWORD_PTR r;
    if (bar && g_frame) switch (m) {
    case WM_NCLBUTTONDOWN: case WM_NCLBUTTONDBLCLK:
        if (wp == HTMENU && win16_remote.deaf) return 0;
        break;
    case WM_SYSCHAR:                         /* Alt+G: the presenter keeps these from beeping */
        if (!win16_remote.deaf && IsCharAlphaNumericA((char)wp)) return DefWindowProcA(h, m, wp, lp);
        break;
    case WM_INITMENU: in_bar = (HMENU)wp == bar;   /* fall through */
    case WM_INITMENUPOPUP:
        if (in_bar) SendMessageTimeoutA(g_frame, m, wp, lp, SMTO_ABORTIFHUNG, 500, &r);
        break;
    case WM_MENUSELECT:
        if (in_bar) PostMessageA(g_frame, m, wp, lp);
        break;
    case WM_COMMAND:
        if (!lp && !HIWORD(wp)) { PostMessageA(g_frame, m, wp, lp); return 0; }
        break;
    }
    if (m == WM_CLOSE && g_frame && IsWindow(g_frame) && !IsHungAppWindow(g_frame)) {
        PostMessageA(g_frame, WM_CLOSE, 0, 0);
        return 0;
    }
    return CallWindowProcA(g_proc, h, m, wp, lp);
}

void win16_present_tick(void) {
    HWND me = present_window();
    if (!g_proc && me) g_proc = (WNDPROC)SetWindowLongPtrA(me, GWLP_WNDPROC, (LONG_PTR)game_proc);
    if (win16_remote.bar_new && me) {
        win16_remote.bar_new = 0;
        if (GetMenu(me) != win16_remote.bar) SetMenu(me, win16_remote.bar);
        DrawMenuBar(me);
    }
    if (g_moved) { g_moved = 0; post_mouse(WM_MOUSEMOVE); }
    /* The game showing or focusing a window can bring its hidden frame to the front. */
    if (g_frame && GetForegroundWindow() == g_frame) SetForegroundWindow(me);
    if (WaitForSingleObject(g_menu.want, 0) == WAIT_OBJECT_0) {
        /* The pointer is where the game asked for the menu, near enough. */
        POINT p;
        GetCursorPos(&p);
        g_menu.cmd = TrackPopupMenu(g_menu.m, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, p.x, p.y, 0, me, NULL);
        SetEvent(g_menu.done);
    }
}

/* ---- the settings menu ---- */

enum { M_SMOOTH = 0x7E00 };
void win16_present_menu(void* m) {
    AppendMenuA((HMENU)m, MF_STRING | (g_smooth ? MF_CHECKED : 0), M_SMOOTH, "Smooth pixel art");
}
void win16_present_command(int id) {
    if (id == M_SMOOTH) { g_smooth ^= 1; present_ini_set_int("game", "smooth", g_smooth); }
}

/* ---- start ---- */

static HWND remote_window(void) { return present_window(); }

static void remote_frame(HWND h) {
    BOOL on = TRUE;
    HRESULT (WINAPI *set)(HWND, DWORD, LPCVOID, DWORD) =
        (HRESULT (WINAPI *)(HWND, DWORD, LPCVOID, DWORD))(void*)GetProcAddress(LoadLibraryA("dwmapi.dll"), "DwmSetWindowAttribute");
    HRESULT r = set ? set(h, 13 /* DWMWA_CLOAK */, &on, sizeof on) : E_FAIL;
    if (r != S_OK) fprintf(stderr, "[present] the game's own window can't be hidden (%08lX)\n", (unsigned long)r);
    g_tid = GetWindowThreadProcessId(h, NULL);
    g_frame = h;
}

static DWORD WINAPI window_thread(LPVOID a) {
    (void)a;
    present_run();
    fflush(stderr);
    ExitProcess(0);
}

void win16_present_start(void) {
    present_load_settings();
    g_smooth = present_ini_int("game", "smooth", 0) != 0;
    for (int i = 1; i < __argc; i++) {
        if (!strcmp(__argv[i], "--smooth")) g_smooth = 1;
        else if (!strcmp(__argv[i], "--classic")) return;      /* the game's own window, as it was */
        else present_arg(__argc, __argv, &i);
    }
    present_dpi_aware();                     /* before the game makes a window */
    g_menu.want = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_menu.done = CreateEventA(NULL, FALSE, FALSE, NULL);
    win16_remote.window = remote_window;
    win16_remote.frame = remote_frame;
    win16_remote.menu = remote_menu;
    win16_remote.on = 1;
    CloseHandle(CreateThread(NULL, 0, window_thread, NULL, 0, NULL));
}
