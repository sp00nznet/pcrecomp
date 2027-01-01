/*
 * pad.c - the pad on Windows: an Xbox controller through XInput, and the
 * controller.ini mapper that turns it into keys (Gunman Chronicles' pad.c,
 * by way of GTA's; same author, MIT). present_sdl.c reads the pad on Linux.
 *
 * The mapper can also make a stick the mouse pointer (`pointer = left_stick`)
 * and press the mouse's buttons (`a = MOUSE1`): for a game played with the
 * mouse, which keys alone can't play.
 *
 * XInput is loaded at run time (xinput1_4, else 9_1_0), so a machine without
 * it simply has no pad. Pads are numbered as they connect, whatever XInput's
 * index (Hover!'s: one plugged in second, or back after a disconnect, is not
 * index 0): one that leaves frees its number for the next to come. An empty
 * index is asked once a second only, as XInput enumerates devices to answer
 * it. Unplugged, or with the window not in front, the pad reads as released,
 * so nothing stays held.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "present_int.h"

typedef struct { WORD wButtons; BYTE bLeftTrigger, bRightTrigger; SHORT sThumbLX, sThumbLY, sThumbRX, sThumbRY; } XPAD;
typedef struct { DWORD dwPacketNumber; XPAD Gamepad; } XSTATE;
typedef DWORD (WINAPI *get_state_fn)(DWORD, XSTATE*);

/* The title's window in front, or a dialog or message box it owns. */
static int in_front(void) {
    HWND w = (HWND)present_window(), f = GetForegroundWindow();
    return w && f && (f == w || GetAncestor(f, GA_ROOTOWNER) == w);
}

static int scan_n(int n, present_pad* p) {
    static get_state_fn get;
    static int tried, users[PRESENT_PADS] = { -1, -1, -1, -1 };   /* pad n is XInput's users[n] */
    static DWORD next_scan[PRESENT_PADS];
    XSTATE st;
    memset(p, 0, sizeof *p);
    if (!tried) {
        HMODULE x = LoadLibraryA("xinput1_4.dll");
        if (!x) x = LoadLibraryA("xinput9_1_0.dll");
        if (x) get = (get_state_fn)GetProcAddress(x, "XInputGetState");
        tried = 1;
    }
    if (n < 0 || n >= PRESENT_PADS || !get || !in_front()) return 0;
    if (users[n] >= 0 && get((DWORD)users[n], &st) != ERROR_SUCCESS) {
        fprintf(stderr, "[pad] controller %d disconnected\n", users[n] + 1);
        users[n] = -1;
    }
    if (users[n] < 0) {
        if (next_scan[n] && (int)(GetTickCount() - next_scan[n]) < 0) return 0;   /* 0: never looked; not a time, and "later" on a PC up 25 days */
        next_scan[n] = GetTickCount() + 1000;
        for (int u = 0; u < 4 && users[n] < 0; u++) {
            int taken = 0;
            for (int k = 0; k < PRESENT_PADS; k++) taken |= users[k] == u;
            if (!taken && get((DWORD)u, &st) == ERROR_SUCCESS) users[n] = u;
        }
        if (users[n] < 0) return 0;
        if (n) fprintf(stderr, "[pad] controller %d connected, pad %d\n", users[n] + 1, n + 1);
        else fprintf(stderr, "[pad] controller %d connected\n", users[n] + 1);
    }
    const XPAD* g = &st.Gamepad;
    p->lx = g->sThumbLX / 32767.0f; p->ly = -g->sThumbLY / 32767.0f;
    p->rx = g->sThumbRX / 32767.0f; p->ry = -g->sThumbRY / 32767.0f;
    p->lt = g->bLeftTrigger / 255.0f; p->rt = g->bRightTrigger / 255.0f;
    p->buttons = g->wButtons;   /* the same bits as PRESENT_PAD_* */
    return 1;
}

/* The mapper's thread reads, and some titles' own does too (Galactic Battlegrounds). */
static int read_n(int n, present_pad* p) {
    static SRWLOCK lock = SRWLOCK_INIT;
    AcquireSRWLockExclusive(&lock);
    int has = scan_n(n, p);
    ReleaseSRWLockExclusive(&lock);
    return has;
}

int present_pad_read(present_pad* p) { return present_pad_read_n(0, p); }
int present_pad_read_n(int n, present_pad* p) {
    if (!present_menu_open) return read_n(n, p);
    memset(p, 0, sizeof *p);
    return 0;
}

/* ---- the pad as keys ------------------------------------------------------ */

/* Pad inputs, in controller.ini's names. The first 14 are XInput button bits. */
static const struct { const char* name; WORD bit; } k_buttons[] = {
    { "dpad_up", 0x0001 }, { "dpad_down", 0x0002 }, { "dpad_left", 0x0004 }, { "dpad_right", 0x0008 },
    { "start", 0x0010 }, { "back", 0x0020 }, { "left_stick", 0x0040 }, { "right_stick", 0x0080 },
    { "lb", 0x0100 }, { "rb", 0x0200 }, { "a", 0x1000 }, { "b", 0x2000 }, { "x", 0x4000 }, { "y", 0x8000 },
};
#define NBUTTONS (int)(sizeof k_buttons / sizeof k_buttons[0])
enum { IN_LT = NBUTTONS, IN_RT, IN_STICK_UP, IN_STICK_DOWN, IN_STICK_LEFT, IN_STICK_RIGHT, IN_COUNT };
static const char* const k_extra[] = { "lt", "rt", "stick_up", "stick_down", "stick_left", "stick_right" };

static int s_vk[IN_COUNT];          /* the key each input presses; 0 none */
static float s_dead = 0.30f;        /* of the stick's travel, ignored */
static int s_trigger = 60;          /* 0..255: how far a trigger counts as pressed */
int present_pad_pointer;            /* the stick that is the mouse pointer: 0 none, 1 left, 2 right */
static float s_pointer_speed = 1.0f;
static char s_path[MAX_PATH];
static int s_running;
enum { VK_JOY = 0x100, NJOY = 16 };  /* JOY1..JOY16: past the keys */
static unsigned s_joy;              /* the JOYn buttons down */
void (*present_pad_joystick)(const present_pad* p, unsigned buttons);
void (*present_pad_joysticks)(int n, const present_pad* p, unsigned buttons);
int present_pad_sendinput;
int (*present_pad_filter)(int vk);
int present_pad_ms = 8;
int (*present_pad_menu)(void);

/* In a menu or a dialog the pad's keys are these, whatever controller.ini has:
 * a game's own (`dpad_up = B`, no arrows at all) would not work one. */
int present_pad_menu_key(const char* input) {
    static const struct { const char* n; int vk; } keys[] = {
        { "dpad_up", VK_UP }, { "dpad_down", VK_DOWN }, { "dpad_left", VK_LEFT }, { "dpad_right", VK_RIGHT },
        { "stick_up", VK_UP }, { "stick_down", VK_DOWN }, { "stick_left", VK_LEFT }, { "stick_right", VK_RIGHT },
        { "a", VK_RETURN }, { "b", VK_ESCAPE }, { "start", VK_ESCAPE }, { "x", VK_SPACE }, { "y", VK_TAB }, { "rb", VK_TAB } };
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++) if (!_stricmp(input, keys[i].n)) return keys[i].vk;
    return 0;
}
static int key_of(int i, int menu) {
    return menu ? present_pad_menu_key(i < NBUTTONS ? k_buttons[i].name : k_extra[i - NBUTTONS]) : s_vk[i];
}

/* A key's name in controller.ini: a letter or digit, F1-F12, or one of these. */
int present_pad_key_vk(const char* v) {
    static const struct { const char* n; int vk; } names[] = {
        { "NONE", 0 }, { "MOUSE1", VK_LBUTTON }, { "MOUSE2", VK_RBUTTON }, { "MOUSE3", VK_MBUTTON }, { "SPACE", VK_SPACE }, { "CTRL", VK_CONTROL }, { "RCTRL", VK_RCONTROL }, { "SHIFT", VK_SHIFT }, { "ALT", VK_MENU },
        { "TAB", VK_TAB }, { "ENTER", VK_RETURN }, { "ESCAPE", VK_ESCAPE }, { "BACKSPACE", VK_BACK }, { "PAUSE", VK_PAUSE },
        { "UPARROW", VK_UP }, { "DOWNARROW", VK_DOWN }, { "LEFTARROW", VK_LEFT }, { "RIGHTARROW", VK_RIGHT },
        { "INS", VK_INSERT }, { "DEL", VK_DELETE }, { "HOME", VK_HOME }, { "END", VK_END }, { "PGUP", VK_PRIOR },
        { "PGDN", VK_NEXT }, { "[", VK_OEM_4 }, { "]", VK_OEM_6 }, { "SEMICOLON", VK_OEM_1 }, { "'", VK_OEM_7 },
        { ",", VK_OEM_COMMA }, { ".", VK_OEM_PERIOD }, { "/", VK_OEM_2 }, { "-", VK_OEM_MINUS }, { "=", VK_OEM_PLUS },
        { "`", VK_OEM_3 }, { "KP5", VK_CLEAR },   /* the keypad's 5; its other keys are HOME, UPARROW... */
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        if (!_stricmp(v, names[i].n)) return names[i].vk;
    if (v[0] && !v[1] && isalnum((unsigned char)v[0])) return toupper((unsigned char)v[0]);
    if (!_strnicmp(v, "JOY", 3) && atoi(v + 3) >= 1 && atoi(v + 3) <= NJOY) return VK_JOY + atoi(v + 3) - 1;
    if ((v[0] == 'F' || v[0] == 'f') && atoi(v + 1) >= 1 && atoi(v + 1) <= 12) return VK_F1 + atoi(v + 1) - 1;
    return -1;
}

/* One line of controller.ini; 0 if it made no sense (and says why). */
int present_pad_line(char* line, int lineno) {
    char* c = strchr(line, ';');    /* a comment (the ; key is SEMICOLON) */
    if (c) *c = 0;
    char* eq = strchr(line, '=');
    if (!eq) return 1;
    *eq = 0;
    char *k = line, *v = eq + 1;
    while (*k == ' ' || *k == '\t') k++;
    for (char* e = k + strlen(k); e > k && (e[-1] == ' ' || e[-1] == '\t'); ) *--e = 0;
    while (*v == ' ' || *v == '\t') v++;
    for (char* e = v + strlen(v); e > v && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n'); ) *--e = 0;
    if (!*k) return 1;
    if (!_stricmp(k, "stick_deadzone")) { s_dead = (float)atof(v); return 1; }
    if (!_stricmp(k, "trigger_press")) { s_trigger = atoi(v); return 1; }
    if (!_stricmp(k, "pointer_speed")) { s_pointer_speed = (float)atof(v); return 1; }
    if (!_stricmp(k, "pointer")) {
        present_pad_pointer = !_stricmp(v, "left_stick") ? 1 : !_stricmp(v, "right_stick") ? 2 : 0;
        if (present_pad_pointer || !_stricmp(v, "none")) return 1;
        fprintf(stderr, "[pad] controller.ini line %d: pointer is left_stick, right_stick or none\n", lineno);
        return 0;
    }
    for (int i = 0; i < IN_COUNT; i++) {
        if (_stricmp(k, i < NBUTTONS ? k_buttons[i].name : k_extra[i - NBUTTONS])) continue;
        int vk = present_pad_key_vk(v);
        if (vk < 0) { fprintf(stderr, "[pad] controller.ini line %d: unknown key '%s'\n", lineno, v); return 0; }
        s_vk[i] = vk;
        return 1;
    }
    fprintf(stderr, "[pad] controller.ini line %d: unknown setting '%s'\n", lineno, k);
    return 0;
}

int present_pad_mapped(const char* input) {   /* the self-test's view of the mapping */
    for (int i = 0; i < IN_COUNT; i++)
        if (!_stricmp(input, i < NBUTTONS ? k_buttons[i].name : k_extra[i - NBUTTONS])) return s_vk[i];
    return -1;
}

void present_pad_load(const char* path, const char* defaults) {
    char line[256];
    int n = 0;
    FILE* f = fopen(path, "rb");
    if (!f && defaults && (f = fopen(path, "wb"))) {   /* the first run: the defaults, written */
        fwrite(defaults, 1, strlen(defaults), f);
        fclose(f);
        f = fopen(path, "rb");
    }
    memset(s_vk, 0, sizeof s_vk);
    present_pad_pointer = 0;
    if (f) {
        while (fgets(line, sizeof line, f)) present_pad_line(line, ++n);
        fclose(f);
    } else if (defaults) {                             /* a read-only folder: the defaults from memory */
        char* buf = _strdup(defaults);
        for (char* l = buf ? strtok(buf, "\n") : NULL; l; l = strtok(NULL, "\n")) present_pad_line(l, ++n);
        free(buf);
    }
}

/* Several inputs can press one key (the stick and the d-pad are both the
 * arrows): it goes down with the first and up with the last (GTA's). */
static int s_held[VK_JOY + NJOY];

int present_pad_press(int vk, int down) {   /* 1 if the key changes */
    if (vk <= 0 || vk >= VK_JOY + NJOY) return 0;
    int c = (s_held[vk] += down ? 1 : -1);
    return (down && c == 1) || (!down && c == 0);
}

static void post(int vk, int down) {
    if (vk >= VK_JOY) {             /* a joystick button: the title's hook has it */
        if (down) s_joy |= 1u << (vk - VK_JOY); else s_joy &= ~(1u << (vk - VK_JOY));
        return;
    }
    if (vk == VK_LBUTTON || vk == VK_RBUTTON || vk == VK_MBUTTON) {   /* the mouse's buttons */
        if (present_window())
            PostMessageA((HWND)present_window(), PRESENT_WM_PAD_BUTTON, vk == VK_LBUTTON ? 1 : vk == VK_RBUTTON ? 2 : 4, down);
        return;
    }
    UINT sc = MapVirtualKeyA((UINT)vk, MAPVK_VK_TO_VSC);
    LPARAM lp = 1 | ((LPARAM)sc << 16) | (down ? 0 : (LPARAM)3 << 30);
    if (vk == VK_UP || vk == VK_DOWN || vk == VK_LEFT || vk == VK_RIGHT || vk == VK_INSERT || vk == VK_DELETE ||
        vk == VK_HOME || vk == VK_END || vk == VK_PRIOR || vk == VK_NEXT || vk == VK_RCONTROL)
        lp |= 1 << 24;              /* extended: a game that reads the scan code needs it */
    if (present_pad_sendinput) {    /* a DirectInput game never sees a posted key */
        INPUT k = { INPUT_KEYBOARD };
        k.ki.wVk = (WORD)vk;
        k.ki.wScan = (WORD)sc;
        k.ki.dwFlags = KEYEVENTF_SCANCODE | (lp >> 24 & 1 ? KEYEVENTF_EXTENDEDKEY : 0) | (down ? 0 : KEYEVENTF_KEYUP);
        SendInput(1, &k, sizeof k);
        return;
    }
    if (vk == VK_RCONTROL) vk = VK_CONTROL;     /* as Windows posts it: the extended bit tells the side */
    if (present_window()) PostMessageA((HWND)present_window(), down ? WM_KEYDOWN : WM_KEYUP, (WPARAM)vk, lp);
}

static float axis(float v) {        /* past the deadzone, rescaled to 0..1 beyond it */
    float m = fabsf(v);
    if (m < s_dead) return 0;
    return (v > 0 ? 1 : -1) * fminf(1.0f, (m - s_dead) / (1 - s_dead));
}

/* present_pad_ms as slept: 0 would spin a core, and -1 is INFINITE to Sleep. */
int present_pad_period(int ms) { return ms < 1 ? 1 : ms > 100 ? 100 : ms; }

/* The pointer's step after a tick that took `took` ms, in ticks of the 8 ms
 * its speed was tuned at. Sleep(8) takes 9 ms and Sleep(2) 3, or 15.6 each on
 * a timer nobody has raised, so it goes by the time taken; one late tick is no
 * leap. */
float present_pad_step(double took, int ms) {
    double most = ms > 8 ? ms / 8.0 : 1;
    return (float)(took / 9 < most ? took / 9 : most);
}

/* Which of controller.ini's inputs a pad presses. */
static void inputs(const present_pad* g, int in[IN_COUNT]) {
    for (int i = 0; i < NBUTTONS; i++) in[i] = (g->buttons & k_buttons[i].bit) != 0;
    in[IN_LT] = g->lt * 255 > s_trigger;
    in[IN_RT] = g->rt * 255 > s_trigger;
    float mx = axis(g->lx), my = axis(g->ly);   /* y down */
    in[IN_STICK_UP] = my < -0.35f; in[IN_STICK_DOWN] = my > 0.35f;
    in[IN_STICK_RIGHT] = mx > 0.35f; in[IN_STICK_LEFT] = mx < -0.35f;
}

unsigned present_pad_joy_buttons(const present_pad* g) {
    int in[IN_COUNT];
    unsigned b = 0;
    inputs(g, in);
    for (int i = 0; i < IN_COUNT; i++) if (in[i] && s_vk[i] >= VK_JOY) b |= 1u << (s_vk[i] - VK_JOY);
    return b;
}

static DWORD WINAPI keys_thread(LPVOID desk) {
    int was[IN_COUNT] = { 0 };          /* the key it holds down */
    int stale[IN_COUNT] = { 0 }, kept[IN_COUNT] = { 0 }, was_menu = 0;
    DWORD since[IN_COUNT] = { 0 };      /* when it was let go last */
    /* The caller's desktop: a new thread starts on the process's, and the
     * window in front is looked for on the thread's (Road Rash's game runs on
     * a private desktop, its presenter's window on the player's). */
    SetThreadDesktop((HDESK)desk);
    LARGE_INTEGER freq, last, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&last);
    for (;;) {
        int ms = present_pad_period(present_pad_ms);
        Sleep(ms);
        QueryPerformanceCounter(&now);
        float step = present_pad_step((now.QuadPart - last.QuadPart) * 1000.0 / freq.QuadPart, ms);
        last = now;
        present_pad g;
        int in[IN_COUNT] = { 0 };
        if (read_n(0, &g) && present_pad_on) {   /* in the settings menu too: its keys work the menu */
            inputs(&g, in);
            float mx = axis(g.lx), my = axis(g.ly);   /* y down */
            if (present_pad_pointer == 1) in[IN_STICK_UP] = in[IN_STICK_DOWN] = in[IN_STICK_RIGHT] = in[IN_STICK_LEFT] = 0;
            if (present_pad_pointer) {   /* the pointer: speed growing with the square of the push */
                float px = present_pad_pointer == 1 ? mx : axis(g.rx), py = present_pad_pointer == 1 ? my : axis(g.ry);
                float m = sqrtf(px * px + py * py);
                if (m > 0 && present_window()) {
                    float v = (0.5f + 4.5f * m * m) * s_pointer_speed / m * step;   /* pixels of a 320-wide picture */
                    PostMessageA((HWND)present_window(), PRESENT_WM_PAD_POINTER, (WPARAM)(INT_PTR)(int)(px * v * 1000),
                                 (LPARAM)(int)(py * v * 1000));
                }
            }
        }
        int menu = present_menu_open, keys = menu || (present_pad_menu && present_pad_menu());
        for (int i = 0; i < IN_COUNT; i++) {
            /* What opened or closed the menu is not pressed on the other side too; what stays held all
             * through it (a trigger) goes down again when it closes: if the game had it, and for longer
             * than the press that opened the menu (Start held would open it again and again). */
            if (!in[i]) since[i] = GetTickCount();
            if (keys && !was_menu) kept[i] = in[i] && !stale[i] && GetTickCount() - since[i] > 250, stale[i] = in[i];
            else if (was_menu && !keys) stale[i] = in[i] && !kept[i];
            if (!in[i]) stale[i] = kept[i] = 0;
            int vk = in[i] && !stale[i] ? key_of(i, keys) : 0;
            if (vk && !keys && present_pad_filter && !present_pad_filter(vk)) vk = 0;
            if (vk == was[i]) continue;
            if (was[i] && present_pad_press(was[i], 0)) post(was[i], 0);
            if (vk && present_pad_press(vk, 1)) post(vk, 1);
            was[i] = vk;
        }
        was_menu = keys;
        if (!present_pad_on || menu) memset(&g, 0, sizeof g);
        if (present_pad_joystick) present_pad_joystick(&g, menu ? 0 : s_joy);
        if (present_pad_joysticks)
            for (int n = 0; n < PRESENT_PADS; n++) {
                int has = present_pad_on && present_pad_read_n(n, &g);
                present_pad_joysticks(n, has ? &g : NULL, has ? present_pad_joy_buttons(&g) : 0);
            }
    }
}

void present_pad_keys(const char* defaults) {
    char* sl;
    if (s_running) return;
    snprintf(s_path, sizeof s_path, "%s", present_ini());
    sl = strrchr(s_path, '\\');
    strcpy(sl ? sl + 1 : s_path, "controller.ini");
    present_pad_load(s_path, defaults);
    s_running = 1;
    CloseHandle(CreateThread(NULL, 0, keys_thread, GetThreadDesktop(GetCurrentThreadId()), 0, NULL));
    fprintf(stderr, "[pad] Xbox controller as keys %s (%s)\n", present_pad_on ? "on" : "off", s_path);
}

int present_pad_keys_running(void) { return s_running; }

void present_pad_keys_edit(void) {
    ShellExecuteA(NULL, "open", "notepad.exe", s_path, NULL, SW_SHOWNORMAL);
}
