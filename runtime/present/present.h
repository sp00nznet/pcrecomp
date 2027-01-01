/*
 * present - a lifted game's window: its picture scaled on the GPU, the
 * player's keys, mouse and pad handed back, and its settings in an ini.
 *
 * One presenter for every title, so a fix made here reaches all of them. It
 * grew out of Gunman Chronicles' (Direct3D 11, sharp-bilinear), Theme Park's
 * (dos32: a window of its own, and SDL2 on Linux) and GTA's (the lifted
 * game's own window, fed by its DirectDraw shim). docs/PRESENT.md has the
 * reasoning and what each title had fixed in its copy.
 *
 *   F12              scaling: sharp-bilinear, smooth, CRT, nearest, integer
 *   F9               color: natural or vivid
 *   F11, Alt+Enter   borderless fullscreen on the window's monitor
 *   F10, right-click on the bars   the settings menu, which a title extends
 *                                  (Ctrl+Shift+F10 when F10 is the game's)
 *
 * A title uses it one of two ways:
 *   - its own window (a dos32 game): present_run() on the main thread; the
 *     title's hooks give it pictures and take the keys and the mouse;
 *   - the game's window (a native32 game): present_show() at each flip, which
 *     takes the window over the first time.
 * Pictures are 8-bit with a palette, 16-bit 5-6-5 or 32-bit 0x00RRGGBB. They
 * are drawn with Direct3D 11 (WARP when there is no GPU), else GDI; on Linux
 * and macOS with SDL2's renderer.
 *
 * The title defines `present_title` (below) and links the files for its
 * system: cmake/pcrecomp_present.cmake does both lists.
 */
#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { PRESENT_SHARP, PRESENT_SMOOTH, PRESENT_CRT, PRESENT_NEAREST, PRESENT_INTEGER, PRESENT_SCALES };

/* The presenter's settings, kept in the title's ini under its section
 * (scale, vivid, fullscreen, vsync; window, the window's last place). The
 * command line wins: present_arg, after present_load_settings. */
typedef struct {
    int scale;        /* PRESENT_* */
    int look;         /* 0 natural, 1 vivid */
    int fullscreen;   /* borderless, on the window's monitor */
    int vsync;
    int gdi;          /* 1: no Direct3D */
    int muted;        /* [sound] mute, through present_title.mute; PCRECOMP_MUTE=1 for a run */
} present_settings;
extern present_settings g_present;

/* A picture, as the game left it. */
typedef struct {
    const void* px;           /* the top row first */
    int w, h;
    int bpp;                  /* 8, 16 (5-6-5) or 32 (0x00RRGGBB) */
    int pitch;                /* bytes from one row to the next; 0: w * bpp / 8 */
    const uint32_t* pal;      /* bpp 8: 256 colors, 0x00RRGGBB */
    int aspect_w, aspect_h;   /* its shape on the monitor it was made for (4:3 for
                               * 320x200, whose pixels were tall); 0: square pixels */
} present_frame;

/* Keys of the presenter's that a title can leave to its game (game_keys). */
enum { PRESENT_KEY_F9 = 1, PRESENT_KEY_F11 = 2, PRESENT_KEY_F12 = 4,
       PRESENT_KEY_F10 = 8 };   /* F10 the game's: Ctrl+Shift+F10 (or a right-click on the bars) is the menu */

/* What the title tells the presenter. A hook left NULL is not called. */
typedef struct {
    const char* name;         /* the window's title */
    const char* ini;          /* the ini's file name, beside the program; NULL: <program>.ini */
    const char* section;      /* the ini section of the settings above; NULL: "present" */
    int scale;                /* the scaling when the ini has none (0: sharp) */
    int game_keys;            /* PRESENT_KEY_*: the game's, not the presenter's */
    int menu_key;             /* the game's own menu key (a set-1 code), when it is F10:
                               * the settings menu offers it first, as menu_label */
    const char* menu_label;
    int shape_w, shape_h;     /* the first window's shape, at 85% of the work area's
                               * height; 0: 4:3 */
    int menu_anywhere;        /* 1: a right-click anywhere opens the settings (the game
                               * has no use for the right button); 0: on the bars only */

    /* present_run (and present_test): */
    void (*start)(int* w, int* h);     /* before the window opens, on its thread: the title's
                                        * first client size in *w, *h, used when the ini
                                        * has no place for it and it fits */
    int  (*frame)(present_frame* f);   /* the newest picture; 0 while there is none */
    void (*key)(int sc, int down);     /* a set-1 make code, 0xE0 in bits 8-15 for an
                                        * extended key; auto-repeat comes as more downs */
    void (*mouse)(int x, int y, int buttons);   /* in frame pixels, held to the picture;
                                                 * buttons 1 left, 2 right, 4 middle. Not
                                                 * captured: a press on the bars is not the
                                                 * game's, a drag keeps the mouse till it ends */
    void (*mouse_move)(double dx, double dy, int buttons);
                              /* set: a click in the picture captures the mouse and it
                               * moves relatively, in frame pixels (a game that reads
                               * motion, not position); Alt+Tab and F10 free it */
    void (*tick)(void);       /* once a frame on the window's thread: the pad, say */

    /* Both: */
    void (*menu)(void* m);    /* F10: the title's items, after the presenter's. Windows:
                               * m is an HMENU (ids 1..0x7EFF); SDL: buttons added with
                               * present_menu_add, each a page of the title's own */
    void (*command)(int id);  /* one of them was chosen */
    const char* (*note)(void);/* a few words for the title bar now, or NULL */
    void (*mute)(int on);     /* set: the menu has Mute, and the sound follows g_present.muted */
    void* (*cursor)(void);    /* Windows, present_run, absolute mouse: the pointer over the picture
                               * now (an HCURSOR), for a game that uses Windows' and draws none;
                               * NULL: none */
} present_hooks;

/* Defined by the title. */
extern present_hooks present_title;

/* The ini (present_ini) and the settings in it. Call it first. */
void present_load_settings(void);

/* --scale NAME, --look natural|vivid, --fullscreen, --windowed, --vsync 0|1,
 * --gdi, --no-pad: 1 if argv[*i] is one of them (*i is moved past a value). */
int present_arg(int argc, char** argv, int* i);

int present_scale_from_name(const char* name);   /* -1 if it is none */
const char* present_scale_name(int scale);

/* Per-monitor DPI aware, so the picture is drawn at the window's real pixels
 * (unaware, Windows stretches the finished picture by the display scale and
 * blurs it). present_run does it itself; a title that hands its own window to
 * present_show calls it before the game makes the window. */
void present_dpi_aware(void);

/* The title's own window, on this thread, until it closes. */
void present_run(void);
/* Close it, from any thread (the game ended). */
void present_close(void);

/* Windows: the game's own window, at each flip (its thread). The first call
 * takes the window over: resizable, ours to place, our keys ahead of the
 * game's procedure, its mouse mapped back to frame pixels. Returns 0 when
 * nothing could be drawn, and the title draws it the old way. */
int present_show(void* hwnd, const present_frame* f);

/* Windows: the game's own window, which the game draws itself through its
 * own device (a Direct3D 8 or 9 game: Crazy Taxi). Taken over as present_show
 * does, for the presenter's keys, menu, fullscreen, place and pad, but with
 * nothing drawn: the picture's settings (F9 color, F12 scaling) are the
 * game's keys, the menu has neither, and the mouse is the game's, unmapped.
 * The window keeps its visibility. The title follows the window's size
 * itself (its WM_SIZE). Call once, on the window's thread. */
void present_attach(void* hwnd);

/* What a lifted game's window calls need, once present_show has its window:
 * the game's own moves, sizes and styles for it are to be ignored; a message
 * (MSG*) out of the game's PeekMessage that is the presenter's alone (F9-F12,
 * Alt+Enter, the menu's right-click) is dispatched and not handed to the game;
 * and the game subclassing its window goes under the presenter, not over it
 * (returns the procedure it would have had). */
/* Windows: the game's window that present_show took, given back as it was
 * (style, place, procedure; no swap chain left on it): for a game that shows
 * a DirectDraw mode in a window it otherwise draws with GDI (Driver's Ed's
 * sim in its shell's window). The next present_show takes it again. */
void present_release(void);
extern int g_present_owns_window;
int present_takes_message(const void* msg);
void* present_swap_game_proc(void* proc);

/* The title's picture (its frame hook) through every scaling at 1440x1080,
 * offscreen, into DIR/<scale>.bmp: the shaders checked with no window and no
 * display. Returns the number that failed. */
int present_test(const char* dir);

/* The window, for a title's own menu: an HWND, or an SDL_Window*. */
void* present_window(void);
/* The client area now, in pixels. */
void present_client(int* w, int* h);
/* A client area of w x h, centered on the window's monitor (out of fullscreen). */
void present_resize(int w, int h);
void present_set_fullscreen(int on);
/* The ini and the settings in it, after a menu changed them. */
void present_save_settings(void);

/* SDL's menu: a button for the title's menu hook, and a dialog of buttons for
 * its own pages (the chosen index; -1 for the last, which is Close/Cancel). */
void present_menu_add(void* m, int id, const char* label);
int present_ask(const char* text, const char* const* labels, int n);

/* The ini beside the program: <exe name>.ini. */
const char* present_ini(void);
int  present_ini_get(const char* sec, const char* key, const char* def, char* out, int n);
int  present_ini_int(const char* sec, const char* key, int def);
void present_ini_set(const char* sec, const char* key, const char* val);
void present_ini_set_int(const char* sec, const char* key, int val);

/* The pad: an Xbox controller (XInput), or on Linux any pad SDL knows as a
 * GameController. The first one connected, and only while the window is in
 * front: otherwise 0 and everything released. Sticks -1..1 with y down,
 * triggers 0..1, buttons in XInput's bits (PRESENT_PAD_*). */
enum { PRESENT_PAD_UP = 1, PRESENT_PAD_DOWN = 2, PRESENT_PAD_LEFT = 4, PRESENT_PAD_RIGHT = 8,
       PRESENT_PAD_START = 0x10, PRESENT_PAD_BACK = 0x20, PRESENT_PAD_LSTICK = 0x40, PRESENT_PAD_RSTICK = 0x80,
       PRESENT_PAD_LB = 0x100, PRESENT_PAD_RB = 0x200, PRESENT_PAD_A = 0x1000, PRESENT_PAD_B = 0x2000,
       PRESENT_PAD_X = 0x4000, PRESENT_PAD_Y = 0x8000 };
typedef struct { float lx, ly, rx, ry, lt, rt; unsigned buttons; } present_pad;
int present_pad_read(present_pad* p);
/* Pad n of up to four (0 is the one above), numbered as they connect; a pad keeps its number until
 * it is unplugged. For games with several players. */
enum { PRESENT_PADS = 4 };
int present_pad_read_n(int n, present_pad* p);

/* Windows: the pad as keys, by controller.ini beside the program, written
 * with `defaults` on the first run: each input presses a key, posted to the
 * window as the keyboard's would be (`a = ENTER`, `stick_up = UPARROW`...).
 * The F10 menu gains "Xbox controller" (on/off, [section] controller) and
 * "Edit controller.ini". Starts a thread; call once. */
void present_pad_keys(const char* defaults);
/* For a game that reads a joystick (native32_input_joy): the sticks and
 * triggers as they are and the inputs controller.ini gives JOY1..JOY16, 125
 * times a second on the mapper's thread; all zero while there is no pad, it is
 * switched off, the window is not in front or the settings menu is open. Set
 * before present_pad_keys. */
extern void (*present_pad_joystick)(const present_pad* p, unsigned buttons);
/* The same for every pad, for a game with several players: pad n (0-3) and the JOY1..JOY16 its
 * inputs press by the same controller.ini, as often as the other; p is NULL (and buttons 0) while
 * there is no pad n or the settings menu is open. The keys in controller.ini are pressed by pad 0
 * alone. */
extern void (*present_pad_joysticks)(int n, const present_pad* p, unsigned buttons);
/* 1: the mapper's keys go in by SendInput, for a game that reads the keyboard
 * through DirectInput and would miss a posted one. */
extern int present_pad_sendinput;
/* Windows: 0 keeps the pad from pressing this key now, and lets it go if it is down. For a game with
 * the pad as a second player's joystick: its keys would drive the first player too. */
extern int (*present_pad_filter)(int vk);
/* Windows: 1 while a menu or dialog of the game's own is up. There, as in the settings menu, the pad
 * has the keys of a menu instead of controller.ini's: d-pad and left stick the arrows, A Enter, B and
 * Start Escape, X Space, Y and RB Tab. */
extern int (*present_pad_menu)(void);
/* How often the mapper reads the pad, in ms (8). A game where a press must
 * count at once (pinball) sets less, and timeBeginPeriod(1), or Windows makes
 * it 16; the pointer keeps its speed. 1 to 100: anything else is the nearest. */
extern int present_pad_ms;

#ifdef __cplusplus
}
#endif
