/* present_int.h - what the presenter's files share (not for titles). */
#pragma once
#include "present.h"

/* Where the picture goes in the client area, in pixels. */
typedef struct { int left, top, right, bottom; } present_rect;
void present_fit(int cw, int ch, const present_frame* f, int scale, present_rect* r);

/* The picture as packed 0x00RRGGBB rows (its own pixels when they already
 * are), in a buffer of the presenter's: what GDI, SDL and a GPU without
 * 5-6-5 textures are given. NULL if out of memory. */
const uint32_t* present_xrgb(const present_frame* f);

/* The title bar: "name", or "name - note" (present_caption below). */
void present_caption(char* out, int n, unsigned now_ms);
extern unsigned present_changed_at;   /* a setting changed (ms): its name shows for 2 s */
extern int present_captured;          /* present_title.mouse_move: the mouse is ours now */
extern unsigned present_hint_until;   /* "... frees the mouse" until then */
extern const char* const present_scale_labels[PRESENT_SCALES];   /* for the menus */

/* present_test: a 32-bit top-down picture into a BMP. 0 on success. */
int present_write_bmp(const char* path, const uint32_t* px, int w, int h, int pitch);

/* The window's last place, [section] window=x,y,w,h. 0 if none. */
int present_saved_place(int* x, int* y, int* w, int* h);
void present_save_place(int x, int y, int w, int h);
extern int present_pad_on;            /* [section] controller (present_pad_keys) */
void present_toggle_mute(void);        /* the menu's Mute: g_present.muted, the ini, the title's hook */
void present_key(int sc, int down);    /* a key to the title, remembered while it is down */
extern volatile int present_menu_open;  /* the settings menu is up: the pads read as let go */
void present_release_held(void);       /* every key the title holds, let go (the focus went) */

#ifdef _WIN32
#include <windows.h>
/* present_d3d.c: scale f into rect r of hw's cw x ch client area (hw NULL:
 * an offscreen target, read back into out, cw x ch). 0 if Direct3D can't. */
int present_d3d_draw(HWND hw, const present_frame* f, const present_rect* r, int cw, int ch,
                     int scale, int look, int vsync, uint32_t* out);
void present_d3d_shot(const char* path);
void present_d3d_forget(void);           /* the device and swap chain let go (present_release) */   /* the next frame drawn into hw, as a BMP */

/* pad.c's mapper, for the menu and the self-test. Its pointer (controller.ini's
 * `pointer = left_stick`, `a = MOUSE1`) reaches the window as these: the move
 * in 1/1000 pixel of a 320-wide picture (wParam x, lParam y), and a button
 * (wParam 1, 2 or 4; lParam down). */
enum { PRESENT_WM_PAD_POINTER = WM_APP + 0x50, PRESENT_WM_PAD_BUTTON };
extern int present_pad_pointer;            /* 0 none, 1 the left stick, 2 the right */
int present_pad_keys_running(void);
void present_pad_keys_edit(void);
void present_pad_load(const char* path, const char* defaults);
int present_pad_line(char* line, int lineno);
int present_pad_key_vk(const char* name);   /* -1: no such key */
int present_pad_mapped(const char* input);  /* the vk it presses; -1: no such input */
int present_pad_menu_key(const char* input);   /* the vk it presses in a menu; 0: none */
int present_pad_press(int vk, int down);    /* 1 if the key changes (counted) */
int present_pad_period(int ms);             /* present_pad_ms, 1 to 100 */
float present_pad_step(double took, int ms);
unsigned present_pad_joy_buttons(const present_pad* g);   /* the JOYn buttons a pad presses */
#endif
