/* win16_remote.h - what win32_backend.c and win16_present.c share: the player's
 * window is another one, on a thread of its own, and the game's own windows
 * are out of sight behind it. All zero (off) for a game that doesn't use it. */
#pragma once
#include <windows.h>

enum { REMOTE_SHIFT = 1, REMOTE_CTRL = 2, REMOTE_ALT = 4, REMOTE_CAPS = 8, REMOTE_NUM = 16 };
typedef struct {
    int on;
    volatile LONG mods;               /* REMOTE_*, as of the last key posted */
    volatile HCURSOR cursor;          /* the game's */
    volatile HMENU bar;               /* the frame's menu, shown on the player's window */
    volatile LONG bar_new;            /* it was set or changed */
    volatile LONG deaf;               /* the frame is disabled, behind a dialog: no menu either */
    HWND (*window)(void);             /* the player's window: dialogs belong to it */
    void (*frame)(HWND h);            /* the game's frame was made, not shown yet */
    int  (*menu)(HMENU m, int x, int y);   /* a pop-up menu there (frame pixels): the command, or 0 */
} Win16Remote;
extern Win16Remote win16_remote;      /* win32_backend.c */

HWND win16_window_at(HWND top, int x, int y);          /* the window a click at client x,y of top reaches */
void win16_pointer(int x, int y, int buttons);         /* what GetCursorPos and the button states answer: screen pixels */
