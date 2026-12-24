# runtime/present: the window

A lifted game's window, shared by every title: the game's picture scaled on the GPU, the player's
keys, mouse and pad handed back, and the settings kept in an ini beside the program. Before this,
Gunman Chronicles' presenter had been copied into about fifteen game repos and each copy had drifted:
a fix made in one never reached the others. The copies' fixes are collected here (the last section),
and a title now keeps only its frame source and its own options.

| File | What |
|---|---|
| `present.h` | the interface; the title defines `present_title` |
| `present.c` | portable: the settings and the ini, the command line, where the picture goes, the title bar, BMPs |
| `present_win.c` | Windows: the window (its own, or the game's), the menu, fullscreen, the mouse, GDI |
| `present_d3d.c` | Windows: Direct3D 11, the five scalings, offscreen drawing for `present_test` |
| `present_sdl.c` | Linux, macOS, the browser: the same with SDL2 |
| `pad.c` | Windows: the XInput pad, and `controller.ini`'s pad-as-keys mapper |
| `present_selftest.c` | the checks, with no window and no game |
| `cmake/pcrecomp_present.cmake` | `pcrecomp_present(<target>)`: the right files and libraries for the system |

## Three ways to use it

**Its own window** (a dos32 title: Theme Park). The title fills in hooks and calls `present_run()`
on the main thread while the game runs on another. Each frame the presenter calls `tick` (the pad),
then `frame` for the newest picture, draws it, and hands keys and the mouse back through `key`,
`mouse` or `mouse_move`.

**The game's own window** (a native32 title whose DirectDraw shim draws: GTA). The shim calls
`present_show(hwnd, &frame)` at each flip. The first call takes the window over: resizable, ours to
place, our keys ahead of the game's window procedure, its mouse mapped back to frame pixels. Three
calls let the title's API bridge keep the game from undoing that: `g_present_owns_window` (ignore the
game's own moves, sizes and styles for the window), `present_swap_game_proc` (the game subclassing
its window goes under the presenter, not over it: MGL does it at every mode change) and
`present_takes_message` (F9-F12 and Alt+Enter come out of the game's own message loop, or GTA's F12
also opened its in-game video menu).

**The game's own window, drawn by the game** (a native32 title whose game draws through its own
Direct3D 8 or 9 device: Crazy Taxi). The title calls `present_attach(hwnd)` once, when the game has
made its window. The window is taken over as `present_show` does, for the presenter's keys
(F10's menu, F11 and Alt+Enter), its place, fullscreen and the pad, but the presenter draws
nothing: the picture's settings are not offered (F9 and F12 are the game's keys, and the menu has no
Scaling or Vivid color), and the mouse goes to the game unmapped. The window keeps its visibility, so
a hidden `--headless` window stays hidden. The title follows the window's size itself, from its own
`WM_SIZE`: Crazy Taxi resets its device at the new size.

```c
#include "present/present.h"
present_hooks present_title = {
    .name = "Theme Park", .section = "display", .scale = PRESENT_INTEGER,
    .frame = tp_frame, .key = dos32_key, .mouse_move = dos32_mouse_move,
    .tick = tp_tick, .menu = tp_menu, .command = tp_command, .mute = sound_set_mute,
};
int main(int argc, char** argv) {
    present_load_settings();                     /* the ini first */
    for (int i = 1; i < argc; i++)
        if (!present_arg(argc, argv, &i)) { /* the title's own flags */ }
    /* start the game's thread, then: */
    present_run();                               /* until the window closes */
}
```

## Keys

| Key | |
|---|---|
| F12 | scaling: sharp-bilinear, smooth, CRT, nearest, integer |
| F9 | color: natural or vivid |
| F11, Alt+Enter | borderless fullscreen on the window's monitor, and back |
| F10, a right-click on the bars | the settings menu: scaling, color, fullscreen, mute, the pad; then the title's items |
| Alt+F4 | close |

They act on the first press, not on auto-repeat, and their releases are not passed on. A title can
leave F9, F10, F11 or F12 to its game (`game_keys`: Warcraft's F9; G-Nome's F9 and F10, which are two
of its in-combat F1-F10 orders). With F10 the game's, Ctrl+Shift+F10 and a right-click on the bars open
the settings menu. A game whose own menu key is F10
(Warcraft II) names it in `menu_key`, and the settings menu offers it first. A title whose game has
no use for the right button (GTA) sets `menu_anywhere`, so a right-click anywhere opens the menu.

## Settings

In the ini beside the program, `<program>.ini` (or `present_title.ini`), under the title's section:
`scale`, `vivid`, `fullscreen`, `vsync`, `window` (the window's last place, `x,y,w,h`, used only if
it is still on a screen), `controller` (the pad mapper on or off); and `[sound] mute`. The command
line wins: `present_arg` takes `--scale NAME`, `--look natural|vivid`, `--fullscreen`, `--windowed`,
`--vsync 0|1`, `--gdi` and `--no-pad`. `PCRECOMP_MUTE=1` mutes a run without saving it. The title's
own keys use the same file through `present_ini_get`/`present_ini_set` (Windows' profile functions,
or the same format on POSIX).

## The picture

8-bit with a palette, 16-bit 5-6-5 or 32-bit 0x00RRGGBB, any pitch. `aspect_w:aspect_h` is the
picture's shape on the monitor it was made for: 320x200 and 640x400 were shown at 4:3 with tall
pixels; 0 means square pixels. The picture is centered at that shape and letterboxed. Integer
scaling uses the largest whole multiple of its pixels (square) that fits, and a picture larger than
the window is shrunk to fit rather than cut off.

Direct3D 11 draws it: the picture goes into a texture (16-bit as B5G6R5 where the GPU samples it,
converted otherwise; 8-bit through the palette) and a pixel shader scales it. The shader is Theme
Park's (Gunman's), to the character, so its present-test BMPs still match:

| Scaling | |
|---|---|
| sharp | sharp-bilinear: whole texels stay crisp, only their edges blend, so a 4.5x upscale neither blurs nor shimmers |
| smooth | bilinear |
| crt | scanlines and an aperture-grille mask, faded in from 1.5x to 3x (below that they beat against the pixel grid) |
| nearest | plain pixels |
| integer | nearest at whole multiples |

The device is made without a window; a window gets a swap chain from the device's own factory
(flip model, `DXGI_MWA_NO_ALT_ENTER`: Alt+Enter is ours, borderless, not DXGI's exclusive mode).
Without a GPU, or where the GPU won't present to the window, it is WARP, which is still Direct3D;
`PRESENT_DRIVER=warp` asks for WARP. The log names the adapter, which matters on a VM: there the
default adapter is the virtual display, whose Direct3D is the "Microsoft Basic Render Driver"
(WARP), not a passed-through card. If Direct3D can't draw at all, GDI does: `StretchDIBits`,
nearest, or halftone for smooth; no vivid and no CRT.

SDL2 draws it on Linux, macOS and in the browser: nearest or linear in the renderer, sharp as a
whole-multiple nearest prescale then linear, CRT as a multiply overlay of the shader's scanlines and
grille, and vivid on the CPU. Its settings menu is a row of dialogs: Display, then the title's pages.

## The mouse

**Absolute** (`mouse`): the window's pointer in frame pixels, held to the picture (in the bars it is
the picture's edge, where a game's edge scrolling expects it). The game draws its own pointer, so
Windows' is hidden over the picture and shown over the bars; for a game that uses Windows' own
pointer, `cursor` says which to show over the picture. A press on the bars is not the
game's. While a button is down the window keeps the mouse, so a drag that leaves the picture still
ends in the game.

**Captured** (`mouse_move`, a game that reads how far the mouse moved, not where it is): a click in
the picture captures the mouse. The Windows pointer, hidden, keeps the player's own speed and
acceleration, is held to the picture and is put back in the middle before it reaches an edge, so
motion past the edge still counts. Alt+Tab, the Windows key and F10 free it. Windows drops a clip on
its own now and then (another program's `ClipCursor`, a desktop switch); it is put back.

Either way, when the window loses the keyboard every key and button the game holds is let go:
otherwise Alt+Tab left the game holding Alt.

## The pad

`present_pad_read` gives the first controller connected (XInput's four slots, or SDL's
GameController), only while the window is in front: unplugged or in the background it reads as
released, so nothing stays held. An empty XInput slot is asked once a second, as XInput enumerates
devices to answer it. A title maps the pad itself (Theme Park: the stick is the pointer) or hands it
to `present_pad_keys(defaults)`: `controller.ini` beside the program, written with the title's
defaults on the first run, where each input presses a key (`a = ENTER`, `stick_up = UPARROW`),
posted to the window as the keyboard's would be. Two inputs on one key press it with the first and
let it go with the last. The settings menu then has "Xbox controller" and "Edit controller.ini".

A game played with the mouse needs more than keys: `pointer = left_stick` (or `right_stick`) makes
that stick the mouse pointer, faster the further it is pushed (`pointer_speed`, 1 by default), and
`MOUSE1`, `MOUSE2` and `MOUSE3` are its buttons (`a = MOUSE1`). The pointer starts where the mouse
left it and is held to the picture; a title with an absolute `mouse` gets it there, one with
`mouse_move` gets the motion. The game's own window (`present_show`) gets them as its procedure's
`WM_MOUSEMOVE` and button messages, in frame pixels; not one the game draws itself
(`present_attach`). Windows also sends the window a
mouse move where nothing moved (a window above it changed, the focus came back): those are
ignored, or they took the pad's pointer back to where the mouse was.

A game with joystick code of its own gets the stick itself: `present_pad_joystick` is handed the
sticks and triggers as they are and the inputs `controller.ini` gives `JOY1` to `JOY16`, and the
title passes them to `native32_input_joy`, a DirectInput joystick of the host's
(`native32_input_joystick`; Episode I Racer steers with it). `present_pad_sendinput = 1` sends the
mapper's keys with SendInput, for a game that reads the keyboard through DirectInput and never sees
a posted one. `present_pad_ms` is how often the pad is read (8 ms, 1 to
100): Full Tilt! reads it every 2. Windows' timer must be raised for less than 16 (`timeBeginPeriod(1)`).

Opening the settings menu lets go every key and mouse button the game holds, as losing the focus does:
the menu takes their releases.

For several players, `present_pad_read_n` reads pad 0 to 3, numbered as they connect, and
`present_pad_joysticks` hands the title every pad with the `JOYn` buttons it presses by the same
`controller.ini` (Micro Machines 2: a pad for each of its four players). The keys in the file are
the first pad's alone. While the settings menu is open all four read as let go, so no car keeps
accelerating behind it.

## Checking it with no screen

`present_test(dir)` draws the title's picture through every scaling at 1440x1080, offscreen, into
`dir/<scaling>.bmp`, and returns the number that failed. It needs no window and no display: it runs
over SSH (session 0), where a test through a hidden window's swap chain fails with
`DXGI_ERROR_NOT_CURRENTLY_AVAILABLE`. `PRESENT_SHOT=file.bmp` (and `PRESENT_SHOT_AT=seconds`, 30)
writes a running window's picture once.

```
clang-cl /I. present_selftest.c present.c present_win.c present_d3d.c pad.c ^
         user32.lib gdi32.lib shell32.lib d3d11.lib dxgi.lib dxguid.lib
present_selftest.exe %TEMP%
cc -I. present_selftest.c present.c present_sdl.c $(sdl2-config --cflags --libs) -lm && ./a.out /tmp
```

The self-test checks where the picture goes, the pixel formats, the ini, the command line, the
title bar, held keys let go, mute, `controller.ini`, the mouse and the pad in `present_show`'s window, `present_attach`'s window, and `present_test`'s
five BMPs of a made-up picture: 38 checks on Windows (Direct3D and WARP), 24 with SDL's software
renderer (the pad mapper and `present_attach` are Windows only).

## Where it came from, and the fixes it collects

Built from Theme Park's presenter (dos32, its own window, SDL on Linux) and GTA's (the game's own
window, the DirectDraw shim), both Gunman Chronicles' to begin with (same author, MIT). The other
copies were read for fixes that one had and the rest lacked:

| Fix | From |
|---|---|
| Per-monitor DPI aware: system-aware, Windows stretched the finished picture on a monitor of another scale, and sharp-bilinear came out blurred | Red Alert 2, GTA |
| The window's saved place is used only while it is on a screen (`MonitorFromRect`); a place saved on an unplugged monitor opened the window off-screen | Red Alert 2, Tiberian Sun, Fallout Tactics, Rebellion, Civ III |
| The cursor clip is put back when Windows drops it | Red Alert 2 |
| Alt+F4 closes the window; Theme Park gave it to the game | Civ III, Warcraft |
| No frame buffers in the image: two 33 MB statics pushed a 32-bit exe over ntdll's base (RA2 #30); Theme Park's 8 MB frame is on the heap now | Red Alert 2, Civ III |
| The program's own icon, when it has one | Red Alert 2 family |
| Integer scaling of a picture larger than the window shrinks it instead of cutting it off | GTA |
| 16-bit pictures as B5G6R5 textures, converted where the GPU lacks the format; the conversion repeats each channel's top bits (white was F8FCF8) | GTA |
| Our keys act on the first press (holding F12 ran through the modes) and their releases are not passed on (Theme Park passed F10's and Enter's) | GTA, Gunman |
| No beep on Alt+Enter, nor for Alt and a game key | GTA |
| A fullscreen game's topmost style is cleared when its window is taken over | GTA |
| Fullscreen on the window's own monitor; Theme Park used the primary | Gunman, GTA, Red Alert 2 |
| The pad: the first controller connected, not only XInput's slot 0; empty slots asked once a second | Hover! |
| The pad lets go when unplugged; Theme Park's kept holding | Hover!, GTA |
| The pad acts only while the window is in front; Theme Park's moved the game's pointer from the background | Gunman, GTA, Epic Pinball |
| Two pad inputs on one key: down with the first, up with the last | GTA |
| `present_test` draws offscreen, so it runs where no window can be made | Epic Pinball |
| SDL's CRT overlay is made again when the picture moves sideways (the grille follows the window's columns) | Epic Pinball |
| The absolute mouse: held to the picture, a press on the bars not the game's, the mouse kept while a button is down, Windows' pointer over the bars only | Warcraft |
| Every held key and button let go when the window loses the keyboard | Warcraft |
| The game's own menu key in the settings menu; F9-F12 left to a game that uses them; mute through the title; the title and ini name as parameters | Warcraft |
| `present_test` counts a BMP it could not write as a failure | (here) |

Left in their games, as features rather than fixes: Red Alert 2's blurred bars, UI scale and
modern controls; SimCity 2000's line (Hover!, Motor Town Madness, POD, Streets of SimCity,
Virtual Springfield) with Scale2x, glow, dithering, CRT curvature and a menu bar; Gunman's texture
filter; the Red Alert 2 family's forwarding of input to invisible game windows, which is a
presenter model of its own.

## A Win16 game

`runtime/win16/present` is that last model for the Win16 host: the game keeps its own GDI
windows, cloaked, and its frame's surface is copied into the presenter at every refresh. Keys and
mouse are posted to the window they would have reached, with the modifier keys, pointer and
buttons the game polls kept in step. The title compiles `win16_present.c`, points
`present_title`'s hooks at it and calls `win16_present_start()` from `RecompGame.start`. The
game's menu bar moves to the presenter's window. The X is passed to the game, which may ask first. CivNet (`runtime/civnet.c`) is the example.

`present/scale2x.h` is Scale2x for a title that wants its pixel art smoothed.

## Adopting it

`include(${PCRECOMP}/cmake/pcrecomp_present.cmake)` and `pcrecomp_present(<target>)` in CMake;
define `present_title`; call `present_load_settings()` before the command line and `present_arg()`
in its loop; then `present_run()` (its own window), `present_show()` at each flip (the game's), or
`present_attach()` once (the game's, which it draws itself). Theme Park (`src/runtime/present.c`),
GTA (`src/remaster/present.c`) and Crazy Taxi (`src/runtime/host.c`) are the worked examples.
