/*
 * win16_present - a lifted Win16 game in the shared presenter's window
 * (runtime/present, docs/PRESENT.md): scaled, resizable, fullscreen, with its
 * settings menu.
 *
 * The game draws with GDI into real windows of its own. Those stay: they are
 * cloaked (composed by Windows, shown nowhere), their picture is copied from
 * the frame at every refresh, and the player's keys and mouse are posted to
 * the window they would have reached.
 *
 * The title compiles win16_present.c (it is not in host/, whose files every
 * game builds), links pcrecomp_present, and defines present_title with these
 * hooks. win16_present_start() goes in RecompGame.start. For a game with
 * RecompGame.real_windows.
 */
#pragma once
#include "present/present.h"

int   win16_present_frame(present_frame* f);
void  win16_present_key(int sc, int down);
void  win16_present_mouse(int x, int y, int buttons);
void  win16_present_tick(void);
void* win16_present_cursor(void);
void  win16_present_menu(void* m);        /* "Smooth pixel art" */
void  win16_present_command(int id);

/* Reads the settings and the command line, and opens the window. */
void  win16_present_start(void);
