/*
 * win16_cdaudio - CD music for a lifted Win16 game from the player's BIN/CUE:
 * native32's MCI "cdaudio" (mcicd32.c, cdda.c) put in front of the Win16
 * host's MMSYSTEM. The title compiles this file, native32/mcicd32.c and
 * cdda/cdda.c.
 */
#pragma once
/* A CUE, or a folder holding one. 0: no audio tracks there, and the real CD drive answers. */
int  win16_cdaudio(const char *cue_or_dir);
void win16_sound_mute(int on);            /* present_hooks.mute: the disc image and sndPlaySound */
