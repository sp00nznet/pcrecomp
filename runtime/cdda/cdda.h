/*
 * cdda.h - a CD's Red Book audio from the user's BIN/CUE, for a host whose game plays CD tracks.
 *
 * One disc. cdda_open reads a CUE (one BIN, or one BIN per track as Redump writes them) into a
 * track table in disc sectors (LBA 0 = 00:02:00, MSCDEX's HSG sector 0). The host mixes the
 * playing range into its own output with cdda_mix, so the play position is the audio actually
 * rendered: deterministic under an emulated clock. cdda_mscdex answers a real-mode MSCDEX device
 * request (INT 2Fh AX=1510h) in guest memory: the track table, play, stop, resume, the Q channel,
 * busy, and the volume. Any host can use it: a DOS16 machine passes its 1 MB, dos32 its low memory.
 */
#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int      cdda_open(const char *cue);     /* 1: a disc with at least one audio track */
int      cdda_find(const char *dir);     /* cdda_open on the first *.cue in dir */
int      cdda_tracks(void);              /* 0 when no disc */
uint32_t cdda_track_start(int t);        /* track t's INDEX 01, in disc sectors; t = n+1 is the lead-out */
int      cdda_track_audio(int t);
int      cdda_track_of(uint32_t lba);

void     cdda_play(uint32_t lba, uint32_t count);   /* replaces any play */
void     cdda_stop(void);                /* MSCDEX's: a stop while playing pauses, a second one resets */
void     cdda_resume(void);
int      cdda_playing(void);
uint32_t cdda_pos(void);                 /* the sector being heard */

/* Add the play to stereo 16-bit frames at the host's rate (44.1 kHz, linear resampling). */
void     cdda_mix(int16_t *stereo, int frames, int rate);

/* An MSCDEX device request at linear address req of real-mode memory mem (1 MB). */
void     cdda_mscdex(uint8_t *mem, uint32_t req);

/* A CD driver's device header at linear hdr, for INT 2Fh AX=1501h's list: some games (Corridor 7)
 * far-call its strategy and interrupt entries (offsets in hdr's segment) instead of AX=1510h.
 * The host routes those two far calls to: strategy, keep ES:BX; interrupt, cdda_mscdex on it. */
void     cdda_device_header(uint8_t *mem, uint32_t hdr, uint16_t strategy, uint16_t interrupt, int drive);

uint32_t cdda_msf(uint32_t lba);         /* disc sector -> 00MMSSFF (adds the 2 s lead-in) */

#ifdef __cplusplus
}
#endif
