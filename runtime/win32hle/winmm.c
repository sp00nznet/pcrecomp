/*
 * winmm.c - win32hle WINMM: multimedia timers, joystick, waveOut audio, MCI;
 * no mixer and no recording device.
 * On libc for timing; waveOut plays through dsound.c's host streams, each
 * buffer given back as it has been played (by the clock with no audio at
 * all, so a game's mixer thread keeps its pace without a sound card); no
 * joystick; MCI stubbed.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "win32hle.h"

#define MMSYSERR_NOERROR  0u
#define MMSYSERR_ERROR    1u
#define JOYERR_UNPLUGGED  167u
#define WHDR_DONE         0x00000001u
#define WHDR_INQUEUE      0x00000010u

/* --- multimedia timer --- */
static void m_timeGetTime(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    RET((uint32_t)(ts.tv_sec * 1000u + ts.tv_nsec / 1000000u), 0);
}
static void m_timeBeginPeriod(void) { RET(MMSYSERR_NOERROR, 1); }
static void m_timeGetDevCaps(void) {           /* (&TIMECAPS, size) */
    if (A32(0) && A32(1) >= 8) MEM32(A32(0)) = 1, MEM32(A32(0) + 4) = 1000000;
    RET(MMSYSERR_NOERROR, 2);
}

/* --- multimedia timers ---
 * Each timer is a host thread that calls the guest's callback through
 * hle_call_guest, so the callback runs once it gets the machine, as on
 * Windows it runs on winmm's thread. timeKillEvent returns only once a
 * callback already under way has finished (giving the machine up while it
 * waits): a game frees what its callback uses right after the kill
 * (Tiberian Sun's movie audio, its bring-up log 8). */
#define MAX_MMTIMERS 32
static struct { volatile int used, killed, inflight; uint32_t id, delay, proc, user, flags; pthread_t thread; } g_mmt[MAX_MMTIMERS];
static uint32_t g_mmt_next = 1;
volatile unsigned hle_mmt_fired, hle_mmt_started;      /* a host's diagnostics */
static void *mmtimer(void *arg) {
    __sync_fetch_and_add(&hle_mmt_started, 1);
    int i = (int)(intptr_t)arg;
    uint32_t due = hle_ticks_ms() + g_mmt[i].delay;
    for (;;) {
        int32_t wait = (int32_t)(due - hle_ticks_ms());
        if (wait > 0) usleep((useconds_t)wait * 1000u);
        if (g_mmt[i].killed) break;
        __sync_fetch_and_add(&g_mmt[i].inflight, 1);
        if (!g_mmt[i].killed) {
            if (g_mmt[i].flags & 0x30u) {                /* TIME_CALLBACK_EVENT_SET / _PULSE: proc is an event */
                uint32_t h = g_mmt[i].proc;
                mach_enter();
                hle_set_event(h);
                mach_leave();
            } else {
                uint32_t a[5] = { g_mmt[i].id, 0, g_mmt[i].user, 0, 0 };
                hle_call_guest(g_mmt[i].proc, 5, a);
                __sync_fetch_and_add(&hle_mmt_fired, 1);
            }
        }
        __sync_fetch_and_sub(&g_mmt[i].inflight, 1);
        if (!(g_mmt[i].flags & 1u)) break;               /* TIME_ONESHOT */
        due += g_mmt[i].delay ? g_mmt[i].delay : 1;
        if ((int32_t)(hle_ticks_ms() - due) > 1000) due = hle_ticks_ms();   /* fell far behind: no catch-up storm */
    }
    g_mmt[i].used = 0;
    return NULL;
}
static void m_timeSetEvent(void) {             /* (delay, resolution, proc, user, flags) */
    for (int i = 0; i < MAX_MMTIMERS; i++)
        if (!g_mmt[i].used) {
            g_mmt[i].used = 1, g_mmt[i].killed = 0, g_mmt[i].inflight = 0;
            g_mmt[i].id = g_mmt_next++, g_mmt[i].delay = A32(0), g_mmt[i].proc = A32(2), g_mmt[i].user = A32(3), g_mmt[i].flags = A32(4);
            if (pthread_create(&g_mmt[i].thread, NULL, mmtimer, (void *)(intptr_t)i) != 0) { g_mmt[i].used = 0; RET(0, 5); }
            pthread_detach(g_mmt[i].thread);
            RET(g_mmt[i].id, 5);
        }
    RET(0, 5);
}
static void m_timeKillEvent(void) {
    for (int i = 0; i < MAX_MMTIMERS; i++)
        if (g_mmt[i].used && g_mmt[i].id == A32(0) && !g_mmt[i].killed) {
            g_mmt[i].killed = 1;
            if (!pthread_equal(g_mmt[i].thread, pthread_self()))
                while (g_mmt[i].inflight) { hle_block_begin(); usleep(200); hle_block_end(); }
            RET(MMSYSERR_NOERROR, 1);
        }
    RET(97u /* MMSYSERR_INVALPARAM */, 1);
}
static void m_timeEndPeriod(void)   { RET(MMSYSERR_NOERROR, 1); }

/* --- joystick: none present, so the game takes its keyboard/mouse path --- */
static void m_joyGetNumDevs(void)   { RET(0, 0); }
static void m_joyGetDevCapsA(void)  { RET(JOYERR_UNPLUGGED, 3); }
static void m_joyGetPos(void)       { RET(JOYERR_UNPLUGGED, 2); }
static void m_joyGetPosEx(void)     { RET(JOYERR_UNPLUGGED, 2); }

/* --- waveOut: the wave device, on dsound.c's host streams ---
 * A game that mixes its own sound streams it here: waveOutOpen takes its
 * format, waveOutWrite a buffer of it at a time, and each buffer's header is
 * given back (WHDR_DONE, and the WOM_DONE the open asked for: a function, a
 * window's message or an event) once the device has played it. So the
 * game's mixer is paced by the sound as it plays, as by a sound card: the
 * buffers go to a host stream (hle_audio_stream_*: mixed with DirectSound's
 * buffers, at the master level), and a thread per device retires each
 * header when the stream has played past its end. With no audio at all the
 * headers are retired by the clock, at the format's rate. */
#define MAX_WAVEOUT   4
#define MAX_WAVEHDR   64
#define HWAVEOUT_BASE 0x5A5E0001u
#define MMSYSERR_BADDEVICEID  2u
#define MMSYSERR_ALLOCATED    4u
#define MMSYSERR_INVALHANDLE  5u
#define MMSYSERR_INVALPARAM   11u
#define WAVERR_BADFORMAT      32u
#define WAVERR_STILLPLAYING   33u
#define WAVERR_UNPREPARED     34u
#define WHDR_PREPARED         0x00000002u
#define WOM_OPEN  0x3BBu
#define WOM_CLOSE 0x3BCu
#define WOM_DONE  0x3BDu
typedef struct {
    volatile int used, closing;
    int stream;                                      /* dsound.c's, or -1: the clock */
    uint32_t rate, channels, bits, block;            /* the format; block: a frame's bytes */
    uint32_t cb, inst, cbtype;                       /* dwCallback, dwInstance and the CALLBACK_ kind */
    uint32_t hdr[MAX_WAVEHDR], frames[MAX_WAVEHDR];  /* the WAVEHDRs not yet played, oldest first */
    int n;
    uint64_t pending, played;                        /* frames in those headers; frames given back so far */
    double clock_frames;                             /* with no stream: what would still be playing, */
    uint32_t clock_at;                               /* and as of when */
    uint32_t volume;                                 /* waveOutSetVolume's: left low, right high */
    pthread_t thread;
} wout_t;
static wout_t g_wout[MAX_WAVEOUT];
static uint32_t g_wave_volume = 0xFFFFFFFFu;         /* the device's, for a handle not open */

static wout_t *WOUT(uint32_t h) {
    uint32_t i = h - HWAVEOUT_BASE;
    return i < MAX_WAVEOUT && g_wout[i].used ? &g_wout[i] : NULL;
}
static uint32_t wout_handle(const wout_t *w) { return HWAVEOUT_BASE + (uint32_t)(w - g_wout); }
static void wout_gain(wout_t *w) {
    if (w->stream >= 0) hle_audio_stream_gain(w->stream, (float)((w->volume & 0xFFFFu) + (w->volume >> 16)) / 131070.0f);
}
/* Frames written and not yet played. */
static uint64_t wout_queued(wout_t *w) {
    if (w->stream >= 0) return (uint64_t)hle_audio_stream_queued(w->stream);
    uint32_t now = hle_ticks_ms();
    w->clock_frames -= (double)(now - w->clock_at) * w->rate / 1000.0;
    if (w->clock_frames < 0) w->clock_frames = 0;
    w->clock_at = now;
    return (uint64_t)w->clock_frames;
}
static void wout_notify(wout_t *w, uint32_t msg, uint32_t hdr) {
    switch (w->cbtype) {
    case 0x00030000u: {                              /* CALLBACK_FUNCTION: (hwo, msg, instance, header, 0) */
        uint32_t a[5] = { wout_handle(w), msg, w->inst, hdr, 0 };
        hle_call_guest(w->cb, 5, a);
        break;
    }
    case 0x00010000u: hle_post_message(w->cb, msg, wout_handle(w), hdr); break;   /* CALLBACK_WINDOW: MM_WOM_* */
    case 0x00050000u: hle_set_event(w->cb); break;                                 /* CALLBACK_EVENT */
    }
}
/* Give back the headers the device has played through, or all of them (a
 * reset). The caller has the machine. */
static void wout_retire(wout_t *w, int all) {
    uint64_t q = all ? 0 : wout_queued(w);
    while (w->n && (all || q + w->frames[0] <= w->pending)) {
        uint32_t hdr = w->hdr[0];
        w->pending -= w->frames[0], w->played += w->frames[0];
        w->n--;
        memmove(w->hdr, w->hdr + 1, (size_t)w->n * sizeof w->hdr[0]);
        memmove(w->frames, w->frames + 1, (size_t)w->n * sizeof w->frames[0]);
        MEM32(hdr + 16) = (MEM32(hdr + 16) | WHDR_DONE) & ~WHDR_INQUEUE;
        wout_notify(w, WOM_DONE, hdr);               /* may write the next buffer */
    }
}
static void *wout_pump(void *arg) {
    wout_t *w = (wout_t *)arg;
    while (!w->closing) {
        usleep(4000);
        mach_enter();
        if (!w->closing) wout_retire(w, 0);
        mach_leave();
    }
    return NULL;
}
static void m_waveOutOpen(void) {              /* (&hwo, devID, &WAVEFORMATEX, callback, instance, flags) */
    uint32_t ph = A32(0), f = A32(2), cb = A32(3), inst = A32(4), fl = A32(5);
    if (!f) RET(MMSYSERR_INVALPARAM, 6);
    uint32_t tag = MEM16(f), ch = MEM16(f + 2), rate = MEM32(f + 4), bits = MEM16(f + 14);
    if (tag != 1 || (ch != 1 && ch != 2) || (bits != 8 && bits != 16) || !rate) RET(WAVERR_BADFORMAT, 6);   /* PCM only */
    if (fl & 1u) RET(MMSYSERR_NOERROR, 6);     /* WAVE_FORMAT_QUERY: it could be opened */
    for (int i = 0; i < MAX_WAVEOUT; i++) {
        wout_t *w = &g_wout[i];
        if (w->used) continue;
        memset(w, 0, sizeof *w);
        w->rate = rate, w->channels = ch, w->bits = bits, w->block = ch * bits / 8;
        w->cb = cb, w->inst = inst, w->cbtype = fl & 0x00070000u;
        w->volume = g_wave_volume, w->clock_at = hle_ticks_ms();
        w->stream = hle_audio_stream_open((int)rate, (int)ch);
        wout_gain(w);
        w->used = 1;
        if (pthread_create(&w->thread, NULL, wout_pump, w) != 0) {
            if (w->stream >= 0) hle_audio_stream_close(w->stream);
            w->used = 0;
            RET(MMSYSERR_ERROR, 6);
        }
        if (ph) MEM32(ph) = wout_handle(w);
        wout_notify(w, WOM_OPEN, 0);
        RET(MMSYSERR_NOERROR, 6);
    }
    RET(MMSYSERR_ALLOCATED, 6);
}
static void m_waveOutWrite(void) {             /* (hwo, &WAVEHDR, size) */
    wout_t *w = WOUT(A32(0));
    uint32_t wh = A32(1);
    if (!w) RET(MMSYSERR_INVALHANDLE, 3);
    if (!wh) RET(MMSYSERR_INVALPARAM, 3);
    if (!(MEM32(wh + 16) & WHDR_PREPARED)) RET(WAVERR_UNPREPARED, 3);
    uint32_t data = MEM32(wh), frames = data ? MEM32(wh + 4) / w->block : 0;
    if (w->n == MAX_WAVEHDR) wout_retire(w, 1);          /* more than a device queues: the ones before are done */
    MEM32(wh + 16) = (MEM32(wh + 16) | WHDR_INQUEUE) & ~WHDR_DONE;
    for (uint32_t at = 0; w->stream >= 0 && at < frames; ) {
        int16_t pcm[2 * 1024];
        uint32_t n = frames - at < 1024 ? frames - at : 1024;
        for (uint32_t k = 0; k < n * w->channels; k++)
            pcm[k] = w->bits == 16 ? (int16_t)MEM16(data + 2 * (at * w->channels + k))
                                   : (int16_t)(((int)MEM8(data + at * w->channels + k) - 128) << 8);
        hle_audio_stream_push(w->stream, pcm, (int)n);
        at += n;
    }
    if (w->stream < 0) (void)wout_queued(w), w->clock_frames += frames;
    w->hdr[w->n] = wh, w->frames[w->n] = frames, w->n++, w->pending += frames;
    RET(MMSYSERR_NOERROR, 3);
}
static void m_waveOutPrepareHeader(void)   { uint32_t wh = A32(1); if (wh) MEM32(wh + 16) |= WHDR_PREPARED; RET(MMSYSERR_NOERROR, 3); }
static void m_waveOutUnprepareHeader(void) {
    uint32_t wh = A32(1);
    if (wh && (MEM32(wh + 16) & WHDR_INQUEUE)) RET(WAVERR_STILLPLAYING, 3);
    if (wh) MEM32(wh + 16) &= ~WHDR_PREPARED;
    RET(MMSYSERR_NOERROR, 3);
}
/* waveOutReset: what is playing stops, and every header comes back at once. */
static void m_waveOutReset(void) {
    wout_t *w = WOUT(A32(0));
    if (!w) RET(MMSYSERR_INVALHANDLE, 1);
    if (w->stream >= 0) {                                /* a stream is emptied by opening it again */
        hle_audio_stream_close(w->stream);
        w->stream = hle_audio_stream_open((int)w->rate, (int)w->channels);
        wout_gain(w);
    }
    w->clock_frames = 0;
    wout_retire(w, 1);
    RET(MMSYSERR_NOERROR, 1);
}
static void m_waveOutClose(void) {
    wout_t *w = WOUT(A32(0));
    if (!w) RET(MMSYSERR_INVALHANDLE, 1);
    if (w->n) RET(WAVERR_STILLPLAYING, 1);               /* as Windows: waveOutReset first */
    w->closing = 1;
    hle_block_begin();                                   /* its thread may be waiting for the machine */
    pthread_join(w->thread, NULL);
    hle_block_end();
    if (w->stream >= 0) hle_audio_stream_close(w->stream);
    wout_notify(w, WOM_CLOSE, 0);
    w->used = 0;
    RET(MMSYSERR_NOERROR, 1);
}
/* waveOutGetPosition(hwo, &MMTIME, size): how much has been played, in the
 * unit asked for (TIME_MS 1, TIME_SAMPLES 2, TIME_BYTES 4; else bytes). */
static void m_waveOutGetPosition(void) {
    wout_t *w = WOUT(A32(0));
    uint32_t mt = A32(1);
    if (!w) RET(MMSYSERR_INVALHANDLE, 3);
    if (!mt || A32(2) < 8) RET(MMSYSERR_INVALPARAM, 3);
    uint64_t q = wout_queued(w), at = w->played + (w->pending > q ? w->pending - q : 0);
    switch (MEM32(mt)) {
    case 1: MEM32(mt + 4) = (uint32_t)(at * 1000u / w->rate); break;
    case 2: MEM32(mt + 4) = (uint32_t)at; break;
    default: MEM32(mt) = 4, MEM32(mt + 4) = (uint32_t)(at * w->block); break;
    }
    RET(MMSYSERR_NOERROR, 3);
}
static void m_waveOutGetNumDevs(void)  { RET(1, 0); }
/* waveOutGetDevCapsA(id, &WAVEOUTCAPSA, size): the one device, or the wave
 * mapper: every PCM format, stereo, a volume for each side. */
static void m_waveOutGetDevCapsA(void) {
    uint32_t id = A32(0), size = A32(2);
    uint8_t caps[52];
    if (id != 0 && id != 0xFFFFFFFFu && !WOUT(id)) RET(MMSYSERR_BADDEVICEID, 3);
    if (!A32(1)) RET(MMSYSERR_INVALPARAM, 3);
    memset(caps, 0, sizeof caps);
    caps[0] = 1;                                         /* wMid: MM_MICROSOFT */
    caps[5] = 4;                                         /* vDriverVersion 4.0 */
    strcpy((char *)caps + 8, "win32hle wave out");       /* szPname[32] */
    caps[40] = 0xFF, caps[41] = 0x0F;                    /* dwFormats: 11, 22 and 44 kHz, 8 and 16 bit, mono and stereo */
    caps[44] = 2;                                        /* wChannels */
    caps[48] = 0x0C;                                     /* dwSupport: WAVECAPS_VOLUME | WAVECAPS_LRVOLUME */
    memcpy(APTR(1), caps, size < sizeof caps ? size : sizeof caps);
    RET(MMSYSERR_NOERROR, 3);
}

/* The volume: a device's own while it is open (the stream's gain, the two
 * sides' mean), else the next one's. The id behind a handle: the one device. */
static void m_waveOutSetVolume(void) {
    wout_t *w = WOUT(A32(0));
    if (w) w->volume = A32(1), wout_gain(w); else g_wave_volume = A32(1);
    RET(MMSYSERR_NOERROR, 2);
}
static void m_waveOutGetVolume(void) {
    wout_t *w = WOUT(A32(0));
    if (A32(1)) MEM32(A32(1)) = w ? w->volume : g_wave_volume;
    RET(MMSYSERR_NOERROR, 2);
}
static void m_waveOutGetID(void)      { if (A32(1)) MEM32(A32(1)) = 0; RET(MMSYSERR_NOERROR, 2); }

/* --- no mixer, no recording device ---
 * What Windows answers on a PC without either: no devices, an open of device
 * 0 refused as a bad id, and anything given a handle told it is not one. A
 * program that sets its card's levels through the mixer, or enumerates
 * inputs for a record page, carries on without them. */
static void m_none0(void)       { RET(0, 0); }                        /* mixerGetNumDevs, waveInGetNumDevs */
static void m_mixerOpen(void)   { if (A32(0)) MEM32(A32(0)) = 0; RET(MMSYSERR_BADDEVICEID, 5); }
static void m_waveInOpen(void)  { if (A32(0)) MEM32(A32(0)) = 0; RET(MMSYSERR_BADDEVICEID, 6); }
static void m_badhandle1(void)  { RET(MMSYSERR_INVALHANDLE, 1); }     /* (h) */
static void m_badhandle3(void)  { RET(MMSYSERR_INVALHANDLE, 3); }     /* (h, struct, size or flags) */

/* --- MCI (CD audio / command strings): not available --- */
static void m_mciSendStringA(void)     { RET(MMSYSERR_ERROR, 4); }
static void m_mciSendCommandA(void)    { RET(MMSYSERR_ERROR, 4); }   /* (device, message, flags, params) */
static void m_mciGetErrorStringA(void) { RET(0, 3); }          /* FALSE: no string */

/* --- mmio: read-only archives and RIFF files ---
 * The Neverhood keeps several large archives open. Leave them on disk for
 * seek/read and chunk navigation. Keep the existing contiguous guest buffer
 * for small files and callers that ask for direct access. FOURCC_MEM stays
 * owned by the caller. */
#define MMIOERR_CANNOTOPEN    257u
#define MMIOERR_CHUNKNOTFOUND 265u
#define FOURCC_MEM  0x204D454Du
#define FOURCC_RIFF 0x46464952u
#define FOURCC_LIST 0x5453494Cu
#define MMIO_STREAM_MIN (1024u * 1024u)
typedef struct {
    uint8_t *data;
    uint32_t len, pos;
    int owns;
    FILE *file;
    uint32_t disk_pos;                                  /* next byte in file, independent of guest seeks */
} hmmio;
static hmmio *MMIO(uint32_t h) { return (hmmio *)hle_handle_obj(h, HLE_H_MMIO); }
static void mmio_release(void *obj) {
    hmmio *m = (hmmio *)obj;
    if (m->file) fclose(m->file);
    if (m->owns) hle_free(m->data);
    free(m);
}
/* Read at a logical offset. Sequential reads need no host seek. */
static uint32_t mmio_read_at(hmmio *m, uint32_t at, void *out, uint32_t n) {
    if (at >= m->len || !n) return 0;
    if (n > m->len - at) n = m->len - at;
    if (m->data) { memcpy(out, m->data + at, n); return n; }
    if (at != m->disk_pos && fseek(m->file, (long)at, SEEK_SET)) return UINT32_MAX;
    uint32_t got = (uint32_t)fread(out, 1, n, m->file);
    if (ferror(m->file)) {
        clearerr(m->file);
        m->disk_pos = UINT32_MAX;
        return UINT32_MAX;
    }
    m->disk_pos = at + got;
    return got;
}
static int mmio_buffer(hmmio *m) {
    if (m->data) return 1;
    uint8_t *p = (uint8_t *)hle_alloc(m->len + 1);
    if (!p) return 0;
    if (mmio_read_at(m, 0, p, m->len) != m->len) { hle_free(p); return 0; }
    fclose(m->file);
    m->file = NULL;
    m->data = p;
    m->owns = 1;
    return 1;
}
static void mmio_info(const hmmio *m, uint32_t info, uint32_t h) {   /* MMIOINFO over the whole file */
    MEM32(info + 20) = m->len, MEM32(info + 24) = hle_va(m->data);
    MEM32(info + 28) = hle_va(m->data) + m->pos, MEM32(info + 32) = hle_va(m->data) + m->len;
    MEM32(info + 36) = MEM32(info + 32), MEM32(info + 40) = 0, MEM32(info + 44) = m->len, MEM32(info + 68) = h;
}
static void m_mmioOpenA(void) {                          /* (name, MMIOINFO*, flags) */
    const char *name = ASTR(0);
    uint32_t info = A32(1), flags = A32(2), h = 0;
    hmmio *m = (hmmio *)calloc(1, sizeof *m);
    if (!m) goto fail;
    if (info && MEM32(info + 4) == FOURCC_MEM && MEM32(info + 24)) {
        m->data = (uint8_t *)hle_ptr(MEM32(info + 24)), m->len = MEM32(info + 20);
    } else {
        char host[1024];
        if ((flags & 0x1003u) || !name || !hle_host_path(name, host, sizeof host)) goto fail;
        m->file = fopen(host, "rb");
        if (!m->file || fseek(m->file, 0, SEEK_END)) goto fail;
        long n = ftell(m->file);
        if (n < 0 || (uint64_t)n >= UINT32_MAX) goto fail;
        m->disk_pos = m->len = (uint32_t)n;
        if (m->len < MMIO_STREAM_MIN && !mmio_buffer(m)) goto fail;
    }
    hle_handle_set_closer(HLE_H_MMIO, mmio_release);
    h = hle_handle_alloc(HLE_H_MMIO, m);
    if (!h) goto fail;
    if (info) MEM32(info + 12) = 0;
    RET(h, 3);
fail:
    if (m) mmio_release(m);
    if (info) MEM32(info + 12) = MMIOERR_CANNOTOPEN;
    RET(0, 3);
}
static void m_mmioClose(void) {
    if (!MMIO(A32(0))) RET(MMSYSERR_ERROR, 2);
    hle_handle_close(A32(0));
    RET(0, 2);
}
static void m_mmioRead(void) {                           /* (h, buf, n) */
    hmmio *m = MMIO(A32(0));
    if (!m || (int32_t)A32(2) < 0 || (!A32(1) && A32(2))) RET(UINT32_MAX, 3);
    uint32_t n = mmio_read_at(m, m->pos, APTR(1), A32(2));
    if (n != UINT32_MAX) m->pos += n;
    RET(n, 3);
}
static void m_mmioWrite(void) { RET(0xFFFFFFFFu, 3); }
static void m_mmioSeek(void) {                           /* (h, offset, origin) */
    hmmio *m = MMIO(A32(0));
    int64_t to = (int32_t)A32(1) + (int64_t)(A32(2) == 1 ? m ? m->pos : 0 : A32(2) == 2 ? m ? m->len : 0 : 0);
    if (!m || to < 0 || to > m->len) RET(0xFFFFFFFFu, 3);
    m->pos = (uint32_t)to;
    RET(m->pos, 3);
}
static void m_mmioDescend(void) {                        /* (h, MMCKINFO*, parent, flags) */
    hmmio *m = MMIO(A32(0));
    uint32_t ck = A32(1), parent = A32(2), flags = A32(3);
    uint32_t end = parent ? MEM32(parent + 12) + MEM32(parent + 4) : m ? m->len : 0;
    if (!m) RET(MMSYSERR_ERROR, 4);
    if (end > m->len) end = m->len;
    for (;;) {
        uint32_t head[2], type = 0;
        if (m->pos > end || end - m->pos < 8 || mmio_read_at(m, m->pos, head, 8) != 8)
            RET(MMIOERR_CHUNKNOTFOUND, 4);
        uint32_t id = head[0], size = head[1], data = m->pos + 8;
        int list = id == FOURCC_RIFF || id == FOURCC_LIST;
        if (list && (end - data < 4 || mmio_read_at(m, data, &type, 4) != 4))
            RET(MMIOERR_CHUNKNOTFOUND, 4);
        int found = flags & 0x10 ? id == MEM32(ck)                                     /* FINDCHUNK */
                  : flags & 0x20 ? id == FOURCC_RIFF && type == MEM32(ck + 8)          /* FINDRIFF */
                  : flags & 0x40 ? id == FOURCC_LIST && type == MEM32(ck + 8) : 1;     /* FINDLIST */
        if (found) {
            MEM32(ck) = id, MEM32(ck + 4) = size, MEM32(ck + 8) = type, MEM32(ck + 12) = data, MEM32(ck + 16) = 0;
            m->pos = data + (list ? 4 : 0);
            RET(0, 4);
        }
        if (size > end - data || (size == end - data && (size & 1))) RET(MMIOERR_CHUNKNOTFOUND, 4);
        m->pos = data + size + (size & 1);
    }
}
static void m_mmioAscend(void) {                         /* (h, MMCKINFO*, flags) */
    hmmio *m = MMIO(A32(0));
    uint32_t ck = A32(1), to = MEM32(ck + 12) + MEM32(ck + 4);
    if (!m) RET(MMSYSERR_ERROR, 3);
    to += to & 1;
    m->pos = to < m->len ? to : m->len;
    RET(0, 3);
}
static void m_mmioGetInfo(void) {                        /* (h, MMIOINFO*, flags) */
    hmmio *m = MMIO(A32(0));
    if (!m || !A32(1) || !mmio_buffer(m)) RET(MMSYSERR_ERROR, 3);
    memset(APTR(1), 0, 72);
    mmio_info(m, A32(1), A32(0));
    RET(0, 3);
}
static void m_mmioSetInfo(void) {                        /* (h, MMIOINFO*, flags): where pchNext got to */
    hmmio *m = MMIO(A32(0));
    if (!m || !A32(1) || !mmio_buffer(m)) RET(MMSYSERR_ERROR, 3);
    uint32_t next = MEM32(A32(1) + 28) - hle_va(m->data);
    m->pos = next < m->len ? next : m->len;
    RET(0, 3);
}
static void m_mmioAdvance(void) {                        /* (h, MMIOINFO*, flags) */
    hmmio *m = MMIO(A32(0));
    if (!m || (A32(1) && !mmio_buffer(m))) RET(MMSYSERR_ERROR, 3);
    if (A32(1)) { uint32_t next = MEM32(A32(1) + 28) - hle_va(m->data); m->pos = next < m->len ? next : m->len; mmio_info(m, A32(1), A32(0)); }
    RET(0, 3);
}
static void m_mmioSetBuffer(void) { RET(0, 4); }        /* direct access uses one contiguous buffer */

/* mmioStringToFOURCCA(str, flags): the first four characters, padded with
 * spaces; MMIO_TOUPPER (0x10) upper-cases them. */
static void m_mmioStringToFOURCCA(void) {
    const char *s = ASTR(0);
    uint32_t fcc = 0;
    for (int i = 0, end = 0; i < 4; i++) {
        char c = !end && s && s[i] ? s[i] : (end = 1, ' ');
        if ((A32(1) & 0x10) && c >= 'a' && c <= 'z') c = (char)(c - 32);
        fcc |= (uint32_t)(uint8_t)c << (8 * i);
    }
    RET(fcc, 2);
}

const win32hle_shim win32hle_winmm[] = {
    { "mmioStringToFOURCCA",    m_mmioStringToFOURCCA },
    { "mmioOpenA", m_mmioOpenA }, { "mmioClose", m_mmioClose }, { "mmioRead", m_mmioRead }, { "mmioWrite", m_mmioWrite },
    { "mmioSeek", m_mmioSeek }, { "mmioDescend", m_mmioDescend }, { "mmioAscend", m_mmioAscend },
    { "mmioGetInfo", m_mmioGetInfo }, { "mmioSetInfo", m_mmioSetInfo }, { "mmioAdvance", m_mmioAdvance },
    { "mmioSetBuffer", m_mmioSetBuffer },
    { "timeGetTime",            m_timeGetTime },
    { "timeBeginPeriod",        m_timeBeginPeriod },
    { "timeEndPeriod",          m_timeEndPeriod },
    { "timeGetDevCaps",         m_timeGetDevCaps },
    { "timeSetEvent",           m_timeSetEvent },
    { "timeKillEvent",          m_timeKillEvent },
    { "joyGetNumDevs",          m_joyGetNumDevs },
    { "joyGetDevCapsA",         m_joyGetDevCapsA },
    { "joyGetPos",              m_joyGetPos },
    { "joyGetPosEx",            m_joyGetPosEx },
    { "waveOutOpen",            m_waveOutOpen },
    { "waveOutWrite",           m_waveOutWrite },
    { "waveOutPrepareHeader",   m_waveOutPrepareHeader },
    { "waveOutUnprepareHeader", m_waveOutUnprepareHeader },
    { "waveOutReset",           m_waveOutReset },
    { "waveOutClose",           m_waveOutClose },
    { "waveOutGetNumDevs",      m_waveOutGetNumDevs },
    { "waveOutGetDevCapsA",     m_waveOutGetDevCapsA },
    { "waveOutSetVolume",       m_waveOutSetVolume },
    { "waveOutGetVolume",       m_waveOutGetVolume },
    { "waveOutGetID",           m_waveOutGetID },
    { "waveOutGetPosition",     m_waveOutGetPosition },
    { "mixerGetNumDevs",        m_none0 },
    { "mixerOpen",              m_mixerOpen },
    { "mixerClose",             m_badhandle1 },
    { "mixerGetLineInfoA",      m_badhandle3 },
    { "mixerGetLineControlsA",  m_badhandle3 },
    { "mixerGetControlDetailsA", m_badhandle3 },
    { "mixerSetControlDetails", m_badhandle3 },
    { "waveInGetNumDevs",       m_none0 },
    { "waveInOpen",             m_waveInOpen },
    { "waveInClose",            m_badhandle1 },
    { "waveInReset",            m_badhandle1 },
    { "waveInStart",            m_badhandle1 },
    { "waveInStop",             m_badhandle1 },
    { "waveInPrepareHeader",    m_badhandle3 },
    { "waveInUnprepareHeader",  m_badhandle3 },
    { "waveInAddBuffer",        m_badhandle3 },
    { "waveInGetPosition",      m_badhandle3 },
    { "mciSendStringA",         m_mciSendStringA },
    { "mciSendCommandA",        m_mciSendCommandA },
    { "mciGetErrorStringA",     m_mciGetErrorStringA },
    { 0, 0 }
};
