/*
 * mcicd32.c - MCI "cdaudio" from the user's BIN/CUE (runtime/cdda), for a Win32 game that
 * plays its music as CD tracks through mciSendCommandA (Quake II's cd_win.c and everything
 * built on it: Kingpin, Heretic II, SiN, ...).
 *
 * native32_cdaudio(cue) opens the disc image and redirects mciSendCommandA: an MCI_OPEN of
 * the "cdaudio" device (by name or MCI_DEVTYPE_CD_AUDIO) gets a device of ours, and every
 * command to that device is answered from the CUE's track table; the play is mixed by cdda
 * into a waveOut stream of its own (44.1 kHz stereo). MCI_NOTIFY is honoured with
 * MM_MCINOTIFY to the callback window, MCI_NOTIFY_SUCCESSFUL when a play runs out (the
 * game's loop restarts the track on it), MCI_NOTIFY_ABORTED / SUPERSEDED as MCI sends them.
 * Every other device, and everything when no disc was found, goes to the real winmm.
 * Time formats: TMSF, MSF and milliseconds.
 *
 * The Miles Sound System's Red Book calls (AIL_redbook_*, imported from mss32.dll by the
 * game, Commandos for one) are answered from the same image: Miles itself would drive the
 * real drive through winmm, out of reach of the redirect. Positions are disc milliseconds.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <string.h>
#include "native32.h"
#include "../cdda/cdda.h"

#define CD_ID 0x4344u              /* our device id: no real MCI device would be given it */
#define RATE 44100
#define NBUF 4
#define BUF_FRAMES 2048

static CRITICAL_SECTION g_cs;
static HWAVEOUT g_wo;
static WAVEHDR g_hdr[NBUF];
static int16_t g_pcm[NBUF][BUF_FRAMES * 2];
static HANDLE g_ev, g_thread;
static volatile LONG g_quit;
static DWORD g_fmt = MCI_FORMAT_MSF;
static HWND g_notify;              /* MM_MCINOTIFY goes here when the play ends, 0: none */

static void notify(WPARAM flag)
{
    HWND w = g_notify;
    g_notify = NULL;
    if (w) PostMessageA(w, MM_MCINOTIFY, flag, CD_ID);
}

static DWORD WINAPI pump(LPVOID unused)
{
    (void)unused;
    while (!g_quit) {
        WaitForSingleObject(g_ev, 100);
        for (int i = 0; i < NBUF; i++) {
            if (!(g_hdr[i].dwFlags & WHDR_DONE)) continue;
            memset(g_pcm[i], 0, sizeof g_pcm[i]);
            EnterCriticalSection(&g_cs);
            int was = cdda_playing();
            cdda_mix(g_pcm[i], BUF_FRAMES, RATE);
            if (was && !cdda_playing()) notify(MCI_NOTIFY_SUCCESSFUL);
            LeaveCriticalSection(&g_cs);
            g_hdr[i].dwFlags &= ~WHDR_DONE;
            waveOutWrite(g_wo, &g_hdr[i], sizeof g_hdr[i]);
        }
    }
    return 0;
}

static int open_out(void)
{
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, RATE, RATE * 4, 4, 16, 0 };
    if (g_wo) return 1;
    g_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (waveOutOpen(&g_wo, WAVE_MAPPER, &wf, (DWORD_PTR)g_ev, 0, CALLBACK_EVENT) != MMSYSERR_NOERROR) {
        g_wo = NULL;
        fprintf(stderr, "[cdaudio] no wave output: the music plays silently\n");
        return 0;
    }
    for (int i = 0; i < NBUF; i++) {
        g_hdr[i].lpData = (LPSTR)g_pcm[i];
        g_hdr[i].dwBufferLength = sizeof g_pcm[i];
        waveOutPrepareHeader(g_wo, &g_hdr[i], sizeof g_hdr[i]);
        g_hdr[i].dwFlags |= WHDR_DONE;        /* the pump fills and writes every one */
    }
    g_quit = 0;
    g_thread = CreateThread(NULL, 0, pump, NULL, 0, NULL);
    SetEvent(g_ev);
    return 1;
}

static void close_out(void)
{
    if (!g_wo) return;
    g_quit = 1;
    WaitForSingleObject(g_thread, INFINITE);
    CloseHandle(g_thread);
    waveOutReset(g_wo);
    for (int i = 0; i < NBUF; i++) waveOutUnprepareHeader(g_wo, &g_hdr[i], sizeof g_hdr[i]);
    waveOutClose(g_wo);
    CloseHandle(g_ev);
    g_wo = NULL;
}

/* disc sector <-> the device's time format. MSF counts the 2 s lead-in; TMSF is relative to
 * its track's start; milliseconds from sector 0. */
static uint32_t to_lba(DWORD v)
{
    switch (g_fmt) {
    case MCI_FORMAT_TMSF: {
        int t = MCI_TMSF_TRACK(v);
        if (t < 1) t = 1;
        if (t > cdda_tracks()) return cdda_track_start(cdda_tracks() + 1);
        return cdda_track_start(t) + (MCI_TMSF_MINUTE(v) * 60 + MCI_TMSF_SECOND(v)) * 75 + MCI_TMSF_FRAME(v);
    }
    case MCI_FORMAT_MSF: {
        uint32_t f = (MCI_MSF_MINUTE(v) * 60 + MCI_MSF_SECOND(v)) * 75 + MCI_MSF_FRAME(v);
        return f > 150 ? f - 150 : 0;
    }
    default: return (uint32_t)((unsigned long long)v * 75 / 1000);
    }
}
static DWORD len_of(uint32_t n)   /* a length: MSF (TMSF too), or milliseconds */
{
    if (g_fmt == MCI_FORMAT_MILLISECONDS) return n * 1000 / 75;
    return MCI_MAKE_MSF(n / 4500, n / 75 % 60, n % 75);
}
static DWORD pos_of(uint32_t lba)
{
    if (g_fmt == MCI_FORMAT_TMSF) {
        int t = cdda_track_of(lba);
        uint32_t r = lba - cdda_track_start(t);
        return MCI_MAKE_TMSF(t, r / 4500, r / 75 % 60, r % 75);
    }
    if (g_fmt == MCI_FORMAT_MSF) { lba += 150; return MCI_MAKE_MSF(lba / 4500, lba / 75 % 60, lba % 75); }
    return lba * 1000 / 75;
}

static MCIERROR status(DWORD flags, MCI_STATUS_PARMS* p)
{
    int n = cdda_tracks();
    uint32_t end = cdda_track_start(n + 1);
    switch (p->dwItem) {
    case MCI_STATUS_LENGTH:
        if (flags & MCI_TRACK) {
            if (p->dwTrack < 1 || (int)p->dwTrack > n) return MCIERR_OUTOFRANGE;
            p->dwReturn = len_of(cdda_track_start(p->dwTrack + 1) - cdda_track_start(p->dwTrack));
        } else p->dwReturn = len_of(end);
        return 0;
    case MCI_STATUS_POSITION:
        if (flags & MCI_TRACK) {
            if (p->dwTrack < 1 || (int)p->dwTrack > n) return MCIERR_OUTOFRANGE;
            p->dwReturn = pos_of(cdda_track_start(p->dwTrack));
        } else if (flags & MCI_STATUS_START) p->dwReturn = pos_of(cdda_track_start(1));
        else p->dwReturn = pos_of(cdda_pos());
        return 0;
    case MCI_STATUS_NUMBER_OF_TRACKS: p->dwReturn = n; return 0;
    case MCI_STATUS_MODE: p->dwReturn = cdda_playing() ? MCI_MODE_PLAY : MCI_MODE_STOP; return 0;
    case MCI_STATUS_MEDIA_PRESENT: case MCI_STATUS_READY: p->dwReturn = TRUE; return 0;
    case MCI_STATUS_TIME_FORMAT: p->dwReturn = g_fmt; return 0;
    case MCI_STATUS_CURRENT_TRACK: p->dwReturn = cdda_track_of(cdda_pos()); return 0;
    case MCI_CDA_STATUS_TYPE_TRACK:
        if (p->dwTrack < 1 || (int)p->dwTrack > n) return MCIERR_OUTOFRANGE;
        p->dwReturn = cdda_track_audio(p->dwTrack) ? MCI_CDA_TRACK_AUDIO : MCI_CDA_TRACK_OTHER;
        return 0;
    }
    return MCIERR_UNSUPPORTED_FUNCTION;
}

static MCIERROR WINAPI cd_mciSendCommandA(MCIDEVICEID id, UINT msg, DWORD_PTR flags, DWORD_PTR parm)
{
    MCIERROR r = 0;
    if (msg == MCI_OPEN) {
        MCI_OPEN_PARMSA* o = (MCI_OPEN_PARMSA*)parm;
        int cd = o && (flags & MCI_OPEN_TYPE) &&
                 ((flags & MCI_OPEN_TYPE_ID) ? LOWORD((DWORD_PTR)o->lpstrDeviceType) == MCI_DEVTYPE_CD_AUDIO
                                             : o->lpstrDeviceType && !_stricmp(o->lpstrDeviceType, "cdaudio"));
        if (!cd) return mciSendCommandA(id, msg, flags, parm);
        open_out();
        o->wDeviceID = CD_ID;
        printf("[cdaudio] open: %d tracks from the disc image\n", cdda_tracks());
        return 0;
    }
    if (id != CD_ID && id != MCI_ALL_DEVICE_ID) return mciSendCommandA(id, msg, flags, parm);
    EnterCriticalSection(&g_cs);
    switch (msg) {
    case MCI_CLOSE:
        cdda_stop(); cdda_stop();
        notify(MCI_NOTIFY_ABORTED);
        LeaveCriticalSection(&g_cs);
        close_out();
        return 0;
    case MCI_SET:
        if (flags & MCI_SET_TIME_FORMAT) g_fmt = ((MCI_SET_PARMS*)parm)->dwTimeFormat;
        break;
    case MCI_STATUS:
        r = status((DWORD)flags, (MCI_STATUS_PARMS*)parm);
        break;
    case MCI_PLAY: {
        MCI_PLAY_PARMS* p = (MCI_PLAY_PARMS*)parm;
        uint32_t from = (flags & MCI_FROM) ? to_lba(p->dwFrom) : cdda_pos();
        uint32_t to = (flags & MCI_TO) ? to_lba(p->dwTo) : cdda_track_start(cdda_tracks() + 1);
        if (to <= from) { r = MCIERR_OUTOFRANGE; break; }
        notify(MCI_NOTIFY_SUPERSEDED);
        cdda_play(from, to - from);
        if (flags & MCI_NOTIFY) g_notify = (HWND)p->dwCallback;
        printf("[cdaudio] play track %d (%u sectors)\n", cdda_track_of(from), to - from);
        flags &= ~MCI_NOTIFY;            /* answered when the play ends */
        break;
    }
    case MCI_STOP: cdda_stop(); cdda_stop(); notify(MCI_NOTIFY_ABORTED); break;
    case MCI_PAUSE: if (cdda_playing()) cdda_stop(); break;
    case MCI_RESUME: cdda_resume(); break;
    default: break;                      /* door, seek, info: accepted, nothing to do */
    }
    LeaveCriticalSection(&g_cs);
    if (!r && (flags & MCI_NOTIFY) && parm)
        PostMessageA((HWND)((MCI_GENERIC_PARMS*)parm)->dwCallback, MM_MCINOTIFY, MCI_NOTIFY_SUCCESSFUL, CD_ID);
    return r;
}

/* ---- Miles' AIL_redbook_* (mss32.dll imports), stdcall ---- */
#define RB_HANDLE 0x52420001u
static uint32_t g_rb_vol = 127;
static uint32_t ms_of(uint32_t lba) { return (uint32_t)((uint64_t)lba * 1000 / 75); }
static uint32_t lba_of(uint32_t ms) { return (uint32_t)((uint64_t)ms * 75 / 1000); }
static uint32_t WINAPI rb_open(uint32_t which) { (void)which; open_out(); printf("[cdaudio] AIL_redbook_open: %d tracks\n", cdda_tracks()); return RB_HANDLE; }
static uint32_t WINAPI rb_open_drive(int32_t drive) { return rb_open((uint32_t)drive); }
static void WINAPI rb_close(uint32_t h) { (void)h; cdda_stop(); cdda_stop(); close_out(); }
static uint32_t WINAPI rb_tracks(uint32_t h) { (void)h; return (uint32_t)cdda_tracks(); }
static uint32_t WINAPI rb_track(uint32_t h) { (void)h; return (uint32_t)cdda_track_of(cdda_pos()); }
static void WINAPI rb_track_info(uint32_t h, uint32_t t, uint32_t* start, uint32_t* end)
{
    (void)h;
    if (start) *start = ms_of(cdda_track_start((int)t));
    if (end) *end = ms_of(cdda_track_start((int)t + 1));
}
static uint32_t WINAPI rb_play(uint32_t h, uint32_t start, uint32_t end)
{
    uint32_t from = lba_of(start), to = lba_of(end);
    (void)h;
    if (to <= from) return 0;
    EnterCriticalSection(&g_cs);
    cdda_play(from, to - from);
    LeaveCriticalSection(&g_cs);
    printf("[cdaudio] AIL_redbook_play track %d (%u sectors)\n", cdda_track_of(from), to - from);
    return start;
}
static uint32_t WINAPI rb_stop(uint32_t h) { (void)h; cdda_stop(); cdda_stop(); return 0; }
static uint32_t WINAPI rb_pause(uint32_t h) { (void)h; if (cdda_playing()) cdda_stop(); return 0; }
static uint32_t WINAPI rb_resume(uint32_t h) { (void)h; cdda_resume(); return 0; }
/* REDBOOK_PLAYING 1, PAUSED 2, STOPPED 3 */
static uint32_t WINAPI rb_status(uint32_t h) { (void)h; return cdda_playing() ? 1 : 3; }
static uint32_t WINAPI rb_position(uint32_t h) { (void)h; return ms_of(cdda_pos()); }
static uint32_t WINAPI rb_set_volume(uint32_t h, uint32_t v) { (void)h; g_rb_vol = v; return v; }   /* ponytail: kept, not applied */
static uint32_t WINAPI rb_volume(uint32_t h) { (void)h; return g_rb_vol; }
static uint32_t WINAPI rb_eject(uint32_t h) { (void)h; return 0; }

int native32_cdaudio(const char* where)
{
    /* A full path: the CUE's files are opened at play time, after the game
     * may have changed directory. */
    char full[MAX_PATH];
    if (!GetFullPathNameA(where, MAX_PATH, full, NULL)) return 0;
    where = full;
    DWORD a = GetFileAttributesA(where);
    int ok = a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) ? cdda_find(where) : cdda_open(where);
    if (!ok) { fprintf(stderr, "[cdaudio] no audio tracks in %s: the real CD drive answers\n", where); return 0; }
    InitializeCriticalSection(&g_cs);
    native32_redirect("mciSendCommandA", (void*)cd_mciSendCommandA);
    native32_redirect("_AIL_redbook_open@4", (void*)rb_open);
    native32_redirect("_AIL_redbook_open_drive@4", (void*)rb_open_drive);
    native32_redirect("_AIL_redbook_close@4", (void*)rb_close);
    native32_redirect("_AIL_redbook_tracks@4", (void*)rb_tracks);
    native32_redirect("_AIL_redbook_track@4", (void*)rb_track);
    native32_redirect("_AIL_redbook_track_info@16", (void*)rb_track_info);
    native32_redirect("_AIL_redbook_play@12", (void*)rb_play);
    native32_redirect("_AIL_redbook_stop@4", (void*)rb_stop);
    native32_redirect("_AIL_redbook_pause@4", (void*)rb_pause);
    native32_redirect("_AIL_redbook_resume@4", (void*)rb_resume);
    native32_redirect("_AIL_redbook_status@4", (void*)rb_status);
    native32_redirect("_AIL_redbook_position@4", (void*)rb_position);
    native32_redirect("_AIL_redbook_set_volume@8", (void*)rb_set_volume);
    native32_redirect("_AIL_redbook_volume@4", (void*)rb_volume);
    native32_redirect("_AIL_redbook_eject@4", (void*)rb_eject);
    printf("[cdaudio] %d tracks from %s\n", cdda_tracks(), where);
    return 1;
}
