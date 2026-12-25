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
 * mciSendStringA is redirected too, for games that drive the device by string commands
 * (Driver's Education '98: "open cdaudio alias tbCDaudio wait", "play tbCDaudio from 2 to
 * 3"): a command to "cdaudio" or to the alias it was opened under is parsed into the
 * MCI_* call above and its answer written back as MCI would; anything else goes to winmm.
 *
 * The CD's volume was the sound card's: an auxiliary device of type AUXCAPS_CDAUDIO, which
 * Windows has not had since Vista. auxGetNumDevs and the three calls beside it answer one,
 * whose volume scales the mix, so a game's music slider works (Overboard!, Test Drive 5).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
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
static volatile DWORD g_vol = 0xFFFFFFFF;   /* the CD aux device's: left in the low word, right in the high */
static int g_peak;                 /* the loudest sample played since the play began */
static HWND g_notify;              /* MM_MCINOTIFY goes here when the play ends, 0: none */

static void notify(WPARAM flag)
{
    HWND w = g_notify;
    g_notify = NULL;
    if (w) PostMessageA(w, MM_MCINOTIFY, flag, CD_ID);
}

static void scale(int16_t* s)
{
    DWORD v = g_vol, k[2] = { v & 0xFFFF, v >> 16 };
    for (int i = 0; i < BUF_FRAMES * 2; i++) {
        s[i] = (int16_t)((int64_t)s[i] * k[i & 1] / 0xFFFF);
        g_peak = max(g_peak, abs(s[i]));
    }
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
            scale(g_pcm[i]);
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

/* What was heard of the play that ends now (not under a mute's silence: the mix's own level). */
static void log_peak(void)
{
    if (g_peak) printf("[cdaudio] played to track %d, peak %d of 32767, volume %u%% (left %04lX, right %04lX of FFFF)\n",
                       cdda_track_of(cdda_pos()), g_peak, (unsigned)((g_vol & 0xFFFF) * 100 / 0xFFFF), g_vol & 0xFFFF, g_vol >> 16);
    g_peak = 0;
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
        log_peak();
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
        log_peak();
        cdda_play(from, to - from);
        if (flags & MCI_NOTIFY) g_notify = (HWND)p->dwCallback;
        printf("[cdaudio] play track %d (%u sectors)\n", cdda_track_of(from), to - from);
        flags &= ~MCI_NOTIFY;            /* answered when the play ends */
        break;
    }
    case MCI_STOP: log_peak(); cdda_stop(); cdda_stop(); notify(MCI_NOTIFY_ABORTED); break;
    case MCI_PAUSE: if (cdda_playing()) cdda_stop(); break;
    case MCI_RESUME: cdda_resume(); break;
    default: break;                      /* door, seek, info: accepted, nothing to do */
    }
    LeaveCriticalSection(&g_cs);
    if (!r && (flags & MCI_NOTIFY) && parm)
        PostMessageA((HWND)((MCI_GENERIC_PARMS*)parm)->dwCallback, MM_MCINOTIFY, MCI_NOTIFY_SUCCESSFUL, CD_ID);
    return r;
}

/* ---- the CD's auxiliary device: its volume -------------------------------------
 * ponytail: the one aux device there is; a real one beside it would need its own number */
static int is_cd_aux(UINT_PTR id) { return !id || (UINT)id == (UINT)AUX_MAPPER; }
static UINT WINAPI cd_auxGetNumDevs(void) { return 1; }
static MMRESULT WINAPI cd_auxGetDevCapsA(UINT_PTR id, LPAUXCAPSA caps, UINT size)
{
    AUXCAPSA a = { 0 };
    if (!is_cd_aux(id)) return MMSYSERR_BADDEVICEID;
    if (!caps) return MMSYSERR_INVALPARAM;
    lstrcpynA(a.szPname, "CD Audio", sizeof a.szPname);
    a.vDriverVersion = 0x0400, a.wTechnology = AUXCAPS_CDAUDIO, a.dwSupport = AUXCAPS_VOLUME | AUXCAPS_LRVOLUME;
    memcpy(caps, &a, min(size, sizeof a));
    return MMSYSERR_NOERROR;
}
static MMRESULT WINAPI cd_auxSetVolume(UINT id, DWORD v)
{
    if (!is_cd_aux(id)) return MMSYSERR_BADDEVICEID;
    g_vol = v;
    return MMSYSERR_NOERROR;
}
static MMRESULT WINAPI cd_auxGetVolume(UINT id, LPDWORD v)
{
    if (!is_cd_aux(id)) return MMSYSERR_BADDEVICEID;
    *v = g_vol;
    return MMSYSERR_NOERROR;
}

/* ---- the string interface ---------------------------------------------------- */
static char g_alias[64];

static int is_ours(const char* dev)
{
    return !_stricmp(dev, "cdaudio") || (g_alias[0] && !_stricmp(dev, g_alias));
}
/* A position in the current time format: "t:m:s:f" / "m:s:f" as colon fields packed the way
 * MCI_MAKE_TMSF / MCI_MAKE_MSF do (low byte first), or a plain number. */
static DWORD parse_pos(const char* v)
{
    DWORD f[4] = { 0 }, n = 0, r = 0;
    for (const char* c = v; *c && n < 4; c++) {
        if (*c == ':') n++;
        else if (*c >= '0' && *c <= '9') f[n] = f[n] * 10 + (DWORD)(*c - '0');
    }
    if (g_fmt == MCI_FORMAT_MILLISECONDS || n == 0) return (DWORD)strtoul(v, NULL, 10);
    for (DWORD k = 0; k <= n; k++) r |= (f[k] & 0xFF) << (8 * k);
    return r;
}
static void answer(LPSTR ret, UINT n, const char* fmt, DWORD v)
{
    if (ret && n) _snprintf(ret, n - 1, fmt, v), ret[n - 1] = 0;
}
static void answer_pos(LPSTR ret, UINT n, DWORD v)
{
    if (!ret || !n) return;
    if (g_fmt == MCI_FORMAT_TMSF)
        _snprintf(ret, n - 1, "%02u:%02u:%02u:%02u", MCI_TMSF_TRACK(v), MCI_TMSF_MINUTE(v), MCI_TMSF_SECOND(v), MCI_TMSF_FRAME(v));
    else if (g_fmt == MCI_FORMAT_MSF)
        _snprintf(ret, n - 1, "%02u:%02u:%02u", MCI_MSF_MINUTE(v), MCI_MSF_SECOND(v), MCI_MSF_FRAME(v));
    else _snprintf(ret, n - 1, "%lu", v);
    ret[n - 1] = 0;
}

static MCIERROR WINAPI cd_mciSendStringA(LPCSTR cmd, LPSTR ret, UINT nret, HWND cb)
{
    char buf[256], *w[16];
    int n = 0;
    if (!cmd) return mciSendStringA(cmd, ret, nret, cb);
    lstrcpynA(buf, cmd, sizeof buf);
    for (char* t = strtok(buf, " \t"); t && n < 16; t = strtok(NULL, " \t")) w[n++] = t;
    if (n < 2 || !is_ours(w[1])) return mciSendStringA(cmd, ret, nret, cb);
    if (ret && nret) ret[0] = 0;
    DWORD notify = 0;
    for (int i = 2; i < n; i++) if (!_stricmp(w[i], "notify")) notify = MCI_NOTIFY;
    MCI_GENERIC_PARMS g = { (DWORD_PTR)cb };
    MCIERROR r;
    printf("[cdaudio] \"%s\"\n", cmd);
    if (!_stricmp(w[0], "open")) {
        MCI_OPEN_PARMSA o = { (DWORD_PTR)cb };
        o.lpstrDeviceType = "cdaudio";
        for (int i = 2; i + 1 < n; i++)
            if (!_stricmp(w[i], "alias")) lstrcpynA(g_alias, w[i + 1], sizeof g_alias);
        r = cd_mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | notify, (DWORD_PTR)&o);
        if (!r) answer(ret, nret, "%lu", o.wDeviceID);
        return r;
    }
    if (!_stricmp(w[0], "close")) { r = cd_mciSendCommandA(CD_ID, MCI_CLOSE, notify, (DWORD_PTR)&g); g_alias[0] = 0; return r; }
    if (!_stricmp(w[0], "stop")) return cd_mciSendCommandA(CD_ID, MCI_STOP, notify, (DWORD_PTR)&g);
    if (!_stricmp(w[0], "pause")) return cd_mciSendCommandA(CD_ID, MCI_PAUSE, notify, (DWORD_PTR)&g);
    if (!_stricmp(w[0], "resume")) return cd_mciSendCommandA(CD_ID, MCI_RESUME, notify, (DWORD_PTR)&g);
    if (!_stricmp(w[0], "set")) {
        MCI_SET_PARMS p = { (DWORD_PTR)cb };
        for (int i = 2; i + 2 < n; i++)
            if (!_stricmp(w[i], "time") && !_stricmp(w[i + 1], "format")) {
                const char* f = w[i + 2];
                p.dwTimeFormat = !_stricmp(f, "tmsf") ? MCI_FORMAT_TMSF : !_stricmp(f, "msf") ? MCI_FORMAT_MSF
                               : MCI_FORMAT_MILLISECONDS;
                return cd_mciSendCommandA(CD_ID, MCI_SET, MCI_SET_TIME_FORMAT | notify, (DWORD_PTR)&p);
            }
        return 0;                        /* door, audio: accepted, nothing to do */
    }
    if (!_stricmp(w[0], "play")) {
        MCI_PLAY_PARMS p = { (DWORD_PTR)cb };
        DWORD f = notify;
        for (int i = 2; i + 1 < n; i++) {
            if (!_stricmp(w[i], "from")) p.dwFrom = parse_pos(w[i + 1]), f |= MCI_FROM;
            if (!_stricmp(w[i], "to")) p.dwTo = parse_pos(w[i + 1]), f |= MCI_TO;
        }
        return cd_mciSendCommandA(CD_ID, MCI_PLAY, f, (DWORD_PTR)&p);
    }
    if (!_stricmp(w[0], "status") && n >= 3) {
        MCI_STATUS_PARMS p = { (DWORD_PTR)cb };
        DWORD f = MCI_STATUS_ITEM;
        const char* it = w[2];
        int is_pos = 0;
        if (!_stricmp(it, "number")) p.dwItem = MCI_STATUS_NUMBER_OF_TRACKS;
        else if (!_stricmp(it, "media") || !_stricmp(it, "ready")) p.dwItem = MCI_STATUS_MEDIA_PRESENT;
        else if (!_stricmp(it, "mode")) p.dwItem = MCI_STATUS_MODE;
        else if (!_stricmp(it, "current")) p.dwItem = MCI_STATUS_CURRENT_TRACK;
        else if (!_stricmp(it, "length")) p.dwItem = MCI_STATUS_LENGTH, is_pos = 1;
        else if (!_stricmp(it, "position")) p.dwItem = MCI_STATUS_POSITION, is_pos = 1;
        else if (!_stricmp(it, "type")) p.dwItem = MCI_CDA_STATUS_TYPE_TRACK;
        else return MCIERR_UNSUPPORTED_FUNCTION;
        for (int i = 3; i + 1 < n; i++)
            if (!_stricmp(w[i], "track")) p.dwTrack = strtoul(w[i + 1], NULL, 10), f |= MCI_TRACK;
        r = cd_mciSendCommandA(CD_ID, MCI_STATUS, f, (DWORD_PTR)&p);
        if (r) return r;
        if (p.dwItem == MCI_STATUS_MEDIA_PRESENT) answer(ret, nret, p.dwReturn ? "true" : "false", 0);
        else if (p.dwItem == MCI_STATUS_MODE) answer(ret, nret, p.dwReturn == MCI_MODE_PLAY ? "playing" : "stopped", 0);
        else if (p.dwItem == MCI_CDA_STATUS_TYPE_TRACK) answer(ret, nret, p.dwReturn == MCI_CDA_TRACK_AUDIO ? "audio" : "other", 0);
        else if (is_pos && p.dwItem == MCI_STATUS_LENGTH && g_fmt == MCI_FORMAT_TMSF) {
            DWORD v = p.dwReturn;        /* a length in TMSF is reported as MSF */
            if (ret && nret) _snprintf(ret, nret - 1, "%02u:%02u:%02u", MCI_MSF_MINUTE(v), MCI_MSF_SECOND(v), MCI_MSF_FRAME(v)), ret[nret - 1] = 0;
        }
        else if (is_pos) answer_pos(ret, nret, p.dwReturn);
        else answer(ret, nret, "%lu", p.dwReturn);
        return 0;
    }
    return 0;                            /* seek, info, capability: accepted */
}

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
    native32_redirect("mciSendStringA", (void*)cd_mciSendStringA);
    native32_redirect("auxGetNumDevs", (void*)cd_auxGetNumDevs);
    native32_redirect("auxGetDevCapsA", (void*)cd_auxGetDevCapsA);
    native32_redirect("auxSetVolume", (void*)cd_auxSetVolume);
    native32_redirect("auxGetVolume", (void*)cd_auxGetVolume);
    printf("[cdaudio] %d tracks from %s\n", cdda_tracks(), where);
    return 1;
}

#ifdef MCICD32_SELFTEST
/* The string interface, as Driver's Education '98 drives it, on a three-track image:
 *   clang-cl -m32 -DMCICD32_SELFTEST -I. -I.. -I../recomp32 mcicd32.c ../cdda/cdda.c winmm.lib user32.lib && mcicd32.exe
 * (prints "mcicd32 selftest: ok"). Nothing is heard: the play is checked by position. */
#include <assert.h>
void native32_redirect(const char* name, void* fn) { (void)name; (void)fn; }
static void make_disc(void)
{
    FILE* f = fopen("mcicd_t1.bin", "wb");
    for (int i = 0; i < 10 * 2352; i++) fputc(0, f);
    fclose(f);
    f = fopen("mcicd_t2.bin", "wb");     /* tracks 2 and 3: 150 + 225 sectors of a tone */
    for (int i = 0; i < 375 * 588; i++) { int16_t s[2] = { 1000, -1000 }; fwrite(s, 2, 2, f); }
    fclose(f);
    f = fopen("mcicd_t.cue", "w");
    fprintf(f, "FILE \"mcicd_t1.bin\" BINARY\n  TRACK 01 MODE1/2352\n    INDEX 01 00:00:00\n"
               "FILE \"mcicd_t2.bin\" BINARY\n  TRACK 02 AUDIO\n    INDEX 01 00:00:00\n"
               "  TRACK 03 AUDIO\n    INDEX 01 00:02:00\n");
    fclose(f);
}
int main(void)
{
    char r[64];
    make_disc();
    assert(native32_cdaudio("mcicd_t.cue"));
    assert(!cd_mciSendStringA("open cdaudio alias tbCDaudio wait", r, sizeof r, NULL) && atoi(r) == CD_ID);
    assert(!cd_mciSendStringA("set tbCDaudio time format tmsf", r, sizeof r, NULL) && g_fmt == MCI_FORMAT_TMSF);
    assert(!cd_mciSendStringA("status tbCDaudio number of tracks", r, sizeof r, NULL) && !strcmp(r, "3"));
    assert(!cd_mciSendStringA("status tbCDaudio media present", r, sizeof r, NULL) && !strcmp(r, "true"));
    assert(!cd_mciSendStringA("status tbCDaudio length track 2", r, sizeof r, NULL) && !strcmp(r, "00:02:00"));
    assert(!cd_mciSendStringA("play tbCDaudio from 2 to 3", r, sizeof r, NULL));
    assert(cdda_playing() && cdda_pos() == cdda_track_start(2));
    assert(!cd_mciSendStringA("status tbCDaudio mode", r, sizeof r, NULL) && !strcmp(r, "playing"));
    assert(!cd_mciSendStringA("status tbCDaudio position", r, sizeof r, NULL) && !strncmp(r, "02:", 3));
    assert(!cd_mciSendStringA("play tbCDaudio from 3", r, sizeof r, NULL) && cdda_pos() == cdda_track_start(3));
    assert(!cd_mciSendStringA("stop tbCDaudio", r, sizeof r, NULL));
    assert(!cd_mciSendStringA("status tbCDaudio mode", r, sizeof r, NULL) && !strcmp(r, "stopped"));
    AUXCAPSA a;
    DWORD v;
    assert(cd_auxGetNumDevs() == 1 && !cd_auxGetDevCapsA(0, &a, sizeof a) && a.wTechnology == AUXCAPS_CDAUDIO && cd_auxGetDevCapsA(1, &a, sizeof a) && !cd_auxGetDevCapsA(AUX_MAPPER, &a, sizeof a));
    assert(!cd_auxSetVolume(0, 0x40008000) && !cd_auxGetVolume(0, &v) && v == 0x40008000);
    static int16_t s[BUF_FRAMES * 2] = { 1000, -1000, -32768, 32767 };
    scale(s);                            /* left at half, right at a quarter */
    assert(abs(s[0] - 500) < 2 && abs(s[1] + 250) < 2 && abs(s[2] + 16384) < 2 && abs(s[3] - 8191) < 2);
    static const struct { DWORD v; int l, r; } vol[] = {   /* the range's ends and a quarter, each channel its own */
        { 0xFFFFFFFF, -32768, 32767 }, { 0x40004000, -8192, 8192 }, { 0, 0, 0 }, { 0x0000FFFF, -32768, 0 }, { 0xFFFF0000, 0, 32767 } };
    for (int i = 0; i < 5; i++) {
        s[0] = -32768, s[1] = 32767;
        assert(!cd_auxSetVolume(0, vol[i].v));
        scale(s);
        assert(abs(s[0] - vol[i].l) < 2 && abs(s[1] - vol[i].r) < 2);
    }
    cd_auxSetVolume(0, 0xFFFFFFFF);
    assert(!cd_mciSendStringA("close tbCDaudio", r, sizeof r, NULL) && !g_alias[0]);
    remove("mcicd_t1.bin"); remove("mcicd_t2.bin"); remove("mcicd_t.cue");
    puts("mcicd32 selftest: ok");
    return 0;
}
#endif
