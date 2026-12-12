/*
 * cdda.c - a CD's Red Book audio from the user's BIN/CUE (see cdda.h).
 *
 * The MSCDEX answers follow runtime/dos32's (Warcraft II), which a dos32 host can move onto
 * later; this file needs nothing but the C library, so DOS16 machines (Corridor 7) use it too.
 */
#include "cdda.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _MSC_VER
#define fseek64 _fseeki64
#define ftell64 _ftelli64
#else
#define fseek64 fseeko
#define ftell64 ftello
#endif

#define FRAMES 588                        /* stereo frames in a 2352-byte sector */

static struct { char path[520]; uint32_t start, sectors, size; } g_file[100];
static struct { int file, audio; uint32_t start; } g_trk[101];   /* [n + 1].start: lead-out */
static int g_nfile, g_n;

static struct {
    int playing, paused;
    uint32_t from, end;                   /* the play, or the one to resume */
    double at;                            /* in 44.1 kHz frames from the disc's start */
    uint8_t vol[2];
} g_p = { 0, 0, 0, 0, 0, { 255, 255 } };

static FILE *g_fp;                        /* the file being read, and a few sectors of it */
static int g_fpi = -1;
static uint32_t g_cache_lba = 0xFFFFFFFFu, g_cache_n;
static int16_t g_cache[8 * FRAMES * 2];

static uint32_t msf_frames(const char *s)
{
    unsigned m = 0, sec = 0, f = 0;
    sscanf(s, "%u:%u:%u", &m, &sec, &f);
    return (m * 60 + sec) * 75 + f;
}

int cdda_open(const char *cue)
{
    char dir[520], line[600], name[520], type[32];
    FILE *f = fopen(cue, "r");
    if (!f) return 0;
    snprintf(dir, sizeof dir, "%s", cue);
    char *sl = strrchr(dir, '/'), *bs = strrchr(dir, '\\');
    if (bs > sl) sl = bs;
    if (sl) sl[1] = 0; else dir[0] = 0;
    g_nfile = g_n = 0;
    int cur = 0;                          /* the TRACK being read: its INDEX 01 is its start */
    while (fgets(line, sizeof line, f)) {
        unsigned n, idx; char t[32];
        if (sscanf(line, " FILE \"%519[^\"]\"", name) == 1 && g_nfile < 100) {
            snprintf(g_file[g_nfile].path, sizeof g_file[0].path, "%s%s", dir, name);
            g_file[g_nfile].size = 2352;
            g_nfile++;
        } else if (sscanf(line, " TRACK %u %31s", &n, type) == 2 && n >= 1 && n <= 99 && g_nfile) {
            cur = (int)n;
            g_trk[cur].file = g_nfile - 1;
            g_trk[cur].audio = !strcmp(type, "AUDIO");
            g_trk[cur].start = 0;
            if (strstr(type, "/2048")) g_file[g_nfile - 1].size = 2048;
            if (cur > g_n) g_n = cur;
        } else if (sscanf(line, " INDEX %u %31s", &idx, t) == 2 && idx == 1 && cur) {
            g_trk[cur].start = msf_frames(t);   /* in its file, made absolute below */
        }
        /* ponytail: PREGAP (silence not in the file) is not added; Redump CUEs have none */
    }
    fclose(f);
    uint32_t lba = 0;                     /* files back to back on the disc */
    for (int i = 0; i < g_nfile; i++) {
        FILE *b = fopen(g_file[i].path, "rb");
        long long len = 0;
        if (b) { fseek64(b, 0, SEEK_END); len = ftell64(b); fclose(b); }
        g_file[i].start = lba;
        g_file[i].sectors = (uint32_t)(len / g_file[i].size);
        lba += g_file[i].sectors;
    }
    for (int t = 1; t <= g_n; t++) g_trk[t].start += g_file[g_trk[t].file].start;
    g_trk[g_n + 1].start = lba;
    int audio = 0;
    for (int t = 1; t <= g_n; t++) audio |= g_trk[t].audio;
    if (!audio || !lba) g_n = 0;
    g_p.playing = g_p.paused = 0;
    g_cache_lba = 0xFFFFFFFFu;
    return g_n > 0;
}

#ifdef _WIN32
#include <io.h>
int cdda_find(const char *dir)
{
    char pat[600], path[600];
    struct _finddata_t fd;
    snprintf(pat, sizeof pat, "%s\\*.cue", dir);
    intptr_t h = _findfirst(pat, &fd);
    if (h == -1) return 0;
    int ok = 0;
    do { snprintf(path, sizeof path, "%s\\%s", dir, fd.name); ok = cdda_open(path); } while (!ok && _findnext(h, &fd) == 0);
    _findclose(h);
    return ok;
}
#else
#include <dirent.h>
int cdda_find(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    char path[600];
    int ok = 0;
    if (!d) return 0;
    while (!ok && (e = readdir(d))) {
        size_t n = strlen(e->d_name);
        if (n > 4 && !strcasecmp(e->d_name + n - 4, ".cue")) { snprintf(path, sizeof path, "%s/%s", dir, e->d_name); ok = cdda_open(path); }
    }
    closedir(d);
    return ok;
}
#endif

int cdda_tracks(void) { return g_n; }
uint32_t cdda_track_start(int t) { return t >= 1 && t <= g_n + 1 ? g_trk[t].start : 0; }
int cdda_track_audio(int t) { return t >= 1 && t <= g_n && g_trk[t].audio; }
int cdda_track_of(uint32_t lba) { int t = 1; while (t < g_n && lba >= g_trk[t + 1].start) t++; return t; }
uint32_t cdda_msf(uint32_t lba) { lba += 150; return lba / 4500 << 16 | lba / 75 % 60 << 8 | lba % 75; }

/* ---- the play ------------------------------------------------------------------------------ */

uint32_t cdda_pos(void) { return g_p.playing ? (uint32_t)(g_p.at / FRAMES) : g_p.from; }
int cdda_playing(void) { return g_p.playing; }

void cdda_play(uint32_t lba, uint32_t count)
{
    g_p.from = lba; g_p.end = lba + count;
    g_p.at = (double)lba * FRAMES;
    g_p.playing = g_n && count > 0; g_p.paused = 0;
}

void cdda_stop(void)
{
    if (g_p.playing) { g_p.from = cdda_pos(); g_p.playing = 0; g_p.paused = 1; }
    else g_p.paused = 0;
}

void cdda_resume(void)
{
    if (g_p.paused && g_p.from < g_p.end) cdda_play(g_p.from, g_p.end - g_p.from);
}

/* one frame of the disc; silence on a data track or past a file's end */
static void frame_at(uint64_t fr, int *l, int *r)
{
    uint32_t lba = (uint32_t)(fr / FRAMES);
    if (lba < g_cache_lba || lba >= g_cache_lba + g_cache_n) {
        int t = cdda_track_of(lba), fi = 0;
        while (fi + 1 < g_nfile && lba >= g_file[fi + 1].start) fi++;   /* a pregap is in the next file */
        uint32_t fend = g_file[fi].start + g_file[fi].sectors;         /* never read past its file */
        g_cache_lba = lba; g_cache_n = lba < fend && fend - lba < 8 ? fend - lba : 8;
        memset(g_cache, 0, sizeof g_cache);
        if (g_trk[t].audio) {
            if (fi != g_fpi) { if (g_fp) fclose(g_fp); g_fp = fopen(g_file[fi].path, "rb"); g_fpi = fi; }
            if (g_fp) {
                fseek64(g_fp, (long long)(lba - g_file[fi].start) * 2352, SEEK_SET);
                fread(g_cache, 2352, 8, g_fp);   /* short read: zeros */
            }
        }
    }
    const int16_t *s = g_cache + ((lba - g_cache_lba) * FRAMES + fr % FRAMES) * 2;
    *l = s[0]; *r = s[1];
}

void cdda_mix(int16_t *out, int frames, int rate)
{
    if (!g_p.playing || rate <= 0) return;
    double step = 44100.0 / rate, endf = (double)g_p.end * FRAMES;
    for (int i = 0; i < frames; i++) {
        if (g_p.at + 1 >= endf) { g_p.playing = 0; g_p.paused = 0; g_p.from = g_p.end; return; }
        uint64_t f0 = (uint64_t)g_p.at;
        double k = g_p.at - (double)f0;
        int l0, r0, l1, r1;
        frame_at(f0, &l0, &r0); frame_at(f0 + 1, &l1, &r1);
        int l = out[i * 2] + (int)((l0 + (l1 - l0) * k) * g_p.vol[0] / 255);
        int r = out[i * 2 + 1] + (int)((r0 + (r1 - r0) * k) * g_p.vol[1] / 255);
        out[i * 2] = (int16_t)(l > 32767 ? 32767 : l < -32768 ? -32768 : l);
        out[i * 2 + 1] = (int16_t)(r > 32767 ? 32767 : r < -32768 ? -32768 : r);
        g_p.at += step;
    }
}

/* ---- MSCDEX device requests ----------------------------------------------------------------- */

#define M(a) mem[(a) & 0xFFFFF]
static void w16(uint8_t *mem, uint32_t a, uint32_t v) { M(a) = (uint8_t)v; M(a + 1) = (uint8_t)(v >> 8); }
static void w32(uint8_t *mem, uint32_t a, uint32_t v) { w16(mem, a, v); w16(mem, a + 2, v >> 16); }
static uint32_t r32(uint8_t *mem, uint32_t a) { return M(a) | M(a + 1) << 8 | M(a + 2) << 16 | (uint32_t)M(a + 3) << 24; }

static void ioctl_input(uint8_t *mem, uint32_t cb)
{
    uint32_t pos, m;
    int t;
    switch (M(cb)) {
    case 1:   /* where the head is */
        pos = cdda_pos();
        w32(mem, cb + 2, M(cb + 1) ? cdda_msf(pos) : pos);
        break;
    case 4:   /* channels 0..3: input channel, volume */
        M(cb + 1) = 0; M(cb + 2) = g_p.vol[0]; M(cb + 3) = 1; M(cb + 4) = g_p.vol[1];
        M(cb + 5) = 2; M(cb + 6) = 0; M(cb + 7) = 3; M(cb + 8) = 0;
        break;
    case 6: w32(mem, cb + 1, 0x00000210u); break;   /* door closed, plays audio, Red Book */
    case 7: w16(mem, cb + 2, 2048); break;          /* sector size (cooked) */
    case 8: w32(mem, cb + 1, g_trk[g_n + 1].start); break;   /* volume size */
    case 9: M(cb + 1) = 1; break;                   /* media changed: no */
    case 10: M(cb + 1) = 1; M(cb + 2) = (uint8_t)g_n; w32(mem, cb + 3, cdda_msf(g_trk[g_n + 1].start)); break;
    case 11:
        t = M(cb + 1);
        if (t < 1 || t > g_n) t = 1;
        w32(mem, cb + 2, cdda_msf(g_trk[t].start));
        M(cb + 6) = g_trk[t].audio ? 0x01 : 0x41;
        break;
    case 12:   /* Q channel: where it is playing, in the track and on the disc */
        pos = cdda_pos(); t = cdda_track_of(pos);
        M(cb + 1) = g_trk[t].audio ? 0x01 : 0x41; M(cb + 2) = (uint8_t)t; M(cb + 3) = 1;
        m = pos >= g_trk[t].start ? pos - g_trk[t].start : 0;
        m = m / 4500 << 16 | m / 75 % 60 << 8 | m % 75;
        M(cb + 4) = (uint8_t)(m >> 16); M(cb + 5) = (uint8_t)(m >> 8); M(cb + 6) = (uint8_t)m; M(cb + 7) = 0;
        m = cdda_msf(pos);
        M(cb + 8) = (uint8_t)(m >> 16); M(cb + 9) = (uint8_t)(m >> 8); M(cb + 10) = (uint8_t)m;
        break;
    case 15: w16(mem, cb + 1, (uint32_t)g_p.paused); w32(mem, cb + 3, g_p.from); w32(mem, cb + 7, g_p.end); break;
    default: break;
    }
}

void cdda_device_header(uint8_t *mem, uint32_t h, uint16_t strategy, uint16_t interrupt, int drive)
{
    memset(&M(h), 0, 22);
    w32(mem, h, 0xFFFFFFFFu);             /* next: none */
    w16(mem, h + 4, 0xC800);              /* character device, IOCTL, open/close */
    w16(mem, h + 6, strategy); w16(mem, h + 8, interrupt);
    memcpy(&M(h + 10), "MSCD001 ", 8);
    M(h + 20) = (uint8_t)(drive + 1);     /* 1 = A: */
    M(h + 21) = 1;                        /* units */
}

void cdda_mscdex(uint8_t *mem, uint32_t q)
{
    uint8_t cmd = M(q + 2);
    uint32_t xfer = r32(mem, q + 14), cb = (xfer >> 16) * 16u + (xfer & 0xFFFF);   /* real-mode far */
    if (getenv("CDDA_LOG")) fprintf(stderr, "[cdda] request %02X code %02X\n", cmd, (cmd == 3 || cmd == 12) ? M(cb) : 0);
    if (cmd == 3) ioctl_input(mem, cb);
    else if (cmd == 12) {                 /* IOCTL output: 3 sets the volume */
        if (M(cb) == 3) { g_p.vol[0] = M(cb + 2); g_p.vol[1] = M(cb + 4); }
    } else if (cmd == 0x84) {             /* play from a sector (HSG, or Red Book), so many */
        uint32_t s = r32(mem, q + 14), n = r32(mem, q + 18);
        if (M(q + 13)) s = (s >> 16 & 0xFF) * 4500 + (s >> 8 & 0xFF) * 75 + (s & 0xFF) - 150;
        cdda_play(s, n);
        if (getenv("CDDA_LOG")) fprintf(stderr, "[cdda] play %u +%u (track %d)\n", s, n, cdda_track_of(s));
    } else if (cmd == 0x85) cdda_stop();
    else if (cmd == 0x88) cdda_resume();
    w16(mem, q + 3, g_p.playing ? 0x0300 : 0x0100);   /* done; busy while it plays */
}

#ifdef CDDA_SELFTEST
/* cc -DCDDA_SELFTEST cdda.c && ./a.out: a two-file disc, its table, a play and its position. */
#include <assert.h>
int main(void)
{
    FILE *f = fopen("cdda_t1.bin", "wb"); for (int i = 0; i < 10 * 2352; i++) fputc(0, f); fclose(f);
    f = fopen("cdda_t2.bin", "wb");
    for (int i = 0; i < 20 * FRAMES; i++) { int16_t s[2] = { 1000, -1000 }; fwrite(s, 2, 2, f); }
    fclose(f);
    f = fopen("cdda_t.cue", "w");
    fprintf(f, "FILE \"cdda_t1.bin\" BINARY\n  TRACK 01 MODE1/2352\n    INDEX 01 00:00:00\n"
               "FILE \"cdda_t2.bin\" BINARY\n  TRACK 02 AUDIO\n    INDEX 00 00:00:00\n    INDEX 01 00:00:02\n");
    fclose(f);
    assert(cdda_open("cdda_t.cue") && cdda_tracks() == 2);
    assert(cdda_track_start(2) == 12 && cdda_track_start(3) == 30 && cdda_track_audio(2) && !cdda_track_audio(1));
    assert(cdda_msf(0) == 0x000200 && cdda_track_of(11) == 1 && cdda_track_of(12) == 2);
    uint8_t *mem = calloc(1, 0x110000);
    uint32_t q = 0x1000;                  /* play track 2 by Red Book address, 5 sectors */
    mem[q + 2] = 0x84; mem[q + 13] = 1; w32(mem, q + 14, cdda_msf(12)); w32(mem, q + 18, 5);
    cdda_mscdex(mem, q);
    assert(cdda_playing() && (mem[q + 4] & 2) && cdda_pos() == 12);
    int16_t buf[3 * FRAMES * 2] = { 0 };
    cdda_mix(buf, 3 * FRAMES, 44100);
    assert(buf[0] == 1000 && buf[1] == -1000 && cdda_pos() == 15);
    cdda_stop(); assert(!cdda_playing() && cdda_pos() == 15);
    cdda_resume(); memset(buf, 0, sizeof buf); cdda_mix(buf, 3 * FRAMES, 44100);
    assert(!cdda_playing() && cdda_pos() == 17);
    remove("cdda_t1.bin"); remove("cdda_t2.bin"); remove("cdda_t.cue");
    puts("cdda selftest: ok");
    return 0;
}
#endif
