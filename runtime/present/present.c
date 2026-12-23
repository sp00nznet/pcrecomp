/*
 * present.c - the presenter's portable half: its settings and the ini they
 * live in, the command line, where the picture goes in the window, the title
 * bar's words, and present_test's BMPs. present_win.c and present_d3d.c
 * (Windows), or present_sdl.c (SDL2), are the window. docs/PRESENT.md.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <strings.h>
#include <unistd.h>
#define _stricmp strcasecmp
#endif
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

#include "present_int.h"

present_settings g_present = { PRESENT_SHARP, 0, 0, 1, 0, 0 };
static const char* const k_names[PRESENT_SCALES] = { "sharp", "smooth", "crt", "nearest", "integer" };
const char* const present_scale_labels[PRESENT_SCALES] = {
    "Sharp (crisp pixels, smooth edges)", "Smooth", "CRT", "Nearest", "Integer (whole multiples)" };
unsigned present_changed_at;
int present_captured;
unsigned present_hint_until;
int present_pad_on = 1;

int present_scale_from_name(const char* name) {
    for (int i = 0; i < PRESENT_SCALES; i++)
        if (!_stricmp(name, k_names[i])) return i;
    return -1;
}

const char* present_scale_name(int scale) {
    return scale >= 0 && scale < PRESENT_SCALES ? k_names[scale] : "?";
}

/* ---- the ini ----------------------------------------------------------- */

static char s_ini[4096];

const char* present_ini(void) {
    if (!s_ini[0]) {   /* <exe name>.ini, beside it */
        char* dot;
#ifdef _WIN32
        GetModuleFileNameA(NULL, s_ini, sizeof s_ini - 8);
#elif defined(__APPLE__)
        uint32_t n = sizeof s_ini - 8;
        if (_NSGetExecutablePath(s_ini, &n)) s_ini[0] = 0;
#else
        ssize_t k = readlink("/proc/self/exe", s_ini, sizeof s_ini - 8);
        s_ini[k > 0 ? k : 0] = 0;
#endif
        char* base = s_ini + strlen(s_ini);
        while (base > s_ini && base[-1] != '/' && base[-1] != '\\') base--;
        if (present_title.ini) {
            snprintf(base, sizeof s_ini - (size_t)(base - s_ini), "%s", present_title.ini);
            return s_ini;
        }
        if (!*base) strcpy(base, "present");   /* no path to the program (the browser) */
        dot = strrchr(base, '.');
        strcpy(dot ? dot : base + strlen(base), ".ini");
    }
    return s_ini;
}

#ifdef _WIN32
int present_ini_get(const char* sec, const char* key, const char* def, char* out, int n) {
    return (int)GetPrivateProfileStringA(sec, key, def ? def : "", out, (DWORD)n, present_ini());
}

void present_ini_set(const char* sec, const char* key, const char* val) {
    WritePrivateProfileStringA(sec, key, val, present_ini());
}
#else
/* As Windows' profile functions do it: [section] and key=value lines; a
 * missing file or key gives the default. (Theme Park's compat.c.) */
static char* read_all(const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char* s = malloc((size_t)n + 1);
    if (s) s[fread(s, 1, (size_t)n, f)] = 0;
    fclose(f);
    return s;
}

/* The value of key in [sec]: its first character and length; *sec_end is
 * where a new key of the section would go. */
static int find(const char* s, const char* sec, const char* key, const char** v, size_t* vn,
                const char** sec_end) {
    int in = 0;
    *sec_end = NULL;
    for (const char* l = s; l && *l; ) {
        const char* e = strchr(l, '\n');
        size_t n = e ? (size_t)(e - l) : strlen(l);
        while (n && (l[n - 1] == '\r' || l[n - 1] == ' ')) n--;
        if (l[0] == '[') {
            if (in) return 0;
            in = n > 2 && strlen(sec) == n - 2 && !strncasecmp(l + 1, sec, n - 2);
            if (in) *sec_end = e ? e + 1 : l + strlen(l);
        } else if (in) {
            const char* eq = memchr(l, '=', n);
            size_t kn = strlen(key);
            *sec_end = e ? e + 1 : l + strlen(l);
            if (eq && (size_t)(eq - l) == kn && !strncasecmp(l, key, kn)) { *v = eq + 1; *vn = n - kn - 1; return 1; }
        }
        l = e ? e + 1 : NULL;
    }
    return 0;
}

int present_ini_get(const char* sec, const char* key, const char* def, char* out, int n) {
    char* s = read_all(present_ini());
    const char *v, *end;
    size_t vn;
    if (s && find(s, sec, key, &v, &vn, &end)) snprintf(out, n, "%.*s", (int)vn, v);
    else snprintf(out, n, "%s", def ? def : "");
    free(s);
    return (int)strlen(out);
}

void present_ini_set(const char* sec, const char* key, const char* val) {
    const char* path = present_ini();
    char* s = read_all(path);
    const char *v, *end;
    size_t vn;
    if (!s && !(s = calloc(1, 1))) return;
    FILE* f = fopen(path, "wb");
    if (!f) { free(s); return; }
    if (find(s, sec, key, &v, &vn, &end))              /* the value replaced */
        fprintf(f, "%.*s%s%s", (int)(v - s), s, val, v + vn);
    else if (end)                                       /* a new key at the end of its section */
        fprintf(f, "%.*s%s=%s\n%s", (int)(end - s), s, key, val, end);
    else                                                /* a new section */
        fprintf(f, "%s%s[%s]\n%s=%s\n", s, s[0] && s[strlen(s) - 1] != '\n' ? "\n" : "", sec, key, val);
    fclose(f);
    free(s);
}
#endif

int present_ini_int(const char* sec, const char* key, int def) {
    char v[32];
    present_ini_get(sec, key, "", v, sizeof v);
    return v[0] ? atoi(v) : def;
}

void present_ini_set_int(const char* sec, const char* key, int val) {
    char v[16];
    snprintf(v, sizeof v, "%d", val);
    present_ini_set(sec, key, v);
}

/* ---- the settings ------------------------------------------------------ */

static const char* section(void) { return present_title.section ? present_title.section : "present"; }

void present_load_settings(void) {
    char v[32];
    present_ini_get(section(), "scale", "", v, sizeof v);
    int s = present_scale_from_name(v);
    g_present.scale = s >= 0 ? s : present_title.scale;
    g_present.look = present_ini_int(section(), "vivid", 0) != 0;
    g_present.fullscreen = present_ini_int(section(), "fullscreen", 0) != 0;
    g_present.vsync = present_ini_int(section(), "vsync", 1) != 0;
    present_pad_on = present_ini_int(section(), "controller", 1) != 0;
    g_present.muted = present_ini_int("sound", "mute", 0) != 0;
    if (getenv("PCRECOMP_MUTE") && atoi(getenv("PCRECOMP_MUTE"))) g_present.muted = 1;   /* this run only */
}

void present_toggle_mute(void) {
    g_present.muted ^= 1;
    present_ini_set("sound", "mute", g_present.muted ? "1" : "0");
    if (present_title.mute) present_title.mute(g_present.muted);
}

/* Keys as the game was given them, so the window losing the keyboard lets
 * every one go (Alt+Tab left the game holding Alt: Warcraft's). */
static uint8_t s_held[512];

void present_key(int sc, int down) {
    s_held[(sc & 0xFF) | (sc >> 8 ? 0x100 : 0)] = (uint8_t)down;
    if (present_title.key) present_title.key(sc, down);
}

volatile int present_menu_open;

void present_release_held(void) {
    for (int i = 0; i < 512; i++)
        if (s_held[i]) present_key((i & 0xFF) | (i & 0x100 ? 0xE000 : 0), 0);
}

void present_save_settings(void) {
    present_ini_set(section(), "scale", k_names[g_present.scale]);
    present_ini_set(section(), "vivid", g_present.look ? "1" : "0");
    present_ini_set(section(), "fullscreen", g_present.fullscreen ? "1" : "0");
}

int present_saved_place(int* x, int* y, int* w, int* h) {
    char v[64];
    present_ini_get(section(), "window", "", v, sizeof v);
    return sscanf(v, "%d,%d,%d,%d", x, y, w, h) == 4 && *w >= 160 && *h >= 120;
}

void present_save_place(int x, int y, int w, int h) {
    char v[64];
    snprintf(v, sizeof v, "%d,%d,%d,%d", x, y, w, h);
    present_ini_set(section(), "window", v);
}

int present_arg(int argc, char** argv, int* i) {
    const char* a = argv[*i];
    int more = *i + 1 < argc;
    if (!strcmp(a, "--scale") && more) {
        int s = present_scale_from_name(argv[*i + 1]);
        if (s < 0) { fprintf(stderr, "[present] --scale is sharp, smooth, crt, nearest or integer\n"); exit(2); }
        g_present.scale = s;
        ++*i;
    } else if (!strcmp(a, "--look") && more) g_present.look = !_stricmp(argv[++*i], "vivid");
    else if (!strcmp(a, "--vsync") && more) g_present.vsync = atoi(argv[++*i]) != 0;
    else if (!strcmp(a, "--fullscreen")) g_present.fullscreen = 1;
    else if (!strcmp(a, "--windowed")) g_present.fullscreen = 0;
    else if (!strcmp(a, "--gdi")) g_present.gdi = 1;
    else if (!strcmp(a, "--no-pad")) present_pad_on = 0;
    else return 0;
    return 1;
}

/* ---- the picture --------------------------------------------------------- */

/* Centered, at its own shape: a 320x200 picture at 4:3, as its monitor showed
 * it. Integer: the largest whole multiple of its pixels that fits (square
 * pixels), and a picture larger than the window is shrunk to fit rather than
 * cut off (GTA's rule). The integer arithmetic is Theme Park's, which
 * present_test's BMPs were made with. */
void present_fit(int cw, int ch, const present_frame* f, int scale, present_rect* r) {
    int w = f->w > 0 ? f->w : 1, h = f->h > 0 ? f->h : 1, pw, ph;
    int k = cw / w < ch / h ? cw / w : ch / h;
    if (scale == PRESENT_INTEGER && k >= 1) {
        pw = w * k; ph = h * k;
    } else {
        long long an = f->aspect_w > 0 ? f->aspect_w : w, ad = f->aspect_w > 0 ? f->aspect_h : h;
        pw = cw; ph = (int)(cw * ad / an);
        if (ph > ch) { ph = ch; pw = (int)(ch * an / ad); }
    }
    r->left = (cw - pw) / 2; r->top = (ch - ph) / 2;
    r->right = r->left + pw; r->bottom = r->top + ph;
}

const uint32_t* present_xrgb(const present_frame* f) {
    static uint32_t* buf;
    static size_t cap;
    int pitch = f->pitch ? f->pitch : f->w * f->bpp / 8;
    if (f->bpp == 32 && pitch == f->w * 4) return (const uint32_t*)f->px;
    if (cap < (size_t)f->w * f->h) {
        free(buf);
        cap = (size_t)f->w * f->h;
        if (!(buf = malloc(cap * 4))) { cap = 0; return NULL; }
    }
    for (int y = 0; y < f->h; y++) {
        const uint8_t* s = (const uint8_t*)f->px + (size_t)y * pitch;
        uint32_t* d = buf + (size_t)y * f->w;
        if (f->bpp == 8) {
            for (int x = 0; x < f->w; x++) d[x] = f->pal[s[x]] & 0xFFFFFF;
        } else if (f->bpp == 16) {
            const uint16_t* p = (const uint16_t*)s;
            for (int x = 0; x < f->w; x++) {   /* 5-6-5, each widened by repeating its top bits */
                uint32_t v = p[x], r = v >> 11, g = (v >> 5) & 63, b = v & 31;
                d[x] = ((r << 3 | r >> 2) << 16) | ((g << 2 | g >> 4) << 8) | (b << 3 | b >> 2);
            }
        } else {
            memcpy(d, s, (size_t)f->w * 4);
        }
    }
    return buf;
}

/* ---- the title bar ---------------------------------------------------- */

void present_caption(char* out, int n, unsigned now) {
    const char* name = present_title.name ? present_title.name : "";
    const char* note = present_title.note ? present_title.note() : NULL;
    if (note && *note)
        snprintf(out, n, "%s - %s", name, note);
    else if (present_changed_at && now - present_changed_at < 2000)
        snprintf(out, n, "%s - %s%s%s", name, k_names[g_present.scale], g_present.look ? ", vivid" : "",
                 g_present.muted && present_title.mute ? ", muted" : "");
    else if (present_title.mouse_move && !present_captured)
        snprintf(out, n, "%s - click to play", name);
    else if (present_title.mouse_move && (int)(present_hint_until - now) > 0)
        snprintf(out, n, "%s - %s frees the mouse", name,
#ifdef _WIN32
                 "Alt+Tab or F10"
#else
                 "F10"
#endif
                 );
    else
        snprintf(out, n, "%s", name);
}

/* ---- present_test's pictures ------------------------------------------- */

int present_write_bmp(const char* path, const uint32_t* px, int w, int h, int pitch) {
    /* BITMAPFILEHEADER and a BITMAPINFOHEADER for 32 bits, top-down, BI_RGB:
     * the header Theme Park's --present-test wrote, so old and new compare. */
    uint8_t hd[54] = { 'B', 'M' };
    uint32_t size = 54 + (uint32_t)w * h * 4;
    FILE* f = fopen(path, "wb");
    if (!f) return -1;
#define PUT32(o, v) (hd[o] = (uint8_t)(v), hd[o + 1] = (uint8_t)((v) >> 8), hd[o + 2] = (uint8_t)((v) >> 16), hd[o + 3] = (uint8_t)((v) >> 24))
    PUT32(2, size);
    PUT32(10, 54);
    PUT32(14, 40);
    PUT32(18, (uint32_t)w);
    PUT32(22, (uint32_t)-h);
    hd[26] = 1;
    hd[28] = 32;
#undef PUT32
    fwrite(hd, 1, sizeof hd, f);
    uint32_t* row = malloc((size_t)w * 4);
    for (int y = 0; row && y < h; y++) {
        const uint32_t* s = (const uint32_t*)((const uint8_t*)px + (size_t)y * pitch);
        for (int x = 0; x < w; x++) row[x] = s[x] | 0xFF000000u;   /* opaque, whatever the target kept */
        fwrite(row, 4, (size_t)w, f);
    }
    free(row);
    return fclose(f) || !row ? -1 : 0;
}
