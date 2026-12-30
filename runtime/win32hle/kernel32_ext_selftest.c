/*
 * kernel32_ext_selftest.c - drives the file-I/O, Global*, and .ini shims from a
 * synthetic lifted guest: write a file and read it back, round-trip a Global
 * block, and write then read an .ini key. Headless, no game.
 */
#define RECOMP_GENERATED_CODE
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include "win32hle.h"

#define ENTRY_VA 0x00401000u
#define GENERIC_WRITE 0x40000000u
#define GENERIC_READ  0x80000000u
#define CREATE_ALWAYS 2u
#define OPEN_EXISTING 3u

static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }
#define GUEST_PROLOGUE(va) \
    uint32_t _cf = 0; uint32_t _flag_k = FK_NONE; uint32_t _flag_a = 0, _flag_b = 0; RECOMP_ENTER(va)

static uint32_t V_Create, V_Read, V_Write, V_Close, V_GAlloc, V_GLock, V_GFree,
                V_WriteIni, V_GetIni;

/* scratch guest memory (VAs, made in main) */
static const char g_ini_host[] = "/tmp/win32hle_k32ext.ini";
static uint32_t g_path, g_ini, g_sec, g_key, g_val, g_payload, g_readbuf, g_inibuf;
static uint32_t g_io;     /* bytes read/written out-param */

static int mem_eq;
static uint32_t g_global_ptr;
static int ini_ok;

static void guest(void) {
    GUEST_PROLOGUE(ENTRY_VA);

    /* h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0) */
    PUSH32(esp, 0); PUSH32(esp, 0); PUSH32(esp, CREATE_ALWAYS); PUSH32(esp, 0);
    PUSH32(esp, 0); PUSH32(esp, GENERIC_WRITE); PUSH32(esp, g_path);
    RECOMP_ICALL(V_Create);
    uint32_t h = eax;
    /* WriteFile(h, payload, 16, &io, 0) */
    PUSH32(esp, 0); PUSH32(esp, g_io); PUSH32(esp, 16);
    PUSH32(esp, g_payload); PUSH32(esp, h);
    RECOMP_ICALL(V_Write);
    PUSH32(esp, h); RECOMP_ICALL(V_Close);

    /* h = CreateFileA(path, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0); ReadFile */
    PUSH32(esp, 0); PUSH32(esp, 0); PUSH32(esp, OPEN_EXISTING); PUSH32(esp, 0);
    PUSH32(esp, 0); PUSH32(esp, GENERIC_READ); PUSH32(esp, g_path);
    RECOMP_ICALL(V_Create);
    h = eax;
    PUSH32(esp, 0); PUSH32(esp, g_io); PUSH32(esp, 16);
    PUSH32(esp, g_readbuf); PUSH32(esp, h);
    RECOMP_ICALL(V_Read);
    PUSH32(esp, h); RECOMP_ICALL(V_Close);
    mem_eq = (MEM32(g_io) == 16) && memcmp(hle_ptr(g_payload), hle_ptr(g_readbuf), 16) == 0;

    /* p = GlobalAlloc(GMEM_ZEROINIT, 32); GlobalLock(p); write; GlobalFree */
    PUSH32(esp, 32); PUSH32(esp, 0x40); RECOMP_ICALL(V_GAlloc);
    uint32_t p = eax;
    PUSH32(esp, p); RECOMP_ICALL(V_GLock);
    uint32_t locked = eax;
    MEM32(locked) = 0xABCD1234u;
    g_global_ptr = (p && locked == p && MEM32(p) == 0xABCD1234u);
    PUSH32(esp, p); RECOMP_ICALL(V_GFree);

    /* WritePrivateProfileStringA(sec,key,val,ini); GetPrivateProfileStringA back */
    PUSH32(esp, g_ini); PUSH32(esp, g_val);
    PUSH32(esp, g_key); PUSH32(esp, g_sec);
    RECOMP_ICALL(V_WriteIni);
    PUSH32(esp, g_ini); PUSH32(esp, 64);
    PUSH32(esp, g_inibuf); PUSH32(esp, 0 /*default*/);
    PUSH32(esp, g_key); PUSH32(esp, g_sec);
    RECOMP_ICALL(V_GetIni);
    ini_ok = strcmp((const char *)hle_ptr(g_inibuf), "1024") == 0;

    eax = 0;
}

/* FindFirstFileA / FindNextFileA over a pattern: how many names, and the first. */
static uint32_t V_FindFirst, V_FindNext, V_FindClose, g_pattern, g_find;
static int g_found;
static char g_first[260];
static void find_guest(void) {
    GUEST_PROLOGUE(ENTRY_VA);
    g_found = 0, g_first[0] = 0;
    PUSH32(esp, g_find); PUSH32(esp, g_pattern);
    RECOMP_ICALL(V_FindFirst);
    uint32_t h = eax;
    if (h != 0xFFFFFFFFu) {
        snprintf(g_first, sizeof g_first, "%s", (const char *)hle_ptr(g_find + 44));
        for (;;) {
            g_found++;
            PUSH32(esp, g_find); PUSH32(esp, h);
            RECOMP_ICALL(V_FindNext);
            if (!eax) break;
        }
        PUSH32(esp, h); RECOMP_ICALL(V_FindClose);
    }
    eax = 0;
}
static int find_count(const char *pattern) {
    strcpy((char *)hle_ptr(g_pattern), pattern);
    mach_enter();
    find_guest();
    mach_leave();
    return g_found;
}

const recomp_dispatch_entry_t recomp_dispatch_table[] = { { ENTRY_VA, guest } };
const uint32_t recomp_dispatch_count = 1;

static int ini_write(uint32_t file, const char *sec, const char *key, const char *val) {
    uint32_t a[] = { hle_guest_strdup(sec), hle_guest_strdup(key), hle_guest_strdup(val), file };
    return hle_call_guest(V_WriteIni, 4, a) != 0;
}

static int ini_is(const char *file, const char *expected) {
    char buf[512];
    FILE *f = fopen(file, "rb");
    if (!f) return 0;
    size_t n = fread(buf, 1, sizeof buf, f);
    int same = !ferror(f) && n == strlen(expected) && !memcmp(buf, expected, n);
    fclose(f);
    return same;
}

static void check_profiles(void) {
    uint32_t get_int = hle_resolve("GetPrivateProfileIntA");
    uint32_t width[] = { g_sec, g_key, 17, g_ini };
    uint32_t name[] = { g_sec, hle_guest_strdup("name"), 0, g_inibuf, 64, g_ini };

    ok("ini: change a setting and read it back", ini_write(g_ini, "video", "width", "800") &&
       hle_call_guest(get_int, 4, width) == 800);
    for (int i = 0; i < 20; ++i)
        ok("ini: repeated write", ini_write(g_ini, "video", "width", "800"));
    ok("ini: one key after repeated writes", ini_is(g_ini_host, "[video]\r\nwidth=800\r\n"));
    ok("ini: add a section then a key in the first section", ini_write(g_ini, "audio", "music", "1") &&
       ini_write(g_ini, "video", "height", "600") &&
       ini_is(g_ini_host, "[video]\r\nwidth=800\r\nheight=600\r\n[audio]\r\nmusic=1\r\n"));
    ok("ini: delete a key and a section", ini_write(g_ini, "video", "width", NULL) &&
       hle_call_guest(get_int, 4, width) == 17 && ini_write(g_ini, "audio", NULL, NULL) &&
       ini_is(g_ini_host, "[video]\r\nheight=600\r\n"));

    FILE *f = fopen(g_ini_host, "wb");
    if (!f) { ok("ini: create fixture", 0); return; }
    fputs(" [Video] \n Width = 320\n; keep\nname=\"two words\"\n\n[video]\nwidth=640", f);
    fclose(f);
    ok("ini: case, spaces and quotes", hle_call_guest(get_int, 4, width) == 320 &&
       hle_call_guest(V_GetIni, 6, name) == 9 && !strcmp(hle_ptr(g_inibuf), "two words"));
    name[4] = 4;
    ok("ini: truncate to the guest buffer", hle_call_guest(V_GetIni, 6, name) == 3 &&
       !strcmp(hle_ptr(g_inibuf), "two"));
    name[4] = 0;
    ok("ini: zero capacity leaves the buffer alone", !hle_call_guest(V_GetIni, 6, name) &&
       !strcmp(hle_ptr(g_inibuf), "two"));
    ok("ini: change only the first value, retaining comments, LF and final line",
       ini_write(g_ini, "video", "WIDTH", "400") && hle_call_guest(get_int, 4, width) == 400 &&
       ini_is(g_ini_host, " [Video] \n Width = 400\n; keep\nname=\"two words\"\n\n[video]\nwidth=640"));
    ok("ini: cannot create a file under an existing regular file",
       !ini_write(hle_guest_strdup("/tmp/win32hle_k32ext.ini/child"), "a", "b", "c") &&
       hle_call_guest(get_int, 4, width) == 400);

    /* A UTF-16 file must not be replaced by a prefix ending at its first NUL. */
    f = fopen(g_ini_host, "wb");
    if (!f) { ok("ini: create wide fixture", 0); return; }
    const char wide[] = "\xff\xfe[\0x\0]\0";
    fwrite(wide, 1, sizeof wide - 1, f);
    fclose(f);
    char bytes[sizeof wide];
    int refused = !ini_write(g_ini, "video", "width", "1");
    f = fopen(g_ini_host, "rb");
    ok("ini: unsupported encoding left untouched", refused && f &&
       fread(bytes, 1, sizeof bytes, f) == sizeof wide - 1 && !memcmp(wide, bytes, sizeof wide - 1));
    if (f) fclose(f);

    /* An ANSI file padded with NULs is still read, up to them. */
    f = fopen(g_ini_host, "wb");
    if (!f) { ok("ini: create padded fixture", 0); return; }
    fwrite("[video]\nwidth=512\n\0\0\0", 1, 21, f);
    fclose(f);
    ok("ini: read up to the first NUL", hle_call_guest(get_int, 4, width) == 512);

#ifndef _WIN32
    /* A player's settings file may be a link: the file it names is written. */
    const char *target = "/tmp/win32hle_k32ext.target";
    remove(g_ini_host);
    f = fopen(target, "wb");
    if (f) { fputs("[video]\nwidth=320\n", f); fclose(f); }
    if (symlink(target, g_ini_host) == 0) {
        char link[64];
        ok("ini: written through a link", ini_write(g_ini, "video", "width", "640") && ini_is(target, "[video]\nwidth=640\n"));
        ok("ini: the link stays", readlink(g_ini_host, link, sizeof link) == (ssize_t)strlen(target));
    }
    remove(g_ini_host);
    remove(target);
#endif
}

int main(void) {
    remove(g_ini_host);
    static const uint8_t payload[16] = { 1,2,3,4,5,6,7,8, 9,10,11,12,13,14,15,16 };
    g_path = hle_guest_strdup("/tmp/win32hle_k32ext.dat"), g_ini = hle_guest_strdup(g_ini_host);
    g_sec = hle_guest_strdup("video"), g_key = hle_guest_strdup("width"), g_val = hle_guest_strdup("1024");
    g_payload = hle_va(hle_alloc(16)), memcpy(hle_ptr(g_payload), payload, 16);
    g_readbuf = hle_va(hle_alloc(16)), g_inibuf = hle_va(hle_alloc(64)), g_io = hle_va(hle_alloc(4));
    win32hle_register(win32hle_kernel32);
    win32hle_register(win32hle_kernel32_ext);
    V_Create   = hle_resolve("CreateFileA");
    V_Read     = hle_resolve("ReadFile");
    V_Write    = hle_resolve("WriteFile");
    V_Close    = hle_resolve("CloseHandle");
    V_GAlloc   = hle_resolve("GlobalAlloc");
    V_GLock    = hle_resolve("GlobalLock");
    V_GFree    = hle_resolve("GlobalFree");
    V_WriteIni = hle_resolve("WritePrivateProfileStringA");
    V_GetIni   = hle_resolve("GetPrivateProfileStringA");
    V_FindFirst = hle_resolve("FindFirstFileA"), V_FindNext = hle_resolve("FindNextFileA"), V_FindClose = hle_resolve("FindClose");
    g_pattern = hle_va(hle_alloc(260)), g_find = hle_va(hle_alloc(320));
    ok("all kernel32_ext shims resolve",
       V_Create && V_Read && V_Write && V_Close && V_GAlloc && V_GLock && V_GFree && V_WriteIni && V_GetIni);

    mach_enter();
    guest();
    mach_leave();

    ok("file write then read round-trips", mem_eq);
    ok("GlobalAlloc/Lock write-through",    g_global_ptr);
    ok(".ini write then read round-trips",  ini_ok);
    check_profiles();

    /* A mod's overlay: its file read instead of the game's, the game's where
     * it has none, writes into the overlay (the game's file copied first when
     * kept), and the game's files untouched. */
    {
        char p[1024], q[1024];
        FILE *f;
        system("rm -rf /tmp/hleov && mkdir -p /tmp/hleov/game/maps /tmp/hleov/mod");
        /* Paths come back resolved (macOS's /tmp is /private/tmp), and a
         * case-insensitive disk (APFS) finds a file by the spelling asked. */
        char root[4096], want[4200];                      /* realpath's buffer is PATH_MAX (fortified glibc checks) */
        if (!realpath("/tmp/hleov", root)) snprintf(root, sizeof root, "/tmp/hleov");
        f = fopen("/tmp/hleov/game/rules.ini", "w"); fputs("base", f); fclose(f);
        f = fopen("/tmp/hleov/game/maps/a.map", "w"); fputs("map", f); fclose(f);
        f = fopen("/tmp/hleov/mod/RULES.INI", "w"); fputs("mod", f); fclose(f);
        hle_set_drive('C', "/tmp/hleov/game");
        hle_set_overlay("/tmp/hleov/game", "/tmp/hleov/mod");
        ok("overlay: the mod's file is read", hle_host_path("C:\\rules.ini", p, sizeof p) && strcasestr(p, "/mod/RULES.INI"));
        ok("overlay: the game's where the mod has none", hle_host_path("C:\\maps\\a.map", p, sizeof p) && strstr(p, "/game/maps/a.map"));
        hle_host_path_for_write("C:\\saves\\one.sav", p, sizeof p, 0);
        snprintf(want, sizeof want, "%s/mod/saves/one.sav", root);
        ok("overlay: a new file goes to the mod, its directory made", !strcmp(p, want) &&
           access("/tmp/hleov/mod/saves", F_OK) == 0);
        hle_host_path_for_write("C:\\maps\\a.map", p, sizeof p, 1);
        f = fopen(p, "r");
        ok("overlay: a kept file is copied into the mod first", f && fgets(q, sizeof q, f) && !strcmp(q, "map") &&
           strstr(p, "/mod/maps/a.map"));
        if (f) fclose(f);
        ok("overlay: the game's files untouched", access("/tmp/hleov/game/saves", F_OK) != 0);
        f = fopen("/tmp/hleov/game/video.ini", "wb");
        if (f) { fputs("[display]\nwidth=640\nscale=2\n", f); fclose(f); }
        hle_path_changed();
        ok("overlay: a profile update keeps the other keys and leaves the base alone",
           ini_write(hle_guest_strdup("C:\\video.ini"), "display", "width", "800") &&
           ini_is("/tmp/hleov/mod/video.ini", "[display]\nwidth=800\nscale=2\n") &&
           ini_is("/tmp/hleov/game/video.ini", "[display]\nwidth=640\nscale=2\n"));
        /* A folder only the overlay has (saves the game wrote) is listed,
         * and one both have lists a name in each once. */
        f = fopen("/tmp/hleov/mod/saves/one.sav", "w"); fputs("sav", f); fclose(f);
        ok("overlay: a folder only the mod has is listed",
           find_count("C:\\saves\\*.sav") == 1 && !strcmp(g_first, "one.sav"));
        ok("overlay: a name in both folders listed once", find_count("C:\\maps\\*.map") == 1);
        snprintf(want, sizeof want, "%s/game", root);
        ok("overlay: a directory stays the game's (the cwd)", hle_host_path("C:\\", p, sizeof p) && !strcmp(p, want));
        chdir("/tmp/hleov/game");
        ok("overlay: a name relative to the game's folder", hle_host_path("rules.ini", p, sizeof p) && strcasestr(p, "/mod/RULES.INI"));
        hle_set_overlay(NULL, NULL);
        ok("overlay off: the game's file again", hle_host_path("C:\\rules.ini", p, sizeof p) && strstr(p, "/game/rules.ini"));
    }

    /* The guest's printf: arguments read from guest memory, and a spec of 19
     * flags, a 10-digit * width and ll stays inside its buffer (under ASan
     * this overflowed it). */
    {
        char out[64];
        uint32_t a = hle_va(hle_alloc(16));
        MEM32(a) = 42, MEM32(a + 4) = hle_guest_strdup("ok");
        hle_guest_format(out, sizeof out, "%04d %s", a);
        ok("guest format: %04d %s", !strcmp(out, "0042 ok"));
        MEM32(a) = (uint32_t)-100000000, MEM32(a + 4) = 7, MEM32(a + 8) = 0;
        hle_guest_format(out, sizeof out, "%-------------------*lld", a);
        ok("guest format: a long spec stays in its buffer", out[0] == '7');
    }

    if (fails == 0) printf("kernel32_ext_selftest: all checks passed\n");
    return fails != 0;
}
