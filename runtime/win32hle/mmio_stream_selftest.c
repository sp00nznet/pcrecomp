/*
 * mmio_stream_selftest.c - a small RIFF payload at the end of a large file.
 * Exercise the archive and direct-buffer paths through the guest imports.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "win32hle.h"

const recomp_dispatch_entry_t recomp_dispatch_table[] = { { 0, 0 } };
const uint32_t recomp_dispatch_count = 0;
static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }
#define CALL(fn, ...) hle_call_guest(hle_resolve(#fn), sizeof((uint32_t[]){ __VA_ARGS__ }) / sizeof(uint32_t), (uint32_t[]){ __VA_ARGS__ })
enum { N = 4 * 1024 * 1024 };

/* Refuse a file-sized buffer through the first direct access, then retry.
 * The Linux runner wraps the allocator only in this executable. */
#ifdef MMIO_WRAP_ALLOC
static int deny_large, refused;
void *__real_hle_alloc(uint32_t n);
void *__wrap_hle_alloc(uint32_t n) {
    if (deny_large && n >= N) { refused++; return NULL; }
    return __real_hle_alloc(n);
}
#endif

int main(void) {
    char path[1024], guest[64];
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = getenv("TEMP");
    if (!tmp || !*tmp) tmp = "/tmp";
    if (snprintf(path, sizeof path, "%s/hle-stream-XXXXXX", tmp) >= (int)sizeof path) return 1;
    int fd = mkstemp(path);
    if (fd < 0) return 1;
    FILE *f = fdopen(fd, "wb");
    if (!f) { close(fd); remove(path); return 1; }
    /* RIFF WAVE, an odd-sized JUNK chunk with one pad byte, then four data bytes. */
    uint32_t header[5] = { 0x46464952u, N - 8, 0x45564157u, 0x4b4e554au, N - 33 };
    uint32_t tail[3] = { 0x61746164u, 4, 0x6c696174u };
    int good = fwrite(header, sizeof header, 1, f) == 1 && !fseek(f, N - 12, SEEK_SET) &&
               fwrite(tail, sizeof tail, 1, f) == 1;
    if (fclose(f) || !good) { remove(path); return 1; }

    win32hle_register(win32hle_winmm);
    mach_enter();
    hle_set_drive('R', tmp);
    snprintf(guest, sizeof guest, "R:\\%s", strrchr(path, '/') + 1);
    uint32_t name = hle_guest_strdup(guest);
    uint32_t *info = hle_alloc(72), *form = hle_alloc(20), *ck = hle_alloc(20);
    char *out = hle_alloc(16);
#ifdef MMIO_WRAP_ALLOC
    deny_large = 1;
#endif
    uint32_t h = CALL(mmioOpenA, name, 0, 0), other = CALL(mmioOpenA, name, 0, 0);
    if (!h || !other) {
        ok("open without a file-sized allocation", 0);
        if (h) CALL(mmioClose, h, 0);
        if (other) CALL(mmioClose, other, 0);
        goto cleanup;
    }
    ok("two independent opens", h != other);
    ok("seek relative to end", CALL(mmioSeek, h, -4, 2) == N - 4);
    ok("short read", CALL(mmioRead, h, hle_va(out), 12) == 4 && !memcmp(out, "tail", 4));
    ok("end of file", !CALL(mmioRead, h, hle_va(out), 1));
    ok("independent cursor", CALL(mmioRead, other, hle_va(out), 4) == 4 && !memcmp(out, "RIFF", 4));
    ok("close second", !CALL(mmioClose, other, 0));
    ok("rewind", !CALL(mmioSeek, h, 0, 0));
    form[2] = header[2];
    ok("RIFF form", !CALL(mmioDescend, h, hle_va(form), 0, 0x20));
    ck[0] = tail[0];
    ok("skip padded chunk", !CALL(mmioDescend, h, hle_va(ck), hle_va(form), 0x10) && ck[3] == N - 4);
    ok("payload", CALL(mmioRead, h, hle_va(out), 2) == 2 && !memcmp(out, "ta", 2));
    ok("seek from cursor", CALL(mmioSeek, h, -1, 1) == N - 3);

#ifdef MMIO_WRAP_ALLOC
    ok("reads and chunk walks need no full buffer", !refused);
    ok("direct buffer unavailable", CALL(mmioGetInfo, h, hle_va(info), 0) && refused == 1);
    ok("still readable", CALL(mmioRead, h, hle_va(out), 1) == 1 && *out == 'a');
    ok("cursor preserved", CALL(mmioSeek, h, -1, 1) == N - 3);
    deny_large = 0;
#endif
    ok("get buffer", !CALL(mmioGetInfo, h, hle_va(info), 0) && info[5] == N && info[6] &&
                     info[7] == info[6] + N - 3 && info[8] == info[6] + N);
    if (info[6] && info[7] == info[6] + N - 3) {
        uint32_t buffer = info[6];
        ok("direct bytes", !memcmp(hle_ptr(info[7]), "ail", 3));
        ok("reuse direct buffer", !CALL(mmioGetInfo, h, hle_va(info), 0) && info[6] == buffer);
        info[7]++;
        ok("set buffer position", !CALL(mmioSetInfo, h, hle_va(info), 0) && CALL(mmioSeek, h, 0, 1) == N - 2);
        info[7]++;
        ok("advance", !CALL(mmioAdvance, h, hle_va(info), 0) && CALL(mmioRead, h, hle_va(out), 1) == 1 && *out == 'l');
    }
    ok("ascend", !CALL(mmioAscend, h, hle_va(ck), 0) && CALL(mmioSeek, h, 0, 1) == N);
    ok("close", !CALL(mmioClose, h, 0));
    ok("closed", CALL(mmioRead, h, hle_va(out), 1) == UINT32_MAX);

    memset(info, 0, 72);
    memcpy(out, "mem", 3);
    info[1] = 0x204d454du; /* FOURCC_MEM */
    info[5] = 3;
    info[6] = hle_va(out);
    h = CALL(mmioOpenA, 0, hle_va(info), 0);
    ok("borrowed memory", h && !CALL(mmioGetInfo, h, hle_va(info), 0) && info[6] == hle_va(out));
    ok("still caller owned", !CALL(mmioClose, h, 0) && !memcmp(out, "mem", 3));
cleanup:
    ok("file released", !remove(path));
    hle_free(out); hle_free(info); hle_free(ck); hle_free(form); hle_free(hle_ptr(name));
    mach_leave();
    return fails != 0;
}
