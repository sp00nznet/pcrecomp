/* LoadImageA file failures and placeholder compatibility through the guest shims. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <string.h>
#include "win32hle.h"
#include "host.h"

static int fails;
static void ok(const char *what, int cond) { if (!cond) { printf("FAIL %s\n", what); fails++; } }
static uint32_t call(const char *name, int n, const uint32_t *a) { return hle_call_guest(hle_resolve(name), n, a); }
#define A(p) hle_va(p)                               /* what the guest is handed lives in guest memory */

const recomp_dispatch_entry_t recomp_dispatch_table[1];
const uint32_t recomp_dispatch_count = 0;

int main(void) {
    recomp_host_init();
#ifdef _WIN32
    char dir[] = "hle-bmp-XXXXXX";
    if (_mktemp_s(dir, sizeof dir) || mkdir(dir, 0700)) { perror("test directory"); return 2; }
#else
    char dir[] = "/tmp/hle-bmp-XXXXXX";
    if (!mkdtemp(dir)) { perror("test directory"); return 2; }
#endif
    hle_set_drive('X', dir);
    /* An optional bitmap. Some programs try a second path only on NULL. */
    char path[128];
    snprintf(path, sizeof path, "%s/tile.bmp", dir);
    uint32_t a[] = { 0, hle_scratch_copy("X:\\tile.bmp", sizeof "X:\\tile.bmp"), 0, 0, 0, 0x10 };
    ok("missing bitmap placeholder by default", call("LoadImageA", 6, a) == 0x1C000003u);
    hle_set_strict_bitmap_files(1);
    hle_set_last_error(0);
    ok("missing bitmap fails", call("LoadImageA", 6, a) == 0 && hle_get_last_error() == 2);
    a[2] = 1;
    ok("icons still have placeholders", call("LoadImageA", 6, a) == 0x1C000003u);
    a[2] = 0;
    ok("resource placeholder", call("LoadImageA", 6, (uint32_t[]){0, 1, 0, 0, 0, 0}) == 0x1C000003u);
    ok("LoadBitmapA placeholder", call("LoadBitmapA", 2, (uint32_t[]){0, 1}) == 0x1C000004u);

    /* First a truncated file, then a 1x1, 24-bit DIB with one padded row. */
    static const uint8_t bmp[58] = { 'B','M',58, [10]=54, [14]=40, [18]=1, [22]=1,
                                    [26]=1, [28]=24, [54]=0x11,0x22,0x33,0 };
    for (int i = 0; i < 2; i++) {
        FILE *f = fopen(path, "wb");
        if (!f) { ok("write bitmap", 0); break; }
        size_t n = i ? sizeof bmp : 54;
        ok("write BMP bytes", fwrite(bmp, 1, n, f) == n);
        fclose(f);
        hle_path_changed();
        uint32_t hb = call("LoadImageA", 6, a);
        if (!i) {
            ok("undecodable bitmap fails", !hb && hle_get_last_error() == 13);
        } else {
            uint32_t *obj = (uint32_t *)hle_alloc(24);
            ok("valid bitmap still has pixels", call("GetObjectA", 3, (uint32_t[]){hb, 24, A(obj)}) == 24
               && obj[1] == 1 && obj[2] == 1 && obj[5] && !memcmp(hle_ptr(obj[5]), bmp + 54, 4));
            call("DeleteObject", 1, &hb);
        }
    }
    remove(path);
    hle_path_changed();
    hle_set_strict_bitmap_files(0);
    ok("placeholder restored", call("LoadImageA", 6, a) == 0x1C000003u);
    hle_set_drive('X', NULL);
    rmdir(dir);
    printf("%s: %d failure(s)\n", fails ? "FAIL" : "ok", fails);
    return fails ? 1 : 0;
}
