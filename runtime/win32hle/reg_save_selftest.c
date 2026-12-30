/*
 * reg_save_selftest.c - a failed save must leave the previous file and
 * registry values intact, including after the next successful write.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef _WIN32
#include <share.h>
#else
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#endif
#include "win32hle.h"

const recomp_dispatch_entry_t recomp_dispatch_table[] = { { 0, 0 } };
const uint32_t recomp_dispatch_count = 0;

#define HKCU 0x80000001u
#define REG_DWORD 4u
#define ERROR_REGISTRY_IO_FAILED 1016u
static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }
static uint32_t call(const char *name, int n, const uint32_t *a) { return hle_call_guest(hle_resolve(name), n, a); }

static size_t snapshot(const char *file, char *buf, size_t size) {
    FILE *f = fopen(file, "rb");
    if (!f) return 0;
    size_t n = fread(buf, 1, size, f);
    int complete = feof(f) && !ferror(f);
    fclose(f);
    return complete ? n : 0;
}

int main(void) {
    char file[1024];
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = getenv("TEMP");
    if (snprintf(file, sizeof file, "%s/hle-reg-save-XXXXXX", tmp && *tmp ? tmp : "/tmp") >= (int)sizeof file) return 1;
    int fd = mkstemp(file);
    if (fd < 0) return 1;
    close(fd);

    win32hle_register(win32hle_advapi32);
    mach_enter();
    struct { uint32_t key, other, value, size; } *g = hle_alloc(sizeof *g);
    uint32_t path = hle_guest_strdup("Software\\Test"), slot = hle_guest_strdup("Slot"), next = hle_guest_strdup("Next");
    ok("create", call("RegCreateKeyA", 3, (uint32_t[]){ HKCU, path, hle_va(&g->key) }) == 0);
    uint32_t set[] = { g->key, slot, 0, REG_DWORD, hle_va(&g->value), 4 };
    g->value = 42;
    ok("memory only", call("RegSetValueExA", 6, set) == 0);
    hle_reg_load(file);
    /* Even deleting the entire test key must still write more than eight bytes. */
    hle_reg_set_dword(HKCU, "Other", "Keep", 1);
    ok("first save", call("RegSetValueExA", 6, set) == 0);

    char before[256], after[256];
    size_t n = snapshot(file, before, sizeof before);
    ok("saved both keys", n > 8);

    /* Fail at replacement on Windows and during buffered output on POSIX. */
#ifdef _WIN32
    FILE *lock = _fsopen(file, "rb", _SH_DENYWR);
    if (!lock) return 1;
#else
    struct rlimit saved, limit;
    if (getrlimit(RLIMIT_FSIZE, &saved) || signal(SIGXFSZ, SIG_IGN) == SIG_ERR) return 1;
    limit = saved;
    limit.rlim_cur = 8;
    if (setrlimit(RLIMIT_FSIZE, &limit)) return 1;
#endif
    g->value = 99;
    uint32_t update = call("RegSetValueExA", 6, set);
    set[1] = next;
    uint32_t add = call("RegSetValueExA", 6, set);
    uint32_t del = call("RegDeleteValueA", 2, (uint32_t[]){ g->key, slot });
    uint32_t drop = call("RegDeleteKeyA", 2, (uint32_t[]){ HKCU, path });
#ifdef _WIN32
    fclose(lock);
#else
    if (setrlimit(RLIMIT_FSIZE, &saved)) return 1;
#endif
    ok("update failed", update == ERROR_REGISTRY_IO_FAILED);
    ok("add failed", add == ERROR_REGISTRY_IO_FAILED);
    ok("delete value failed", del == ERROR_REGISTRY_IO_FAILED);
    ok("delete key failed", drop == ERROR_REGISTRY_IO_FAILED);
    ok("old file intact", n && n == snapshot(file, after, sizeof after) && !memcmp(before, after, n));
    ok("key still present", call("RegOpenKeyA", 3, (uint32_t[]){ HKCU, path, hle_va(&g->other) }) == 0);
    g->size = 4;
    uint32_t query[] = { g->key, slot, 0, 0, hle_va(&g->value), hle_va(&g->size) };
    ok("old value intact", call("RegQueryValueExA", 6, query) == 0 && g->value == 42);
    query[1] = next;
    ok("failed addition absent", call("RegQueryValueExA", 6, query) == 2);
    g->value = 7;
    ok("retry", call("RegSetValueExA", 6, set) == 0);
    hle_reg_set_dword(HKCU, "Software\\Test", "Slot", 0);
    hle_reg_set_dword(HKCU, "Software\\Test", "Next", 0);
    hle_reg_load(file);
    ok("retry persisted", call("RegQueryValueExA", 6, query) == 0 && g->value == 7);
    query[1] = slot;
    g->size = 4;
    ok("retry preserved old value", call("RegQueryValueExA", 6, query) == 0 && g->value == 42);
    ok("delete value", call("RegDeleteValueA", 2, (uint32_t[]){ g->key, slot }) == 0);
    ok("delete key", call("RegDeleteKeyA", 2, (uint32_t[]){ HKCU, path }) == 0);
    call("RegCloseKey", 1, &g->other);
    call("RegCloseKey", 1, &g->key);
#ifndef _WIN32
    /* Replacing a symlink would detach it from the user's actual file: the
     * save goes to the file, which keeps its mode. */
    char alias[sizeof file + 8];
    snprintf(alias, sizeof alias, "%s.link", file);
    if (symlink(file, alias) == 0) {
        hle_reg_load(alias);
        set[0] = HKCU;
        chmod(file, 0640);
        g->value = 31;
        ok("save through a symlink", call("RegSetValueExA", 6, set) == 0);
        struct stat st;
        ok("the file keeps its mode", stat(file, &st) == 0 && (st.st_mode & 0777) == 0640);
        n = snapshot(file, after, sizeof after - 1);
        after[n] = 0;
        ok("the linked file has the value", strstr(after, "dword:0x1F") != NULL);
        char target[sizeof file];
        ok("link intact", readlink(alias, target, sizeof target) == (ssize_t)strlen(file) &&
           !memcmp(target, file, strlen(file)));
        unlink(alias);
    }
#endif
    mach_leave();
    remove(file);
    return fails != 0;
}
