/*
 * kernel32.c - win32hle KERNEL32 core on libc / POSIX: process, heap and
 * virtual memory, time, errors, lstr*, synchronisation (critical sections,
 * events, mutexes, waits, Interlocked*), thread-local storage, and the
 * console/serial/process calls a game links but has no use for on a host.
 * See win32hle.h for the shim ABI (A32/APTR/ASTR in, RET/RETP/RETV out).
 *
 * Guest threads run one at a time (the machine lock), so the guest-side state
 * here (a CRITICAL_SECTION's fields, an event's flag) needs no lock of its own:
 * a wait gives the machine up (hle_block_begin/end) and looks again.
 */
#define _GNU_SOURCE   /* clock_gettime, usleep, MAP_ANONYMOUS */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <sys/stat.h>
#include "win32hle.h"
#ifdef __APPLE__
#include <mach-o/dyld.h>   /* _NSGetExecutablePath */
#endif

#define HEAP_ZERO_MEMORY            0x00000008u
#define HEAP_REALLOC_IN_PLACE_ONLY  0x00000010u
#define ERROR_INVALID_HANDLE        6u
#define ERROR_NOT_ENOUGH_MEMORY     8u
#define ERROR_INVALID_PARAMETER    87u
#define ERROR_CALL_NOT_IMPLEMENTED 120u
#define ERROR_DISCARDED           157u
#define ERROR_NOT_LOCKED          158u
#define ERROR_ALREADY_EXISTS      183u
#define WAIT_OBJECT_0               0u
#define WAIT_TIMEOUT              258u
#define WAIT_FAILED       0xFFFFFFFFu
#define INFINITE          0xFFFFFFFFu

/* --- error --- */
static __thread uint32_t g_last_error;
void hle_set_last_error(uint32_t code) { g_last_error = code; }
uint32_t hle_get_last_error(void) { return g_last_error; }
static void k_GetLastError(void)      { RET(g_last_error, 0); }
static void k_SetLastError(void)      { g_last_error = A32(0); RETV(1); }
static void k_OutputDebugStringA(void){ fprintf(stderr, "[guest] %s", ASTR(0) ? ASTR(0) : ""); RETV(1); }

/* --- process --- */
int hle_exe_path(char *out, size_t n) {
#ifdef __EMSCRIPTEN__
    /* no program file: a name in the browser's saved folder (src/web/web.c),
     * so a host keeps its settings beside it as it would beside the program */
    struct stat st;
    if (n < 16) return 0;
    strcpy(out, stat("/opfs/save", &st) == 0 ? "/opfs/save/ra2" : "/save/ra2");
    return 1;
#elif defined(__APPLE__)
    char raw[4096], real[4096];
    uint32_t len = sizeof raw;
    if (!n || _NSGetExecutablePath(raw, &len) != 0 || !realpath(raw, real) || strlen(real) >= n) return 0;
    memcpy(out, real, strlen(real) + 1);
    return 1;
#else
    ssize_t len = n ? readlink("/proc/self/exe", out, n - 1) : -1;
    if (len <= 0) return 0;
    out[len] = 0;
    return 1;
#endif
}
static const char g_default_cmdline[] = "game.exe";
static const char *g_cmdline = g_default_cmdline;
void hle_set_command_line(const char *cmdline) { g_cmdline = cmdline; }

/* A host may want to close a recording or a window before the process goes. */
void (*hle_on_exit)(int code);
#ifdef __EMSCRIPTEN__
/* From the game's thread (a pthread) only exit() reaches the page: _exit
 * asks the page's thread to quit while it still holds the runtime alive for
 * this one, so nothing happens. */
#define HLE_LEAVE(code) exit(code)
#else
#define HLE_LEAVE(code) _exit(code)
#endif
void hle_exit(int code) {
    static volatile int once;
    if (__sync_lock_test_and_set(&once, 1)) HLE_LEAVE(code);
    if (hle_on_exit) hle_on_exit(code);
    fflush(stdout);
    fflush(stderr);
    HLE_LEAVE(code);
}

static void k_GetProcessHeap(void)      { RET(0x00000001u, 0); }        /* every heap is the one heap */
/* The guest keeps the pointer, so it gets a copy in its own memory, made once
 * per command line. */
static void k_GetCommandLineA(void) {
    static const char *copied_from;
    static uint32_t va;
    if (copied_from != g_cmdline) va = hle_guest_strdup(g_cmdline), copied_from = g_cmdline;
    RET(va, 0);
}
static void k_GetCurrentProcess(void)   { RET(0xFFFFFFFFu, 0); }        /* pseudo-handle */
static void k_GetCurrentProcessId(void) { RET((uint32_t)getpid(), 0); }
static void k_ExitProcess(void)         { fprintf(stderr, "[win32hle] ExitProcess(%u)\n", A32(0)); hle_exit((int)A32(0)); }
static void k_TerminateProcess(void) {
    if (A32(0) == 0xFFFFFFFFu) { fprintf(stderr, "[win32hle] TerminateProcess(self, %u)\n", A32(1)); hle_exit((int)A32(1)); }
    g_last_error = ERROR_INVALID_HANDLE;
    RET(0, 2);
}
static void k_FatalAppExitA(void) { fprintf(stderr, "[win32hle] FatalAppExitA: %s\n", ASTR(1) ? ASTR(1) : ""); hle_exit(1); }
static void k_CreateProcessA(void) {
    fprintf(stderr, "[win32hle] CreateProcessA(%s, %s): not on this host\n", ASTR(0) ? ASTR(0) : "", ASTR(1) ? ASTR(1) : "");
    g_last_error = 2;
    RET(0, 10);
}
static void k_MulDiv(void) {                            /* (a, b, c): a*b/c rounded, -1 on c == 0 */
    int64_t a = (int32_t)A32(0), b = (int32_t)A32(1), c = (int32_t)A32(2);
    if (!c) RET(0xFFFFFFFFu, 3);
    int64_t p = a * b, q = (p >= 0) == (c >= 0) ? (p + (c >= 0 ? c : -c) / 2) / c : (p - (c >= 0 ? c : -c) / 2) / c;
    RET((uint32_t)(int32_t)q, 3);
}
static uint32_t local_alloc(uint32_t flags, uint32_t size);
/* FormatMessageA: a message for an error number, which is all a game asks. */
static void k_FormatMessageA(void) {                     /* (flags, source, id, lang, buf, size, args) */
    char text[64];
    snprintf(text, sizeof text, "Error %u.\r\n", A32(2));
    uint32_t n = (uint32_t)strlen(text);
    if (A32(0) & 0x100u) {                               /* FORMAT_MESSAGE_ALLOCATE_BUFFER */
        if (!A32(4)) RET(0, 7);
        uint32_t p = local_alloc(0, n + 1);
        if (!p) RET(0, 7);
        memcpy(hle_ptr(p), text, n + 1);
        MEM32(A32(4)) = p;
        RET(n, 7);
    }
    if (!A32(4) || A32(5) <= n) RET(0, 7);
    memcpy(APTR(4), text, n + 1);
    RET(n, 7);
}
static void k_GetExitCodeProcess(void) { if (A32(1)) MEM32(A32(1)) = 0; RET(1, 2); }

/* Thread ids: small and stable per host thread (pthread_self is a pointer). */
static __thread uint32_t g_tid;
static volatile uint32_t g_next_tid = 0x100;
uint32_t hle_thread_id_new(void) { return __sync_add_and_fetch(&g_next_tid, 4); }
void hle_thread_id_adopt(uint32_t tid) { g_tid = tid; }
uint32_t hle_thread_id(void) {
    if (!g_tid) g_tid = hle_thread_id_new();
    return g_tid;
}
static void k_GetCurrentThreadId(void) { RET(hle_thread_id(), 0); }

/* GetVersion: Windows XP (5.1, build 2600, NT). LOWORD = major|minor<<8,
 * HIWORD = build (NT clears the top bit). */
static void k_GetVersion(void) { RET(5u | (1u << 8) | (2600u << 16), 0); }
static void k_GetVersionExA(void) {                      /* OSVERSIONINFOA: size, major, minor, build, platform, csd[128] */
    uint32_t v = A32(0);
    if (!v) RET(0, 1);
    MEM32(v + 4) = 5, MEM32(v + 8) = 1, MEM32(v + 12) = 2600, MEM32(v + 16) = 2;
    snprintf((char *)hle_ptr(v + 20), 128, "Service Pack 3");
    RET(1, 1);
}

/* --- heap ---
 * One heap (guest_mem.c). Each block carries its size in front (HeapSize and
 * _msize answer from it, and a Local/Global block is the same kind of block). */
#define blk_alloc   hle_heap_alloc
#define blk_free    hle_heap_free
#define blk_realloc hle_heap_realloc
#define blk_ok      hle_heap_ok
#define blk_size    hle_heap_size

static void k_HeapCreate(void)  { RET(0x00000001u, 3); }
static void k_HeapDestroy(void) { RET(1, 1); }
static void k_HeapAlloc(void) {                          /* (hHeap, flags, size) */
    void *p = blk_alloc(A32(2), (A32(1) & HEAP_ZERO_MEMORY) != 0);
    if (!p) g_last_error = ERROR_NOT_ENOUGH_MEMORY;
    RETP(p, 3);
}
static void k_HeapFree(void) { blk_free(APTR(2)); RET(1, 3); }   /* (hHeap, flags, ptr) */
static void k_HeapReAlloc(void) {                        /* (hHeap, flags, ptr, size) */
    uint32_t fl = A32(1), n = A32(3);
    void *u = APTR(2);
    if (fl & HEAP_REALLOC_IN_PLACE_ONLY) {
        if (!blk_ok(u) || n > blk_size(u)) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; RET(0, 4); }
        hle_heap_resize(u, n);
        RETP(u, 4);
    }
    RETP(blk_realloc(u, n, (fl & HEAP_ZERO_MEMORY) != 0), 4);
}
static void k_HeapSize(void)   { void *u = APTR(2); RET(blk_ok(u) ? blk_size(u) : 0xFFFFFFFFu, 3); }
static void k_HeapValidate(void) { RET(1, 3); }
/* Fixed local handles are pointers. A movable handle stays valid when the
 * block moves. The Neverhood goes back from LocalLock's pointer with
 * LocalHandle before reallocating or freeing. Index live blocks by their
 * guest address so that lookup needn't dereference an arbitrary pointer. */
#define LMEM_MOVEABLE  0x02u
#define LMEM_ZEROINIT  0x40u
typedef struct local_mem {
    uint32_t addr, handle, locks;
    struct local_mem *next;
} local_mem;
static local_mem *g_local[256];

static local_mem **local_slot(uint32_t addr) {
    local_mem **s = &g_local[(addr >> 4) & 255];
    while (*s && (*s)->addr != addr) s = &(*s)->next;
    return s;
}
/* A block at an address still listed was freed by another family (HeapFree
 * on a local pointer): the old entry goes. */
static void local_link(local_mem *b) {
    local_mem **s = local_slot(b->addr), *old = *s;
    b->next = old ? old->next : NULL;
    *s = b;
    if (old && old->handle == old->addr) free(old);      /* a movable one still has its handle */
}
static local_mem *local_known(uint32_t h) {
    local_mem *b = hle_handle_obj(h, HLE_H_LOCAL);
    if (!b) b = *local_slot(h);
    return b && b->handle == h ? b : NULL;
}
/* Local and global memory are one heap on Win32, and a program may free one
 * with the other: a block GlobalAlloc or HeapAlloc made is a fixed one here. */
static local_mem *local_block(uint32_t h) {
    local_mem *b = local_known(h);
    if (b || h < 0x10000u || !blk_ok(hle_ptr(h)) || *local_slot(h) || !(b = calloc(1, sizeof *b))) return b;
    b->addr = b->handle = h;
    local_link(b);
    return b;
}
static void local_release(void *obj) {
    local_mem *b = obj;
    *local_slot(b->addr) = b->next;
    blk_free(hle_ptr(b->addr));
    free(b);
}
static uint32_t local_alloc(uint32_t flags, uint32_t size) {
    local_mem *b = calloc(1, sizeof *b);
    if (!b) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; return 0; }
    b->addr = hle_va(blk_alloc(size, flags & LMEM_ZEROINIT));
    if (!b->addr) { free(b); g_last_error = ERROR_NOT_ENOUGH_MEMORY; return 0; }
    local_link(b);
    if (flags & LMEM_MOVEABLE) {
        hle_handle_set_closer(HLE_H_LOCAL, local_release);
        b->handle = hle_handle_alloc(HLE_H_LOCAL, b);
        if (!b->handle) { local_release(b); g_last_error = ERROR_NOT_ENOUGH_MEMORY; return 0; }
    } else b->handle = b->addr;
    return b->handle;
}
static void k_LocalAlloc(void) { RET(local_alloc(A32(0), A32(1)), 2); }
static void k_LocalHandle(void) {
    local_mem *b = *local_slot(A32(0));
    if (!b) g_last_error = A32(0) ? ERROR_INVALID_HANDLE : 998u /* ERROR_NOACCESS */;
    RET(b ? b->handle : 0, 1);
}
static void k_LocalFree(void) {
    local_mem *b = local_block(A32(0));
    if (!b) {
        if (A32(0)) g_last_error = ERROR_INVALID_HANDLE;
        RET(A32(0), 1);
    }
    if (b->handle == b->addr) local_release(b);
    else hle_handle_close(b->handle);
    RET(0, 1);
}
static void k_LocalReAlloc(void) {
    uint32_t h = A32(0), n = A32(1), flags = A32(2);
    local_mem *b = local_block(h);
    if (!b) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 3); }
    int fixed = b->handle == b->addr;
    void *p = hle_ptr(b->addr);
    if ((fixed || b->locks) && !(flags & LMEM_MOVEABLE)) {
        if (n > blk_size(p)) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; RET(0, 3); }
        hle_heap_resize(p, n);
        RET(h, 3);
    }
    void *q = blk_realloc(p, n, flags & LMEM_ZEROINIT);
    if (!q) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; RET(0, 3); }
    *local_slot(b->addr) = b->next;
    b->addr = hle_va(q);
    local_link(b);
    if (fixed) b->handle = b->addr;
    RET(b->handle, 3);
}
static void k_LocalLock(void) {
    local_mem *b = local_block(A32(0));
    if (!b) { if (A32(0)) g_last_error = ERROR_INVALID_HANDLE; RET(0, 1); }
    if (b->handle != b->addr) {
        if (!blk_size(hle_ptr(b->addr))) { g_last_error = ERROR_DISCARDED; RET(0, 1); }
        b->locks++;
    }
    RET(b->addr, 1);
}
static void k_LocalUnlock(void) {
    local_mem *b = local_block(A32(0));
    if (!b && A32(0)) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 1); }
    if (!b || !b->locks) { g_last_error = ERROR_NOT_LOCKED; RET(0, 1); }
    if (--b->locks) RET(1, 1);
    g_last_error = 0;
    RET(0, 1);
}
static void k_LocalSize(void) {
    local_mem *b = local_block(A32(0));
    if (!b) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 1); }
    RET(blk_size(hle_ptr(b->addr)), 1);
}

static void k_GlobalAlloc(void) { RETP(blk_alloc(A32(1), (A32(0) & 0x40u) != 0), 2); }
/* A LocalAlloc handle given to these goes to its own family. */
#define LOCAL_TOO(shim) if (local_known(A32(0))) { shim(); return; }
static void k_GlobalFree(void)  { LOCAL_TOO(k_LocalFree) blk_free(APTR(0)); RET(0, 1); }
static void k_GlobalReAlloc(void){ LOCAL_TOO(k_LocalReAlloc) RETP(blk_realloc(APTR(0), A32(1), (A32(2) & 0x40u) != 0), 3); }
static void k_GlobalLock(void)  { LOCAL_TOO(k_LocalLock) RETP(APTR(0), 1); }        /* GMEM_FIXED: the handle is the pointer */
static void k_GlobalUnlock(void){ LOCAL_TOO(k_LocalUnlock) RET(1, 1); }
static void k_GlobalSize(void)  { LOCAL_TOO(k_LocalSize) RET(blk_size(APTR(0)), 1); }
static void k_GlobalHandle(void){ RET(A32(0), 1); }

/* --- virtual memory ---
 * A reservation is an mmap of the whole range, read-write (pages cost nothing
 * until touched); commit within it hands back the address; decommit drops the
 * pages (they read as zero when committed again); release unmaps the
 * reservation, whose size is remembered here. */
#define MEM_COMMIT   0x1000u
#define MEM_RESERVE  0x2000u
#define MEM_DECOMMIT 0x4000u
#define MEM_RELEASE  0x8000u
#define MAX_REGIONS 1024
static struct { uint32_t base, size; } g_region[MAX_REGIONS];

static int region_of(uint32_t a) {
    for (int i = 0; i < MAX_REGIONS; i++)
        if (g_region[i].size && a >= g_region[i].base && a - g_region[i].base < g_region[i].size) return i;
    return -1;
}

static void k_VirtualAlloc(void) {                       /* (addr, size, type, protect) */
    uint32_t addr = A32(0), size = (A32(1) + 0xFFFu) & ~0xFFFu, type = A32(2);
    if (addr && region_of(addr) >= 0) {                  /* commit inside a reservation */
        RET(addr & ~0xFFFu, 4);
    }
    if (!size) { g_last_error = ERROR_INVALID_PARAMETER; RET(0, 4); }
    uint32_t p = hle_vm_reserve(addr, size);
    if (!p) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; RET(0, 4); }
    for (int i = 0; i < MAX_REGIONS; i++)
        if (!g_region[i].size) { g_region[i].base = p, g_region[i].size = size; break; }
    (void)type;
    RET(p, 4);
}
static void k_VirtualFree(void) {                        /* (addr, size, type) */
    uint32_t addr = A32(0), size = A32(1), type = A32(2);
    int i = region_of(addr);
    if (i < 0) { g_last_error = ERROR_INVALID_PARAMETER; RET(0, 3); }
    if (type & MEM_RELEASE) {
        /* as Windows: only a whole reservation, by its base and size 0. A
         * release of a block inside one (a game freeing a chunk it
         * committed in its own pool) fails there and must fail here, or
         * the whole pool goes with it. */
        if (addr != g_region[i].base || size) { g_last_error = ERROR_INVALID_PARAMETER; RET(0, 3); }
        hle_vm_release(g_region[i].base, g_region[i].size);
        g_region[i].size = 0;
    } else if (type & MEM_DECOMMIT) {
        uint32_t a = addr & ~0xFFFu, end = size ? (addr + size + 0xFFFu) & ~0xFFFu : g_region[i].base + g_region[i].size;
        hle_vm_zero(a, end - a);
    }
    RET(1, 3);
}
static void k_VirtualProtect(void) { if (A32(3)) MEM32(A32(3)) = 0x04u; RET(1, 4); }   /* PAGE_READWRITE before */
static void k_VirtualQuery(void) {                       /* (addr, &MEMORY_BASIC_INFORMATION, len) */
    uint32_t a = A32(0), m = A32(1);
    int i = region_of(a);
    if (!m || A32(2) < 28) RET(0, 3);
    MEM32(m) = a & ~0xFFFu;
    MEM32(m + 4) = i >= 0 ? g_region[i].base : a & ~0xFFFFu;
    MEM32(m + 8) = 0x04u;
    MEM32(m + 12) = i >= 0 ? g_region[i].base + g_region[i].size - (a & ~0xFFFu) : 0x1000u;
    MEM32(m + 16) = MEM_COMMIT, MEM32(m + 20) = 0x04u, MEM32(m + 24) = 0x20000u;
    RET(28, 3);
}
/* Bad pointers: nothing below 64 KB is mapped on either OS; above it the
 * host would have to probe, and a game asks only to be careful. */
static void k_IsBadReadPtr(void)  { RET(A32(0) < 0x10000u && A32(1) ? 1u : 0u, 2); }
static void k_IsBadWritePtr(void) { RET(A32(0) < 0x10000u && A32(1) ? 1u : 0u, 2); }
static void k_IsBadCodePtr(void)  { RET(A32(0) < 0x10000u ? 1u : 0u, 1); }
static void k_FlushInstructionCache(void) { RET(1, 3); }
/* The CRT asks which instruction sets it may use; the lifted code is the
 * same either way, so the oldest paths. */
static void k_IsProcessorFeaturePresent(void) { RET(0, 1); }

/* --- time ---
 * One clock for the guest: GetTickCount, timeGetTime, message and DirectInput
 * times, and QueryPerformanceCounter. It starts with the program at 10 to 80
 * minutes, not at the host's boot: after 24.8 days a millisecond count is
 * negative as an int, and a game that compares it with a time it never set
 * (Theme Park World: now - 0 < 500, a double click) goes wrong on a computer
 * left on that long. Not near 0, which games keep for "never"; and not the
 * same every time, for they seed their random numbers with it: the host's
 * count gives the low 22 bits. */
static uint64_t g_clock_base;                            /* ns */
__attribute__((constructor)) static void clock_start(void) {
    uint64_t now = hle_mono_ns();
    g_clock_base = now - (600000u + (now / 1000000u & 0x3FFFFFu)) * 1000000ull;
}
static uint64_t ticks_us(void) { return (hle_mono_ns() - g_clock_base) / 1000u; }
uint32_t hle_ticks_ms(void) { return (uint32_t)(ticks_us() / 1000u); }
static void k_GetTickCount(void) { RET(hle_ticks_ms(), 0); }
static void k_QueryPerformanceFrequency(void) { if (A32(0)) MEM32(A32(0)) = 1000000u, MEM32(A32(0) + 4) = 0; RET(1, 1); }
static void k_QueryPerformanceCounter(void) {
    uint64_t us = ticks_us();
    if (A32(0)) MEM32(A32(0)) = (uint32_t)us, MEM32(A32(0) + 4) = (uint32_t)(us >> 32);
    RET(1, 1);
}
/* Sleep gives the machine up for the wait, so another guest thread (a mixer,
 * a timer callback) runs meanwhile. Sleep(0) is a yield. A thread that does
 * nothing but poll with it (Theme Park World's pointer thread: read the
 * mouse, Sleep(0), again) ran flat out, as it did on Windows, where it took
 * every idle cycle, and it wanted the machine back at once, so the game's own
 * thread kept handing it over. From the fourth Sleep(0) in a row, each less
 * than 2 ms after the last, it sleeps a millisecond instead: a thousand polls
 * a second. HLE_SLEEP0=yield keeps every Sleep(0) a yield. */
static void guest_sleep(uint32_t ms) {
    static int yield_only = -1;
    static __thread uint64_t last_us;
    static __thread unsigned run;
    if (!ms) {
        if (yield_only < 0) { const char *e = getenv("HLE_SLEEP0"); yield_only = e && !strcmp(e, "yield"); }
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t now = (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
        run = now - last_us < 2000 ? run + 1 : 0;
        last_us = now;
        if (run >= 4 && !yield_only) ms = 1;
    }
    hle_block_begin();
    if (ms) usleep(ms * 1000u); else sched_yield();
    hle_block_end();
}
static void k_Sleep(void) { guest_sleep(A32(0)); RETV(1); }
static void k_SleepEx(void) { guest_sleep(A32(0)); RET(0, 2); }

/* --- strings (KERNEL32's lstr*; the CRT has the rest) --- */
static void k_lstrlenA(void) { char *s = ASTR(0); RET(s ? (uint32_t)strlen(s) : 0u, 1); }
static void k_lstrlenW(void) { const uint16_t *s = (const uint16_t *)APTR(0); uint32_t n = 0; if (s) while (s[n]) n++; RET(n, 1); }
static void k_lstrcpyA(void) { char *d = ASTR(0), *s = ASTR(1); if (d && s) memmove(d, s, strlen(s) + 1); RETP(d, 2); }
static void k_lstrcpynA(void) { char *d = ASTR(0), *s = ASTR(1); int n = (int)A32(2); if (d && s && n > 0) { strncpy(d, s, (size_t)n - 1); d[n - 1] = 0; } RETP(d, 3); }
static void k_lstrcatA(void) { char *d = ASTR(0), *s = ASTR(1); if (d && s) strcat(d, s); RETP(d, 2); }
static void k_lstrcmpA(void) { RET((uint32_t)strcmp(ASTR(0) ? ASTR(0) : "", ASTR(1) ? ASTR(1) : ""), 2); }
static void k_lstrcmpiA(void) { RET((uint32_t)strcasecmp(ASTR(0) ? ASTR(0) : "", ASTR(1) ? ASTR(1) : ""), 2); }

/* STARTUPINFOA is 68 bytes; the CRT reads it early. */
static void k_GetStartupInfoA(void) { uint32_t si = A32(0); if (si) { memset(hle_ptr(si), 0, 68); MEM32(si) = 68; } RETV(1); }

/* --- critical sections ---
 * CRITICAL_SECTION: DebugInfo, LockCount, RecursionCount, OwningThread,
 * LockSemaphore, SpinCount. The guest's own struct holds the state. */
#define CS_REC(cs)   MEM32((cs) + 8)
#define CS_OWNER(cs) MEM32((cs) + 12)
static void k_InitializeCriticalSection(void) { uint32_t cs = A32(0); if (cs) memset(hle_ptr(cs), 0, 24), MEM32(cs + 4) = 0xFFFFFFFFu; RETV(1); }
static void k_DeleteCriticalSection(void) { RETV(1); }
void hle_enter_cs(uint32_t cs) {
    uint32_t me = hle_thread_id();
    while (CS_OWNER(cs) && CS_OWNER(cs) != me) {
        hle_block_begin();
        sched_yield();
        usleep(50);
        hle_block_end();
    }
    CS_OWNER(cs) = me;
    CS_REC(cs)++;
    MEM32(cs + 4)++;
}
void hle_leave_cs(uint32_t cs) {
    if (CS_OWNER(cs) != hle_thread_id() || !CS_REC(cs)) return;
    MEM32(cs + 4)--;
    if (--CS_REC(cs) == 0) CS_OWNER(cs) = 0;
}
static void k_EnterCriticalSection(void) { hle_enter_cs(A32(0)); RETV(1); }
static void k_LeaveCriticalSection(void) { hle_leave_cs(A32(0)); RETV(1); }
static void k_TryEnterCriticalSection(void) {
    uint32_t cs = A32(0), me = hle_thread_id();
    if (CS_OWNER(cs) && CS_OWNER(cs) != me) RET(0, 1);
    CS_OWNER(cs) = me, CS_REC(cs)++, MEM32(cs + 4)++;
    RET(1, 1);
}

/* --- Interlocked (on guest memory) --- */
static void k_InterlockedIncrement(void) { RET(__sync_add_and_fetch((volatile uint32_t *)APTR(0), 1u), 1); }
static void k_InterlockedDecrement(void) { RET(__sync_sub_and_fetch((volatile uint32_t *)APTR(0), 1u), 1); }
static void k_InterlockedExchange(void)  { RET(__sync_lock_test_and_set((volatile uint32_t *)APTR(0), A32(1)), 2); }
static void k_InterlockedExchangeAdd(void) { RET(__sync_fetch_and_add((volatile uint32_t *)APTR(0), A32(1)), 2); }
static void k_InterlockedCompareExchange(void) { RET(__sync_val_compare_and_swap((volatile uint32_t *)APTR(0), A32(2), A32(1)), 3); }

/* --- events, mutexes, semaphores, waits --- */
typedef struct { int manual, signaled; } hevent;
typedef struct { uint32_t owner, count; } hmutex;
typedef struct { int32_t count, max; } hsem;
typedef struct { char name[128]; uint32_t h; } named_t;
static named_t g_named[64];

static uint32_t named_find(const char *name) {
    for (int i = 0; name && i < 64; i++) if (g_named[i].h && !strcmp(g_named[i].name, name)) return g_named[i].h;
    return 0;
}
static void named_add(const char *name, uint32_t h) {
    for (int i = 0; name && i < 64; i++) if (!g_named[i].h) { snprintf(g_named[i].name, sizeof g_named[i].name, "%s", name); g_named[i].h = h; return; }
}
static void free_obj(void *o) { free(o); }

static void k_CreateEventA(void) {                       /* (sa, manual, initial, name) */
    static int closer;
    if (!closer) hle_handle_set_closer(HLE_H_EVENT, free_obj), closer = 1;
    uint32_t h = named_find(ASTR(3));
    if (h) { g_last_error = ERROR_ALREADY_EXISTS; RET(h, 4); }
    hevent *e = (hevent *)calloc(1, sizeof *e);
    e->manual = A32(1) != 0, e->signaled = A32(2) != 0;
    h = hle_handle_alloc(HLE_H_EVENT, e);
    named_add(ASTR(3), h);
    g_last_error = 0;
    RET(h, 4);
}
void hle_set_event(uint32_t h) { hevent *e = (hevent *)hle_handle_obj(h, HLE_H_EVENT); if (e) e->signaled = 1; }
static void k_OpenEventA(void) { uint32_t h = named_find(ASTR(2)); if (!h) g_last_error = 2; RET(h, 3); }
static void k_SetEvent(void)   { hevent *e = (hevent *)hle_handle_obj(A32(0), HLE_H_EVENT); if (e) e->signaled = 1; RET(e ? 1u : 0u, 1); }
static void k_ResetEvent(void) { hevent *e = (hevent *)hle_handle_obj(A32(0), HLE_H_EVENT); if (e) e->signaled = 0; RET(e ? 1u : 0u, 1); }
static void k_PulseEvent(void) { hevent *e = (hevent *)hle_handle_obj(A32(0), HLE_H_EVENT); if (e) e->signaled = 0; RET(e ? 1u : 0u, 1); }

static void k_CreateMutexA(void) {                       /* (sa, initialOwner, name) */
    static int closer;
    if (!closer) hle_handle_set_closer(HLE_H_MUTEX, free_obj), closer = 1;
    uint32_t h = named_find(ASTR(2));
    if (h) { g_last_error = ERROR_ALREADY_EXISTS; RET(h, 3); }
    hmutex *m = (hmutex *)calloc(1, sizeof *m);
    if (A32(1)) m->owner = hle_thread_id(), m->count = 1;
    h = hle_handle_alloc(HLE_H_MUTEX, m);
    named_add(ASTR(2), h);
    g_last_error = 0;
    RET(h, 3);
}
static void k_OpenMutexA(void) {                         /* (access, inherit, name) */
    uint32_t h = named_find(ASTR(2));
    if (!h) g_last_error = 2;
    RET(h, 3);
}
static void k_ReleaseMutex(void) {
    hmutex *m = (hmutex *)hle_handle_obj(A32(0), HLE_H_MUTEX);
    if (!m || m->owner != hle_thread_id()) { g_last_error = 288u; RET(0, 1); }   /* ERROR_NOT_OWNER */
    if (--m->count == 0) m->owner = 0;
    RET(1, 1);
}
static void k_CreateSemaphoreA(void) {                   /* (sa, initial, max, name) */
    hsem *s = (hsem *)calloc(1, sizeof *s);
    s->count = (int32_t)A32(1), s->max = (int32_t)A32(2);
    RET(hle_handle_alloc(HLE_H_SEMAPHORE, s), 4);
}
static void k_ReleaseSemaphore(void) {
    hsem *s = (hsem *)hle_handle_obj(A32(0), HLE_H_SEMAPHORE);
    if (!s) RET(0, 3);
    if (A32(2)) MEM32(A32(2)) = (uint32_t)s->count;
    s->count += (int32_t)A32(1);
    if (s->count > s->max) s->count = s->max;
    RET(1, 3);
}

/* Try to take one object: 1 if it is signalled (and consumed, as its type
 * says), 0 if not, -1 if it is not a waitable handle. */
int (*hle_wait_hook)(uint32_t h);        /* a host's own objects (threads, sockets) */
static int try_take(uint32_t h) {
    if (hle_wait_hook) { int r = hle_wait_hook(h); if (r >= 0) return r; }
    switch (hle_handle_type(h)) {
    case HLE_H_EVENT: {
        hevent *e = (hevent *)hle_handle_obj(h, HLE_H_EVENT);
        if (!e->signaled) return 0;
        if (!e->manual) e->signaled = 0;
        return 1;
    }
    case HLE_H_MUTEX: {
        hmutex *m = (hmutex *)hle_handle_obj(h, HLE_H_MUTEX);
        if (m->owner && m->owner != hle_thread_id()) return 0;
        m->owner = hle_thread_id(), m->count++;
        return 1;
    }
    case HLE_H_SEMAPHORE: {
        hsem *s = (hsem *)hle_handle_obj(h, HLE_H_SEMAPHORE);
        if (s->count <= 0) return 0;
        s->count--;
        return 1;
    }
    case HLE_H_THREAD:
        return hle_thread_done(h);                       /* kernel32_crt.c */
    default:
        return h == 0xFFFFFFFFu || h == 0xFFFFFFFEu ? 0 : -1;   /* this process/thread: never */
    }
}

/* A handle closed while a thread waits on it (a game that signals its
 * worker's event, then closes it and frees the worker's object, as at exit):
 * on Windows the wait holds the object and wakes signalled; here the closed
 * handle is seen on a later poll, so it counts as signalled then. Invalid on
 * the first poll is invalid. */
uint32_t hle_wait(int n, const uint32_t *h, int all, uint32_t timeout) {
    uint32_t start = hle_ticks_ms();
    for (int first = 1;; first = 0) {
        if (all) {
            int ready = 1;
            for (int i = 0; i < n; i++) { int r = try_take(h[i]); if (r < 0) return WAIT_FAILED; if (!r) { ready = 0; break; } }
            if (ready) return WAIT_OBJECT_0;           /* ponytail: takes as it checks; a partial take is not undone */
        } else {
            for (int i = 0; i < n; i++) {
                int r = try_take(h[i]);
                if (r < 0 && first) { g_last_error = ERROR_INVALID_HANDLE; return WAIT_FAILED; }
                if (r) return WAIT_OBJECT_0 + (uint32_t)i;
            }
        }
        if (timeout != INFINITE && hle_ticks_ms() - start >= timeout) return WAIT_TIMEOUT;
        hle_block_begin();
        usleep(timeout == 0 ? 0 : 200);
        hle_block_end();
        if (timeout == 0) return WAIT_TIMEOUT;
    }
}
static void k_WaitForSingleObject(void) { uint32_t h = A32(0); RET(hle_wait(1, &h, 0, A32(1)), 2); }
static void k_WaitForSingleObjectEx(void) { uint32_t h = A32(0); RET(hle_wait(1, &h, 0, A32(1)), 3); }
static void k_WaitForMultipleObjects(void) {             /* (n, handles, all, timeout) */
    uint32_t n = A32(0), hs[64];
    if (n > 64) n = 64;
    for (uint32_t i = 0; i < n; i++) hs[i] = MEM32(A32(1) + 4 * i);
    RET(hle_wait((int)n, hs, A32(2) != 0, A32(3)), 4);
}

/* --- thread-local storage: per host thread --- */
#define TLS_SLOTS 64
static __thread uint32_t g_tls[TLS_SLOTS];
static uint8_t g_tls_used[TLS_SLOTS];
static void k_TlsAlloc(void) {
    for (int i = 0; i < TLS_SLOTS; i++) if (!g_tls_used[i]) { g_tls_used[i] = 1; RET((uint32_t)i, 0); }
    RET(0xFFFFFFFFu, 0);
}
static void k_TlsFree(void) { uint32_t i = A32(0); if (i < TLS_SLOTS) g_tls_used[i] = 0; RET(1, 1); }
static void k_TlsGetValue(void) { uint32_t i = A32(0); g_last_error = 0; RET(i < TLS_SLOTS ? g_tls[i] : 0u, 1); }
static void k_TlsSetValue(void) { uint32_t i = A32(0); if (i < TLS_SLOTS) g_tls[i] = A32(1); RET(i < TLS_SLOTS ? 1u : 0u, 2); }

/* --- the console, serial ports, devices: a game links them, a host has none --- */
static void k_ret1_0(void) { RET(1, 0); }
static void k_ret1_1(void) { RET(1, 1); }
static void k_ret1_2(void) { RET(1, 2); }
static void k_fail_1(void) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 1); }
static void k_fail_2(void) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 2); }
static void k_fail_3(void) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 3); }
static void k_fail_4(void) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 4); }
static void k_fail_8(void) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 8); }
static void k_GetConsoleMode(void) { if (A32(1)) MEM32(A32(1)) = 0; RET(0, 2); }
static void k_GetNumberOfConsoleInputEvents(void) { if (A32(1)) MEM32(A32(1)) = 0; RET(0, 2); }
static void k_WriteConsoleA(void) {                      /* (h, buf, n, &written, reserved) */
    fwrite(APTR(1), 1, A32(2), stderr);
    if (A32(3)) MEM32(A32(3)) = A32(2);
    RET(1, 5);
}

/* Atoms: MFC interns its window-class names as global atoms very early in
 * startup. A small intern table numbered from 0xC000 (the Win32 app-atom
 * range); global and local atoms share it, which is all a single guest sees. */
#define ATOM_BASE 0xC000u
static struct { char *s; } g_atoms[1024];
static int g_atom_n;
static uint32_t atom_intern(const char *s) {
    if (!s) return 0;
    for (int i = 0; i < g_atom_n; i++) if (!strcmp(g_atoms[i].s, s)) return ATOM_BASE + (uint32_t)i;
    if (g_atom_n >= 1024) return 0;
    g_atoms[g_atom_n].s = strdup(s);
    return ATOM_BASE + (uint32_t)g_atom_n++;
}
static const char *atom_name(uint32_t a) {
    uint32_t i = a - ATOM_BASE;
    return (a >= ATOM_BASE && (int)i < g_atom_n) ? g_atoms[i].s : NULL;
}
static void k_GlobalAddAtomA(void)  { RET(atom_intern(ASTR(0)), 1); }
static void k_GlobalFindAtomA(void) {
    const char *s = ASTR(0);
    if (s) for (int i = 0; i < g_atom_n; i++) if (!strcmp(g_atoms[i].s, s)) RET(ATOM_BASE + (uint32_t)i, 1);
    RET(0, 1);
}
static void k_GlobalDeleteAtom(void) { RET(0, 1); }   /* kept interned; refcount ignored */
static void k_GlobalGetAtomNameA(void) {              /* (atom, buf, size) */
    const char *n = atom_name(A32(0)); char *buf = ASTR(1); uint32_t sz = A32(2);
    if (buf && sz) { if (n) { strncpy(buf, n, sz - 1); buf[sz - 1] = 0; } else buf[0] = 0; }
    RET(n && buf ? (uint32_t)strlen(buf) : 0u, 3);
}

/* What a statically linked MFC asks on its way up, answered as Windows does
 * for a single process with nothing to share: the version the process was
 * built for (4.0, which keeps MFC on its Windows 95 paths), no flags on a
 * global block, a duplicate that is the same handle, and file locks that
 * always succeed. */
static void k_GetProcessVersion(void) { RET(0x00040000u, 1); }
static void k_GlobalFlags(void)       { RET(0, 1); }
static void k_DuplicateHandle(void) {        /* (srcProc, src, dstProc, &dst, access, inherit, options) */
    if (A32(3)) MEM32(A32(3)) = A32(1);
    RET(1, 7);
}
static void k_LockFile(void)          { RET(1, 5); }

const win32hle_shim win32hle_kernel32[] = {
    { "GetProcessVersion",  k_GetProcessVersion },
    { "GlobalFlags",        k_GlobalFlags },
    { "DuplicateHandle",    k_DuplicateHandle },
    { "LockFile",           k_LockFile },
    { "UnlockFile",         k_LockFile },
    { "GlobalAddAtomA",     k_GlobalAddAtomA },
    { "GlobalFindAtomA",    k_GlobalFindAtomA },
    { "GlobalDeleteAtom",   k_GlobalDeleteAtom },
    { "GlobalGetAtomNameA", k_GlobalGetAtomNameA },
    { "GetProcessHeap",     k_GetProcessHeap },
    { "GetCommandLineA",    k_GetCommandLineA },
    { "GetCurrentProcess",  k_GetCurrentProcess },
    { "GetCurrentProcessId",k_GetCurrentProcessId },
    { "GetCurrentThreadId", k_GetCurrentThreadId },
    { "ExitProcess",        k_ExitProcess },
    { "TerminateProcess",   k_TerminateProcess },
    { "FatalAppExitA",      k_FatalAppExitA },
    { "CreateProcessA",     k_CreateProcessA },
    { "GetExitCodeProcess", k_GetExitCodeProcess },
    { "MulDiv",             k_MulDiv },
    { "FormatMessageA",     k_FormatMessageA },
    { "OpenEventA",         k_OpenEventA },
    { "GetVersion",         k_GetVersion },
    { "GetVersionExA",      k_GetVersionExA },
    { "HeapCreate",         k_HeapCreate },
    { "HeapDestroy",        k_HeapDestroy },
    { "HeapAlloc",          k_HeapAlloc },
    { "HeapFree",           k_HeapFree },
    { "HeapReAlloc",        k_HeapReAlloc },
    { "HeapSize",           k_HeapSize },
    { "HeapValidate",       k_HeapValidate },
    { "LocalAlloc",         k_LocalAlloc },
    { "LocalFree",          k_LocalFree },
    { "LocalReAlloc",       k_LocalReAlloc },
    { "LocalLock",          k_LocalLock },
    { "LocalHandle",        k_LocalHandle },
    { "LocalUnlock",        k_LocalUnlock },
    { "LocalSize",          k_LocalSize },
    { "GlobalAlloc",        k_GlobalAlloc },
    { "GlobalFree",         k_GlobalFree },
    { "GlobalReAlloc",      k_GlobalReAlloc },
    { "GlobalLock",         k_GlobalLock },
    { "GlobalUnlock",       k_GlobalUnlock },
    { "GlobalSize",         k_GlobalSize },
    { "GlobalHandle",       k_GlobalHandle },
    { "VirtualAlloc",       k_VirtualAlloc },
    { "VirtualFree",        k_VirtualFree },
    { "VirtualProtect",     k_VirtualProtect },
    { "VirtualQuery",       k_VirtualQuery },
    { "IsBadReadPtr",       k_IsBadReadPtr },
    { "IsBadWritePtr",      k_IsBadWritePtr },
    { "IsBadCodePtr",       k_IsBadCodePtr },
    { "FlushInstructionCache", k_FlushInstructionCache },
    { "IsProcessorFeaturePresent", k_IsProcessorFeaturePresent },
    { "GetTickCount",       k_GetTickCount },
    { "QueryPerformanceFrequency", k_QueryPerformanceFrequency },
    { "QueryPerformanceCounter",   k_QueryPerformanceCounter },
    { "Sleep",              k_Sleep },
    { "SleepEx",            k_SleepEx },
    { "GetLastError",       k_GetLastError },
    { "SetLastError",       k_SetLastError },
    { "OutputDebugStringA", k_OutputDebugStringA },
    { "lstrlenA",           k_lstrlenA },
    { "lstrlenW",           k_lstrlenW },
    { "lstrcpyA",           k_lstrcpyA },
    { "lstrcpynA",          k_lstrcpynA },
    { "lstrcatA",           k_lstrcatA },
    { "lstrcmpA",           k_lstrcmpA },
    { "lstrcmpiA",          k_lstrcmpiA },
    { "GetStartupInfoA",    k_GetStartupInfoA },
    { "InitializeCriticalSection", k_InitializeCriticalSection },
    { "DeleteCriticalSection",     k_DeleteCriticalSection },
    { "EnterCriticalSection",      k_EnterCriticalSection },
    { "LeaveCriticalSection",      k_LeaveCriticalSection },
    { "TryEnterCriticalSection",   k_TryEnterCriticalSection },
    { "InterlockedIncrement",      k_InterlockedIncrement },
    { "InterlockedDecrement",      k_InterlockedDecrement },
    { "InterlockedExchange",       k_InterlockedExchange },
    { "InterlockedExchangeAdd",    k_InterlockedExchangeAdd },
    { "InterlockedCompareExchange",k_InterlockedCompareExchange },
    { "CreateEventA",       k_CreateEventA },
    { "SetEvent",           k_SetEvent },
    { "ResetEvent",         k_ResetEvent },
    { "PulseEvent",         k_PulseEvent },
    { "CreateMutexA",       k_CreateMutexA },
    { "OpenMutexA",         k_OpenMutexA },
    { "ReleaseMutex",       k_ReleaseMutex },
    { "CreateSemaphoreA",   k_CreateSemaphoreA },
    { "ReleaseSemaphore",   k_ReleaseSemaphore },
    { "WaitForSingleObject",   k_WaitForSingleObject },
    { "WaitForSingleObjectEx", k_WaitForSingleObjectEx },
    { "WaitForMultipleObjects", k_WaitForMultipleObjects },
    { "TlsAlloc",           k_TlsAlloc },
    { "TlsFree",            k_TlsFree },
    { "TlsGetValue",        k_TlsGetValue },
    { "TlsSetValue",        k_TlsSetValue },
    { "AllocConsole",       k_ret1_0 },
    { "FreeConsole",        k_ret1_0 },
    { "GetConsoleMode",     k_GetConsoleMode },
    { "SetConsoleMode",     k_ret1_2 },
    { "SetConsoleCtrlHandler", k_ret1_2 },
    { "GetNumberOfConsoleInputEvents", k_GetNumberOfConsoleInputEvents },
    { "PeekConsoleInputA",  k_fail_4 },
    { "ReadConsoleInputA",  k_fail_4 },
    { "WriteConsoleA",      k_WriteConsoleA },
    { "SetupComm",          k_fail_3 },
    { "PurgeComm",          k_fail_2 },
    { "ClearCommBreak",     k_fail_1 },
    { "SetCommBreak",       k_fail_1 },
    { "ClearCommError",     k_fail_3 },
    { "EscapeCommFunction", k_fail_2 },
    { "GetCommMask",        k_fail_2 },
    { "GetCommModemStatus", k_fail_2 },
    { "GetCommState",       k_fail_2 },
    { "SetCommState",       k_fail_2 },
    { "SetCommTimeouts",    k_fail_2 },
    { "DeviceIoControl",    k_fail_8 },
    { "GetOverlappedResult",k_fail_4 },
    { "SetPriorityClass",   k_ret1_2 },
    { "SetErrorMode",       k_ret1_1 },
    { 0, 0 }
};
