/*
 * dos32.c - the DOS/4GW host for lifted LE programs (see dos32.h).
 *
 * Guest memory is one 4 GB reservation; a guest linear address is an offset
 * into it (g_mem_base), so the host may be 64-bit and nothing from the host's
 * own address space leaks into the guest. Committed on start:
 *
 *   0x00000000  environment block (see "Low memory" below)
 *   0x00000080  copy of the command tail
 *   0x00000100  PSP (selector SEL_PSP)
 *   0x00000400  BIOS data area: tick count at 0x46C, shift flags at 0x417
 *   0x00008000  conventional memory for DPMI 0100h, up to 0x9F000
 *   0x000A0000  VGA window
 *   image_base  the LE objects (0x400000 by convention)
 *   HEAP_LO     DPMI 0501h / int 21h 48h blocks
 *   LFB_VA      the VESA linear frame buffer
 *
 * DOS32_SMALL_HOST (a host that cannot reserve 4 GB: 32-bit, a browser, a
 * console) puts everything in one block of DOS32_MEM bytes instead, with the
 * frame buffer and the default handlers moved down to its top. The guest is
 * told where they are, so nothing in the lift changes, and the heap starts
 * just past the program instead of at 16 MB.
 * ponytail: no guard pages there; a stray guest access past the block
 * corrupts host memory instead of faulting.
 *
 * Low memory: Watcom's startup reads the command tail with `repe scasb` and
 * the environment through ds, and the lifter treats both as flat (base 0),
 * while the PSP's own fields are read through es: with a real base. So the
 * environment sits at linear 0 under a base-0 selector, a copy of the tail
 * sits at 0x80 where the flat reads land, and the PSP proper sits at 0x100.
 * ponytail: the environment must fit in 0x80 bytes; a program that wants a
 * real one needs ds tracked by the lifter.
 *
 * Interrupts: the guest runs on one thread, and an IRQ is delivered only at a
 * point where the lifted code calls in (a loop back-edge, an int, a port
 * read), with every register and flag saved around the handler. That is a
 * coarser grain than the hardware's, and it is what makes delivery safe.
 */
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <io.h>
#include <intrin.h>
#else
#define _GNU_SOURCE              /* REG_ERR, FNM_CASEFOLD */
#ifdef __APPLE__
#define _XOPEN_SOURCE 700        /* ucontext.h */
#define _DARWIN_C_SOURCE         /* and the BSD names _XOPEN_SOURCE hides */
#endif
#endif
#include <fcntl.h>
#include <sys/stat.h>
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
/* Linux (any POSIX host with gcc or clang): the few Win32 and MSVC CRT names
 * this file uses, so the host itself reads the same on both. */
#include <dirent.h>
#include <fnmatch.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <strings.h>
#ifndef DOS32_SMALL_HOST
#include <sys/mman.h>
#endif
#if defined(__x86_64__) && defined(__linux__)
#include <ucontext.h>
#endif
#include <unistd.h>
typedef pthread_mutex_t CRITICAL_SECTION;
static void InitializeCriticalSection(CRITICAL_SECTION* m) {   /* recursive, as Windows' are */
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(m, &a);
}
#define EnterCriticalSection pthread_mutex_lock
#define LeaveCriticalSection pthread_mutex_unlock
typedef int LONG;
#define InterlockedExchange(p, v) __atomic_exchange_n((p), (v), __ATOMIC_SEQ_CST)
#define Sleep(ms) usleep((ms) * 1000u)
#define SwitchToThread() sched_yield()
#define _AddressOfReturnAddress() ((char*)__builtin_frame_address(0) + sizeof(void*))
#define _open open
#define _strdup strdup
#define _read read
#define _write write
#define _close close
#define _lseek lseek
#define _unlink unlink
#define _chsize ftruncate
#define _O_RDONLY O_RDONLY
#define _O_WRONLY O_WRONLY
#define _O_RDWR O_RDWR
#define _O_CREAT O_CREAT
#define _O_EXCL O_EXCL
#define _O_TRUNC O_TRUNC
#define _O_BINARY 0
#define _S_IREAD 0444
#define _S_IWRITE 0222
#define _A_SUBDIR 0x10

/* DOS names have no case and Linux's do: each part of the path as it is
 * spelt on disk, where one is there. A part that is not (a file about to be
 * made) is left as the program wrote it. */
static void fix_case(char* path) {
    for (char* p = path + 1;; p++) {
        char c = *p;
        if (c != '/' && c) continue;
        *p = 0;
        struct stat st;
        if (stat(path, &st) != 0) {
            char* s = strrchr(path, '/');
            *s = 0;
            DIR* d = opendir(s == path ? "/" : path);
            *s = '/';
            for (struct dirent* e; d && (e = readdir(d)) != NULL; )
                if (!strcasecmp(e->d_name, s + 1)) { memcpy(s + 1, e->d_name, strlen(s + 1)); break; }
            if (d) closedir(d);
        }
        *p = c;
        if (!c) break;
    }
}

/* int 21h 4Eh/4Fh: one search at a time, as the MSVC CRT's _findfirst is
 * used here. Case-blind; "*.*" is everything, as DOS has it.
 * ponytail: fnmatch, not DOS's 8.3 rules ("A*.*" misses a name with no dot). */
struct _finddata_t { unsigned attrib; time_t time_write; long size; char name[260]; };
static DIR* find_dir;
static char find_path[600], find_pat[64];
static int _findnext(intptr_t h, struct _finddata_t* fd) {
    (void)h;
    for (struct dirent* e; find_dir && (e = readdir(find_dir)) != NULL; ) {
        if (fnmatch(find_pat, e->d_name, FNM_CASEFOLD) != 0) continue;
        char p[900];
        struct stat st;
        snprintf(p, sizeof p, "%s/%s", find_path, e->d_name);
        if (stat(p, &st) != 0) continue;
        fd->attrib = S_ISDIR(st.st_mode) ? _A_SUBDIR : 0;
        fd->time_write = st.st_mtime;
        fd->size = (long)st.st_size;
        snprintf(fd->name, sizeof fd->name, "%s", e->d_name);
        return 0;
    }
    return -1;
}
static int _findclose(intptr_t h) { (void)h; if (find_dir) closedir(find_dir); find_dir = NULL; return 0; }
static intptr_t _findfirst(const char* path, struct _finddata_t* fd) {
    _findclose(0);
    const char* s = strrchr(path, '/');
    snprintf(find_pat, sizeof find_pat, "%s", strcmp(s + 1, "*.*") ? s + 1 : "*");
    snprintf(find_path, sizeof find_path, "%.*s", (int)(s - path), path);
    find_dir = opendir(find_path);
    return _findnext(0, fd) == 0 ? 1 : -1;
}
#endif

#include "recomp_types.h"
#include "dos32.h"

/* ---- CPU state the lifted code links against --------------------------- */
uint32_t g_eax, g_ecx, g_edx, g_esp, g_ebx, g_esi, g_edi, g_ebp;
double   g_st[8];
int      g_fp_top;
uint16_t g_fpu_cw = 0x037F;
uint64_t g_mm[8];
xmm_t    g_xmm[8];
uint32_t g_mxcsr = 0x1F80;
uint16_t g_seg_cs, g_seg_ds, g_seg_es, g_seg_fs, g_seg_gs, g_seg_ss;
uint32_t g_fs_base, g_gs_base, g_es_base, g_cs_base;
/* ds's base, for the lifted functions that load ds (lift32 ds_function: Watcom's movedata and
 * peek/poke copy through a selector in ds); the rest address flat. */
uint32_t g_ds_base;
ptrdiff_t g_mem_base;
uint32_t g_cur_func;
uint32_t g_icall_trace[ICALL_TRACE_SIZE], g_icall_from[ICALL_TRACE_SIZE];
uint32_t g_icall_trace_idx, g_icall_count;

double dos32_speed = 1.0;
volatile int dos32_quit;
void (*dos32_on_retrace)(void);
void (*dos32_on_poll)(void);
void (*(*dos32_code_at)(uint32_t va))(void);
int (*dos32_on_real_int)(int n, dos32_rmregs* r);
int (*dos32_port_in)(uint32_t port, uint8_t* v);
int (*dos32_port_out)(uint32_t port, uint8_t v);

/* ---- layout ------------------------------------------------------------- */
#define HEAP_LO      0x01000000u
#define CONV_LO      0x00008000u   /* DOS and the extender are below: a program may refuse a block
                                    * under 7C00h (The Need for Speed) */
#define CONV_HI      0x0009F000u
#define VRAM_SIZE    0x00400000u   /* 4 MB, 1024x768x8 with room */
#ifdef DOS32_SMALL_HOST
#ifndef DOS32_MEM
#define DOS32_MEM    0x04000000u   /* 64 MB in all */
#endif
#define LFB_VA       (DOS32_MEM - 0x10000u - VRAM_SIZE)
#define HEAP_HI      LFB_VA
#define COMMIT_SIZE  DOS32_MEM
#else
#define COMMIT_SIZE  0x10000000u   /* 256 MB, demand-zero */
#define HEAP_HI      0x05000000u   /* 64 MB: more than any DOS game expects */
#define LFB_VA       0xE0000000u
#endif

#define SEL_CODE 0x0170
#define SEL_DATA 0x0178
#define SEL_PSP  0x0024
#define SEL_ENV  0x002C
#define SEL_BIOS 0x0040
#define SEL_FIRST_FREE 0x40        /* descriptor index */
#define NSEL 1024

static uint8_t* M;
static const dos32_config* C;
static jmp_buf exit_jmp;
static int exit_code;

#define LIN(a)    (M + (uint32_t)(a))
#define R8(a)     (*(uint8_t*)LIN(a))
#define R16(a)    (*(uint16_t*)LIN(a))
#define R32(a)    (*(uint32_t*)LIN(a))

uint8_t* dos32_mem(uint32_t va) { return LIN(va); }

static void logf_(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}
#define LOG(...) do { if (C->log) logf_(__VA_ARGS__); } while (0)

/* Unhandled things are reported once each, always: they are the to-do list. */
static void once(const char* what, uint32_t a, uint32_t b) {
    static uint32_t seen[512];
    static int n;
    uint32_t key = ((uint32_t)(uintptr_t)what * 2654435761u) ^ (a << 16) ^ b;
    for (int i = 0; i < n; i++) if (seen[i] == key) return;
    if (n < 512) seen[n++] = key;
    fprintf(stderr, "dos32: unhandled %s %#x %#x (from 0x%08X)\n", what, a, b, g_cur_func);
}

/* ---- selectors ---------------------------------------------------------- */
static struct { uint32_t base, limit; uint8_t used; } sel[NSEL];

static uint32_t sel_base(uint32_t s) { return sel[(s >> 3) & (NSEL - 1)].base; }

int dos32_selector_limit(uint16_t selector, uint32_t* limit) {
    unsigned i = selector >> 3;
    if (i >= NSEL || !sel[i].used) return 0;
    if (limit) *limit = sel[i].limit;
    return 1;
}

static void sel_set(uint32_t s, uint32_t base, uint32_t limit) {
    s = (s >> 3) & (NSEL - 1);
    sel[s].base = base; sel[s].limit = limit; sel[s].used = 1;
}

static uint32_t sel_alloc(uint32_t base, uint32_t limit) {
    for (int i = SEL_FIRST_FREE; i < NSEL; i++)
        if (!sel[i].used) { sel[i].used = 1; sel[i].base = base; sel[i].limit = limit; return (i << 3) | 7; }
    return 0;
}

void recomp_set_seg(int sreg, uint32_t s) {
    s &= 0xFFFF;
    switch (sreg) {
    case 0: g_seg_es = (uint16_t)s; g_es_base = sel_base(s); break;
    case 3: g_seg_ds = (uint16_t)s; g_ds_base = sel_base(s); break;
    case 4: g_seg_fs = (uint16_t)s; g_fs_base = sel_base(s); break;
    case 5: g_seg_gs = (uint16_t)s; g_gs_base = sel_base(s); break;
    }
}

/* ---- dispatch ----------------------------------------------------------- */
static const recomp_dispatch_entry_t* dispatch;
static uint32_t dispatch_n;

recomp_func_t recomp_lookup(uint32_t va) {
    uint32_t lo = 0, hi = dispatch_n;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        uint32_t a = dispatch[mid].address;
        if (a == va) return dispatch[mid].func;
        if (a < va) lo = mid + 1; else hi = mid;
    }
    return NULL;
}

/* Code the program loads from files at run time (Sierra's .DRV drivers),
 * lifted ahead of time at a base of its own (cfg->modules). A read that
 * fills a buffer with one module's exact bytes records where it lives; calls
 * into that buffer, or to a cs-relative offset while cs is that buffer, go
 * to the lifted copy. */
static const dos32_module* mods;
static int mod_n;
static uint32_t mod_load[DOS32_MAX_MODULES];

void dos32_module_at(int m, uint32_t p) {
    if (m < 0 || m >= mod_n) return;
    /* the newest load wins: whatever module lay there is gone */
    for (int i = 0; i < mod_n; i++)
        if (mod_load[i] && mod_load[i] < p + mods[m].size && p < mod_load[i] + mods[i].size) mod_load[i] = 0;
    mod_load[m] = p;
    LOG("dos32: module %d loaded at %08X\n", m, p);
}

static void module_loaded(uint32_t p, uint32_t n) {
    for (int i = 0; i < mod_n; i++)
        if (mods[i].bytes && n == mods[i].size && !memcmp(LIN(p), mods[i].bytes, n)) { dos32_module_at(i, p); return; }
}

static recomp_func_t module_lookup(uint32_t va) {
    for (int i = 0; i < mod_n; i++) {
        uint32_t at = mod_load[i];
        if (!at) continue;
        if (va - at < mods[i].size) return recomp_lookup(mods[i].vbase + va - at);
        if (g_cs_base == at && va < mods[i].size) return recomp_lookup(mods[i].vbase + va);
    }
    return NULL;
}

uint32_t recomp_sel_base(uint32_t s) { return sel_base(s); }

static int hostvec_n, stub_n;
static void hostvec_default(void);

/* `int N; ret`, reached by a computed jump (Watcom's int386x keeps a table of
 * them) and too small for the catalog to list: run it from its bytes. */
static void int_stub(void) { recomp_int(stub_n); g_esp += 4; }

recomp_func_t recomp_lookup_manual(uint32_t va) {
    int vector = dos32_default_vector(va);
    if (!g_cs_base && vector >= 0) { hostvec_n = vector; return hostvec_default; }
    if (va - 0x1000u < COMMIT_SIZE - 0x1000u && R8(va) == 0xCD && R8(va + 2) == 0xC3) { stub_n = R8(va + 1); return int_stub; }
    recomp_func_t f = module_lookup(va);
    return f || !dos32_code_at ? f : dos32_code_at(va);
}
recomp_func_t recomp_lookup_import(uint32_t va) { (void)va; return NULL; }

/* ---- heap: first fit over a sorted block list --------------------------- */
typedef struct { uint32_t base, size; } block_t;
typedef struct { block_t b[4096]; int n; uint32_t lo, hi; } arena_t;
static arena_t heap = { .lo = HEAP_LO, .hi = HEAP_HI };
static arena_t conv = { .lo = CONV_LO, .hi = CONV_HI };

static uint32_t arena_alloc(arena_t* a, uint32_t size, uint32_t align) {
    uint32_t at = a->lo;
    size = (size + align - 1) & ~(align - 1);
    if (!size) size = align;
    int i = 0;
    for (; i <= a->n; i++) {
        uint32_t end = i < a->n ? a->b[i].base : a->hi;
        at = (at + align - 1) & ~(align - 1);
        if (end >= at && end - at >= size) break;
        if (i < a->n) at = a->b[i].base + a->b[i].size;
    }
    if (i > a->n || a->n >= 4096) return 0;
    memmove(&a->b[i + 1], &a->b[i], (a->n - i) * sizeof(block_t));
    a->b[i].base = at; a->b[i].size = size; a->n++;
    memset(LIN(at), 0, size);
    return at;
}

static int arena_find(arena_t* a, uint32_t base) {
    for (int i = 0; i < a->n; i++) if (a->b[i].base == base) return i;
    return -1;
}

static int arena_free(arena_t* a, uint32_t base) {
    int i = arena_find(a, base);
    if (i < 0) return 0;
    memmove(&a->b[i], &a->b[i + 1], (a->n - i - 1) * sizeof(block_t));
    a->n--;
    return 1;
}

static uint32_t arena_resize(arena_t* a, uint32_t base, uint32_t size, uint32_t align) {
    int i = arena_find(a, base);
    if (i < 0) return 0;
    size = (size + align - 1) & ~(align - 1);
    uint32_t limit = i + 1 < a->n ? a->b[i + 1].base : a->hi;
    if (base + size <= limit) {
        if (size > a->b[i].size) memset(LIN(base + a->b[i].size), 0, size - a->b[i].size);
        a->b[i].size = size;
        return base;
    }
    uint32_t old = a->b[i].size, nb = arena_alloc(a, size, align);
    if (!nb) return 0;
    memcpy(LIN(nb), LIN(base), old);
    arena_free(a, base);
    return nb;
}

static uint32_t arena_free_bytes(arena_t* a) {
    uint32_t used = 0;
    for (int i = 0; i < a->n; i++) used += a->b[i].size;
    return a->hi - a->lo - used;
}

uint32_t dos32_heap_alloc(uint32_t bytes) { return arena_alloc(&heap, bytes, 4096); }
void dos32_heap_free(uint32_t va) { arena_free(&heap, va); }

/* ---- interrupt state ---------------------------------------------------- */
static struct { uint16_t sel; uint32_t off; } pmvec[256];
static uint32_t rmvec[256];
static volatile int g_if = 1;
static int in_irq;
static uint8_t pic_mask[2];
/* What the PICs have in service (the IRQ whose handler is running) and whether a read of
 * 20h/A0h gives it (OCW3 0Bh) or the requests (0Ah, none pending here): a handler that
 * checks for a spurious IRQ 7 reads it (Miles' AIL/32 Sound Blaster driver). */
static uint8_t pic_isr[2], pic_read_isr[2];

static int vec_hooked(int v) { return dos32_default_vector(pmvec[v].off) < 0; }

typedef struct {
    uint32_t eax, ebx, ecx, edx, esi, edi, ebp, esp;
    uint32_t fk, fa, fb, fcf;
    uint16_t ds, es, fs, gs;
    uint32_t ds_base, es_base, fs_base, gs_base, cs_base, cur;
    double st[8]; int top; uint16_t cw;
} saved_t;

static void save(saved_t* s) {
    s->eax = g_eax; s->ebx = g_ebx; s->ecx = g_ecx; s->edx = g_edx;
    s->esi = g_esi; s->edi = g_edi; s->ebp = g_ebp; s->esp = g_esp;
    s->fk = g_flag_k; s->fa = g_flag_a; s->fb = g_flag_b; s->fcf = g_flag_cf;
    s->ds = g_seg_ds; s->es = g_seg_es; s->fs = g_seg_fs; s->gs = g_seg_gs;
    s->ds_base = g_ds_base; s->es_base = g_es_base; s->fs_base = g_fs_base; s->gs_base = g_gs_base;
    s->cs_base = g_cs_base;
    s->cur = g_cur_func;
    memcpy(s->st, g_st, sizeof g_st); s->top = g_fp_top; s->cw = g_fpu_cw;
}

static void restore(const saved_t* s) {
    g_eax = s->eax; g_ebx = s->ebx; g_ecx = s->ecx; g_edx = s->edx;
    g_esi = s->esi; g_edi = s->edi; g_ebp = s->ebp; g_esp = s->esp;
    g_flag_k = s->fk; g_flag_a = s->fa; g_flag_b = s->fb; g_flag_cf = s->fcf;
    g_seg_ds = s->ds; g_seg_es = s->es; g_seg_fs = s->fs; g_seg_gs = s->gs;
    g_ds_base = s->ds_base; g_es_base = s->es_base; g_fs_base = s->fs_base; g_gs_base = s->gs_base;
    g_cs_base = s->cs_base;
    g_cur_func = s->cur;
    memcpy(g_st, s->st, sizeof g_st); g_fp_top = s->top; g_fpu_cw = s->cw;
}

static void push32(uint32_t v) { g_esp -= 4; R32(g_esp) = v; }

/* Run a guest function as an interrupt handler would be run: EFLAGS, CS and
 * a return address on the stack, the program's own data selectors loaded. */
static void call_guest(uint32_t va, int as_irq) {
    recomp_func_t fn = recomp_resolve(va);   /* a loaded module's handler too (cfg->modules) */
    if (!fn) { once("guest handler not lifted", va, 0); return; }
    if (as_irq) push32(0x202);
    push32(SEL_CODE);
    push32(RECOMP_RETADDR);
    recomp_set_seg(0, SEL_DATA);
    recomp_set_seg(4, 0);
    recomp_set_seg(5, 0);
    g_cs_base = 0;
    g_seg_ds = SEL_DATA;
    g_ds_base = 0;
    g_flag_k = FK_EFLAGS; g_flag_a = 0x202; g_flag_b = 0; g_flag_cf = 0;
    fn();
}

static void irq(int v) {
    saved_t s;
    int n = v >= 8 && v < 16 ? v - 8 : v >= 0x70 && v < 0x78 ? v - 0x68 : -1;
    uint8_t was[2] = { pic_isr[0], pic_isr[1] };
    if (n >= 0) pic_isr[n >> 3] |= (uint8_t)(1 << (n & 7));
    if (n >= 8) pic_isr[0] |= 4;         /* the cascade */
    save(&s);
    in_irq++;
    call_guest(pmvec[v].off, 1);
    in_irq--;
    restore(&s);
    pic_isr[0] = was[0]; pic_isr[1] = was[1];
}

int dos32_irq(int n) {
    int v = n < 8 ? 8 + n : 0x70 + (n - 8);
    if (!vec_hooked(v) && !dos32_on_real_int) return -1;
    if (!g_if || in_irq || (pic_mask[n >> 3] >> (n & 7) & 1) || (n >= 8 && (pic_mask[0] & 4))) return 0;
    if (vec_hooked(v)) { irq(v); return 1; }
    /* The extender passes what the program did not hook on to real mode. */
    int is = pic_isr[n >> 3], f = g_if;
    pic_isr[n >> 3] |= (uint8_t)(1 << (n & 7));
    in_irq++; g_if = 0;
    int done = dos32_on_real_int(v, NULL);
    in_irq--; g_if = f;
    pic_isr[n >> 3] = (uint8_t)is;
    return done ? 1 : -1;
}

/* A cdecl call into the guest from host code on the guest thread (an override, or
 * dos32_on_poll): the registers are kept, the return value is eax. */
uint32_t dos32_call(uint32_t va, int n, const uint32_t* args) {
    recomp_func_t fn = recomp_resolve(va);
    saved_t s;
    uint32_t r;
    if (!fn) { once("guest function not lifted", va, 0); return 0; }
    save(&s);
    in_irq++;
    g_esp = (g_esp - 64) & ~3u;          /* below anything the caller still uses */
    for (int i = n - 1; i >= 0; i--) push32(args[i]);
    push32(RECOMP_RETADDR);
    recomp_set_seg(0, SEL_DATA);
    g_cs_base = 0; g_seg_ds = SEL_DATA; g_ds_base = 0;
    fn();
    r = g_eax;
    in_irq--;
    restore(&s);
    return r;
}

/* ---- timer -------------------------------------------------------------- */
#ifdef _WIN32
static LARGE_INTEGER qpf, t0;
static double now_s(void) {
    LARGE_INTEGER t;
    if (!qpf.QuadPart) { QueryPerformanceFrequency(&qpf); QueryPerformanceCounter(&t0); }
    QueryPerformanceCounter(&t);
    return (double)(t.QuadPart - t0.QuadPart) / (double)qpf.QuadPart;
}
#else
static double now_s(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + t.tv_nsec * 1e-9;
}
#endif
static uint32_t pit_div = 65536;
static int pit_latch, pit_lohi, pit_mode_byte;
static double pit_next, bios_next;
static double tick_due, joy_fired;   /* when the tick being handled was due; when port 201h was written */
static double joy_lost;              /* ticks dropped since then, in seconds */
static int in_tick;
static double guest_time, last_real;

/* Guest time runs at dos32_speed times real time; everything the program can
 * measure (PIT IRQs, the BIOS tick, retrace) is derived from it. */
int dos32_virtual_clock;

/* With dos32_virtual_clock, guest time is not read from the host at all: the
 * host advances it (dos32_advance), and every read adds a fixed sliver so a
 * program that spins on the tick count still sees it move. A run is then the
 * same run every time, at whatever speed the host manages. */
static double gtime(void) {
    if (dos32_virtual_clock) return guest_time += 1e-6;
    double r = now_s();
    guest_time += (r - last_real) * dos32_speed;
    last_real = r;
    return guest_time;
}

/* ---- keyboard ----------------------------------------------------------- */
static CRITICAL_SECTION input_lock;
static uint16_t scq[256];
static int scq_r, scq_w;
static uint8_t port60;
static int kbc_full;                  /* port 64h bit 0: port60 holds a byte the program has not read */
static uint16_t kbbuf[64];
static int kb_r, kb_w;
static uint8_t shift_flags;

static const char sc_ascii[2][0x3A] = {
    { 0, 27, '1','2','3','4','5','6','7','8','9','0','-','=', 8, 9,
      'q','w','e','r','t','y','u','i','o','p','[',']', 13, 0, 'a','s',
      'd','f','g','h','j','k','l',';','\'','`', 0,'\\','z','x','c','v',
      'b','n','m',',','.','/', 0,'*', 0,' ' },
    { 0, 27, '!','@','#','$','%','^','&','*','(',')','_','+', 8, 9,
      'Q','W','E','R','T','Y','U','I','O','P','{','}', 13, 0, 'A','S',
      'D','F','G','H','J','K','L',':','"','~', 0,'|','Z','X','C','V',
      'B','N','M','<','>','?', 0,'*', 0,' ' },
};

static void bios_key(uint8_t sc) {
    int up = sc & 0x80;
    uint8_t k = sc & 0x7F;
    kbc_full = 0;                     /* the BIOS's int 9 reads port 60h */
    if (k == 0x2A || k == 0x36) { shift_flags = up ? shift_flags & ~3 : shift_flags | (k == 0x2A ? 2 : 1); }
    else if (k == 0x1D) { shift_flags = up ? shift_flags & ~4 : shift_flags | 4; }
    else if (k == 0x38) { shift_flags = up ? shift_flags & ~8 : shift_flags | 8; }
    else if (!up) {
        uint8_t ch = k < 0x3A ? (uint8_t)sc_ascii[(shift_flags & 3) ? 1 : 0][k] : 0;
        if (((kb_w + 1) & 63) != kb_r) { kbbuf[kb_w] = (uint16_t)(k << 8 | ch); kb_w = (kb_w + 1) & 63; }
    }
    R8(0x417) = shift_flags;
}

void dos32_key(int scancode, int down) {
    EnterCriticalSection(&input_lock);
    if (scancode & 0xE000) { scq[scq_w++ & 255] = 0xE0; }
    scq[scq_w++ & 255] = (uint16_t)((scancode & 0x7F) | (down ? 0 : 0x80));
    LeaveCriticalSection(&input_lock);
}

/* ---- mouse -------------------------------------------------------------- */
static struct {
    int x, y, buttons;                /* virtual coordinates */
    int minx, maxx, miny, maxy;
    int mick_x, mick_y;
    int shown;
    uint32_t handler, mask;           /* int 33h AX=0Ch */
    int pending;                      /* event bits not yet delivered */
    int px, py, pbuttons;             /* last raw input, screen pixels */
    int rel;                          /* 1: the last input was dos32_mouse_move */
    double rdx, rdy;                  /* motion not yet taken, screen pixels */
    double fx, fy;                    /* fractions of a virtual unit carried over */
    int scr_w, scr_h;
} mouse;
static volatile LONG mouse_dirty;

void dos32_mouse(int x, int y, int buttons) {
    EnterCriticalSection(&input_lock);
    mouse.px = x; mouse.py = y; mouse.pbuttons = buttons; mouse.rel = 0;
    LeaveCriticalSection(&input_lock);
    InterlockedExchange(&mouse_dirty, 1);
}

void dos32_mouse_move(double dx, double dy, int buttons) {
    EnterCriticalSection(&input_lock);
    mouse.rdx += dx; mouse.rdy += dy; mouse.pbuttons = buttons; mouse.rel = 1;
    LeaveCriticalSection(&input_lock);
    InterlockedExchange(&mouse_dirty, 1);
}

/* ---- video -------------------------------------------------------------- */
static int vmode = 3;
static int vw = 80, vh = 25, vpitch = 80;
static int vesa_lfb;
static uint8_t vga_latch[4];
static int xw;                        /* mode X / 12h: the plane in the window */
static uint32_t vbank;                /* current 64 KB bank in banked modes */
static uint8_t* vram;                 /* host copy of video memory past the window */
static uint8_t dac[256][3];
static int dac_w, dac_r, dac_c, dac_rc;
static uint8_t seq_idx, seq[8], crtc_idx, crtc[32], gc_idx, gc[16];
static double frame_hz = 70.0;       /* the retrace rate */
static uint8_t misc_out = 0x63;      /* port 3C2h: bits 2-3 pick the dot clock */
/* A program that scrolls by the pixel sets the start address before the retrace, which latches it, and the pel
 * panning after the retrace has begun: both are the next picture's. Once one has done so, the hook waits for the
 * write, or the retrace's end, so that a picture never has the new start with the old panning. PAN_WAIT retraces
 * without such a write end the waiting: one from a mode's setup must not cost a program that draws in the retrace
 * its whole pictures. */
#define PAN_WAIT 70
static int pan_late, pic_due;        /* retraces left to wait in; this retrace's picture is still to be taken */
/* The attribute controller, of which only the pel panning and the mode are kept. Not in a save state: a program
 * that pans writes it every frame. */
static uint8_t attr_idx, attr_pan, attr_mode = 0x41;
static int attr_data;                 /* port 3C0h's flip-flop: the next write is data */
static CRITICAL_SECTION video_lock;

int dos32_video_mode(void) { return vmode; }

static struct { uint16_t mode; uint16_t w, h; } vesa_modes[] = {
    { 0x100, 640, 400 }, { 0x101, 640, 480 }, { 0x103, 800, 600 }, { 0x105, 1024, 768 },
    { 0x17F, 0, 0 },   /* the host's own size (dos32_vesa_custom); listed once set */
};
#define NVESA (vesa_modes[4].w ? 5 : 4)

void dos32_vesa_custom(int w, int h) { vesa_modes[4].w = (uint16_t)w; vesa_modes[4].h = (uint16_t)h; }

/* Mode 13h's CRTC as the BIOS sets it: what a mode X program reads and changes. */
static const uint8_t crtc13[25] = { 0x5F, 0x4F, 0x50, 0x82, 0x54, 0x80, 0xBF, 0x1F, 0, 0x41, 0, 0, 0, 0, 0, 0,
                                    0x9C, 0x8E, 0x8F, 0x28, 0x40, 0x96, 0xB9, 0xA3, 0xFF };

/* The picture a mode X program has made of the CRTC (320x240, 256x224...): its size, and how often
 * the retrace comes. Mode X only: a chained mode 13h program keeps 320x200 at 70 Hz. */
static void crtc_geometry(void) {
    if (vmode != 0x13 || !crtc[0]) return;   /* no CRTC: a state saved before mode 13h set it */
    EnterCriticalSection(&video_lock);
    int w = 320, h = 200;
    double hz = 70.0;
    if (!(seq[4] & 8)) {
        int ov = crtc[7];
        int lines = (crtc[0x12] | (ov & 2) << 7 | (ov & 0x40) << 3) + 1;
        int total = (crtc[6] | (ov & 1) << 8 | (ov & 0x20) << 4) + 2;
        w = (crtc[1] + 1) * 4;
        h = lines / ((crtc[9] & 31) + 1) / (crtc[9] & 0x80 ? 2 : 1);
        double f = ((misc_out & 0x0C) == 4 ? 28322000.0 : 25175000.0) / ((crtc[0] + 5) * 8) / total;
        if (f > 40 && f < 130 && !(f > 69.5 && f < 70.5)) hz = f;
        if (w > 400) w = 400;
        if (h < 1) h = 1; else if (h > 600) h = 600;
    }
    vw = w; vh = h; frame_hz = hz;
    LeaveCriticalSection(&video_lock);
}

static void set_mode(int mode, int clear) {
    EnterCriticalSection(&video_lock);
    vmode = mode; vbank = 0; vesa_lfb = 0;
    frame_hz = 70.0; misc_out = 0x63; attr_pan = 0; attr_mode = 0x41; attr_data = 0; pan_late = pic_due = 0;
    if (mode == 0x13) memcpy(crtc, crtc13, sizeof crtc13);
    if (mode == 0x12) {   /* 640x480, 16 colours: four planes, as mode X (Syndicate's missions) */
        vw = 640; vh = 480; vpitch = 80; seq[2] = 15; gc[5] = 0; crtc[0x0C] = crtc[0x0D] = 0; xw = 0;
        if (C->planar_vga) {
            memset(vga_latch, 0, sizeof vga_latch);
            memset(gc, 0, sizeof gc);
            gc[8] = 0xff;
            seq_idx = gc_idx = 0;
        }
        memset(vram, 0, 0x40000);
    }
    else if (mode == 0x13) { vw = 320; vh = 200; vpitch = 320; seq[2] = 15; seq[4] = 0x0E; gc[5] = 0x40; }
    else if (mode < 0x100) { vw = 80; vh = 25; vpitch = 80; }
    else {
        for (int i = 0; i < NVESA; i++)
            if (vesa_modes[i].mode == (mode & 0x1FF)) { vw = vesa_modes[i].w; vh = vesa_modes[i].h; }
        vpitch = vw;
        vesa_lfb = (mode & 0x4000) != 0;
        vmode = mode & 0x1FF;
    }
    if (clear) { memset(LIN(0xA0000), 0, 0x10000); memset(vram, 0, VRAM_SIZE); memset(LIN(LFB_VA), 0, VRAM_SIZE); }
    LeaveCriticalSection(&video_lock);
    LOG("dos32: video mode %#x %dx%d%s\n", mode, vw, vh, vesa_lfb ? " (LFB)" : "");
}

/* Banked VESA: the 64 KB window at A0000 is guest memory; the rest of video
 * memory lives in vram. Switching banks swaps the window out and back in. */
static void set_bank(uint32_t bank) {
    if (bank == vbank) return;
    EnterCriticalSection(&video_lock);
    memcpy(vram + vbank * 0x10000u, LIN(0xA0000), 0x10000);
    vbank = bank & 63;
    memcpy(LIN(0xA0000), vram + vbank * 0x10000u, 0x10000);
    LeaveCriticalSection(&video_lock);
}

/* Mode X (unchained 256-colour VGA). Video memory is four 64 KB planes, kept
 * in vram. Lifted code reaches A0000 as plain memory, so the window holds one
 * plane, xw, at a time: when the Map Mask or the Read Map changes, the bytes
 * the program changed in the window go to every plane the mask selects, and
 * the window is refilled from the plane now in front (the lowest one written,
 * or the one read). Write mode 1 copies (the latches) come in through
 * recomp_vga_movs. A byte written with its old value under a multi-plane mask
 * reaches only plane xw: a known ceiling, rare in practice. */
/* Mode 12h defaults to the same window. With planar_vga the lifted
 * program uses explicit reads and writes and the planes stay current. */
#define MODEX ((vmode == 0x13 && !(seq[4] & 8)) || vmode == 0x12)
#define LATCHED12 (vmode == 0x12 && C->planar_vga)
#define PLANE(p) (vram + (uint32_t)(p) * 0x10000u)

static void modex_flush(void) {
    uint8_t* win = LIN(0xA0000);
    uint8_t* base = PLANE(xw);
    int m = seq[2] & 15;
    if (m == 1 << xw) { memcpy(base, win, 0x10000); return; }   /* the usual case */
    for (uint32_t i = 0; i < 0x10000; i += 8) {
        if (*(uint64_t*)(win + i) == *(uint64_t*)(base + i)) continue;
        for (uint32_t j = i; j < i + 8; j++)
            if (win[j] != base[j])
                for (int p = 0; p < 4; p++) if (m >> p & 1) PLANE(p)[j] = win[j];
    }
    memcpy(win, base, 0x10000);
}

static void modex_show(int plane) {
    modex_flush();
    xw = plane & 3;
    memcpy(LIN(0xA0000), PLANE(xw), 0x10000);
}

static int lowest(int m) { for (int p = 0; p < 4; p++) if (m >> p & 1) return p; return xw; }

/* Explicit VGA accesses bypass the window entirely. Reads fill all four
 * latches, even when only one plane is returned to the CPU. */
uint8_t recomp_vga_read8(uint32_t va) {
    if (!LATCHED12 || va - 0xA0000u >= 0x10000u) return R8(va);
    uint8_t match = 0xff;
    for (int p = 0; p < 4; ++p) {
        uint8_t v = vga_latch[p] = PLANE(p)[(uint16_t)va];
        if (gc[7] & (1u << p)) match &= (gc[2] & (1u << p)) ? v : (uint8_t)~v;
    }
    return (gc[5] & 8) ? match : vga_latch[gc[4] & 3];
}

void recomp_vga_write8(uint32_t va, uint8_t value) {
    if (!LATCHED12 || va - 0xA0000u >= 0x10000u) { R8(va) = value; return; }
    unsigned mode = gc[5] & 3, rotate = gc[3] & 7;
    uint8_t rotated = (value >> rotate) | (value << (8 - rotate));
    uint8_t mask = mode == 3 ? gc[8] & rotated : gc[8];
    for (int p = 0; p < 4; ++p) {
        unsigned bit = 1u << p;
        if (!(seq[2] & bit)) continue;
        uint8_t* dst = &PLANE(p)[(uint16_t)va];
        uint8_t old = vga_latch[p], v = rotated;
        if (mode == 1) { *dst = old; continue; }
        if (mode == 2) v = (value & bit) ? 255 : 0;
        else if (mode == 3 || (gc[1] & bit)) v = (gc[0] & bit) ? 255 : 0;
        switch (gc[3] & 24) {
        case 8: v &= old; break;
        case 16: v |= old; break;
        case 24: v ^= old; break;
        }
        *dst = (v & mask) | (old & ~mask);
    }
}

int recomp_vga_movs(uint32_t edi, uint32_t esi, uint32_t n, uint32_t esz, int df) {
    if (LATCHED12) {
        for (; n; --n, edi += df * esz, esi += df * esz)
            for (unsigned i = 0; i < esz; ++i)
                recomp_vga_write8(edi + i, recomp_vga_read8(esi + i));
        return 1;
    }
    if (edi - 0xA0000u >= 0x10000u) return 0;
    if (!MODEX || (gc[5] & 3) != 1 || esi - 0xA0000u >= 0x10000u) return 0;
    modex_flush();      /* the planes are now current; copy on them */
    int m = seq[2] & 15;
    uint32_t b = n * esz, d = edi - 0xA0000u, s = esi - 0xA0000u;
    if (df < 0) { d = d - b + esz; s = s - b + esz; }
    for (int p = 0; p < 4; p++)
        if (m >> p & 1) for (uint32_t i = 0; i < b; i++) PLANE(p)[(d + i) & 0xFFFF] = PLANE(p)[(s + i) & 0xFFFF];
    memcpy(LIN(0xA0000), PLANE(xw), 0x10000);
    return 1;
}

void dos32_palette(uint32_t pal[256]) {
    for (int i = 0; i < 256; i++) {
        uint32_t r = dac[i][0] & 63, g = dac[i][1] & 63, b = dac[i][2] & 63;
        pal[i] = (r << 18 | (r >> 4) << 16) | (g << 10 | (g >> 4) << 8) | (b << 2 | b >> 4);
    }
}

int dos32_frame(uint32_t* out, int maxw, int maxh, int* w, int* h) {
    if (vmode < 0x12) return 0;
    uint32_t pal[256];
    dos32_palette(pal);
    int fw = vw < maxw ? vw : maxw, fh = vh < maxh ? vh : maxh;
    EnterCriticalSection(&video_lock);
    int modex = MODEX;
    uint32_t start = (uint32_t)crtc[0x0C] << 8 | crtc[0x0D], xpitch = crtc[0x13] * 2u;
    int pan = modex && vmode == 0x13 ? attr_pan >> 1 & 3 : 0;   /* two steps a pixel in 256 colours */
    /* The split screen: past the scan line in Line Compare the picture goes on from address 0. */
    int split = fh, rep = ((crtc[9] & 31) + 1) << (crtc[9] >> 7);
    if (modex && vmode == 0x13 && crtc[0]) split = (crtc[0x18] | (crtc[7] & 0x10) << 4 | (crtc[9] & 0x40) << 3) / rep + 1;
    for (int y = 0; y < fh; y++) {
        uint32_t off = (uint32_t)y * vpitch, row = y < split ? start + (uint32_t)y * xpitch : (uint32_t)(y - split) * xpitch;
        for (int sx = 0; sx < fw; sx++, off++) {
            int x = y < split || !(attr_mode & 0x20) ? sx + pan : sx;   /* bit 5: no panning below the split */
            uint8_t p;
            if (vmode == 0x12) {
                uint32_t a = (start + (uint32_t)y * 80u + (x >> 3)) & 0xFFFF;
                int bit = 7 - (x & 7);
                uint8_t wv = R8(0xA0000 + a);
                p = 0;
                for (int pl = 0; pl < 4; pl++) {
                    uint8_t b = !LATCHED12 && (pl == xw || ((seq[2] >> pl & 1) && wv != PLANE(xw)[a])) ? wv : PLANE(pl)[a];
                    p |= (uint8_t)((b >> bit & 1) << pl);
                }
            }
            else if (modex) {
                /* what the program last wrote: the window for plane xw, and
                 * for the other masked planes where it differs from xw's copy */
                uint32_t a = (row + (x >> 2)) & 0xFFFF;
                int pl = x & 3;
                uint8_t wv = R8(0xA0000 + a);
                p = (pl == xw || ((seq[2] >> pl & 1) && wv != PLANE(xw)[a])) ? wv : PLANE(pl)[a];
            }
            else if (vmode == 0x13) p = R8(0xA0000 + off);
            else if (vesa_lfb) p = R8(LFB_VA + off);
            else p = (off >> 16) == vbank ? R8(0xA0000 + (off & 0xFFFF)) : vram[off];
            out[y * fw + sx] = pal[p];
        }
    }
    LeaveCriticalSection(&video_lock);
    *w = fw; *h = fh;
    return 1;
}

/* Retrace: 70 Hz in guest time, or what a mode X program set, in retrace for the first ~5% of each frame. */
static int spin;
static long long last_frame;

static void picture(void) {
    pic_due = 0;
    if (dos32_on_retrace) dos32_on_retrace();
}

/* The frame clock, 70 Hz unless a mode X program set another: dos32_on_retrace runs once per frame of guest time,
 * from the poll, whether or not the program ever looks at port 3DAh. */
static void frame_clock(double t) {
    long long f = (long long)(t * frame_hz);
    int over = t * frame_hz - (double)f >= 0.05;
    if (f != last_frame) {
        if (pic_due) picture();
        if (pan_late) pan_late--;
        last_frame = f;
        pic_due = 1;
        if (over || !pan_late) picture();
    } else if (pic_due && over) picture();
}

static int retrace(void) {
    double t = gtime();
    frame_clock(t);
    t *= frame_hz;
    return t - (double)(long long)t < 0.05;
}

/* ---- polling: deliver what is due --------------------------------------- */
static void poll_input(void) {
    uint16_t q[64];
    int n = 0;
    EnterCriticalSection(&input_lock);
    /* A hooked int 9 still owns the scan codes while interrupts are disabled. */
    if (g_if || !vec_hooked(9)) {
        while (scq_r != scq_w && n < 64) q[n++] = scq[scq_r++ & 255];
    }
    int px = mouse.px, py = mouse.py, pb = mouse.pbuttons, rel = mouse.rel;
    double rdx = mouse.rdx, rdy = mouse.rdy;
    mouse.rdx = mouse.rdy = 0;
    LeaveCriticalSection(&input_lock);
    for (int i = 0; i < n; i++) {
        port60 = (uint8_t)q[i]; kbc_full = 1;
        if (vec_hooked(9) && g_if) irq(9);
        else bios_key(port60);
    }
    if (InterlockedExchange(&mouse_dirty, 0)) {
        /* An absolute pointer: the screen maps onto whatever range the
         * program set with int 33h 7/8 (Theme Park asks for 640x400 in mode
         * 13h and halves it), which is where a real driver's mickeys would
         * have taken the cursor. With cfg.mouse_confine the range only confines the pointer,
         * in the driver's own units (640x200 in 320x200). */
        int lo = vmode <= 0x13 && vmode != 0x12;   /* 320x200 modes; 12h is 640x480 */
        int sw = lo ? 320 : vw, sh = lo ? 200 : vh;
        int own = C->mouse_confine, x0 = own ? 0 : mouse.minx, y0 = own ? 0 : mouse.miny;
        int rw = own ? (lo ? 640 : vw) : mouse.maxx - mouse.minx + 1, rh = own ? sh : mouse.maxy - mouse.miny + 1;
        int vx = x0 + px * rw / sw;
        int vy = y0 + py * rh / sh;
        int mx = vx - mouse.x, my = vy - mouse.y;
        if (rel) {
            /* A relative pointer, as a real driver moves: from wherever the
             * cursor is, including where the program put it with AX=04h.
             * Mickeys count the whole motion, clamped at the edge or not. */
            mouse.fx += rdx * rw / sw;
            mouse.fy += rdy * rh / sh;
            mx = (int)mouse.fx; my = (int)mouse.fy;
            mouse.fx -= mx; mouse.fy -= my;
            vx = mouse.x + mx; vy = mouse.y + my;
        }
        if (vx < mouse.minx) vx = mouse.minx;
        if (vx > mouse.maxx) vx = mouse.maxx;
        if (vy < mouse.miny) vy = mouse.miny;
        if (vy > mouse.maxy) vy = mouse.maxy;
        int ev = 0;
        if (vx != mouse.x || vy != mouse.y) ev |= 1;
        int chg = pb ^ mouse.buttons;
        if (chg & 1) ev |= (pb & 1) ? 2 : 4;
        if (chg & 2) ev |= (pb & 2) ? 8 : 16;
        if (chg & 4) ev |= (pb & 4) ? 32 : 64;
        mouse.mick_x += mx;
        mouse.mick_y += my * 2;
        mouse.x = vx; mouse.y = vy; mouse.buttons = pb;
        if (mouse.handler) mouse.pending |= ev;   /* a driver calls a handler for what happens after it is set */
    }
    if (mouse.pending && mouse.handler && g_if) {
        int ev = mouse.pending & mouse.mask;
        mouse.pending = 0;
        if (ev) {
            saved_t s;
            save(&s);
            LOG("dos32: mouse event %x (%d,%d) b%d, interrupting sub_%08X\n", ev, mouse.x, mouse.y, mouse.buttons, g_cur_func);
            g_eax = ev; g_ebx = mouse.buttons; g_ecx = mouse.x; g_edx = mouse.y;
            g_esi = mouse.mick_x; g_edi = mouse.mick_y;
            in_irq++;
            call_guest(mouse.handler, 0);
            in_irq--;
            restore(&s);
        }
    }
}

static void dos32_poll(void) {
    if (dos32_quit) { exit_code = 0; longjmp(exit_jmp, 1); }
    if (in_irq) return;
    double t = gtime();
    double period = pit_div / 1193182.0;
    frame_clock(t);
    if (t >= bios_next) {
        int k = 0;
        while (t >= bios_next && k++ < 8) { bios_next += 65536 / 1193182.0; R32(0x46C)++; }
        if (t >= bios_next) bios_next = t;
    }
    /* Leave unmasked ticks due for STI's bounded catch-up when IF is clear. */
    if (t >= pit_next && (g_if || (pic_mask[0] & 1))) {
        int k = 0;
        while (t >= pit_next && k++ < 4) {
            tick_due = pit_next;
            pit_next += period;
            if (g_if && !(pic_mask[0] & 1)) {
                in_tick = 1;
                if (vec_hooked(8)) irq(8);
                else if (vec_hooked(0x1C)) irq(0x1C);
                in_tick = 0;
            }
        }
        if (t >= pit_next) {                        /* fell behind: drop, don't storm */
            joy_lost += t + period - pit_next;      /* a one-shot timed by the ticks waits for them */
            pit_next = t + period;
        }
    }
    poll_input();
    if (dos32_on_poll && g_if) dos32_on_poll();
}

static void yield_hook(void) { dos32_poll(); }

void dos32_advance(double seconds) {
    guest_time += seconds;
    dos32_poll();
}

double dos32_time(void) { return guest_time; }

void dos32_idle(double seconds) {
    if (dos32_virtual_clock) { dos32_advance(seconds); return; }
    double end = now_s() + seconds;
    for (;;) {
        dos32_poll();
        double left = end - now_s();
        if (left <= 0) break;
        if (left > 0.002) Sleep(1); else SwitchToThread();
    }
}

/* Until the BIOS has a key. Time passes meanwhile, on the virtual clock too. */
static void wait_key(void) {
    while (kb_r == kb_w) if (dos32_virtual_clock) dos32_advance(0.001); else { dos32_poll(); Sleep(1); }
}

/* The default for every vector the program did not hook, and what a hooked
 * handler chains to. Both chain styles land here: `jmp far` (nothing to pop:
 * the host restores esp after the handler) and `pushfd; call far` (the flags
 * and our dummy return address: pop both). */
static void hostvec_default(void) {
    int n = hostvec_n;
    if (n == 9) bios_key(port60);
    g_esp += 8;
}

/* ---- files -------------------------------------------------------------- */
#define NFILES 64
static int fh[NFILES];        /* host fd, -1 = closed; 0-4 are the DOS std handles */
static char cwd[260];
static uint32_t dta = 0x180;  /* default DTA: PSP:80h */

#define CD_DRIVE 3                /* D:, MSCDEX's one drive */
/* A path on the CD drive, when the host gave the disc a folder of its own (cfg.cd). */
static int on_cd(const char* dos) { return C->cd && (dos[0] | 0x20) == 'a' + CD_DRIVE && dos[1] == ':'; }

static void host_path(const char* dos, char* out, size_t n) {
    char tmp[512];
    const char* p = dos;
    int cd = on_cd(dos);
    if (p[0] && p[1] == ':') p += 2;
    if (*p == '\\' || *p == '/') snprintf(tmp, sizeof tmp, "%s", p);
    else if (cd) snprintf(tmp, sizeof tmp, "\\%s", p);   /* the disc's current directory stays its root */
    else snprintf(tmp, sizeof tmp, "%s\\%s", cwd, p);
    snprintf(out, n, "%s%s", cd ? C->cd : C->root, tmp);
#ifdef _WIN32
    for (char* q = out; *q; q++) if (*q == '/') *q = '\\';
#else
    for (char* q = out; *q; q++) if (*q == '\\') *q = '/';
    fix_case(out);
#endif
}

void dos32_host_path(const char* dos, char* out, size_t n) { host_path(dos, out, n); }

static void guest_str(uint32_t va, char* out, size_t n) {
    size_t i = 0;
    for (; i + 1 < n && R8(va + i); i++) out[i] = (char)R8(va + i);
    out[i] = 0;
}

static int alloc_handle(int fd) {
    for (int i = 5; i < NFILES; i++) if (fh[i] < 0) { fh[i] = fd; return i; }
    _close(fd);
    return -1;
}

/* ---- registers for int handlers ---------------------------------------- */
typedef dos32_regs regs_t;

#define AL(r) ((uint8_t)(r)->eax)
#define AH(r) ((uint8_t)((r)->eax >> 8))
#define AX(r) ((uint16_t)(r)->eax)
#define BL(r) ((uint8_t)(r)->ebx)
#define BH(r) ((uint8_t)((r)->ebx >> 8))
#define BX(r) ((uint16_t)(r)->ebx)
#define CX(r) ((uint16_t)(r)->ecx)
#define DX(r) ((uint16_t)(r)->edx)
#define DL(r) ((uint8_t)(r)->edx)
#define DH(r) ((uint8_t)((r)->edx >> 8))
#define CL(r) ((uint8_t)(r)->ecx)
#define CH(r) ((uint8_t)((r)->ecx >> 8))
#define SET16(f, v) ((f) = ((f) & 0xFFFF0000u) | (uint16_t)(v))
#define SET8L(f, v) ((f) = ((f) & 0xFFFFFF00u) | (uint8_t)(v))
#define SET8H(f, v) ((f) = ((f) & 0xFFFF00FFu) | ((uint32_t)(uint8_t)(v) << 8))
#define CF 1u
#define ZF 0x40u
#define OK(r)      ((r)->flags &= ~CF)
#define FAIL(r, e) ((r)->flags |= CF, SET16((r)->eax, (e)))

/* ds/es:off as a linear address. Protected mode: ds is flat (the lifter does
 * not track it); es has a real base. Real mode: segment * 16. */
static uint32_t ds_ptr(regs_t* r, uint32_t off) { return r->rm ? r->ds * 16u + (off & 0xFFFF) : off; }
static uint32_t es_ptr(regs_t* r, uint32_t off) { return r->rm ? r->es * 16u + (off & 0xFFFF) : sel_base(r->es) + off; }
static uint32_t dsdx(regs_t* r) { return ds_ptr(r, r->rm ? DX(r) : r->edx); }

/* The DOS clock: the host's time at start, plus guest time since. A program
 * that times itself by the DOS clock then keeps pace with everything else
 * (the speed control, the virtual clock of a headless run). */
static time_t start_time;
/* DOS keeps the time of day in BIOS timer ticks, so the time it reports moves
 * in steps of 1/18.2 s (5 or 6 hundredths), not every hundredth. Programs
 * that wait "2 hundredths" with int 21h 2Ch really waited a whole tick:
 * Theme Park's ride films are timed this way, and ran nearly three times too
 * fast with an exact clock. */
/* DOS32_EPOCH=<unix seconds> pins the start time: a test run then sees the
 * same date and time, and a program that seeds its random numbers from the
 * clock (UFO's copy-protection page) makes the same choices every run. */
static int guest_clock(struct tm* t) {   /* returns hundredths of a second */
    if (!start_time) { const char* e = getenv("DOS32_EPOCH"); start_time = e && *e ? (time_t)strtoll(e, NULL, 10) : time(NULL); }
    const double tick = 65536.0 / 1193182.0;
    double g = floor(gtime() / tick) * tick;
    time_t s = start_time + (time_t)g;
    struct tm* l = localtime(&s);
    if (l) *t = *l; else memset(t, 0, sizeof *t);
    return (int)((g - (double)(long long)g) * 100);
}

double dos32_kbhit_idle;
int (*dos32_on_exec)(const char* path, const char* tail);
static int child_rc;

/* ---- int 21h ------------------------------------------------------------ */
static void int21(regs_t* r) {
    char name[260], path[600];
    switch (AH(r)) {
    case 0x02: putchar(DL(r)); break;
    case 0x06: if (DL(r) != 0xFF) putchar(DL(r)); else { r->flags |= ZF; SET8L(r->eax, 0); } break;
    case 0x07: case 0x08: {
        wait_key();
        SET8L(r->eax, kbbuf[kb_r] & 0xFF); kb_r = (kb_r + 1) & 63;
        break; }
    case 0x09: { uint32_t p = dsdx(r); while (R8(p) != '$') putchar(R8(p++)); break; }
    case 0x0B:   /* a program that polls the keyboard between steps (UFO's
                  * Geoscape) ran at the speed of the CPU: dos32_kbhit_idle
                  * gives each poll the time it took on a period machine */
        if (dos32_kbhit_idle > 0) dos32_idle(dos32_kbhit_idle);
        SET8L(r->eax, kb_r != kb_w ? 0xFF : 0); break;
    case 0x0E: SET8L(r->eax, 26); break;
    case 0x19: SET8L(r->eax, 2); break;                     /* C: */
    case 0x1A: dta = dsdx(r); break;
    case 0x2F: if (r->rm) { r->es = 0; SET16(r->ebx, dta); } else { r->es = SEL_DATA; r->ebx = dta; } break;
    case 0x25: pmvec[AL(r)].sel = r->ds; pmvec[AL(r)].off = r->edx;
               LOG("dos32: int 21h set vector %02X -> %08X\n", AL(r), r->edx); break;
    case 0x35: r->es = pmvec[AL(r)].sel; r->ebx = pmvec[AL(r)].off; break;
    case 0x2A: { struct tm t; guest_clock(&t);
        SET16(r->ecx, t.tm_year + 1900); SET8H(r->edx, t.tm_mon + 1); SET8L(r->edx, t.tm_mday); SET8L(r->eax, t.tm_wday); break; }
    case 0x2C: { struct tm t; int cs = guest_clock(&t);
        SET8H(r->ecx, t.tm_hour); SET8L(r->ecx, t.tm_min); SET8H(r->edx, t.tm_sec);
        SET8L(r->edx, cs); break; }
    case 0x2B: case 0x2D: SET8L(r->eax, 0); break;     /* set date/time: accepted, the guest clock runs on */
    case 0x30: SET16(r->eax, 0x0006); r->ebx &= 0xFFFF0000u; r->ecx &= 0xFFFF0000u; break;  /* DOS 6.0 */
    case 0x33: SET8L(r->edx, 0); break;
    case 0x36:   /* free space. A CD has none, which is how a program knows one (Micro Machines 2) */
        if (C->cd && DL(r) == CD_DRIVE + 1) { SET16(r->eax, 1); SET16(r->ebx, 0); SET16(r->ecx, 2048); SET16(r->edx, 0xFFFF); }
        else { SET16(r->eax, 64); SET16(r->ebx, 0x7FFF); SET16(r->ecx, 512); SET16(r->edx, 0xFFFF); }
        break;
    case 0x3B: guest_str(dsdx(r), name, sizeof name);
        if (on_cd(name)) { OK(r); break; }   /* D:'s own current directory: always its root */
        if (name[0] && name[1] == ':') memmove(name, name + 2, strlen(name + 2) + 1);
        if (name[0] == '\\' || name[0] == '/') snprintf(cwd, sizeof cwd, "%s", name);
        else { size_t l = strlen(cwd); snprintf(cwd + l, sizeof cwd - l, "\\%s", name); }
        for (char* q = cwd; *q; q++) if (*q == '/') *q = '\\';
        { size_t l = strlen(cwd); if (l > 1 && cwd[l - 1] == '\\') cwd[l - 1] = 0; }
        OK(r); break;
    case 0x3C: case 0x3D: case 0x5B: {
        guest_str(dsdx(r), name, sizeof name);
        host_path(name, path, sizeof path);
        int fl = AH(r) == 0x3D ? ((AL(r) & 3) == 0 ? _O_RDONLY : (AL(r) & 3) == 1 ? _O_WRONLY : _O_RDWR)
                              : (_O_RDWR | _O_CREAT | (AH(r) == 0x5B ? _O_EXCL : _O_TRUNC));
        int fd = -1;
        if (on_cd(name) && fl != _O_RDONLY) { FAIL(r, 5); break; }   /* a disc is read-only */
        if (C->overlay && fl == _O_RDONLY && !on_cd(name)) {   /* a mod's copy of the file wins, for reading */
            char opath[600];
            snprintf(opath, sizeof opath, "%s%s", C->overlay, path + strlen(C->root));
#ifndef _WIN32
            fix_case(opath);
#endif
            fd = _open(opath, fl | _O_BINARY);
            if (fd >= 0) LOG("dos32: open %s (overlay) -> %d\n", opath, fd);
        }
        if (fd < 0) fd = _open(path, fl | _O_BINARY, _S_IREAD | _S_IWRITE);
        LOG("dos32: open %s -> %d\n", path, fd);
        if (fd < 0) { FAIL(r, errno == ENOENT ? 2 : 5); break; }
        int h = alloc_handle(fd);
        if (h < 0) { FAIL(r, 4); break; }
        SET16(r->eax, h); OK(r); break; }
    case 0x3E: { int h = BX(r);
        if (h < NFILES && fh[h] >= 0 && h > 4) { _close(fh[h]); fh[h] = -1; }
        OK(r); break; }
    case 0x3F: { int h = BX(r);
        uint32_t n = r->rm ? CX(r) : r->ecx, p = dsdx(r);
        if (h <= 4) { SET16(r->eax, 0); OK(r); break; }   /* con, aux, prn: nothing to read */
        if (h >= NFILES || fh[h] < 0) { FAIL(r, 6); break; }
        int got = _read(fh[h], LIN(p), n);
        if (got < 0) { FAIL(r, 5); break; }
        if (mod_n) module_loaded(p, (uint32_t)got);
        r->eax = r->rm ? (r->eax & 0xFFFF0000u) | (uint16_t)got : (uint32_t)got; OK(r); break; }
    case 0x40: { int h = BX(r);
        uint32_t n = r->rm ? CX(r) : r->ecx, p = dsdx(r);
        if (h == 1 || h == 2) { fwrite(LIN(p), 1, n, h == 1 ? stdout : stderr); r->eax = n; OK(r); break; }
        if (h == 3 || h == 4) { r->eax = n; OK(r); break; }   /* aux, prn: nowhere */
        if (h >= NFILES || fh[h] < 0) { FAIL(r, 6); break; }
        int put = n ? _write(fh[h], LIN(p), n) : (_chsize(fh[h], _lseek(fh[h], 0, SEEK_CUR)), 0);
        if (put < 0) { FAIL(r, 5); break; }
        r->eax = r->rm ? (r->eax & 0xFFFF0000u) | (uint16_t)put : (uint32_t)put; OK(r); break; }
    case 0x41: guest_str(dsdx(r), name, sizeof name); host_path(name, path, sizeof path);
        if (on_cd(name) || _unlink(path)) FAIL(r, 2); else OK(r); break;
    case 0x42: { int h = BX(r);
        if (h >= NFILES || fh[h] < 0) { FAIL(r, 6); break; }
        /* The DOS devices (con, aux, prn) seek nowhere. Host fds 3 and 4 are
         * not open, and the CRT aborts on them: a C library's exit flush
         * seeks every stream. */
        if (h <= 4) { SET16(r->eax, 0); SET16(r->edx, 0); OK(r); break; }
        long off = (long)((uint32_t)CX(r) << 16 | DX(r));
        long pos = _lseek(fh[h], off, AL(r));
        if (pos < 0) { FAIL(r, 25); break; }
        SET16(r->eax, pos & 0xFFFF); SET16(r->edx, (uint32_t)pos >> 16); OK(r); break; }
    case 0x43: guest_str(dsdx(r), name, sizeof name); host_path(name, path, sizeof path);
        if (AL(r) == 0) { struct stat st;
            if (stat(path, &st) != 0) { FAIL(r, 2); break; }
            SET16(r->ecx, (st.st_mode & S_IFDIR) ? 0x10 : 0x20); }
        OK(r); break;
    case 0x44:
        if (AL(r) == 0x00) { int h = BX(r);
            SET16(r->edx, h <= 4 ? 0x80D3 : 0x0002); OK(r); }
        else if (AL(r) == 0x08) { SET16(r->eax, 1); OK(r); }
        else { once("int 21h 44h", AL(r), 0); OK(r); }
        break;
    case 0x47: { uint32_t p = ds_ptr(r, r->rm ? (uint16_t)r->esi : r->esi);
        const char* c = cwd[0] == '\\' ? cwd + 1 : cwd;
        size_t i = 0; for (; c[i] && i < 63; i++) R8(p + i) = (uint8_t)c[i];
        R8(p + i) = 0; OK(r); break; }
    case 0x48: {   /* DOS/4GW: a block above 1 MB, BX paragraphs, AX = selector */
        uint32_t size = (uint32_t)BX(r) << 4;
        uint32_t a = arena_alloc(&heap, size, 16);
        if (!a) { FAIL(r, 8); SET16(r->ebx, 0); break; }
        SET16(r->eax, sel_alloc(a, size - 1)); OK(r); break; }
    case 0x49: arena_free(&heap, sel_base(r->es)); OK(r); break;
    case 0x4A: OK(r); break;
    case 0x4B: {   /* exec: the host runs the child (Syndicate's system("intro")) */
        guest_str(dsdx(r), name, sizeof name);
        char tail[130] = "";
        if (!r->rm && AL(r) == 0) {   /* DOS/4GW block: dd env off, dw env sel, dd tail off, dw tail sel */
            uint32_t b = es_ptr(r, r->ebx), t = sel_base(R16(b + 10)) + R32(b + 6);
            uint8_t n = R8(t);
            for (int i = 0; i < n && i < 127; i++) tail[i] = (char)R8(t + 1 + i);
            tail[n < 127 ? n : 127] = 0;
        }
        LOG("dos32: exec %s [%s]\n", name, tail);
        int rc = dos32_on_exec ? dos32_on_exec(name, tail) : -1;
        if (rc < 0) { FAIL(r, 2); break; }
        child_rc = rc; OK(r); break; }
    case 0x4D: SET16(r->eax, child_rc); OK(r); break;
    case 0x4C: exit_code = AL(r); longjmp(exit_jmp, 1);
    case 0x4E: case 0x4F: {
        static intptr_t fhandle = -1;
        static uint16_t fattr;
        struct _finddata_t fd;
        int rc;
        if (AH(r) == 0x4E) {
            guest_str(dsdx(r), name, sizeof name); host_path(name, path, sizeof path);
            if (fhandle != -1) _findclose(fhandle);
            fattr = CX(r);
            if (fattr == 8 && C->cd_label && on_cd(name)) {   /* the volume label: one entry, no files */
                memset(LIN(dta + 0x15), 0, 22);
                R8(dta + 0x15) = 8;
                size_t i = 0, o = 0;
                for (; C->cd_label[i] && i < 11; i++) {       /* as a file's name: 8, a point, 3 */
                    if (i == 8) R8(dta + 0x1E + o++) = '.';
                    R8(dta + 0x1E + o++) = (uint8_t)toupper((uint8_t)C->cd_label[i]);
                }
                R8(dta + 0x1E + o) = 0;
                fhandle = -1;
                OK(r); break;
            }
            fhandle = _findfirst(path, &fd);
            rc = fhandle == -1 ? -1 : 0;
        } else rc = fhandle == -1 ? -1 : _findnext(fhandle, &fd);
        while (rc == 0 && (((fd.attrib & _A_SUBDIR) && !(fattr & 0x10)) || !strcmp(fd.name, ".")))
            rc = _findnext(fhandle, &fd);
        if (rc) { FAIL(r, 18); break; }
        R8(dta + 0x15) = (fd.attrib & _A_SUBDIR) ? 0x10 : 0x20;
        { struct tm* tm = localtime(&fd.time_write);
          R16(dta + 0x16) = tm ? (uint16_t)(tm->tm_hour << 11 | tm->tm_min << 5 | tm->tm_sec / 2) : 0;
          R16(dta + 0x18) = tm ? (uint16_t)((tm->tm_year - 80) << 9 | (tm->tm_mon + 1) << 5 | tm->tm_mday) : 0; }
        R32(dta + 0x1A) = (uint32_t)fd.size;
        { size_t i = 0; for (; fd.name[i] && i < 12; i++) R8(dta + 0x1E + i) = (uint8_t)toupper((uint8_t)fd.name[i]);
          R8(dta + 0x1E + i) = 0; }
        OK(r); break; }
    case 0x56: { char n2[260], p2[600];
        guest_str(dsdx(r), name, sizeof name); host_path(name, path, sizeof path);
        guest_str(es_ptr(r, r->rm ? (uint16_t)r->edi : r->edi), n2, sizeof n2); host_path(n2, p2, sizeof p2);
        if (on_cd(name) || on_cd(n2) || rename(path, p2)) FAIL(r, 5); else OK(r); break; }
    case 0x57: { int h = BX(r);
        if (h >= NFILES || fh[h] < 0) { FAIL(r, 6); break; }
        if (AL(r) == 0) { SET16(r->ecx, 0); SET16(r->edx, (14 << 9) | (1 << 5) | 1); }
        OK(r); break; }
    case 0x62: SET16(r->ebx, r->rm ? 0x10 : SEL_PSP); break;
    case 0xFF: if (AL(r) == 0 && DX(r) == 0x78) { SET8L(r->eax, 1); g_seg_gs = 0; g_gs_base = 0; } break;
    default: once("int 21h", AH(r), AL(r)); FAIL(r, 1); break;
    }
}

/* ---- int 10h ------------------------------------------------------------ */
static void int10(regs_t* r) {
    switch (AH(r)) {
    case 0x00: set_mode(AL(r) & 0x7F, !(AL(r) & 0x80)); break;
    case 0x01: case 0x02: case 0x05: case 0x06: case 0x07: case 0x0B: break;
    case 0x03: SET16(r->edx, 0); SET16(r->ecx, 0x0607); break;
    case 0x08: SET16(r->eax, 0x0720); break;
    case 0x09: case 0x0A: case 0x0E: if (vmode < 4) putchar(AL(r)); break;
    case 0x0F: SET8L(r->eax, vmode < 0x100 ? vmode : 0x13); SET8H(r->eax, 80); SET8H(r->ebx, 0); break;
    case 0x10:
        if (AL(r) == 0x10) { int i = BX(r) & 255; dac[i][0] = DH(r); dac[i][1] = CH(r); dac[i][2] = CL(r); }
        else if (AL(r) == 0x12 || AL(r) == 0x17) {
            uint32_t p = es_ptr(r, r->rm ? DX(r) : r->edx);
            for (int i = 0; i < CX(r); i++)
                for (int c = 0; c < 3; c++) {
                    int k = (BX(r) + i) & 255;
                    if (AL(r) == 0x12) dac[k][c] = R8(p + i * 3 + c) & 63; else R8(p + i * 3 + c) = dac[k][c];
                }
        } else if (AL(r) == 0x15) { int i = BL(r); SET8H(r->edx, dac[i][0]); SET8H(r->ecx, dac[i][1]); SET8L(r->ecx, dac[i][2]); }
        break;
    case 0x11: break;
    case 0x12: if (BL(r) == 0x10) { SET16(r->ebx, 0x0003); SET16(r->ecx, 0x0009); } break;
    case 0x1A: if (AL(r) == 0) { SET8L(r->eax, 0x1A); SET16(r->ebx, 0x0008); } break;
    case 0x4F: {
        uint32_t p = es_ptr(r, r->rm ? (uint16_t)r->edi : r->edi);
        switch (AL(r)) {
        case 0x00: {
            int v2 = R32(p) == 0x32454256;  /* 'VBE2' */
            memset(LIN(p), 0, v2 ? 512 : 256);
            memcpy(LIN(p), "VESA", 4);
            R16(p + 4) = v2 ? 0x0200 : 0x0102;
            /* OEM string and mode list inside the caller's buffer, as far pointers */
            uint32_t seg = r->rm ? r->es : (p >> 4), base = r->rm ? r->es * 16u : (p & ~15u);
            uint32_t oem = p + 0xE0, list = p + 0xC0;
            memcpy(LIN(oem), "dos32", 6);
            R32(p + 6) = (seg << 16) | (oem - base);
            R32(p + 10) = 1;
            R32(p + 14) = (seg << 16) | (list - base);
            R16(p + 18) = VRAM_SIZE >> 16;
            for (int i = 0; i < NVESA; i++) R16(list + i * 2) = vesa_modes[i].mode;
            R16(list + NVESA * 2) = 0xFFFF;
            SET16(r->eax, 0x004F); break; }
        case 0x01: {
            int m = -1;
            for (int i = 0; i < NVESA; i++) if (vesa_modes[i].mode == (CX(r) & 0x1FF)) m = i;
            if (m < 0) { SET16(r->eax, 0x014F); break; }
            memset(LIN(p), 0, 256);
            R16(p + 0) = 0x009B;          /* supported, color, graphics, LFB available */
            R8(p + 2) = 7; R8(p + 3) = 0;
            R16(p + 4) = 64; R16(p + 6) = 64;
            R16(p + 8) = 0xA000; R16(p + 10) = 0;
            R16(p + 16) = vesa_modes[m].w;
            R16(p + 18) = vesa_modes[m].w; R16(p + 20) = vesa_modes[m].h;
            R8(p + 22) = 8; R8(p + 23) = 16; R8(p + 24) = 1; R8(p + 25) = 8;
            R8(p + 26) = 1; R8(p + 27) = 4; R8(p + 29) = 1;
            R32(p + 40) = LFB_VA;
            SET16(r->eax, 0x004F); break; }
        case 0x02: set_mode(BX(r) < 0x100 ? BX(r) & 0x7F : BX(r) & 0x41FF, !(BX(r) & 0x8000)); SET16(r->eax, 0x004F); break;
        case 0x03: SET16(r->ebx, vmode | (vesa_lfb ? 0x4000 : 0)); SET16(r->eax, 0x004F); break;
        case 0x05: if (BH(r) == 0) set_bank(DX(r)); else SET16(r->edx, vbank);
            SET16(r->eax, 0x004F); break;
        case 0x06: {  /* logical scanline length, one byte per pixel in our VBE modes */
            unsigned op = BL(r);
            if (vmode < 0x100 || vh <= 0 || vw <= 0 || op > 3) {
                SET16(r->eax, 0x014F); break;
            }
            uint32_t limit = VRAM_SIZE / vh;
            if (limit > UINT16_MAX) limit = UINT16_MAX;
            uint32_t pitch = op == 3 ? limit : op == 1 ? (uint32_t)vpitch : CX(r);
            if (pitch < (uint32_t)vw || pitch > limit) {
                SET16(r->eax, 0x014F); break;
            }
            if (op == 0 || op == 2) {
                EnterCriticalSection(&video_lock);
                vpitch = (int)pitch;
                LeaveCriticalSection(&video_lock);
            }
            uint32_t lines = VRAM_SIZE / pitch;
            SET16(r->ebx, pitch); SET16(r->ecx, pitch);
            SET16(r->edx, lines > UINT16_MAX ? UINT16_MAX : lines);
            SET16(r->eax, 0x004F); break; }
        case 0x07: SET16(r->eax, 0x004F); SET16(r->ecx, 0); SET16(r->edx, 0); break;
        default: once("int 10h 4Fh", AL(r), 0); SET16(r->eax, 0x014F); break;
        }
        break; }
    default: once("int 10h", AH(r), AL(r)); break;
    }
}

/* ---- int 16h ------------------------------------------------------------ */
static void int16(regs_t* r) {
    switch (AH(r)) {
    case 0x00: case 0x10:
        wait_key();
        SET16(r->eax, kbbuf[kb_r]); kb_r = (kb_r + 1) & 63;
        LOG("dos32: int 16h key %04X\n", AX(r)); break;
    case 0x01: case 0x11:
        dos32_poll();
        if (kb_r == kb_w) r->flags |= ZF; else { r->flags &= ~ZF; SET16(r->eax, kbbuf[kb_r]); }
        break;
    case 0x02: case 0x12: SET8L(r->eax, shift_flags); break;
    case 0x03: break;
    default: once("int 16h", AH(r), 0); break;
    }
}

/* ---- int 33h ------------------------------------------------------------ */
static void mouse_ranges(void) {
    mouse.minx = 0; mouse.miny = 0;
    mouse.maxx = vmode == 0x13 || vmode < 0x13 ? 639 : vw - 1;
    mouse.maxy = vmode == 0x13 || vmode < 0x12 ? 199 : vh - 1;
}

static void int33(regs_t* r) {
    static uint32_t seen[64];
    if (C->log && AX(r) < 64 && !seen[AX(r)]++) LOG("dos32: int 33h ax=%04X first use (0x%08X)\n", AX(r), g_cur_func);
    switch (AX(r)) {
    case 0x00: case 0x21:
        mouse_ranges(); mouse.x = (mouse.maxx + 1) / 2; mouse.y = (mouse.maxy + 1) / 2;
        mouse.shown = 0; mouse.handler = 0; mouse.pending = 0; mouse.mick_x = mouse.mick_y = 0;
        SET16(r->eax, 0xFFFF); SET16(r->ebx, 3); break;
    case 0x01: mouse.shown++; break;
    case 0x02: mouse.shown--; break;
    case 0x03: dos32_poll(); SET16(r->ebx, mouse.buttons); SET16(r->ecx, mouse.x); SET16(r->edx, mouse.y); break;
    case 0x04: mouse.x = CX(r); mouse.y = DX(r); break;
    case 0x05: case 0x06: SET16(r->eax, mouse.buttons); SET16(r->ebx, 0);
        SET16(r->ecx, mouse.x); SET16(r->edx, mouse.y); break;
    case 0x07: mouse.minx = (int16_t)CX(r); mouse.maxx = (int16_t)DX(r);
        if (mouse.minx > mouse.maxx) { int t = mouse.minx; mouse.minx = mouse.maxx; mouse.maxx = t; } break;
    case 0x08: mouse.miny = (int16_t)CX(r); mouse.maxy = (int16_t)DX(r);
        if (mouse.miny > mouse.maxy) { int t = mouse.miny; mouse.miny = mouse.maxy; mouse.maxy = t; } break;
    case 0x0B: dos32_poll(); SET16(r->ecx, mouse.mick_x); SET16(r->edx, mouse.mick_y);
        mouse.mick_x = mouse.mick_y = 0; break;
    case 0x0C: case 0x14:
        mouse.handler = r->edx; mouse.mask = CX(r); mouse.pending = 0;
        LOG("dos32: mouse handler %08X mask %x\n", r->edx, CX(r)); break;
    case 0x0A: case 0x0F: case 0x10: case 0x13: case 0x1A: case 0x1D: break;
    case 0x1B: SET16(r->ebx, 50); SET16(r->ecx, 50); SET16(r->edx, 50); break;
    case 0x24: SET16(r->ebx, 0x0626); SET16(r->ecx, 0x0400); break;
    case 0x31:
        SET16(r->eax, mouse.minx); SET16(r->ebx, mouse.miny);
        SET16(r->ecx, mouse.maxx); SET16(r->edx, mouse.maxy); break;
    default: once("int 33h", AX(r), 0); break;
    }
}

/* ---- int 31h (DPMI) ----------------------------------------------------- */
static void run_int(int n, regs_t* r);

static void int31(regs_t* r) {
    uint32_t edi = r->edi;
    switch (AX(r)) {
    case 0x0000: {
        uint32_t first = 0;
        for (int i = 0; i < CX(r); i++) { uint32_t s = sel_alloc(0, 0); if (!i) first = s; }
        if (!first) { FAIL(r, 0x8011); break; }
        SET16(r->eax, first); OK(r); break; }
    case 0x0001: sel[(BX(r) >> 3) & (NSEL - 1)].used = 0; OK(r); break;
    case 0x0002: SET16(r->eax, sel_alloc((uint32_t)BX(r) << 4, 0xFFFF)); OK(r); break;
    case 0x0003: SET16(r->eax, 8); OK(r); break;
    case 0x0006: { uint32_t b = sel_base(BX(r)); SET16(r->ecx, b >> 16); SET16(r->edx, b); OK(r); break; }
    case 0x0007: sel_set(BX(r), (uint32_t)CX(r) << 16 | DX(r), sel[(BX(r) >> 3) & (NSEL - 1)].limit);
        if ((BX(r) | 7) == (g_seg_es | 7)) g_es_base = sel_base(BX(r));
        if ((BX(r) | 7) == (g_seg_ds | 7)) g_ds_base = sel_base(BX(r));
        if ((BX(r) | 7) == (g_seg_fs | 7)) g_fs_base = sel_base(BX(r));
        if ((BX(r) | 7) == (g_seg_gs | 7)) g_gs_base = sel_base(BX(r));
        OK(r); break;
    case 0x0008: sel[(BX(r) >> 3) & (NSEL - 1)].limit = (uint32_t)CX(r) << 16 | DX(r); OK(r); break;
    case 0x0009: OK(r); break;
    case 0x000A: { uint32_t s = sel_alloc(sel_base(BX(r)), sel[(BX(r) >> 3) & (NSEL - 1)].limit);
        SET16(r->eax, s); OK(r); break; }
    case 0x000B: { uint32_t p = es_ptr(r, edi), s = BX(r), b = sel_base(s), l = sel[(s >> 3) & (NSEL - 1)].limit;
        int g = l > 0xFFFFF; if (g) l >>= 12;
        R16(p) = (uint16_t)l; R16(p + 2) = (uint16_t)b; R8(p + 4) = (uint8_t)(b >> 16);
        R8(p + 5) = 0xF2; R8(p + 6) = (uint8_t)((l >> 16) & 15) | 0x40 | (g ? 0x80 : 0); R8(p + 7) = (uint8_t)(b >> 24);
        OK(r); break; }
    case 0x000C: { uint32_t p = es_ptr(r, edi);
        uint32_t b = R16(p + 2) | (uint32_t)R8(p + 4) << 16 | (uint32_t)R8(p + 7) << 24;
        uint32_t l = R16(p) | (uint32_t)(R8(p + 6) & 15) << 16;
        if (R8(p + 6) & 0x80) l = l << 12 | 0xFFF;
        sel_set(BX(r), b, l); OK(r); break; }
    case 0x0100: {
        uint32_t a = arena_alloc(&conv, (uint32_t)BX(r) << 4, 16);
        if (!a) { FAIL(r, 8); SET16(r->ebx, (uint16_t)(arena_free_bytes(&conv) >> 4)); break; }
        SET16(r->eax, a >> 4); SET16(r->edx, sel_alloc(a, ((uint32_t)BX(r) << 4) - 1)); OK(r); break; }
    case 0x0101: arena_free(&conv, sel_base(DX(r))); sel[(DX(r) >> 3) & (NSEL - 1)].used = 0; OK(r); break;
    case 0x0102: if (arena_resize(&conv, sel_base(DX(r)), (uint32_t)BX(r) << 4, 16) == sel_base(DX(r))) OK(r);
        else FAIL(r, 8); break;
    case 0x0200: SET16(r->ecx, rmvec[BL(r)] >> 16); SET16(r->edx, rmvec[BL(r)]); OK(r); break;
    case 0x0201: rmvec[BL(r)] = (uint32_t)CX(r) << 16 | DX(r); OK(r); break;
    case 0x0202: SET16(r->ecx, SEL_CODE); r->edx = DOS32_HOSTVEC_VA; OK(r); break;
    case 0x0203: OK(r); break;
    case 0x0204: SET16(r->ecx, pmvec[BL(r)].sel); r->edx = pmvec[BL(r)].off; OK(r); break;
    case 0x0205: pmvec[BL(r)].sel = CX(r); pmvec[BL(r)].off = r->edx;
        LOG("dos32: DPMI set vector %02X -> %08X\n", BL(r), r->edx); OK(r); break;
    case 0x0300: case 0x0301: case 0x0302: {
        uint32_t p = es_ptr(r, edi);
        regs_t rr = { 0 };
        rr.edi = R32(p); rr.esi = R32(p + 4); rr.ebp = R32(p + 8); rr.ebx = R32(p + 16);
        rr.edx = R32(p + 20); rr.ecx = R32(p + 24); rr.eax = R32(p + 28); rr.flags = R16(p + 32);
        rr.es = R16(p + 34); rr.ds = R16(p + 36); rr.rm = 1;
        if (AX(r) == 0x0300 && dos32_on_real_int && dos32_on_real_int(BL(r), (dos32_rmregs*)LIN(p))) { OK(r); break; }
        if (AX(r) == 0x0300) run_int(BL(r), &rr);
        else once("DPMI real-mode far call", AX(r), R32(p + 44));
        R32(p) = rr.edi; R32(p + 4) = rr.esi; R32(p + 8) = rr.ebp; R32(p + 16) = rr.ebx;
        R32(p + 20) = rr.edx; R32(p + 24) = rr.ecx; R32(p + 28) = rr.eax; R16(p + 32) = (uint16_t)rr.flags;
        R16(p + 34) = rr.es; R16(p + 36) = rr.ds;
        OK(r); break; }
    case 0x0303: SET16(r->ecx, 0xF000); SET16(r->edx, 0x0100); OK(r); break;
    case 0x0304: OK(r); break;
    case 0x0400: SET16(r->eax, 0x005A); SET16(r->ebx, 0x0005); SET8L(r->ecx, 5); SET16(r->edx, 0x0870); OK(r); break;
    case 0x0500: { uint32_t p = es_ptr(r, edi), fb = arena_free_bytes(&heap);
        for (int i = 0; i < 12; i++) R32(p + i * 4) = 0xFFFFFFFFu;
        R32(p) = fb; R32(p + 4) = fb >> 12; R32(p + 8) = fb >> 12; R32(p + 0xC) = (heap.hi - heap.lo) >> 12;
        R32(p + 0x10) = fb >> 12; R32(p + 0x14) = fb >> 12; R32(p + 0x18) = (heap.hi - heap.lo) >> 12;
        R32(p + 0x1C) = fb >> 12; R32(p + 0x20) = 0;
        OK(r); break; }
    case 0x0501: {
        uint32_t size = (uint32_t)BX(r) << 16 | CX(r), a = arena_alloc(&heap, size, 4096);
        LOG("dos32: DPMI alloc %#x -> %08X\n", size, a);
        if (!a) { FAIL(r, 0x8013); break; }
        SET16(r->ebx, a >> 16); SET16(r->ecx, a); SET16(r->esi, a >> 16); SET16(r->edi, a);
        OK(r); break; }
    case 0x0502: arena_free(&heap, (uint32_t)(uint16_t)r->esi << 16 | (uint16_t)r->edi); OK(r); break;
    case 0x0503: {
        uint32_t a = arena_resize(&heap, (uint32_t)(uint16_t)r->esi << 16 | (uint16_t)r->edi,
                                  (uint32_t)BX(r) << 16 | CX(r), 4096);
        if (!a) { FAIL(r, 0x8013); break; }
        SET16(r->ebx, a >> 16); SET16(r->ecx, a); SET16(r->esi, a >> 16); SET16(r->edi, a); OK(r); break; }
    case 0x0600: case 0x0601: case 0x0602: case 0x0603: case 0x0702: case 0x0703: OK(r); break;
    case 0x0604: SET16(r->ebx, 0); SET16(r->ecx, 4096); OK(r); break;
    case 0x0800: {
        uint32_t phys = (uint32_t)BX(r) << 16 | CX(r);
        uint32_t lin = phys == LFB_VA ? LFB_VA : phys < 0x100000 ? phys : 0;
        if (!lin) { once("DPMI map physical", phys, 0); FAIL(r, 0x8021); break; }
        SET16(r->ebx, lin >> 16); SET16(r->ecx, lin); OK(r); break; }
    case 0x0801: OK(r); break;
    case 0x0900: SET8L(r->eax, g_if); g_if = 0; OK(r); break;
    case 0x0901: SET8L(r->eax, g_if); g_if = 1; OK(r); break;
    case 0x0902: SET8L(r->eax, g_if); OK(r); break;
    case 0x0E00: case 0x0E01: SET16(r->eax, 0); OK(r); break;
    default: once("int 31h", AX(r), 0); FAIL(r, 0x8001); break;
    }
}

/* MSCDEX: one CD drive, D:, whose files are cfg.cd's, or without one the game folder's like every
 * drive's (host_path drops the letter). Enough for a game that checks its CD is in before it runs (Warcraft II), and for its CD
 * audio: the host gives the tracks (dos32_cd_tracks) and plays what is asked (dos32_cd_play). The
 * playing position is kept by the guest clock, at 75 sectors a second. Files are read by sector too
 * (cd_read). Other requests are answered "done" and reported once. */
void (*dos32_cd_play)(int track, uint32_t offset, uint32_t count);
void (*dos32_cd_volume)(int left, int right);
static uint32_t cd_start[101];   /* each track's first sector; [cd_n + 1] is the lead-out */
static int cd_n = 1;
static int cd_playing, cd_paused;
static uint32_t cd_from, cd_end;  /* the play, or the one to resume */
static double cd_t0;

void dos32_cd_tracks(int n, const uint32_t* sectors) {
    if (n > 99) n = 99;
    cd_n = n < 1 ? 1 : n;
    cd_start[1] = 0;
    for (int t = 1; t <= cd_n; t++) cd_start[t + 1] = cd_start[t] + (t <= n ? sectors[t - 1] : 1);
}

static uint32_t cd_msf0(uint32_t f) { return f / 4500 << 16 | f / 75 % 60 << 8 | f % 75; }
static uint32_t cd_msf(uint32_t lba) { return cd_msf0(lba + 150); }
static int cd_track_of(uint32_t lba) { int t = 1; while (t < cd_n && lba >= cd_start[t + 1]) t++; return t; }
static uint32_t cd_pos(void) {
    if (!cd_playing) return cd_from;
    uint32_t p = cd_from + (uint32_t)((gtime() - cd_t0) * 75);
    if (p < cd_end) return p;
    cd_playing = 0; cd_from = cd_end;
    return cd_end;
}
static void cd_start_play(void) {
    int t = cd_track_of(cd_from);
    cd_playing = 1; cd_paused = 0; cd_t0 = gtime();
    if (dos32_cd_play) dos32_cd_play(t, cd_from - cd_start[t], cd_end - cd_from);
}
static void cd_stop(void) {
    if (cd_playing) { cd_from = cd_pos(); cd_playing = 0; cd_paused = 1; }   /* a stop while playing pauses */
    else cd_paused = 0;                                                      /* and a second one resets */
    if (dos32_cd_play) dos32_cd_play(0, 0, 0);
}

static void cd_ioctl_input(uint32_t cb) {
    uint32_t pos;
    int t;
    switch (R8(cb)) {
    case 4: memcpy(LIN(cb + 1), "\0\xFF\1\xFF\2\0\3\0", 8); break;   /* channels 0, 1 at full volume */
    case 6: R32(cb + 1) = 0x00000210u; break;   /* status: door closed, plays audio, Red Book */
    case 9: R8(cb + 1) = 1; break;              /* media changed: no */
    case 10: R8(cb + 1) = 1; R8(cb + 2) = (uint8_t)cd_n; R32(cb + 3) = cd_msf(cd_start[cd_n + 1]); break;
    case 11:
        t = R8(cb + 1);
        if (t < 1 || t > cd_n) t = 1;
        R32(cb + 2) = cd_msf(cd_start[t]);
        R8(cb + 6) = t == 1 ? 0x41 : 0x01;      /* track 1 is the data */
        break;
    case 12:   /* Q channel: where it is playing */
        pos = cd_pos(); t = cd_track_of(pos);
        R8(cb + 1) = t == 1 ? 0x41 : 0x01; R8(cb + 2) = (uint8_t)t; R8(cb + 3) = 1;
        { uint32_t m = cd_msf0(pos - cd_start[t]);   /* within the track, then on the disc */
          R8(cb + 4) = (uint8_t)(m >> 16); R8(cb + 5) = (uint8_t)(m >> 8); R8(cb + 6) = (uint8_t)m; R8(cb + 7) = 0;
          m = cd_msf(pos); R8(cb + 8) = (uint8_t)(m >> 16); R8(cb + 9) = (uint8_t)(m >> 8); R8(cb + 10) = (uint8_t)m; }
        break;
    case 15: cd_pos(); R16(cb + 1) = (uint16_t)cd_paused; R32(cb + 3) = cd_from; R32(cb + 7) = cd_end; break;
    default: once("MSCDEX IOCTL input", R8(cb), 0); break;
    }
}

/* Reads by sector (int 2Fh 150Fh, a file's directory entry, then device request 80h), for a program
 * that streams its CD's files that way (The Need for Speed). There is no disc image, only its files:
 * each one asked for gets sectors of its own, in the order they are asked for.
 * ponytail: the table is not in a save state; a program that both keeps sectors and is restored in a
 * new process needs it there. */
static struct { uint32_t lba, bytes; char* path; } *cd_file;
static int cd_files, cd_fd = -1;

static int cd_file_of(const char* path) {
    struct stat st;
    for (int i = 0; i < cd_files; i++) if (!strcmp(cd_file[i].path, path)) return i;
    if (stat(path, &st) || (st.st_mode & S_IFDIR)) return -1;
    void* more = cd_files % 256 ? cd_file : realloc(cd_file, (cd_files + 256) * sizeof *cd_file);
    char* name = _strdup(path);
    if (!more || !name) { free(name); return -1; }
    cd_file = more;
    int i = cd_files++;
    cd_file[i].lba = i ? cd_file[i - 1].lba + (cd_file[i - 1].bytes + 2047) / 2048 : 32;
    cd_file[i].bytes = (uint32_t)st.st_size;
    cd_file[i].path = name;
    return i;
}

/* n bytes of guest memory the host has: a request's length and address are the program's word. */
static int guest_range(uint32_t a, uint32_t n) {
    return (a <= COMMIT_SIZE && n <= COMMIT_SIZE - a) || (a >= LFB_VA && a - LFB_VA <= VRAM_SIZE && n <= VRAM_SIZE - (a - LFB_VA));
}

static int cd_read(uint32_t lba, uint32_t n, uint32_t to) {   /* n sectors to guest memory; 0 past the files */
    static int open_i = -1;
    int i = 0;
    while (i < cd_files && lba >= cd_file[i].lba + (cd_file[i].bytes + 2047) / 2048) i++;
    if (i == cd_files || lba < cd_file[i].lba || !guest_range(to, n * 2048)) return 0;
    for (; n && i < cd_files; i++) {       /* on into the next files, as on a disc */
        uint32_t at = lba - cd_file[i].lba, k = (cd_file[i].bytes + 2047) / 2048 - at;
        if (k > n) k = n;
        if (!k) continue;
        if (i != open_i) {
            if (cd_fd >= 0) _close(cd_fd);
            cd_fd = _open(cd_file[i].path, _O_RDONLY | _O_BINARY);
            open_i = cd_fd >= 0 ? i : -1;
        }
        int got = cd_fd >= 0 && _lseek(cd_fd, (long)at * 2048, SEEK_SET) >= 0 ? (int)_read(cd_fd, LIN(to), k * 2048) : -1;
        if (got < 0) return 0;
        memset(LIN(to + got), 0, k * 2048 - got);   /* the rest of its last sector */
        lba += k; to += k * 2048; n -= k;
    }
    /* Past the last file asked for: a disc has something there, and a program that reads whole buffers
     * at a file's end takes no notice of it. An error it would. */
    memset(LIN(to), 0, n * 2048);
    return 1;
}

static void cd_dirent(regs_t* r) {         /* CX = drive, CH = 0 (as on the disc); ES:BX path, SI:DI 255 bytes */
    char dos[128] = "D:", path[600];
    uint32_t to = r->rm ? (uint32_t)(uint16_t)r->esi * 16 + (uint16_t)r->edi : r->edi;
    guest_str(es_ptr(r, r->rm ? BX(r) : r->ebx), dos + 2, sizeof dos - 2);
    host_path(dos, path, sizeof path);
    int i = (CX(r) >> 8) ? -1 : cd_file_of(path);
    if (CX(r) >> 8) once("MSCDEX directory entry format", CX(r) >> 8, 0);
    LOG("dos32: CD entry %s -> %d\n", path, i);
    if (i < 0) { FAIL(r, 2); return; }
    uint32_t lba = cd_file[i].lba, len = cd_file[i].bytes;
    const char* name = dos + 2;
    for (const char* p = name; *p; p++) if (*p == '\\' || *p == '/') name = p + 1;
    int nl = (int)strlen(name);
    memset(LIN(to), 0, 33 + nl);
    R8(to) = (uint8_t)((33 + nl + 1) & ~1);
    for (int k = 0; k < 4; k++) {
        R8(to + 2 + k) = R8(to + 9 - k) = (uint8_t)(lba >> 8 * k);
        R8(to + 10 + k) = R8(to + 17 - k) = (uint8_t)(len >> 8 * k);
    }
    R8(to + 28) = R8(to + 31) = 1;
    R8(to + 32) = (uint8_t)nl;
    memcpy(LIN(to + 33), name, nl);
    SET16(r->eax, 1);                      /* ISO 9660 */
    OK(r);
}

static void int2f_cd(regs_t* r) {
    switch (AX(r)) {
    case 0x1500: SET16(r->ebx, 1); SET16(r->ecx, CD_DRIVE); break;
    case 0x1501: {   /* drive device list: subunit 0, and a device header (at 0060:0000, unused low memory) */
        uint32_t p = es_ptr(r, r->rm ? BX(r) : r->ebx), h = 0x600;
        memset(LIN(h), 0, 18);
        R32(h) = 0xFFFFFFFFu;          /* next: none */
        R16(h + 4) = 0xC800;           /* character device, IOCTL supported */
        memcpy(LIN(h + 10), "MSCD001 ", 8);
        R8(h + 20) = CD_DRIVE + 1;     /* drive letter (1 = A:) */
        R8(h + 21) = 1;                /* units */
        R8(p) = 0;
        R32(p + 1) = (h >> 4) << 16;
        break; }
    case 0x150B: SET16(r->eax, CX(r) == CD_DRIVE ? 0x5AD8 : 0); SET16(r->ebx, 0xADAD); break;
    case 0x150C: SET16(r->ebx, 0x0215); break;   /* 2.21: a game sends device requests only from 2.10 */
    case 0x150D: R8(es_ptr(r, r->rm ? BX(r) : r->ebx)) = CD_DRIVE; break;
    case 0x150F: cd_dirent(r); break;
    case 0x1510: {
        uint32_t q = es_ptr(r, r->rm ? BX(r) : r->ebx);
        uint8_t cmd = R8(q + 2);
        uint32_t xfer = R32(q + 14), cb = (xfer >> 16) * 16u + (xfer & 0xFFFF);   /* real-mode far */
        if (getenv("DOS32_CDLOG")) fprintf(stderr, "[cd] req %#x code %#x\n", cmd, (cmd == 3 || cmd == 12) ? R8(cb) : 0);
        if (cmd == 3) cd_ioctl_input(cb);   /* IOCTL input: the control block says what */
        else if (cmd == 12) {               /* IOCTL output: 3, the channels' volume, is the host's; 1, the door's lock, is let be */
            if (R8(cb) == 3 && dos32_cd_volume) dos32_cd_volume(R8(cb + 2), R8(cb + 4));
            if (R8(cb) != 1 && R8(cb) != 3) once("MSCDEX IOCTL output", R8(cb), 0);
        } else if (cmd == 0x84) {           /* play: from a sector (HSG, or Red Book), so many */
            uint32_t s = R32(q + 14), n = R32(q + 18);
            if (R8(q + 13)) s = (s >> 16 & 0xFF) * 4500 + (s >> 8 & 0xFF) * 75 + (s & 0xFF) - 150;
            if (cd_playing) cd_stop();
            cd_from = s; cd_end = s + n;
            if (n) cd_start_play();
            fprintf(stderr, "[cd] play %u +%u (track %d)\n", s, n, cd_track_of(s));
        } else if (cmd == 0x85) cd_stop();
        else if (cmd == 0x88) { if (cd_paused) cd_start_play(); }
        else if (cmd == 0x80) {             /* read long: sectors of the files 150Fh named */
            if (R8(q + 13) || R8(q + 24) || !cd_read(R32(q + 20), R16(q + 18), cb)) {
                once("MSCDEX read", R32(q + 20), R16(q + 18));
                R16(q + 3) = 0x8108;        /* sector not found */
                break;
            }
        } else if (cmd == 0x82 || cmd == 0x83) {}   /* read ahead, seek: nothing to do */
        else once("MSCDEX device request", cmd, 0);
        R16(q + 3) = cd_pos() < cd_end && cd_playing ? 0x0300 : 0x0100;   /* done; busy while it plays */
        break; }
    default: once("int 2Fh (MSCDEX)", AX(r), 0); break;
    }
}

static void int2f(regs_t* r) {
    if (AH(r) == 0x15) { int2f_cd(r); return; }
    switch (AX(r)) {
    case 0x1680: Sleep(0); SET8L(r->eax, 0); break;
    case 0x1600: SET8L(r->eax, 0); break;
    case 0x1687: SET16(r->eax, 0); SET16(r->ebx, 1); SET8L(r->ecx, 4); SET16(r->edx, 0x005A); break;
    default: once("int 2Fh", AX(r), 0); break;
    }
}

static void run_int(int n, regs_t* r) {
    if (C->interrupt && C->interrupt(n, r)) return;
    if (C->log && n != 0x33 && n != 0x16 && !(n == 0x21 && (AH(r) == 0x2C || AH(r) == 0x2A))) LOG("dos32: int %02Xh ax=%04X bx=%04X cx=%04X dx=%04X (0x%08X)\n",
                                             n, AX(r), BX(r), CX(r), DX(r), g_cur_func);
    switch (n) {
    case 0x21: int21(r); break;
    case 0x10: int10(r); break;
    case 0x16: int16(r); break;
    case 0x31: int31(r); break;
    case 0x33: int33(r); break;
    case 0x2F: int2f(r); break;
    case 0x1A:
        if (AH(r) == 0) { uint32_t t = R32(0x46C); SET16(r->ecx, t >> 16); SET16(r->edx, t); SET8L(r->eax, 0); }
        else if (AH(r) == 2 || AH(r) == 4) {   /* the CMOS clock, in BCD: UFO waits for its second to
                                                * turn over to set the DOS time back at exit */
            struct tm t; guest_clock(&t);
#define BCD(v) (uint8_t)(((v) / 10 % 10) << 4 | (v) % 10)
            if (AH(r) == 2) { SET8H(r->ecx, BCD(t.tm_hour)); SET8L(r->ecx, BCD(t.tm_min)); SET8H(r->edx, BCD(t.tm_sec)); SET8L(r->edx, 0); }
            else { SET8H(r->ecx, BCD((t.tm_year + 1900) / 100)); SET8L(r->ecx, BCD(t.tm_year)); SET8H(r->edx, BCD(t.tm_mon + 1)); SET8L(r->edx, BCD(t.tm_mday)); }
#undef BCD
            r->flags &= ~CF;
        }
        break;
    case 0x11: SET16(r->eax, 0x4026); break;
    case 0x12: SET16(r->eax, 640); break;
    case 0x15: r->flags |= CF; SET8H(r->eax, 0x86); break;
    case 0x4B: r->flags |= CF; break;
    case 0x20: exit_code = 0; longjmp(exit_jmp, 1);
    default: once("int", n, AX(r)); break;
    }
}

void dos32_real_int(int n, dos32_rmregs* q) {
    regs_t r = { 0 };
    r.eax = q->eax; r.ebx = q->ebx; r.ecx = q->ecx; r.edx = q->edx; r.esi = q->esi; r.edi = q->edi; r.ebp = q->ebp;
    r.flags = q->flags; r.ds = q->ds; r.es = q->es; r.rm = 1;
    run_int(n, &r);
    q->eax = r.eax; q->ebx = r.ebx; q->ecx = r.ecx; q->edx = r.edx; q->esi = r.esi; q->edi = r.edi; q->ebp = r.ebp;
    q->flags = (uint16_t)r.flags; q->ds = r.ds; q->es = r.es;
}

void recomp_int(int n) {
    /* An int the program hooked itself (some games call their own handlers
     * with int) runs the guest handler. */
    if (vec_hooked(n) && n != 0x21 && n != 0x31 && n != 0x10 && n != 0x33 && n != 0x16) {
        saved_t s; save(&s);
        call_guest(pmvec[n].off, 1);
        uint32_t keep_eax = g_eax, keep_ebx = g_ebx, keep_ecx = g_ecx, keep_edx = g_edx;
        restore(&s);
        g_eax = keep_eax; g_ebx = keep_ebx; g_ecx = keep_ecx; g_edx = keep_edx;
        return;
    }
    regs_t r;
    r.eax = g_eax; r.ebx = g_ebx; r.ecx = g_ecx; r.edx = g_edx;
    r.esi = g_esi; r.edi = g_edi; r.ebp = g_ebp;
    r.flags = recomp_eflags(g_flag_k, g_flag_a, g_flag_b, g_flag_cf, 1);
    r.ds = g_seg_ds; r.es = g_seg_es; r.rm = 0;
    run_int(n, &r);
    g_eax = r.eax; g_ebx = r.ebx; g_ecx = r.ecx; g_edx = r.edx;
    g_esi = r.esi; g_edi = r.edi; g_ebp = r.ebp;
    if (r.es != g_seg_es) recomp_set_seg(0, r.es);
    g_flag_k = FK_EFLAGS; g_flag_a = r.flags; g_flag_b = 0; g_flag_cf = r.flags & 1;
    dos32_poll();
}

/* ---- ports -------------------------------------------------------------- */
static uint32_t port_reads[0x400];
/* Counter 0 now: it counts down to the next tick from when the program set it. */
static uint16_t pit_count(void) {
    double c = (pit_next - gtime()) * 1193182.0, div = pit_div ? pit_div : 65536;   /* 0: half written */
    if (c < 0) c += div * (1 + (uint32_t)(-c / div));      /* the tick is due and not yet delivered */
    return (uint16_t)c;
}

/* The game port. An axis is timed on the program's clock: in its timer's handler that is when the
 * tick was due, not when the host came to it (several overdue ticks run at once), so a program that
 * samples the port on its ticks (Micro Machines 2, every 0.33 ms) reads the same on a busy host.
 * The host's pad thread writes the sticks while the program reads them, as on the real port: float,
 * for no axis to be read half written. */
static struct { volatile int used, on[2], buttons[2]; volatile float x[4]; } joy;   /* x: the four one-shots, seconds */
void dos32_joystick(int n, int connected, double x, double y, int buttons) {
    double a[2] = { x, y };
    n &= 1;
    for (int i = 0; i < 2; i++) {
        double v = a[i] < -1 ? -1 : a[i] > 1 ? 1 : a[i];
        joy.x[n * 2 + i] = (float)(24.2e-6 + 0.011e-6 * 50000.0 * (1.0 + v));
    }
    joy.buttons[n] = buttons & 3; joy.on[n] = connected;
    joy.used = 1;
}
static uint8_t joy_read(void) {
    if (!joy.used) return 0xF0;
    /* A read took the ISA bus a microsecond, and a program that counts its reads has limits that go by it (ESPN
     * Extreme Games: 100 more than the center is right, 50 less is left). A virtual clock's own read takes that. */
    static double next_read;
    if (!dos32_virtual_clock) { while (gtime() < next_read) {} next_read = gtime() + 1e-6; }
    double t = in_irq && in_tick ? tick_due - joy_fired - joy_lost : gtime() - joy_fired;
    uint8_t v = 0;
    for (int i = 0; i < 4; i++) if (!joy.on[i >> 1] || t < joy.x[i]) v |= (uint8_t)(1 << i);
    for (int i = 0; i < 2; i++) v |= (uint8_t)((joy.on[i] ? ~joy.buttons[i] & 3 : 3) << (4 + 2 * i));
    return v;
}

static uint8_t in8(uint32_t port) {
    port_reads[port & 0x3FF]++;
    switch (port) {
    case 0x20: case 0xA0: return pic_read_isr[port >> 7 & 1] ? pic_isr[port >> 7 & 1] : 0;
    case 0x21: return pic_mask[0];
    case 0xA1: return pic_mask[1];
    case 0x40:                 /* counter 0, low byte then high, from the latch or as it runs */
        if (C->pit_read) {
            int second = pit_latch;
            pit_latch ^= 1;
            return C->pit_read(gtime(), pit_div ? pit_div : 65536, second);
        }
        if (!pit_latch) pit_latch = 0x10000 | pit_count();
        if (pit_latch & 0x10000) { pit_latch ^= 0x30000; return (uint8_t)pit_latch; }
        { uint8_t v = (uint8_t)(pit_latch >> 8); pit_latch = 0; return v; }
    case 0x60: kbc_full = 0; return port60;
    case 0x61: return 0x20;
    case 0x64: return kbc_full ? 0x1D : 0x1C;
    case 0x201: return joy_read();
    case 0x3C7: return 3;
    case 0x3C8: return (uint8_t)dac_w;
    case 0x3C9: { uint8_t v = dac[dac_r][dac_rc]; if (++dac_rc == 3) { dac_rc = 0; dac_r = (dac_r + 1) & 255; } return v; }
    case 0x3C5: return seq[seq_idx & 7];
    case 0x3CF: return gc[gc_idx & 15];
    case 0x3D5: return crtc_idx < sizeof crtc ? crtc[crtc_idx] : 0xFF;
    case 0x3DA: case 0x3BA: {
        int v = retrace();
        attr_data = 0;
        if (++spin > 200) { spin = 0; dos32_poll(); SwitchToThread(); }
        return v ? 0x09 : 0x00; }
    }
    uint8_t dv;
    if (dos32_port_in && dos32_port_in(port, &dv)) return dv;   /* an emulated device's (sb.c) */
    if ((port >= 0x220 && port <= 0x22F) || (port >= 0x330 && port <= 0x331) || (port >= 0x388 && port <= 0x38B))
        return 0xFF;    /* no sound card on the bus */
    once("in", port, 0);
    return 0xFF;
}

static void out8(uint32_t port, uint8_t v) {
    switch (port) {
    case 0x201:                                          /* any value: the one-shots start */
        joy_fired = gtime(), joy_lost = 0;
        if (in_tick && joy_fired > pit_next) joy_fired = pit_next;   /* a late tick: not after the next one */
        return;
    case 0x20: case 0xA0:
        if ((v & 0x1A) == 0x0A) pic_read_isr[port >> 7 & 1] = v & 1;   /* OCW3: what a read gives */
        return;
    case 0x21: pic_mask[0] = v; return;
    case 0xA1: pic_mask[1] = v; return;
    case 0x43: pit_mode_byte = v; pit_lohi = 0;
        if (!(v & 0xC0)) pit_latch = (C->pit_read || (v & 0x30)) ? 0 : 0x10000 | pit_count();
        return;
    case 0x40:
        if (!pit_lohi) { pit_div = (pit_div & 0xFF00) | v; pit_lohi = 1; }
        else {
            pit_div = (pit_div & 0xFF) | (uint32_t)v << 8; pit_lohi = 0;
            if (!pit_div) pit_div = 65536;
            pit_next = gtime() + pit_div / 1193182.0;
            LOG("dos32: PIT %.1f Hz\n", 1193182.0 / pit_div);
        }
        return;
    case 0x60:                         /* a command to the keyboard; only a reset is answered: ACK, self-test passed */
        if (v == 0xFF) {
            EnterCriticalSection(&input_lock);
            scq[scq_w++ & 255] = 0xFA; scq[scq_w++ & 255] = 0xAA;
            LeaveCriticalSection(&input_lock);
        }
        return;
    case 0x61: case 0x64: case 0x80: return;
    case 0x3C6: return;
    case 0x3C7: dac_r = v; dac_rc = 0; return;
    case 0x3C8: dac_w = v; dac_c = 0; return;
    case 0x3C9: dac[dac_w][dac_c] = v & 63; if (++dac_c == 3) { dac_c = 0; dac_w = (dac_w + 1) & 255; } return;
    case 0x3C4: seq_idx = v; return;
    case 0x3C5:
        if ((seq_idx & 7) == 2 && MODEX && !LATCHED12) { modex_flush(); seq[2] = v; modex_show(lowest(v & 15)); return; }
        if ((seq_idx & 7) == 4 && vmode == 0x13 && ((seq[4] ^ v) & 8)) {
            if (!(v & 8)) { memset(vram, 0, 0x40000); xw = 0; memset(LIN(0xA0000), 0, 0x10000); }
            LOG("dos32: VGA %s\n", v & 8 ? "chained" : "unchained (mode X)");
        }
        seq[seq_idx & 7] = v;
        if ((seq_idx & 7) == 4) crtc_geometry();
        return;
    case 0x3CE: gc_idx = v; return;
    case 0x3CF:
        if ((gc_idx & 15) == 4 && MODEX && !LATCHED12 && (v & 3) != xw) { gc[4] = v; modex_show(v & 3); return; }
        gc[gc_idx & 15] = v; return;
    case 0x3D4: crtc_idx = v; return;
    case 0x3D5:
        if (crtc_idx >= sizeof crtc) return;   /* no extended SVGA registers */
        crtc[crtc_idx] = v;
        if (crtc_idx < 0x13 && crtc_idx != 0x0C && crtc_idx != 0x0D) crtc_geometry();
        return;
    case 0x3C0:
        if (!attr_data) attr_idx = v & 31; else if (attr_idx == 0x13) {
            attr_pan = v & 15;
            attr_data = 0;                /* first: the hook may look at the screen */
            if (retrace()) pan_late = PAN_WAIT;
            if (pic_due) picture();
            return;
        } else if (attr_idx == 0x10) attr_mode = v;
        attr_data ^= 1;
        return;
    case 0x3C2: misc_out = v; crtc_geometry(); return;
    case 0x3B4: case 0x3B5: return;
    }
    if (dos32_port_out && dos32_port_out(port, v)) return;
    if ((port >= 0x220 && port <= 0x22F) || (port >= 0x330 && port <= 0x331) || (port >= 0x388 && port <= 0x38B))
        return;
    once("out", port, v);
}

uint8_t  recomp_in8(uint32_t port) { return in8(port); }
uint16_t recomp_in16(uint32_t port) { return (uint16_t)(in8(port) | in8(port + 1) << 8); }
uint32_t recomp_in32(uint32_t port) { return recomp_in16(port) | (uint32_t)recomp_in16(port + 2) << 16; }
void recomp_out8(uint32_t port, uint8_t v) { out8(port, v); }
/* A 16-bit out to a VGA index port writes the index and then its data. */
void recomp_out16(uint32_t port, uint16_t v) { out8(port, (uint8_t)v); out8(port + 1, (uint8_t)(v >> 8)); }
void recomp_out32(uint32_t port, uint32_t v) { recomp_out16(port, (uint16_t)v); recomp_out16(port + 2, (uint16_t)(v >> 16)); }

void recomp_ins(uint32_t port, uint32_t va, int size, uint32_t count, int dir) {
    for (uint32_t i = 0; i < count; i++, va += dir * size)
        for (int b = 0; b < size; b++) R8(va + b) = in8(port);
}
void recomp_outs(uint32_t port, uint32_t va, int size, uint32_t count, int dir) {
    for (uint32_t i = 0; i < count; i++, va += dir * size)
        for (int b = 0; b < size; b++) out8(port + (size == 2 ? b : 0), R8(va + b));
}

void recomp_cli(void) { g_if = 0; }
void recomp_sti(void) { g_if = 1; dos32_poll(); }
uint32_t recomp_get_if(void) { return g_if ? 0x200u : 0; }
void recomp_set_if(uint32_t on) { if (on) recomp_sti(); else g_if = 0; }
void recomp_hlt(void) { Sleep(1); dos32_poll(); }

/* ---- crashes ------------------------------------------------------------ */
/* A fault in lifted code is a guest fault: name the guest address, the lifted
 * function and the indirect calls that led there, then stop. */
/* DOS32_BREAK=addr[,len]: a hardware write watchpoint on guest memory. Each
 * write logs the lifted function that made it and the new value. The guest
 * thread cannot set its own debug registers, so a helper thread suspends it
 * and sets them. */
/* The report, whatever the system: the guest address, the registers, the
 * indirect calls that led there and the top of the guest's stack. access: 0
 * no address, 1 read, 2 write, -1 an address of unknown kind. */
static void fault_report(const char* what, uintptr_t a, int access) {
    fprintf(stderr, "\ndos32: guest fault %s in sub_%08X", what, g_cur_func);
    if (access) {
        if (a - (uintptr_t)M < 0x100000000ull) fprintf(stderr, " at guest %08X", (uint32_t)(a - (uintptr_t)M));
        else fprintf(stderr, " at host %p", (void*)a);
        if (access > 0) fprintf(stderr, " (%s)", access == 2 ? "write" : "read");
    }
    fprintf(stderr, "\n  eax=%08X ebx=%08X ecx=%08X edx=%08X esi=%08X edi=%08X ebp=%08X esp=%08X\n",
            g_eax, g_ebx, g_ecx, g_edx, g_esi, g_edi, g_ebp, g_esp);
    fprintf(stderr, "  last indirect calls (newest first):\n");
    for (int i = 1; i <= 12 && i <= (int)g_icall_trace_idx; i++) {
        uint32_t k = (g_icall_trace_idx - i) & (ICALL_TRACE_SIZE - 1);
        fprintf(stderr, "    %08X from %08X\n", g_icall_trace[k], g_icall_from[k]);
    }
    fprintf(stderr, "  guest stack:");
    for (int i = 0; i < 16; i++) {
        uint32_t v = g_esp + i * 4;
        if (v - 0x1000u < COMMIT_SIZE - 0x1000u) fprintf(stderr, "%s%08X", i % 8 ? " " : "\n    ", R32(v));
    }
    fprintf(stderr, "\n");
    fflush(stderr);
}

#ifdef _WIN32
static uint32_t brk_va;
static HANDLE brk_thread;
static DWORD WINAPI set_watchpoint(LPVOID p) {
    (void)p;
    CONTEXT ctx = { 0 };
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    SuspendThread(brk_thread);
    GetThreadContext(brk_thread, &ctx);
    ctx.Dr0 = (DWORD_PTR)LIN(brk_va);
    ctx.Dr7 = 1 | (1u << 16) | (1u << 18);   /* L0, break on write, 2 bytes */
    SetThreadContext(brk_thread, &ctx);
    ResumeThread(brk_thread);
    return 0;
}

static LONG CALLBACK on_fault(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_SINGLE_STEP && brk_va) {
        fprintf(stderr, "dos32: write %08X = %04X in sub_%08X (esp %08X, ret %08X)\n", brk_va, R16(brk_va),
                g_cur_func, g_esp, R32(g_esp));
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_INT_DIVIDE_BY_ZERO &&
        code != EXCEPTION_ILLEGAL_INSTRUCTION && code != EXCEPTION_STACK_OVERFLOW &&
        code != EXCEPTION_INT_OVERFLOW)
        return EXCEPTION_CONTINUE_SEARCH;
    char what[16];
    int av = code == EXCEPTION_ACCESS_VIOLATION;
    snprintf(what, sizeof what, "%08lX", code);
    fault_report(what, av ? (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1] : 0,
                 av ? (ep->ExceptionRecord->ExceptionInformation[0] ? 2 : 1) : 0);
    TerminateProcess(GetCurrentProcess(), 3);
    return EXCEPTION_CONTINUE_SEARCH;
}

/* On the guest thread, before it runs anything. */
static void watch_faults(void) {
    timeBeginPeriod(1);
    AddVectoredExceptionHandler(1, on_fault);
    if (getenv("DOS32_BREAK")) {
        brk_va = strtoul(getenv("DOS32_BREAK"), NULL, 16);
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &brk_thread, 0, FALSE,
                        DUPLICATE_SAME_ACCESS);
        WaitForSingleObject(CreateThread(NULL, 0, set_watchpoint, NULL, 0, NULL), INFINITE);
    }
}
#elif !defined(__unix__) && !defined(__APPLE__)
/* No signals to catch faults with (a console): a fault is the host's own. */
static void watch_faults(void) {}
#else
static void on_signal(int sig, siginfo_t* si, void* uc) {
    int access = sig == SIGSEGV || sig == SIGBUS ? -1 : 0;
#if defined(__x86_64__) && defined(REG_ERR)
    if (access) access = (((ucontext_t*)uc)->uc_mcontext.gregs[REG_ERR] & 2) ? 2 : 1;
#else
    (void)uc;
#endif
    fault_report(strsignal(sig), (uintptr_t)si->si_addr, access);
    _exit(3);
}

/* On the guest thread, before it runs anything: an alternate signal stack,
 * so overflowing the host's stack (deep guest recursion) is reported too.
 * ponytail: no DOS32_BREAK watchpoint here; it sets the debug registers
 * through Windows. */
static void watch_faults(void) {
    static char alt[64 * 1024];
    stack_t ss = { .ss_sp = alt, .ss_size = sizeof alt };
    sigaltstack(&ss, NULL);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_signal;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    int sigs[] = { SIGSEGV, SIGBUS, SIGFPE, SIGILL };
    for (int i = 0; i < 4; i++) sigaction(sigs[i], &sa, NULL);
    if (getenv("DOS32_BREAK")) fprintf(stderr, "dos32: DOS32_BREAK is Windows only\n");
}
#endif

/* ---- start -------------------------------------------------------------- */
static void put_str(uint32_t at, const char* s) { while (*s) R8(at++) = (uint8_t)*s++; R8(at) = 0; }

/* ---- save states -------------------------------------------------------- */
/* Everything the program can see: its registers, the host's tables for it
 * (selectors, vectors, the heaps, the video and timer chips), and memory up
 * to the top of the heap plus video memory, with all-zero pages left out.
 * Host-side things are not in it: guest time runs on, input queues start
 * empty, and open files stay as they are now. */
#define STATE_VARS(X) \
    X(g_eax) X(g_ecx) X(g_edx) X(g_esp) X(g_ebx) X(g_esi) X(g_edi) X(g_ebp) \
    X(g_st) X(g_fp_top) X(g_fpu_cw) X(g_mm) X(g_flag_k) X(g_flag_a) X(g_flag_b) X(g_flag_cf) \
    X(g_seg_cs) X(g_seg_ds) X(g_seg_es) X(g_seg_fs) X(g_seg_gs) X(g_seg_ss) \
    X(g_fs_base) X(g_gs_base) X(g_es_base) X(g_cs_base) X(g_ds_base) X(mod_load) \
    X(sel) X(heap) X(conv) X(pmvec) X(rmvec) X(pic_mask) \
    X(pit_div) X(pit_latch) X(pit_lohi) X(pit_mode_byte) X(shift_flags) \
    X(vmode) X(vw) X(vh) X(vpitch) X(vesa_lfb) X(vbank) \
    X(dac) X(dac_w) X(dac_r) X(dac_c) X(dac_rc) \
    X(seq_idx) X(seq) X(crtc_idx) X(crtc) X(gc_idx) X(gc) X(cwd) X(dta) X(mouse)
#define STATE_SIZE_OF(v) + sizeof(v)
static const uint32_t state_size = 0 STATE_VARS(STATE_SIZE_OF);
static uint32_t snapshot_size(void) {
    return state_size + (C->planar_vga ? sizeof vga_latch : 0);
}
#define STATE_PAGE 4096u
static char* run_frame;          /* dos32_run's frame: host stack depth is measured from it */

/* Where the host's call stack was when the caller called us, as a depth
 * below dos32_run: the same at the same place in the program from run to run,
 * unlike the address itself (Windows moves a thread's stack about). */
#define STACK_DEPTH() ((uint32_t)(run_frame - (char*)_AddressOfReturnAddress()))

static int pages_out(FILE* f, const uint8_t* p, uint32_t bytes) {
    static const uint8_t zero[STATE_PAGE];
    for (uint32_t o = 0; o < bytes; o += STATE_PAGE) {
        uint8_t used = memcmp(p + o, zero, STATE_PAGE) != 0;
        if (fwrite(&used, 1, 1, f) != 1 || (used && fwrite(p + o, STATE_PAGE, 1, f) != 1)) return 0;
    }
    return 1;
}

static int pages_in(FILE* f, uint8_t* p, uint32_t bytes) {
    for (uint32_t o = 0; o < bytes; o += STATE_PAGE) {
        uint8_t used;
        if (fread(&used, 1, 1, f) != 1) return 0;
        if (!used) memset(p + o, 0, STATE_PAGE);
        else if (fread(p + o, STATE_PAGE, 1, f) != 1) return 0;
    }
    return 1;
}

int dos32_state_save(const char* path, uint32_t where) {
    FILE* f = fopen(path, "wb");
    if (!f) return -1;
    uint32_t head[5] = { 0x53323344u /* "D32S" */, 1, snapshot_size(), where, STACK_DEPTH() };
    int ok = fwrite(head, sizeof head, 1, f) == 1;
#define STATE_OUT(v) ok = ok && fwrite(&(v), sizeof(v), 1, f) == 1;
    STATE_VARS(STATE_OUT)
    if (C->planar_vga) { STATE_OUT(vga_latch) }
    EnterCriticalSection(&video_lock);
    ok = ok && pages_out(f, M, HEAP_HI) && pages_out(f, LIN(LFB_VA), VRAM_SIZE) && pages_out(f, vram, VRAM_SIZE);
    LeaveCriticalSection(&video_lock);
    if (fclose(f) != 0) ok = 0;
    if (!ok) remove(path);
    return ok ? 0 : -1;
}

int dos32_state_load(const char* path, uint32_t where) {
    FILE* f = fopen(path, "rb");
    if (!f) return -1;
    uint32_t head[5], esp_now = g_esp, esp_then, depth = STACK_DEPTH();
    if (fread(head, sizeof head, 1, f) != 1 || head[0] != 0x53323344u || head[1] != 1 || head[2] != snapshot_size()) {
        fclose(f); return -1;
    }
    /* Saved at a different place in the program (or the host's own call
     * stack is a different depth there): the lifted code above the hook
     * would return into frames that are not the ones the state expects. */
    fseek(f, sizeof head + 12, SEEK_SET);   /* g_esp, the fourth of STATE_VARS */
    if (fread(&esp_then, 4, 1, f) != 1) { fclose(f); return -1; }
    if (head[3] != where || head[4] != depth || esp_then != esp_now) { fclose(f); return -2; }
    fseek(f, sizeof head, SEEK_SET);
    EnterCriticalSection(&input_lock);
    EnterCriticalSection(&video_lock);
    int ok = 1;
#define STATE_IN(v) ok = ok && fread(&(v), sizeof(v), 1, f) == 1;
    STATE_VARS(STATE_IN)
    if (C->planar_vga) { STATE_IN(vga_latch) }
    ok = ok && pages_in(f, M, HEAP_HI) && pages_in(f, LIN(LFB_VA), VRAM_SIZE) && pages_in(f, vram, VRAM_SIZE);
    scq_r = scq_w = 0; kb_r = kb_w = 0;
    mouse.pending = 0; mouse.rdx = mouse.rdy = 0;
    crtc_geometry();                 /* the retrace rate is not in the state */
    LeaveCriticalSection(&video_lock);
    LeaveCriticalSection(&input_lock);
    fclose(f);
    if (!ok) { fprintf(stderr, "dos32: %s is cut short; the program's memory is now half loaded\n", path); dos32_quit = 1; }
    return ok ? 0 : -1;
}

/* A second run starts where the first did: the machine as it was before the
 * first program touched it (STATE_VARS at their initial values, fresh memory,
 * no open files). Guest time runs on, so the host's frame clock never steps
 * back. The locks are held, as the platform layer may be reading the screen. */
static uint8_t* power_on;

static void reset_machine(void) {
    EnterCriticalSection(&input_lock);
    EnterCriticalSection(&video_lock);
    const uint8_t* p = power_on;
#define STATE_RESET(v) memcpy(&(v), p, sizeof(v)); p += sizeof(v);
    STATE_VARS(STATE_RESET)
    for (int i = 5; i < NFILES; i++) if (fh[i] >= 0) _close(fh[i]);
#if defined(DOS32_SMALL_HOST)
    /* the block is kept for the next program; run clears it */
#elif defined(_WIN32)
    VirtualFree(M, 0, MEM_RELEASE);
    M = NULL;
#else
    munmap(M, 0x100000000ull);
    M = NULL;
#endif
    free(vram);
    vram = NULL;
    g_if = 1; in_irq = 0;
    scq_r = scq_w = 0; kb_r = kb_w = 0; port60 = 0; kbc_full = 0;
    spin = 0; exit_code = 0; frame_hz = 70.0; misc_out = 0x63; attr_pan = 0; attr_mode = 0x41; attr_data = 0; pan_late = pic_due = 0;
    memset(port_reads, 0, sizeof port_reads);
    LeaveCriticalSection(&video_lock);
    LeaveCriticalSection(&input_lock);
}

int dos32_run(const dos32_config* cfg) {
    uint32_t first = cfg->conv_segment ? cfg->conv_segment * 16u : CONV_LO;
    if (first < 0x1000 || first >= CONV_HI) {
        fprintf(stderr, "dos32: invalid conventional memory segment %04X\n", cfg->conv_segment);
        return 255;
    }
    char frame;
    run_frame = &frame;
    C = cfg;
    dispatch = cfg->dispatch ? cfg->dispatch : recomp_dispatch_table;
    dispatch_n = cfg->dispatch ? cfg->dispatch_count : recomp_dispatch_count;
    mods = cfg->modules; mod_n = cfg->module_count < DOS32_MAX_MODULES ? cfg->module_count : DOS32_MAX_MODULES;
    memset(mod_load, 0, sizeof mod_load); g_cs_base = 0;
    int again = power_on != NULL;
    if (!again) {
        InitializeCriticalSection(&input_lock);
        InitializeCriticalSection(&video_lock);
        uint8_t* p = power_on = malloc(state_size);
#define STATE_KEEP(v) memcpy(p, &(v), sizeof(v)); p += sizeof(v);
        STATE_VARS(STATE_KEEP)
    } else reset_machine();
    conv.lo = first;

    /* 4 GB of address space, so every 32-bit guest address is ours; only what
     * is used is committed. */
#if defined(DOS32_SMALL_HOST)
    if (!M) M = malloc(DOS32_MEM);
    if (!M) { fprintf(stderr, "dos32: cannot allocate %u bytes of guest memory\n", DOS32_MEM); return 255; }
    memset(M, 0, DOS32_MEM);
#elif defined(_WIN32)
    M = VirtualAlloc(NULL, 0x100000000ull, MEM_RESERVE, PAGE_NOACCESS);
    if (!M || !VirtualAlloc(M, COMMIT_SIZE, MEM_COMMIT, PAGE_READWRITE) ||
        !VirtualAlloc(M + LFB_VA, VRAM_SIZE, MEM_COMMIT, PAGE_READWRITE)) {
        fprintf(stderr, "dos32: cannot reserve guest memory (%lu)\n", GetLastError());
        return 255;
    }
#else
    M = mmap(NULL, 0x100000000ull, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (M == MAP_FAILED || mprotect(M, COMMIT_SIZE, PROT_READ | PROT_WRITE) ||
        mprotect(M + LFB_VA, VRAM_SIZE, PROT_READ | PROT_WRITE)) {
        fprintf(stderr, "dos32: cannot reserve guest memory (%s)\n", strerror(errno));
        return 255;
    }
#endif
    g_mem_base = (ptrdiff_t)M;
    vram = calloc(1, VRAM_SIZE);
    memcpy(LIN(cfg->image_base), cfg->image, cfg->image_size);
#ifdef DOS32_SMALL_HOST
    /* Every byte counts here: the heap starts just past the program. */
    {
        uint32_t end = (cfg->image_base + cfg->image_size + 0xFFFFu) & ~0xFFFFu;
        heap.lo = end > 0x00100000u ? end : 0x00100000u;
    }
#endif

    /* Selectors: flat code and data, the PSP, the environment, and 0040h on the BIOS data
     * area, as DOS/4GW gives it (Miles' AIL/32 drivers read the CRTC port through it). */
    sel_set(SEL_CODE, 0, 0xFFFFFFFFu);
    sel_set(SEL_DATA, 0, 0xFFFFFFFFu);
    sel_set(SEL_PSP, 0x100, 0xFF);
    sel_set(SEL_ENV, 0, 0x7F);
    sel_set(SEL_BIOS, 0x400, 0xFFFF);
    for (int i = 0; i < 256; i++) { pmvec[i].sel = SEL_CODE; pmvec[i].off = DOS32_HOSTVEC_VA + i; }

    /* Low memory (see the top of this file). */
    uint32_t e = 0;
    put_str(e, "PATH=C:\\"); e += 9;
    put_str(e, "DOS4G=QUIET"); e += 12;
    put_str(e, "COMSPEC=C:\\COMMAND.COM"); e += 23;   /* system() runs it: dos32_on_exec */
    if (cfg->env) { put_str(e, cfg->env); e += (uint32_t)strlen(cfg->env) + 1; }
    R8(e++) = 0;
    R16(e) = 1; e += 2;
    put_str(e, cfg->progname); e += (uint32_t)strlen(cfg->progname) + 1;
    if (e > 0x80) { fprintf(stderr, "dos32: environment longer than 128 bytes\n"); return 255; }
    R16(0x100) = 0x20CD;
    R16(0x100 + 0x2C) = SEL_ENV;
    {
        size_t n = strlen(cfg->args);
        if (n > 126) n = 126;
        for (uint32_t base = 0x80; base <= 0x180; base += 0x100) {
            R8(base) = (uint8_t)(n + 1);
            R8(base + 1) = ' ';
            memcpy(LIN(base + 2), cfg->args, n);
            R8(base + 2 + n) = 13;
            R8(base) = (uint8_t)(n + 1);
        }
    }
    R16(0x463) = 0x3D4;     /* BIOS: CRTC base */
    R8(0x449) = 3;          /* BIOS: video mode */
    R16(0x44A) = 80;        /* text columns, page size and last row */
    R16(0x44C) = 4096;
    R8(0x484) = 24;
    R16(0x485) = 16;

    for (int i = 0; i < NFILES; i++) fh[i] = i <= 4 ? i : -1;
    snprintf(cwd, sizeof cwd, "%s", cfg->cwd);
    mouse_ranges();
    if (!again) last_real = now_s();
    pit_latch = 0;
    pit_next = bios_next = gtime() + 65536 / 1193182.0;
    recomp_yield_hook = yield_hook;

    g_esp = cfg->stack;
    g_seg_cs = SEL_CODE; g_seg_ds = g_seg_ss = SEL_DATA;
    recomp_set_seg(0, SEL_PSP);
    recomp_set_seg(4, 0);
    recomp_set_seg(5, 0);
    g_flag_k = FK_EFLAGS; g_flag_a = 0x202;
    push32(RECOMP_RETADDR);

    if (!again) watch_faults();
    recomp_func_t entry = recomp_lookup(cfg->entry);
    if (!entry) { fprintf(stderr, "dos32: entry 0x%08X not lifted\n", cfg->entry); return 255; }
    if (!setjmp(exit_jmp)) {
        entry();
        fprintf(stderr, "dos32: program returned from its entry point\n");
    }
    if (C->log)
        for (int i = 0; i < 0x400; i++)
            if (port_reads[i]) fprintf(stderr, "dos32: port %03X read %u times%c", i, port_reads[i], 10);
    fflush(stdout);
    return exit_code;
}

/* For a host's debug command: the VGA's state, and what holds interrupts back. */
void dos32_vga_dump(void) {
    int dn = 0, pn[4] = { 0 };
    for (int i = 0; i < 256; i++) dn += dac[i][0] | dac[i][1] | dac[i][2] ? 1 : 0;
    for (int p = 0; p < 4; p++) for (int i = 0; i < 0x10000; i++) pn[p] += PLANE(p)[i] != 0;
    printf("[vga] mode %02X start %04X seq2 %X seq4 %X gc5 %X xw %d dac %d planes %d %d %d %d\n", vmode,
           crtc[0x0C] << 8 | crtc[0x0D], seq[2], seq[4], gc[5], xw, dn, pn[0], pn[1], pn[2], pn[3]);
    printf("[irq] if %d, in an irq %d, PIC mask %02X %02X, IRQ 0 %s, IRQ 1 %s, mouse %d,%d handler %08X\n", g_if, in_irq,
           pic_mask[0], pic_mask[1], vec_hooked(8) ? "hooked" : "-", vec_hooked(9) ? "hooked" : "-", mouse.x, mouse.y,
           mouse.handler);
}
