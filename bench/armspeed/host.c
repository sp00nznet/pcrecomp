/* The bench's host: the runtime half of a game reduced to what lifted code
 * needs. `host` times every kernel once and prints "name ns result";
 * `host spin` runs the spin tests. */
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include "recomp_types.h"
#include "guest_image.h"

#ifdef RECOMP_X87_RING
double g_stbuf[X87_RING]; int64_t g_sti64buf[X87_RING];
void recomp_x87_recentre(void) { abort(); }
#endif
RECOMP_DEFINE_REGS;
double g_st[8]; int g_fp_top; uint16_t g_fpu_cw = 0x027F;
uint16_t g_seg_cs, g_seg_ds, g_seg_es, g_seg_fs, g_seg_gs, g_seg_ss;
uint64_t g_mm[8]; xmm_t g_xmm[8]; uint32_t g_mxcsr = 0x1F80;
uint32_t g_fs_base, g_gs_base, g_es_base, g_cs_base, g_ds_base, g_ss_base;
ptrdiff_t g_mem_base;
uint32_t g_icall_trace[ICALL_TRACE_SIZE], g_icall_from[ICALL_TRACE_SIZE], g_icall_trace_idx, g_icall_count;
void recomp_dump_trace(const char *w) { (void)w; }
recomp_func_t recomp_lookup_manual(uint32_t va) { (void)va; return 0; }
recomp_func_t recomp_lookup_import(uint32_t va) { (void)va; return 0; }
recomp_func_t recomp_lookup(uint32_t va) {
    uint32_t lo = 0, hi = recomp_dispatch_count;
    while (lo < hi) {
        uint32_t m = (lo + hi) / 2;
        if (recomp_dispatch_table[m].address == va) return recomp_dispatch_table[m].func;
        if (recomp_dispatch_table[m].address < va) lo = m + 1; else hi = m;
    }
    return 0;
}
static int is_import(uint32_t va) { (void)va; return 0; }
static void yield(void) { }

#define STACK 0x00300000u
#define FLAG  0x00200000u
static uint32_t call(uint32_t va, uint32_t a, uint32_t b) {
    g_esp = STACK;
    MEM32(g_esp + 4) = a; MEM32(g_esp + 8) = b;
    recomp_lookup(va)();
    return g_eax;
}

uint32_t g_init(void);
#define KERNELS(X) X(intloop, 300) X(copy, 3000) X(blit, 24000) X(calls, 20000) X(virtual, 100000) X(flags, 400) X(unpack, 800) X(x87, 4000) X(sse, 4000)
#define DECL(n, c) uint32_t k_##n(uint32_t);
KERNELS(DECL)
static const struct { const char *name; uint32_t va, n; uint32_t (*native)(uint32_t); int fp; } K[] = {
#define ROW(n, c) { #n, VA_k_##n, c, k_##n, #n[0] == 'x' || #n[1] == 's' },
    KERNELS(ROW)
};

static uint64_t ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
static void *setter(void *late) {
    usleep(late ? 200000 : 50000);
    __atomic_store_n((uint32_t *)ADDR(FLAG), 42u, __ATOMIC_SEQ_CST);
    return 0;
}
static void hung(int s) { (void)s; if (write(1, "HANG\n", 5)) { } _exit(1); }

int main(int argc, char **argv) {
#ifdef RECOMP_MEM_BASE
    void *at = (void *)(uintptr_t)RECOMP_MEM_BASE;
#else
    void *at = 0;
#endif
    unsigned char *mem = mmap(at, 1ull << 32, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
    if (mem == MAP_FAILED || (at && mem != at)) { perror("mmap"); return 2; }
    g_mem_base = (ptrdiff_t)mem;
    memcpy(mem + GUEST_BASE, guest_image, sizeof guest_image);
    recomp_is_import = is_import;
    if (argc > 1 && !strcmp(argv[1], "spin")) {
        /* no yield hook: nothing but the loop itself makes it look again */
        const uint32_t va[] = { VA_t_spin, VA_t_spin_call, VA_t_spin_work };
        signal(SIGALRM, hung);
        for (int i = 0; i < 3; i++) {
            pthread_t t;
            MEM32(FLAG) = 0; MEM32(FLAG + 4) = 0;
            alarm(5);
            pthread_create(&t, 0, setter, i ? mem : 0);
            uint32_t r = call(va[i], FLAG, FLAG + 4);
            pthread_join(t, 0);
            printf("spin %d: %u\n", i, r);
            if (r != 42) return 1;
        }
        return 0;
    }
    recomp_yield_hook = yield;
    call(VA_g_init, 0, 0);
    g_init();
    int bad = 0;
    for (unsigned i = 0; i < sizeof K / sizeof *K; i++) {
        call(K[i].va, K[i].n / 10 + 1, 0);              /* warm */
        uint64_t t0 = ns();
        uint32_t r = call(K[i].va, K[i].n, 0);
        uint64_t t = ns() - t0;
        uint32_t w0 = K[i].native(K[i].n / 10 + 1), want = K[i].native(K[i].n);
        (void)w0;
        /* x87 rounds each step to double here, the native build to float: the
         * runner compares the float kernels between the variants instead */
        if (!K[i].fp && r != want) { bad = 1; fprintf(stderr, "%s: %08X, native %08X\n", K[i].name, r, want); }
        printf("%s %llu %08X\n", K[i].name, (unsigned long long)t, r);
    }
    return bad;
}
