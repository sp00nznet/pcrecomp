/* cpuid_selftest -- CPUID as lifted code asks it.
 *
 * Every leaf writes all four registers: a library tests a bit of what comes
 * back, and registers left as they were answer by chance. The host's masks
 * hide features and the signature. On a host that is no x86 the answer is the
 * one processor recomp_types.h describes.
 *
 *   cl /I. cpuid_selftest.c && cpuid_selftest
 */
#include <stdio.h>
#include <stdint.h>
#ifndef RECOMP_TLS
#define RECOMP_TLS
#endif
#define RECOMP_FLAT_MEMORY
#define RECOMP_GENERATED_CODE     /* the register names, as in lifted C */
#include "recomp_types.h"

uint32_t g_eax, g_ecx, g_edx, g_esp, g_ebx, g_esi, g_edi, g_ebp, g_cur_func;
ptrdiff_t g_mem_base;
uint32_t g_icall_trace[ICALL_TRACE_SIZE], g_icall_from[ICALL_TRACE_SIZE];
uint32_t g_icall_trace_idx, g_icall_count;

static int fails;
static void ok(const char* what, int cond) { if (!cond) { printf("FAIL %s\n", what); fails++; } }

/* `mov eax, leaf; xor ecx, ecx; cpuid`, the other two holding what was there */
static void ask(uint32_t leaf) {
    eax = leaf; ecx = 0; ebx = edx = 0xDEADBEEFu;
    CPUID(eax, ebx, ecx, edx);
}

int main(void) {
    ask(0);
    ok("leaf 0: a highest leaf of 1 or more", eax >= 1 && eax < 0x80000000u);
    ok("leaf 0: a vendor", ebx != 0xDEADBEEFu && edx != 0xDEADBEEFu && ebx && ecx && edx);

    ask(1);
    uint32_t sig = eax, d = edx, c = ecx;
    ok("leaf 1: a signature", sig && sig != 1);
    ok("leaf 1: the x87 and MMX", (d & 1) && (d & (1u << 23)) && d != 0xDEADBEEFu);

    g_cpuid_edx1 = ~(1u << 23); g_cpuid_ecx1 = 0;
    ask(1);
    ok("g_cpuid_edx1 hides MMX and nothing else", edx == (d & ~(1u << 23)));
    ok("g_cpuid_ecx1 hides ecx", ecx == 0);
    g_cpuid_signature = 0x00000F29u;
    ask(1);
    ok("g_cpuid_signature", eax == 0x00000F29u);
    g_cpuid_edx1 = g_cpuid_ecx1 = 0xFFFFFFFFu; g_cpuid_signature = 0;
    ask(1);
    ok("...and all of it back", eax == sig && edx == d && ecx == c);

    g_cpuid_edx_ext = 0;
    ask(0x80000001u);
    ok("g_cpuid_edx_ext hides 3DNow!", edx == 0);
    g_cpuid_edx_ext = 0xFFFFFFFFu;

#if !defined(_MSC_VER) && !defined(__i386__) && !defined(__x86_64__)
    ask(0);
    ok("no x86: leaf 0 is GenuineIntel, to leaf 1", eax == 1 && ebx == 0x756E6547u && edx == 0x49656E69u && ecx == 0x6C65746Eu);
    ask(1);
    ok("no x86: a Pentium M", eax == RECOMP_CPUID_SIGNATURE && ebx == 0 && ecx == 0);
    ok("no x86: x87, TSC, CX8, CMOV, MMX, FXSR, SSE, SSE2", edx == (1u | 1u << 4 | 1u << 8 | 1u << 15 | 1u << 23 | 1u << 24 | 1u << 25 | 1u << 26));
    ask(0x80000000u);
    ok("no x86: no extended leaves", eax == 0 && ebx == 0 && ecx == 0 && edx == 0);
    ask(0x80000001u);
    ok("no x86: no 3DNow!", eax == 0 && ebx == 0 && ecx == 0 && edx == 0);
    ask(7);
    ok("no x86: nothing in leaf 7", eax == 0 && ebx == 0 && ecx == 0 && edx == 0);
#endif

    printf(fails ? "cpuid_selftest: %d failed\n" : "cpuid_selftest: ok\n", fails);
    return fails != 0;
}
