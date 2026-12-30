/* itail_selftest -- RECOMP_ITAIL and the exception frame of the body it leaves.
 *
 * A lifted jump into another function is a call followed by a return. clang
 * makes it a real jump (musttail) so a loop split across functions uses
 * constant stack space. A body with an exception frame must come back for
 * RECOMP_EH_LEAVE to unlink the frame.
 *
 *   clang -I. itail_selftest.c && ./a.out      (gcc and cl too)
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
#ifdef RECOMP_TRACE
void recomp_trace_enter(uint32_t va) { (void)va; }
#endif

static recomp_ehframe_t *frames;
static int depth, seen = -1, hops;
void recomp_eh_push(recomp_ehframe_t *f) { f->prev = frames, frames = f, depth++; }
void recomp_eh_pop(recomp_ehframe_t *f) { if (frames == f) frames = f->prev, depth--; }

#define LOCALS uint32_t _cf = 0; uint32_t _flag_k = FK_NONE; uint32_t _flag_a = 0, _flag_b = 0; \
               uint32_t _itail_tgt = 0; (void)_itail_tgt; (void)_cf;

/* 0x1000: what the bodies jump to */
static void target(void) {
    LOCALS RECOMP_REGS_LOCALS RECOMP_ENTER(0x1000u);
    seen = depth;
    RECOMP_FLAGS_OUT(); esp += 4; RECOMP_REGS_OUT(); return;
}
/* 0x2000: a body with an exception frame, `jmp 0x1000` at its end */
static void framed(void) {
    LOCALS RECOMP_REGS_LOCALS RECOMP_ENTER(0x2000u);
    RECOMP_EH_ENTER();
    RECOMP_ITAIL(0x1000u); { RECOMP_EH_LEAVE(); RECOMP_REGS_OUT(); return; }
    _ljump: RECOMP_EH_LEAVE(); RECOMP_REGS_OUT();
}
/* 0x3000 and 0x4000: a loop split in two, the one jumping into the other */
static void ping(void) {
    LOCALS RECOMP_REGS_LOCALS RECOMP_ENTER(0x3000u);
    if (!hops) { RECOMP_FLAGS_OUT(); esp += 4; RECOMP_REGS_OUT(); return; }
    hops--;
    RECOMP_ITAIL(0x4000u); { RECOMP_REGS_OUT(); return; }
}
static void pong(void) {
    LOCALS RECOMP_REGS_LOCALS RECOMP_ENTER(0x4000u);
    RECOMP_ITAIL(0x3000u); { RECOMP_REGS_OUT(); return; }
}
recomp_func_t recomp_lookup(uint32_t va) {
    return va == 0x1000u ? target : va == 0x2000u ? framed : va == 0x3000u ? ping : va == 0x4000u ? pong : NULL;
}
recomp_func_t recomp_lookup_manual(uint32_t va) { (void)va; return NULL; }
recomp_func_t recomp_lookup_import(uint32_t va) { (void)va; return NULL; }

int main(void) {
    int fails = 0;
    g_esp = 0x8000u;     /* no stack reads, just the guest ret in target */
    for (int i = 0; i < 3; i++) framed();
    if (seen != 1) { printf("FAIL the target ran with %d frames in the list\n", seen); fails++; }
    if (depth || frames) { printf("FAIL %d frames are left behind\n", depth); fails++; }
    if (g_esp != 0x800cu) { printf("FAIL lost the target's stack adjustment\n"); fails++; }
#if defined(__clang__)
#if __has_attribute(musttail)
    hops = 3000000;                                      /* a frame each would be over 100 MB */
    ping();
    if (hops) { printf("FAIL %d hops left\n", hops); fails++; }
#endif
#endif
    printf("itail selftest: %s\n", fails ? "FAILED" : "ok");
    return fails != 0;
}
