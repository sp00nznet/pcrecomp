/*
 * X-Wing Alliance Static Recompilation - Core Type Definitions
 *
 * Global register model, memory access macros, stack operations,
 * condition macros, and indirect call dispatch.
 *
 * All recompiled functions include this header.
 */

#ifndef RECOMP_TYPES_H
#define RECOMP_TYPES_H

#if defined(_MSC_VER) && defined(RECOMP_PART)
#define RECOMP_HOSTDATA __declspec(dllimport)   /* a part DLL: the data is the host exe's */
#elif defined(_MSC_VER) && defined(RECOMP_PARTS)
#define RECOMP_HOSTDATA __declspec(dllexport)   /* the host of part DLLs (uninitialised globals escape export-all) */
#elif !defined(RECOMP_HOSTDATA)   /* a build may set it (bench/armspeed tries hidden visibility) */
#define RECOMP_HOSTDATA
#endif

#include <stdint.h>
#include <stddef.h>   /* ptrdiff_t (g_mem_base); MSVC pulls it in transitively, gcc/clang do not */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>

#ifdef _MSC_VER
#include <intrin.h>
#elif defined(__i386__) || defined(__x86_64__)
#include <x86intrin.h>   /* __rdtsc, as <intrin.h> gives MSVC */
#else
/* Not an x86 host (arm64): rdtsc reads a monotonic nanosecond count, a
 * counter that rises steadily, which is all a game times with it. */
#include <time.h>
static inline uint64_t __rdtsc(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
#endif

/* ============================================================
 * Global Register Model
 *
 * x86 registers are global variables. ebp is local per-function
 * since most VC6 code uses FPO (Frame Pointer Omission).
 * ============================================================ */

/* RECOMP_REG_STRUCT (opt-in, the whole build): the registers, the flags and the
 * counters every call and function entry touches are members of one struct, so
 * a function finds them all from one address. On arm64 each separate global
 * costs its own address (adrp + ldr/add, through the GOT on macOS), and two
 * neighbours can be loaded or stored by one ldp/stp. A host defines either
 * form with RECOMP_DEFINE_REGS. */
#ifdef RECOMP_REG_STRUCT
#if defined(_MSC_VER)
__declspec(align(64))
#endif
struct recomp_regs {
    uint32_t r_eax, r_ecx, r_edx, r_ebx, r_esp, r_esi, r_edi, r_ebp;
    uint32_t r_flag_k, r_flag_a, r_flag_b, r_flag_cf;
    uint32_t r_cur_func, r_backedges, r_alias_entry;
#ifdef RECOMP_X87_RING
    double  *r_stp;
    int64_t *r_sti64p;
#endif
}
#if !defined(_MSC_VER)
__attribute__((aligned(64)))
#endif
;
extern RECOMP_HOSTDATA struct recomp_regs g_regs;
#define g_eax g_regs.r_eax
#define g_ecx g_regs.r_ecx
#define g_edx g_regs.r_edx
#define g_ebx g_regs.r_ebx
#define g_esp g_regs.r_esp
#define g_esi g_regs.r_esi
#define g_edi g_regs.r_edi
#define g_ebp g_regs.r_ebp
#define g_flag_k g_regs.r_flag_k
#define g_flag_a g_regs.r_flag_a
#define g_flag_b g_regs.r_flag_b
#define g_flag_cf g_regs.r_flag_cf
#define g_cur_func g_regs.r_cur_func
#define g_backedges g_regs.r_backedges
#define g_alias_entry g_regs.r_alias_entry
#ifdef RECOMP_X87_RING
#define g_stp g_regs.r_stp
#define g_sti64p g_regs.r_sti64p
#define RECOMP_DEFINE_REGS struct recomp_regs g_regs = { .r_stp = g_stbuf + X87_RING / 2, .r_sti64p = g_sti64buf + X87_RING / 2 }
#else
#define RECOMP_DEFINE_REGS struct recomp_regs g_regs
#endif
#else
#ifdef RECOMP_X87_RING
#define RECOMP_DEFINE_REGS uint32_t g_eax, g_ecx, g_edx, g_esp, g_ebx, g_esi, g_edi, g_ebp, g_cur_func; \
    double *g_stp = g_stbuf + X87_RING / 2; int64_t *g_sti64p = g_sti64buf + X87_RING / 2
#else
#define RECOMP_DEFINE_REGS uint32_t g_eax, g_ecx, g_edx, g_esp, g_ebx, g_esi, g_edi, g_ebp, g_cur_func
#endif

/* Volatile (caller-saved) registers */
extern RECOMP_HOSTDATA uint32_t g_eax, g_ecx, g_edx, g_esp;

/* Callee-saved registers (also global for implicit parameter passing).
 * ebp is global too, not a per-function local: MSVC's __EH_prolog sets its
 * CALLER's frame pointer (lea ebp, [esp+0xC]) and returns, so a local ebp
 * would discard it and every C++ EH function would then address off zero.
 * Real x86 has one ebp; FPO functions that never touch it simply pass the
 * caller's through, which is exactly the behaviour we want. */
extern RECOMP_HOSTDATA uint32_t g_ebx, g_esi, g_edi, g_ebp;
#endif /* RECOMP_REG_STRUCT */

/* The x87 FPU stack is GLOBAL (8 shared registers), not per-function: helpers
 * like __ftol receive their argument on the FPU stack from the caller, and the
 * control word persists across calls. A per-function local stack would make every
 * cross-call FPU value read as 0. */
extern RECOMP_HOSTDATA double   g_st[8];
extern RECOMP_HOSTDATA int      g_fp_top;
extern RECOMP_HOSTDATA uint16_t g_fpu_cw;

/* The arithmetic flags a function RETURNS with. The lazy flag state is local
 * to each lifted function, but assembly and the CRT return results in flags:
 * MSVC's sin/cos call a helper that returns ZF = "argument is Inf/NaN", and
 * the caller's `je` read its own stale flags instead -- every sin took the
 * NaN path (Gunman's view vectors, and with them the whole frame, went
 * black). So every `ret` publishes the state and every call picks it back up;
 * where the caller overwrites the flags first, the compiler drops the loads.
 * Defined here, weakly, so no project's runtime has to. */
#if defined(_MSC_VER) && defined(RECOMP_PART)
/* A part DLL (pcrecomp_gen_parts): the host exe owns every global; the part
 * imports them (the exe exports all its symbols). */
#define RECOMP_WEAK extern __declspec(dllimport)
#define RECOMP_WEAK_INIT(v)
#elif defined(_MSC_VER) && defined(RECOMP_PARTS)
#define RECOMP_WEAK __declspec(selectany) __declspec(dllexport)
#elif defined(_WIN32)   /* mingw too: its weak data is one copy per object file, not one in all */
#define RECOMP_WEAK __declspec(selectany)
#else
#define RECOMP_WEAK __attribute__((weak))
#endif
#ifndef RECOMP_WEAK_INIT
#define RECOMP_WEAK_INIT(v) = v
#endif
#ifndef RECOMP_REG_STRUCT
RECOMP_WEAK uint32_t g_flag_k, g_flag_a, g_flag_b, g_flag_cf;
#endif
#define RECOMP_FLAGS_OUT() (g_flag_k = _flag_k, g_flag_a = _flag_a, g_flag_b = _flag_b, g_flag_cf = _cf)
/* tools/lift/flags_plan.py, run over a gen, puts RECOMP_FLAGS_DROP where nobody
 * reads the flags handed over, and RECOMP_CF round a plain read of the carry.
 * Both are nothing, unless RECOMP_FLAGS_CHECK is defined: a dropped hand-over
 * then leaves marks in place of the flags, and a read of one is reported. The
 * _CHECKED macros carry their own semicolon, so a normal build has no trace. */
#ifdef RECOMP_FLAGS_CHECK
#define FK_DROPPED 0xBDu
#define RECOMP_CF_DROPPED 0xBDBDBDBDu
#ifndef RECOMP_REG_STRUCT
extern RECOMP_HOSTDATA uint32_t g_cur_func;
#endif
static inline void recomp_flags_dropped(int read) {
    static int n;
    if (read && n++ < 20) fprintf(stderr, "FLAGS: dropped flags read in sub_%08X\n", g_cur_func);
}
#define RECOMP_FLAGS_DROP() (g_flag_k = FK_DROPPED, g_flag_cf = RECOMP_CF_DROPPED)
#define RECOMP_KIND_CHECKED(kind) recomp_flags_dropped(((kind) & 0xFFu) == FK_DROPPED);
#define RECOMP_CF_CHECKED(cf) recomp_flags_dropped((cf) == RECOMP_CF_DROPPED);
static inline uint32_t RECOMP_CF(uint32_t cf) { RECOMP_CF_CHECKED(cf) return cf; }
#else
#define RECOMP_FLAGS_DROP() ((void)0)
#define RECOMP_KIND_CHECKED(kind)
#define RECOMP_CF_CHECKED(cf)
#define RECOMP_CF(cf) (cf)
#endif
#define RECOMP_FLAGS_IN()  (_flag_k = g_flag_k, _flag_a = g_flag_a, _flag_b = g_flag_b, _cf = g_flag_cf)

/* Segment registers (flat mode Win32 - effectively unused) */
extern RECOMP_HOSTDATA uint16_t g_seg_cs, g_seg_ds, g_seg_es, g_seg_fs, g_seg_gs, g_seg_ss;

/* Function pointer type for recompiled functions */
typedef void (*recomp_func_t)(void);

/* Dispatch table entry */
typedef struct {
    uint32_t address;
    recomp_func_t func;
} recomp_dispatch_entry_t;

/* Dispatch table (generated) */
extern const recomp_dispatch_entry_t recomp_dispatch_table[];
extern const uint32_t recomp_dispatch_count;

/* ============================================================
 * Register Name Aliases (used in generated code)
 * ============================================================ */

#if defined(RECOMP_GENERATED_CODE) && defined(RECOMP_LOCAL_REGS)
/* RECOMP_LOCAL_REGS: each lifted function works on local copies of the eight
 * registers, loaded on entry and written back before every call, tail call
 * and return (and reloaded after calls, which may run native code, callbacks
 * or other lifted functions). Globals can alias any guest memory store, so
 * the optimiser had to reload them after every MEM32 write; locals whose
 * address is never taken stay in host registers. Opt-in: every exit from a
 * body must pass RECOMP_REGS_OUT, which generate.py arranges. */
#define eax l_eax
#define ecx l_ecx
#define edx l_edx
#define ebx l_ebx
#define esp l_esp
#define esi l_esi
#define edi l_edi
#define ebp l_ebp
#ifdef RECOMP_X87_LOCAL
/* RECOMP_X87_LOCAL (with RECOMP_X87_RING): the top of the x87 stack in locals.
 * The values a function pushes stay in _xs[0.._xk-1] (st0 is _xs[_xk-1]);
 * what lies below -- the caller's values, a float a callee returned -- stays
 * on the global ring. Every call, tail call and return writes the locals out
 * to the ring first (RECOMP_X87_FLUSH, in RECOMP_REGS_OUT), so callees, float
 * returns and __ftol see the stack as before. _xk changes by constants only,
 * so the optimiser knows it at each instruction and keeps the values in host
 * registers; where paths disagree it is a runtime index, still correct. The
 * ring's stores, which any guest memory write may alias, were what made the
 * float code slow. */
#define RECOMP_X87_LOCALS double _xs[8]; int64_t _xsi[8]; int _xk = 0;
#define RECOMP_X87_FLUSH() ({ for (int _xj = 0; _xj < _xk; _xj++) fp_push_ring(_xs[_xj], _xsi[_xj]); _xk = 0; })
#define RECOMP_X87_CLEAR() (_xk = 0)       /* a caught throw: the stack is the ring's */
#else
#define RECOMP_X87_LOCALS
#define RECOMP_X87_FLUSH() ((void)0)
#define RECOMP_X87_CLEAR() ((void)0)
#endif
#define RECOMP_REGS_LOCALS uint32_t l_eax = g_eax, l_ecx = g_ecx, l_edx = g_edx, l_ebx = g_ebx, l_esp = g_esp, l_esi = g_esi, l_edi = g_edi, l_ebp = g_ebp; RECOMP_X87_LOCALS
/* the registers back to the globals: RECOMP_REGS_OUT also hands over the x87 values (every exit and call) */
#define RECOMP_REGS_OUT_ONLY() (g_eax = l_eax, g_ecx = l_ecx, g_edx = l_edx, g_ebx = l_ebx, g_esp = l_esp, g_esi = l_esi, g_edi = l_edi, g_ebp = l_ebp)
#define RECOMP_REGS_OUT() (RECOMP_X87_FLUSH(), RECOMP_REGS_OUT_ONLY())
#define RECOMP_REGS_IN() (l_eax = g_eax, l_ecx = g_ecx, l_edx = g_edx, l_ebx = g_ebx, l_esp = g_esp, l_esi = g_esi, l_edi = g_edi, l_ebp = g_ebp)
#else
#define RECOMP_REGS_LOCALS
#define RECOMP_REGS_OUT() ((void)0)
#define RECOMP_REGS_OUT_ONLY() ((void)0)
#define RECOMP_REGS_IN() ((void)0)
#define RECOMP_X87_CLEAR() ((void)0)
#endif

#if defined(RECOMP_GENERATED_CODE) && !defined(RECOMP_LOCAL_REGS)
#define eax g_eax
#define ecx g_ecx
#define edx g_edx
#define ebx g_ebx
#define esp g_esp
#define esi g_esi
#define edi g_edi
#define ebp g_ebp
#endif
#ifdef RECOMP_GENERATED_CODE
/* x87 FPU stack is global; _fpu_cmp stays per-function (set+used within one fn) */
#ifdef RECOMP_X87_RING
#define _st g_stp                 /* st(i) is g_stp[i]: see fp_push_ring */
#else
#define _st g_st
#endif
#define _fp_top g_fp_top
#define _fpu_cw g_fpu_cw
/* MMX file is global too. The lifter emits _mm[n] (see lift32.MMX_REGS), so the
 * alias has to exist alongside the others or every MMX body fails to compile. */
#define _mm g_mm
/* And the SSE file (lift32_sse.py emits _xmm[n]). */
#define _xmm g_xmm
#define _seg_cs g_seg_cs
#define _seg_ds g_seg_ds
#define _seg_es g_seg_es
#define _seg_fs g_seg_fs
#define _seg_gs g_seg_gs
#define _seg_ss g_seg_ss
#endif

/* ============================================================
 * Sub-register Access
 * ============================================================ */

#define LO8(r)       ((uint8_t)((r) & 0xFF))
#define HI8(r)       ((uint8_t)(((r) >> 8) & 0xFF))
#define LO16(r)      ((uint16_t)((r) & 0xFFFF))

#define SET_LO8(r, v)   ((r) = ((r) & 0xFFFFFF00u) | ((uint32_t)(uint8_t)(v)))
#define SET_HI8(r, v)   ((r) = ((r) & 0xFFFF00FFu) | (((uint32_t)(uint8_t)(v)) << 8))
#define SET_LO16(r, v)  ((r) = ((r) & 0xFFFF0000u) | ((uint32_t)(uint16_t)(v)))

/* ============================================================
 * Memory Access
 *
 * The original XWA binary uses a fixed image base of 0x00400000.
 * We map the original data sections at their original VAs using
 * VirtualAlloc/CreateFileMapping so that address-dependent code
 * works correctly.
 *
 * g_mem_base is the offset from original VA to actual mapped address.
 * For fixed-base mapping, this is 0.
 * ============================================================ */

extern RECOMP_HOSTDATA ptrdiff_t g_mem_base;

#ifdef RECOMP_FLAT_MEMORY
/* Guest VAs ARE host addresses (a 32-bit host mapping each module at its own
 * base): nothing to add, and no global to reload on every access. */
#define ADDR(va)     ((uintptr_t)(uint32_t)(va))
#elif defined(RECOMP_MEM_BASE)
/* The guest's memory at a host address fixed when built (a 64-bit host; the
 * host maps it there and sets g_mem_base to match): a constant to add, where
 * g_mem_base would be reloaded after every store the compiler cannot prove
 * misses it. */
#define ADDR(va)     ((uintptr_t)(uint32_t)(va) + (uintptr_t)(RECOMP_MEM_BASE))
#else
#define ADDR(va)     ((uintptr_t)(uint32_t)(va) + g_mem_base)
#endif

/* Thread-relative segment bases. In Win32, fs: points at the TIB/TEB; gs is
 * unused on x86. The lifter emits fs:/gs: accesses as FS_BASE/GS_BASE + addr,
 * so the runtime points g_fs_base at a simulated TIB (VA). cs/ds/es/ss are flat. */
extern RECOMP_HOSTDATA uint32_t g_fs_base;
extern RECOMP_HOSTDATA uint32_t g_gs_base;
#define FS_BASE  g_fs_base
#define GS_BASE  g_gs_base

/* DOS-extender hooks: what Lifter(dos=True) emits for int, port I/O, cli/sti,
 * hlt and segment loads (tools/lift/lift32.py _lift_dos). A DOS host such as
 * runtime/dos32 defines them; nothing else references them. Under DOS/4GW es
 * is a real selector (the PSP, the environment), so es: overrides get a base. */
extern RECOMP_HOSTDATA uint32_t g_es_base, g_cs_base;
#define ES_BASE  g_es_base
/* ds as a real selector, in the functions LIFT32_W9X lifts segmented */
extern RECOMP_HOSTDATA uint32_t g_ds_base;
#define DS_BASE  g_ds_base
/* ss as a real selector, in the functions LIFT32_W9X sees load ss (QT_Thunk) */
extern RECOMP_HOSTDATA uint32_t g_ss_base;
#define SS_BASE  g_ss_base
/* cs: overrides: 0 for the program, the module's base while a far call runs
 * code a program loaded at run time (a driver addressing its own tables). */
#define CS_BASE  g_cs_base
uint32_t recomp_sel_base(uint32_t selector);
void     recomp_int(int n);
/* NT system call gate (int 2Eh / int 2Bh), lifted outside DOS mode: eax = service,
 * edx -> arguments. runtime/native32/syscall32.c. */
void     recomp_syscall(int vector);
/* call m16:32 outside DOS mode (a Windows 9x call gate: kernel32's VxDCall to
 * VMM); ptr is the operand's address. Nonzero: returned to the caller's caller.
 * runtime/native32/vxd32.c. */
int      recomp_farcall32(uint32_t ptr);
/* a flat retf lifted as a far jump (LIFT32_FAR_RETF): nonzero if the host ran
 * the target, which then returned far to the next [esp]. vxd32.c. */
int      recomp_retf32(uint32_t target);
/* lsl / lar on the host's LDT (LIFT32_W9X): nonzero (ZF) if the selector is valid */
int      recomp_lsl32(uint16_t sel, uint32_t* limit);
int      recomp_lar32(uint16_t sel, uint32_t* rights);
int      recomp_ss_big(void);
uint8_t  recomp_in8(uint32_t port);
uint16_t recomp_in16(uint32_t port);
uint32_t recomp_in32(uint32_t port);
void     recomp_out8(uint32_t port, uint8_t v);
void     recomp_out16(uint32_t port, uint16_t v);
void     recomp_out32(uint32_t port, uint32_t v);
void     recomp_ins(uint32_t port, uint32_t va, int size, uint32_t count, int dir);
void     recomp_outs(uint32_t port, uint32_t va, int size, uint32_t count, int dir);
void     recomp_cli(void);
void     recomp_sti(void);
uint32_t recomp_get_if(void);          /* 0x200 when interrupts are on (pushf) */
void     recomp_set_if(uint32_t on);   /* popf */
void     recomp_hlt(void);
void     recomp_set_seg(int sreg, uint32_t selector);

/* RECOMP_PLAIN_MEMORY (opt-in, lifted code only): guest memory is ordinary
 * memory to the compiler, which may then merge, reorder and drop accesses
 * between two points where something else can look: a call, and every loop's
 * back-edge (RECOMP_LOOP_BARRIER in RECOMP_BACKEDGE), so a spin on another
 * thread's flag, or on a counter the host moves, still reads it each time
 * round. A body with an exception frame keeps volatile accesses
 * (RECOMP_EH_FRAME): in `trylevel = 0; *p = x; trylevel = -1` the first store
 * is dead unless `*p` can fault, which plain C says it cannot. Accesses may
 * alias anything and be misaligned, as on x86. With RECOMP_FLAT_MEMORY build
 * with -fno-delete-null-pointer-checks (gcc, clang), or a deliberate write to
 * address 0 may take the code after it along. */
#if defined(RECOMP_PLAIN_MEMORY) && defined(RECOMP_GENERATED_CODE)
#if defined(_MSC_VER) && !defined(__clang__)
#define RECOMP_GUEST_T(t) t
#pragma intrinsic(_ReadWriteBarrier)
#ifndef RECOMP_LOOP_BARRIER
#define RECOMP_LOOP_BARRIER() _ReadWriteBarrier()
#endif
#else
#define RECOMP_GUEST_T(t) __attribute__((may_alias, aligned(1))) t
#ifndef RECOMP_LOOP_BARRIER
#define RECOMP_LOOP_BARRIER() __asm__ __volatile__("" ::: "memory")
#endif
#endif
typedef RECOMP_GUEST_T(uint8_t)  recomp_m8;
typedef RECOMP_GUEST_T(uint16_t) recomp_m16;
typedef RECOMP_GUEST_T(uint32_t) recomp_m32;
typedef RECOMP_GUEST_T(uint64_t) recomp_m64;
typedef RECOMP_GUEST_T(float)    recomp_mf;
typedef RECOMP_GUEST_T(double)   recomp_md;
/* in a function: from here to its end, volatile again */
#define RECOMP_VOLATILE_MEMORY \
    typedef volatile uint8_t recomp_m8; typedef volatile uint16_t recomp_m16; \
    typedef volatile uint32_t recomp_m32; typedef volatile uint64_t recomp_m64; \
    typedef volatile float recomp_mf; typedef volatile double recomp_md;
#define MEM8(addr)   (*(recomp_m8  *)ADDR(addr))
#define MEM16(addr)  (*(recomp_m16 *)ADDR(addr))
#define MEM32(addr)  (*(recomp_m32 *)ADDR(addr))
#define MEM64(addr)  (*(recomp_m64 *)ADDR(addr))
#define MEMF(addr)   (*(recomp_mf  *)ADDR(addr))
#define MEMD(addr)   (*(recomp_md  *)ADDR(addr))
#else
#define RECOMP_LOOP_BARRIER() ((void)0)
#define RECOMP_VOLATILE_MEMORY
#define MEM8(addr)   (*(volatile uint8_t  *)ADDR(addr))
#define MEM16(addr)  (*(volatile uint16_t *)ADDR(addr))
#define MEM32(addr)  (*(volatile uint32_t *)ADDR(addr))
#define MEM64(addr)  (*(volatile uint64_t *)ADDR(addr))
#define MEMF(addr)   (*(volatile float    *)ADDR(addr))
#define MEMD(addr)   (*(volatile double   *)ADDR(addr))
#endif

/* Set 32-bit values in memory (for rep stosd) */
static inline void MEMSET32(void* dst, uint32_t val, uint32_t count) {
    uint32_t* p = (uint32_t*)dst;
    for (uint32_t i = 0; i < count; i++) p[i] = val;
}

/* And 16-bit, for `rep stosw` -- which is how a run-length codec writes a run
 * of one colour, and so how most of a 1990s background image gets drawn. */
static inline void MEMSET16(void* dst, uint16_t val, uint32_t count) {
    uint16_t* p = (uint16_t*)dst;
    for (uint32_t i = 0; i < count; i++) p[i] = val;
}

/* `rep movs`: n elements of esz bytes, from esi to edi, walking up (df > 0)
 * or down from there. A CPU copies one element at a time, so when the
 * destination starts inside what is still to be read, the copy reads its
 * own output: `rep movsd` from p to p+12 repeats p's 12 bytes along the
 * buffer, and Red Alert 2's Tesla bolt starts its three strands that way.
 * memmove would copy as if through a temporary, so it serves every other
 * case and only that one walks element by element. */
#ifdef RECOMP_DOS32_VGA
/* runtime/dos32's Mode X: a VGA-to-VGA copy in write mode 1 goes through the
 * latches, all four planes at once. 1 = handled. Projects opt in. */
int recomp_vga_movs(uint32_t to, uint32_t from, uint32_t n, uint32_t esz, int df);
#endif
static inline void recomp_rep_movs(uint32_t to, uint32_t from, uint32_t n, uint32_t esz, int df) {
    uint32_t b = n * esz;
#ifdef RECOMP_DOS32_VGA
    if (to - 0xA0000u < 0x10000u && recomp_vga_movs(to, from, n, esz, df)) return;
#endif
    if (df > 0 ? to - from >= b : from - to >= b) {
        if (df > 0) memmove((void*)ADDR(to), (void*)ADDR(from), b);
        else memmove((void*)ADDR(to - b + esz), (void*)ADDR(from - b + esz), b);
        return;
    }
    for (uint32_t i = 0; i < n; i++, to += df * esz, from += df * esz)
        memcpy((void*)ADDR(to), (void*)ADDR(from), esz);
}

/* ============================================================
 * Stack Operations
 * ============================================================ */

/* Evaluate the operand BEFORE moving esp. x86 reads the source of
 * push dword ptr [esp+N] at the OLD esp; decrementing first makes every
 * esp-relative push read one slot too low -- which lands on the return
 * address the caller pushed, so the callee sees RECOMP_RETADDR as an
 * argument. */
#define PUSH32(sp, val) do { \
    uint32_t _pv = (uint32_t)(val); \
    (sp) -= 4; \
    MEM32(sp) = _pv; \
} while(0)

#define POP32_VAL(sp) ({ \
    uint32_t _v = MEM32(sp); \
    (sp) += 4; \
    _v; \
})

/* MSVC doesn't support statement expressions, so use a function */
#ifdef _MSC_VER
static inline uint32_t _pop32(uint32_t* sp) {
    uint32_t v = MEM32(*sp);
    *sp += 4;
    return v;
}
#undef POP32_VAL
#define POP32_VAL(sp) _pop32(&(sp))
#endif

/* Two-arg pop: store the popped value into an lvalue destination (register or
 * MEM32(...)). The lifter emits this form for `pop r/m32`. Defined via POP32_VAL
 * so it picks up the GCC statement-expr / MSVC inline-function variant above. */
#define POP32(sp, dest) do { (dest) = POP32_VAL(sp); } while(0)

/*
 * The 16-bit forms. `push bp` / `pop bp` (66 55 / 66 5D) move esp by TWO, and
 * the pop writes only BP -- the top half of EBP is untouched.
 *
 * Lifting them as their 32-bit cousins looks harmless while a push and a pop
 * are paired, because the stack still balances. The register does not: a
 * 32-bit pop into ebp replaces the whole of it with the zero-extended word, so
 * `push bp ... pop bp ... leave` came back with ebp = 0x0000FD48 instead of
 * 0x022AFD48, handed that to esp, and the next stack read was at 64 KB. This
 * game's sprite code is full of 16-bit register traffic; that is where it bit.
 */
#define PUSH16(sp, val) do { \
    uint16_t _pv = (uint16_t)(val); \
    (sp) -= 2; \
    MEM16(sp) = _pv; \
} while(0)

static inline uint16_t _pop16(uint32_t *sp) {
    uint16_t v = MEM16(*sp);
    *sp += 2;
    return v;
}
#define POP16_VAL(sp) _pop16(&(sp))

/* The same through ss's base, in a function LIFT32_W9X sees load ss: kernel32's
 * 16->32 dispatcher (0xBFF71903) pushes on the 16-bit caller's stack before it
 * switches to its flat one, and pops there after its lss back. */
#define PUSH32_SS(sp, val) do { uint32_t _pv = (uint32_t)(val); (sp) -= 4; MEM32(SS_BASE + (sp)) = _pv; } while(0)
#define PUSH16_SS(sp, val) do { uint16_t _pv = (uint16_t)(val); (sp) -= 2; MEM16(SS_BASE + (sp)) = _pv; } while(0)
static inline uint32_t _pop32_ss(uint32_t *sp) { uint32_t v = MEM32(SS_BASE + *sp); *sp += 4; return v; }
static inline uint16_t _pop16_ss(uint32_t *sp) { uint16_t v = MEM16(SS_BASE + *sp); *sp += 2; return v; }
#define POP32_SS_VAL(sp) _pop32_ss(&(sp))
#define POP16_SS_VAL(sp) _pop16_ss(&(sp))
#define POP32_SS(sp, dest) do { (dest) = POP32_SS_VAL(sp); } while(0)

#define PUSHAD() do { \
    uint32_t _tmp_esp = esp; \
    PUSH32(esp, eax); PUSH32(esp, ecx); PUSH32(esp, edx); PUSH32(esp, ebx); \
    PUSH32(esp, _tmp_esp); PUSH32(esp, ebp); PUSH32(esp, esi); PUSH32(esp, edi); \
} while(0)

#define POPAD() do { \
    edi = POP32_VAL(esp); esi = POP32_VAL(esp); ebp = POP32_VAL(esp); \
    esp += 4; /* skip saved ESP */ \
    ebx = POP32_VAL(esp); edx = POP32_VAL(esp); ecx = POP32_VAL(esp); eax = POP32_VAL(esp); \
} while(0)

/* PUSHA and POPA with an operand-size prefix (66 60, 66 61): eight words,
 * 16 bytes, and POPAW sets only the low halves. GTA2 reads the TSC with
 * `pushaw; rdtsc; mov [esp+1Ch], eax; mov [esp+20h], edx; popaw`: dropping
 * the pair moved those stores 16 bytes up, onto its caller's saved esi and
 * ebx. */
#define PUSHAW() do { \
    uint32_t _tmp_esp = esp; \
    PUSH16(esp, eax); PUSH16(esp, ecx); PUSH16(esp, edx); PUSH16(esp, ebx); \
    PUSH16(esp, _tmp_esp); PUSH16(esp, ebp); PUSH16(esp, esi); PUSH16(esp, edi); \
} while(0)

#define POPAW() do { \
    edi = (edi & 0xFFFF0000u) | POP16_VAL(esp); esi = (esi & 0xFFFF0000u) | POP16_VAL(esp); \
    ebp = (ebp & 0xFFFF0000u) | POP16_VAL(esp); \
    esp += 2; /* skip saved SP */ \
    ebx = (ebx & 0xFFFF0000u) | POP16_VAL(esp); edx = (edx & 0xFFFF0000u) | POP16_VAL(esp); \
    ecx = (ecx & 0xFFFF0000u) | POP16_VAL(esp); eax = (eax & 0xFFFF0000u) | POP16_VAL(esp); \
} while(0)

/* ============================================================
 * Condition Macros
 *
 * Pattern-matched from flag-setter (cmp/test/sub/etc.) to
 * flag-consumer (jcc/setcc/cmovcc).
 * ============================================================ */

/* Compare-based conditions (from cmp a, b) */
#define CMP_EQ(a, b)   ((uint32_t)(a) == (uint32_t)(b))
#define CMP_NE(a, b)   ((uint32_t)(a) != (uint32_t)(b))
#define CMP_B(a, b)    ((uint32_t)(a) < (uint32_t)(b))      /* unsigned < */
#define CMP_BE(a, b)   ((uint32_t)(a) <= (uint32_t)(b))     /* unsigned <= */
#define CMP_A(a, b)    ((uint32_t)(a) > (uint32_t)(b))      /* unsigned > */
#define CMP_AE(a, b)   ((uint32_t)(a) >= (uint32_t)(b))     /* unsigned >= */
/* Signed compares. MSVC 19.51 (Visual Studio 2026 18.6) at /O1 and /O2 takes
 * (int32_t)((uint32_t)word << 16), how a cmp of words or bytes is lifted, for
 * non-negative, and so gets its compare with a constant from 0 up wrong for
 * every negative value: `cmp ax, 0; jl` never jumped, and Star Wars: Galactic
 * Battlegrounds read entry -1 of a list as a map loaded. There the sign bits
 * are flipped and the compare is unsigned. 19.50 and older are right. */
#if defined(_MSC_VER) && _MSC_VER >= 1951
#define RECOMP_SCMP(v) ((uint32_t)(v) ^ 0x80000000u)
#else
#define RECOMP_SCMP(v) ((int32_t)(v))
#endif
#define CMP_L(a, b)    (RECOMP_SCMP(a) <  RECOMP_SCMP(b))   /* signed < */
#define CMP_LE(a, b)   (RECOMP_SCMP(a) <= RECOMP_SCMP(b))   /* signed <= */
#define CMP_G(a, b)    (RECOMP_SCMP(a) >  RECOMP_SCMP(b))   /* signed > */
#define CMP_GE(a, b)   (RECOMP_SCMP(a) >= RECOMP_SCMP(b))   /* signed >= */
#define CMP_S(a, b)    ((((uint32_t)(a) - (uint32_t)(b)) >> 31) != 0)  /* sign flag */
#define CMP_NS(a, b)   ((((uint32_t)(a) - (uint32_t)(b)) >> 31) == 0)
#define CMP_O(a, b)    0  /* TODO: overflow detection */
#define CMP_NO(a, b)   1
#define CMP_P(a, b)    0  /* TODO: parity */
#define CMP_NP(a, b)   1

/* Test-based conditions (from test a, b) */
#define TEST_Z(a, b)   (((uint32_t)(a) & (uint32_t)(b)) == 0)
#define TEST_NZ(a, b)  (((uint32_t)(a) & (uint32_t)(b)) != 0)
/* SF is read as bit 31 of an unsigned value, never through an (int32_t) cast:
 * MSVC 19.51 /O2 folds (int32_t)((uint32_t)byte << 24) >= 0 to true, which
 * hid KotOR's main-menu buttons (kotor-recomp#1). TEST_G is 1..0x7FFFFFFF. */
#define TEST_S(a, b)   (((((uint32_t)(a) & (uint32_t)(b))) >> 31) != 0)
#define TEST_NS(a, b)  (((((uint32_t)(a) & (uint32_t)(b))) >> 31) == 0)
#define TEST_G(a, b)   ((((uint32_t)(a) & (uint32_t)(b)) - 1u) <  0x7FFFFFFFu)
#define TEST_LE(a, b)  ((((uint32_t)(a) & (uint32_t)(b)) - 1u) >= 0x7FFFFFFFu)

/* Bit test (from bt) */
#define BT_CF(base, bit) (((uint32_t)(base) >> ((uint32_t)(bit) & 31)) & 1)

/*
 * Runtime flag kind.
 *
 * A jcc is normally paired with its flag-setter at lift time, but the setter
 * is not always statically known: MSVC routinely branches into a block whose
 * predecessors set the flags with different instructions (the signed-modulo
 * idiom `and/jns/dec/or/inc/je` is one join, 64-bit compares another). The
 * lifter used to fall back to a stale _cf at those sites, which made the
 * branch read whatever carry happened to be lying around.
 *
 * _flag_a/_flag_b already survive across blocks -- they are plain function
 * locals -- so recording which *kind* of instruction wrote them is enough to
 * evaluate any condition exactly, wherever the branch turns up.
 */
enum {
    FK_NONE = 0,
    FK_CMP,     /* cmp, sub       -- a - b            */
    FK_ADD,     /* add            -- a + b            */
    FK_TEST,    /* and/or/xor/test/shift -- a & b     */
    FK_BT,      /* bt             -- CF = bit b of a  */
    FK_FCOM,    /* fcom           -- a is -1/0/1, 2 = unordered */
    /* INC and DEC are ADD and SUB that do NOT write CF. No condition can tell
     * them apart (a jcc reading CF after an inc is reading a flag the
     * instruction never wrote), but PUSHFD can: it has to report the carry
     * that was already there rather than the one the addition would have
     * produced. */
    FK_INC,     /* inc            -- a + b, CF preserved */
    FK_DEC,     /* dec            -- a - b, CF preserved */
    /* The flags as a literal word, from POPFD. Nothing is derived: every flag
     * is read from its own bit. The lazy triple cannot express an arbitrary
     * combination of flags, and a program that restores a saved EFLAGS is
     * asking for exactly that. */
    FK_EFLAGS
};

/* A NARROW setter's kind carries its left-align shift (24 for 8-bit, 16 for
 * 16-bit) in bits 8 and up. CF, ZF, SF and OF come out of the left-aligned
 * operands at 32 bits unchanged (lift32's _flag_capture); PF and AF are read
 * off the result's LOW byte, and only the shift says where that byte is. The
 * lifter knows the width statically, but a jcc at a join point reads the kind
 * at runtime, and there `fnstsw ax; test ah, 5; jp` -- MSVC's `x < 0.0` --
 * needs the parity of AH. Every reader masks the kind with FK_KIND. */
#define FK_NARROW(k, shift) ((uint32_t)(k) | ((uint32_t)(shift) << 8))
#define FK_KIND(k)          ((k) & 0xFFu)
#define FK_SHIFT(k)         ((k) >> 8)

enum {
    CC_E = 0, CC_NE, CC_S, CC_NS, CC_G, CC_GE, CC_L, CC_LE,
    CC_A, CC_AE, CC_B, CC_BE, CC_O, CC_NO, CC_P, CC_NP
};

static inline uint32_t recomp_parity8(uint8_t v);

static inline int recomp_cond(uint32_t kind, uint32_t a, uint32_t b, int cc) {
    uint32_t r, sh = FK_SHIFT(kind);
    int zf, sf, cf, of, pf;

    RECOMP_KIND_CHECKED(kind)
    kind = FK_KIND(kind);
    if (kind == FK_EFLAGS) {
        cf = (int)(a & 1u);
        pf = (int)((a >> 2) & 1u);
        zf = (int)((a >> 6) & 1u);
        sf = (int)((a >> 7) & 1u);
        of = (int)((a >> 11) & 1u);
        goto decide;
    }

    if (kind == FK_FCOM) {
        int32_t v = (int32_t)a;          /* -1 less, 0 equal, 1 greater, 2 unordered */
        if (v == 2) {                    /* NaN: ZF = PF = CF = 1, as fcomi/sahf leave them */
            switch (cc) {
            case CC_E: case CC_B: case CC_BE: case CC_P: return 1;
            default:                                     return 0;
            }
        }
        switch (cc) {
        case CC_NP:               return 1;
        case CC_E:                return v == 0;
        case CC_NE:               return v != 0;
        case CC_B:  case CC_L:    return v <  0;
        case CC_BE: case CC_LE:   return v <= 0;
        case CC_A:  case CC_G:    return v >  0;
        case CC_AE: case CC_GE:   return v >= 0;
        default:                  return 0;
        }
    }

    switch (kind) {
    case FK_ADD:
    case FK_INC:                          /* CF here is the ADD's; after INC the
                                             real CF is the preserved one --
                                             see recomp_cond_cf */
        r  = a + b;
        cf = (r < a);
        of = (int)((~(a ^ b) & (a ^ r)) >> 31);
        break;
    case FK_TEST:
        r  = a & b;
        cf = 0;
        of = 0;
        break;
    case FK_BT:
        r  = 0;
        cf = (int)((a >> (b & 31)) & 1u);
        of = 0;
        break;
    default:                              /* FK_CMP, FK_DEC and FK_NONE */
        r  = a - b;
        cf = (a < b);
        of = (int)(((a ^ b) & (a ^ r)) >> 31);
        break;
    }
    zf = (r == 0);
    sf = (int)(r >> 31);
    pf = (int)recomp_parity8((uint8_t)(r >> sh));

decide:
    switch (cc) {
    case CC_E:   return zf;
    case CC_NE:  return !zf;
    case CC_S:   return sf;
    case CC_NS:  return !sf;
    case CC_G:   return !zf && (sf == of);
    case CC_GE:  return sf == of;
    case CC_L:   return sf != of;
    case CC_LE:  return zf || (sf != of);
    case CC_A:   return !cf && !zf;
    case CC_AE:  return !cf;
    case CC_B:   return cf;
    case CC_BE:  return cf || zf;
    case CC_O:   return of;
    case CC_NO:  return !of;
    case CC_P:   return pf;
    case CC_NP:  return !pf;
    }
    return 0;
}

/* recomp_cond, with the carry that inc/dec PRESERVE. `cmp; inc; jae` reads
 * the cmp's CF, which the lifted code still has in _cf; deriving it from the
 * inc's operands is wrong (it corrupted MSVC 6's small-block heap). */
/* x87 compare outcome: -1 less, 0 equal, 1 greater, 2 unordered (a NaN). */
#define FPU_CMP(x, y) ((x) < (y) ? -1 : (x) > (y) ? 1 : (x) == (y) ? 0 : 2)

static inline int recomp_cond_cf(uint32_t kind, uint32_t a, uint32_t b, int cc,
                                 uint32_t cf) {
    if ((FK_KIND(kind) == FK_INC || FK_KIND(kind) == FK_DEC) &&
        (cc == CC_B || cc == CC_AE || cc == CC_A || cc == CC_BE)) {
        int zf = recomp_cond(kind, a, b, CC_E);
        RECOMP_CF_CHECKED(cf)
        switch (cc) {
        case CC_B:  return cf != 0;
        case CC_AE: return cf == 0;
        case CC_A:  return cf == 0 && !zf;
        default:    return cf != 0 || zf;
        }
    }
    return recomp_cond(kind, a, b, cc);
}

/* CF as adc/sbb read it: derived from an add/sub/cmp's operands (which do
 * not write `_cf`), otherwise the `_cf` the instruction kept (adc, sbb, shifts,
 * logic ops, inc/dec, popfd/sahf). The lifter's precise_carry option. */
static inline uint32_t recomp_carry(uint32_t kind, uint32_t a, uint32_t b, uint32_t cf) {
    switch (FK_KIND(kind)) {
    case FK_ADD: return a + b < a;
    case FK_CMP: return a < b;
    default:     RECOMP_CF_CHECKED(cf) return cf;
    }
}

/* Bit 1 reads as 1 on every x86, and IF is set in any process this runtime
 * will ever host. A PUSHFD that omitted them differs from hardware in a way
 * guest CPU-detection code notices. */
#define RECOMP_EFLAGS_FIXED 0x00000202u

static inline uint32_t recomp_parity8(uint8_t v) {
    v ^= (uint8_t)(v >> 4);
    v ^= (uint8_t)(v >> 2);
    v ^= (uint8_t)(v >> 1);
    return (uint32_t)((~v) & 1u);
}

/* PF of a lazily captured result: parity of its low byte. `shift` undoes the
 * left-alignment _flag_capture gives narrow operands (24 for 8-bit). */
#define RECOMP_PF(r, shift) ((int)recomp_parity8((uint8_t)((uint32_t)(r) >> (shift))))

/* The six arithmetic flags as a word, given a result and the three that do
 * not come from it. */
static inline uint32_t recomp_flags_pack(uint32_t r, uint32_t cf, uint32_t af,
                                         uint32_t of) {
    uint32_t e = RECOMP_EFLAGS_FIXED | (cf & 1u) | ((af & 1u) << 4) | ((of & 1u) << 11);
    if (r == 0) e |= 0x40u;               /* ZF */
    e |= (r >> 31) << 7;                  /* SF */
    e |= recomp_parity8((uint8_t)r) << 2; /* PF */
    return e;
}

/*
 * The flags as one word: PUSHFD, and the flag oracle the differential harness
 * compares against.
 *
 * The lazy tuple already holds everything the six arithmetic flags derive
 * from, so this is that derivation done all at once instead of one flag at a
 * time. CF is the exception: the tuple carries it for ADD/SUB/CMP, while
 * shifts, rotates, NEG, STC/CLC/CMC and ADC/SBB maintain the running `_cf` --
 * so every other kind takes the carry it is handed.
 *
 * AF exists here and nowhere else in the 32-bit model. It costs nothing --
 * (a ^ b ^ r) bit 4 comes out of operands the tuple already stored -- and
 * PUSHFD round-trips it, so code that saves and restores flags around a call
 * does not silently drop a flag it never mentions. Hardware leaves AF
 * undefined after a logic op; this reports 0 there, deterministically.
 */
static inline uint32_t recomp_eflags(uint32_t kind, uint32_t a, uint32_t b,
                                     uint32_t cf_in, int df) {
    uint32_t r, e, sh = FK_SHIFT(kind);
    uint32_t cf = cf_in & 1u, of = 0, af = 0;

    RECOMP_KIND_CHECKED(kind)
    kind = FK_KIND(kind);

    if (kind == FK_EFLAGS) {
        /* Already a word. DF still comes from `_df`: a CLD after the POPFD
           moved it and the saved word did not follow.

           AC (18) and ID (21) ride along because a POPFD/PUSHFD pair is how
           every 1990s binary asks the CPU a yes/no question about itself: write
           the bit, read it back, see whether it stuck. ID is the CPUID probe --
           drop it here and the readback matches the original word, the program
           concludes there is no CPUID, and a game that needs MMX puts up "This
           CPU does not have an MMX unit" and quits. They are the only two bits
           user mode can actually toggle, so carrying them costs one mask. */
        e = (a & (1u | 4u | 0x10u | 0x40u | 0x80u | 0x800u
                  | 0x40000u | 0x200000u)) | RECOMP_EFLAGS_FIXED;
        return (df < 0) ? (e | 0x400u) : e;
    }

    switch (kind) {
    case FK_ADD: case FK_INC:
        r  = a + b;
        if (kind == FK_ADD) cf = (r < a);
        RECOMP_CF_CHECKED(kind == FK_ADD ? 0 : cf_in)
        of = (~(a ^ b) & (a ^ r)) >> 31;
        af = ((a ^ b ^ r) >> (sh + 4)) & 1u;
        break;
    case FK_TEST:
        /* and/or/xor/test clear CF (the lifter stores that); a shift leaves
           the bit it shifted out in `_cf`. Either way the carry is `cf_in`. */
        r  = a & b;
        break;
    case FK_BT:
        r  = 0;
        cf = (a >> (b & 31)) & 1u;
        break;
    case FK_NONE: case FK_FCOM:
        /* Nothing has written the arithmetic flags (or fcom wrote a comparison
           this word cannot express). Report the carry we hold and leave the
           rest clear: deriving ZF and PF from an invented zero result would
           report two flags as set that no instruction ever set. */
        e = RECOMP_EFLAGS_FIXED | cf;
        return (df < 0) ? (e | 0x400u) : e;
    default:                              /* FK_CMP, FK_DEC */
        r  = a - b;
        if (kind == FK_CMP) cf = (a < b);
        RECOMP_CF_CHECKED(kind == FK_CMP ? 0 : cf_in)
        of = ((a ^ b) & (a ^ r)) >> 31;
        af = ((a ^ b ^ r) >> (sh + 4)) & 1u;
        break;
    }

    e = recomp_flags_pack(r, cf, af, of);
    if (sh)                               /* narrow: PF of the low byte, at bit sh */
        e = (e & ~4u) | (recomp_parity8((uint8_t)(r >> sh)) << 2);
    if (df < 0) e |= 0x400u;              /* DF */
    return e;
}

/*
 * ADC and SBB take the carry as a THIRD input, and the lazy triple cannot hold
 * one: folding it into the source (`a + (b + c)`) loses it whenever b is all
 * ones, and modelling `a - b - c` as a SUB of `b + c` gets the borrow wrong
 * whenever a != b. So they compute their flags at the instruction and hand
 * back the finished word, which the caller stores as FK_EFLAGS -- the same
 * escape hatch POPFD uses.
 */
static inline uint32_t recomp_flags_adc(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t r = a + b + c;
    return recomp_flags_pack(r,
                             c ? (r <= a) : (r < a),
                             ((a ^ b ^ r) >> 4) & 1u,
                             (~(a ^ b) & (a ^ r)) >> 31);
}

static inline uint32_t recomp_flags_sbb(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t r = a - b - c;
    return recomp_flags_pack(r,
                             c ? (a <= b) : (a < b),
                             ((a ^ b ^ r) >> 4) & 1u,
                             ((a ^ b) & (a ^ r)) >> 31);
}

/*
 * A rotate writes CF and leaves ZF, SF and OF alone.
 *
 * The lazy flag triple cannot say that: it holds one instruction's operands, so
 * publishing the rotate's carry through it would have to throw away the compare
 * that set ZF, and NOT publishing it leaves a following `jae`/`jb` reading the
 * carry of whatever came before. The RLE sprite decoder in Gizmos & Gadgets
 * does exactly this -- `sub bx,cx; rcr cl,1; rep movsw; jae` -- where the jae
 * is asking whether the count was odd, and answering it with the sub's borrow
 * ran the decoder off the end of both the sprite and the framebuffer.
 *
 * So a rotate freezes the flags into a word, the same escape hatch ADC and
 * POPFD use, and overwrites just the carry.
 *
 * OF is carried over rather than recomputed: x86 only defines it for a rotate
 * of exactly 1, and no compiler emits a branch on it.
 */
static inline uint32_t recomp_eflags_setcf(uint32_t kind, uint32_t a, uint32_t b,
                                           uint32_t cf, int df) {
    return (recomp_eflags(kind, a, b, cf, df) & ~1u) | (cf & 1u);
}

/* ============================================================
 * Bit Manipulation
 * ============================================================ */

#define ROL32(val, n) (((uint32_t)(val) << ((n) & 31)) | ((uint32_t)(val) >> (32 - ((n) & 31))))
#define ROR32(val, n) (((uint32_t)(val) >> ((n) & 31)) | ((uint32_t)(val) << (32 - ((n) & 31))))
#define BSWAP32(val)  ( (((val) & 0xFF) << 24) | (((val) & 0xFF00) << 8) | \
                        (((val) >> 8) & 0xFF00) | (((val) >> 24) & 0xFF) )

/* ============================================================
 * MMX
 *
 * Eight 64-bit registers holding packed bytes/words/dwords. On real hardware
 * they alias the x87 stack, which is why MMX code must `emms` before touching
 * the FPU again; we keep the two apart, so `emms` is a no-op here and code that
 * deliberately interleaved them would behave differently. POD does not: it is
 * the MMX build, and its rasterizer is a well-formed MMX block per span.
 *
 * Global, like the rest of the register file here; a multi-threaded target
 * wants them thread-local instead.
 * ============================================================ */

extern RECOMP_HOSTDATA uint64_t g_mm[8];

#define MM_W(v, i)  ((int16_t)((uint64_t)(v) >> ((i) * 16)))
#define MM_D(v, i)  ((int32_t)((uint64_t)(v) >> ((i) * 32)))
#define MM_PUT_W(i, x) ((uint64_t)(uint16_t)(x) << ((i) * 16))
#define MM_PUT_D(i, x) ((uint64_t)(uint32_t)(x) << ((i) * 32))

static inline int16_t mmx_sat16(int32_t v) {
    return (int16_t)(v > 32767 ? 32767 : v < -32768 ? -32768 : v);
}

static inline uint64_t mmx_paddw(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 4; i++) r |= MM_PUT_W(i, MM_W(a, i) + MM_W(b, i));
    return r;
}
static inline uint64_t mmx_psubw(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 4; i++) r |= MM_PUT_W(i, MM_W(a, i) - MM_W(b, i));
    return r;
}
static inline uint64_t mmx_paddd(uint64_t a, uint64_t b) {
    return MM_PUT_D(0, MM_D(a, 0) + MM_D(b, 0)) | MM_PUT_D(1, MM_D(a, 1) + MM_D(b, 1));
}
static inline uint64_t mmx_psubd(uint64_t a, uint64_t b) {
    return MM_PUT_D(0, MM_D(a, 0) - MM_D(b, 0)) | MM_PUT_D(1, MM_D(a, 1) - MM_D(b, 1));
}
static inline uint64_t mmx_paddsw(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 4; i++) r |= MM_PUT_W(i, mmx_sat16(MM_W(a, i) + MM_W(b, i)));
    return r;
}
static inline uint64_t mmx_psubsw(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 4; i++) r |= MM_PUT_W(i, mmx_sat16(MM_W(a, i) - MM_W(b, i)));
    return r;
}
/* High half of each signed 16x16 product -- the fixed-point multiply an MMX
 * rasterizer scales colour and texture coordinates with. */
static inline uint64_t mmx_pmulhw(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 4; i++)
        r |= MM_PUT_W(i, (int16_t)(((int32_t)MM_W(a, i) * MM_W(b, i)) >> 16));
    return r;
}
static inline uint64_t mmx_pmullw(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 4; i++) r |= MM_PUT_W(i, (int16_t)((int32_t)MM_W(a, i) * MM_W(b, i)));
    return r;
}
/* Two dwords, each the sum of a neighbouring pair of 16x16 products. */
static inline uint64_t mmx_pmaddwd(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 2; i++)
        r |= MM_PUT_D(i, (uint32_t)((int32_t)MM_W(a, i*2) * MM_W(b, i*2))   /* the sum wraps: */
                       + (uint32_t)((int32_t)MM_W(a, i*2+1) * MM_W(b, i*2+1)));   /* 2 x 0x8000^2 */
    return r;
}
/* Interleave: the low (or high) halves of a and b, a's element first. */
static inline uint64_t mmx_punpcklwd(uint64_t a, uint64_t b) {
    return MM_PUT_W(0, MM_W(a,0)) | MM_PUT_W(1, MM_W(b,0))
         | MM_PUT_W(2, MM_W(a,1)) | MM_PUT_W(3, MM_W(b,1));
}
static inline uint64_t mmx_punpckhwd(uint64_t a, uint64_t b) {
    return MM_PUT_W(0, MM_W(a,2)) | MM_PUT_W(1, MM_W(b,2))
         | MM_PUT_W(2, MM_W(a,3)) | MM_PUT_W(3, MM_W(b,3));
}
static inline uint64_t mmx_punpcklbw(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 4; i++) {
        r |= (uint64_t)(uint8_t)(a >> (i*8)) << (i*16);
        r |= (uint64_t)(uint8_t)(b >> (i*8)) << (i*16 + 8);
    }
    return r;
}
static inline uint64_t mmx_punpckhbw(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 4; i++) {
        r |= (uint64_t)(uint8_t)(a >> (32 + i*8)) << (i*16);
        r |= (uint64_t)(uint8_t)(b >> (32 + i*8)) << (i*16 + 8);
    }
    return r;
}
static inline uint64_t mmx_punpckldq(uint64_t a, uint64_t b) {
    return (uint64_t)(uint32_t)a | ((uint64_t)(uint32_t)b << 32);
}
static inline uint64_t mmx_punpckhdq(uint64_t a, uint64_t b) {
    return (uint64_t)(uint32_t)(a >> 32) | ((uint64_t)(uint32_t)(b >> 32) << 32);
}
/* Shifts. A count wider than the element is not a wrapped shift on x86: the
 * logical forms produce zero and the arithmetic ones produce the sign. */
static inline uint64_t mmx_psllq(uint64_t a, uint32_t c) { return c > 63 ? 0 : a << c; }
static inline uint64_t mmx_psrlq(uint64_t a, uint32_t c) { return c > 63 ? 0 : a >> c; }
static inline uint64_t mmx_psllw(uint64_t a, uint32_t c) {
    uint64_t r = 0;
    if (c > 15) return 0;
    for (int i = 0; i < 4; i++) r |= MM_PUT_W(i, (uint16_t)MM_W(a, i) << c);
    return r;
}
static inline uint64_t mmx_psrlw(uint64_t a, uint32_t c) {
    uint64_t r = 0;
    if (c > 15) return 0;
    for (int i = 0; i < 4; i++) r |= MM_PUT_W(i, (uint16_t)MM_W(a, i) >> c);
    return r;
}
static inline uint64_t mmx_psraw(uint64_t a, uint32_t c) {
    uint64_t r = 0;
    if (c > 15) c = 15;
    for (int i = 0; i < 4; i++) r |= MM_PUT_W(i, (int16_t)(MM_W(a, i) >> c));
    return r;
}
static inline uint64_t mmx_pslld(uint64_t a, uint32_t c) {
    if (c > 31) return 0;
    return MM_PUT_D(0, (uint32_t)MM_D(a,0) << c) | MM_PUT_D(1, (uint32_t)MM_D(a,1) << c);
}
static inline uint64_t mmx_psrld(uint64_t a, uint32_t c) {
    if (c > 31) return 0;
    return MM_PUT_D(0, (uint32_t)MM_D(a,0) >> c) | MM_PUT_D(1, (uint32_t)MM_D(a,1) >> c);
}
static inline uint64_t mmx_psrad(uint64_t a, uint32_t c) {
    if (c > 31) c = 31;
    return MM_PUT_D(0, MM_D(a,0) >> c) | MM_PUT_D(1, MM_D(a,1) >> c);
}
/* Pack with saturation, a's elements low. */
static inline uint64_t mmx_packssdw(uint64_t a, uint64_t b) {
    return MM_PUT_W(0, mmx_sat16(MM_D(a,0))) | MM_PUT_W(1, mmx_sat16(MM_D(a,1)))
         | MM_PUT_W(2, mmx_sat16(MM_D(b,0))) | MM_PUT_W(3, mmx_sat16(MM_D(b,1)));
}
static inline uint64_t mmx_packuswb(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 4; i++) {
        int16_t v = MM_W(a, i); uint8_t p = (uint8_t)(v < 0 ? 0 : v > 255 ? 255 : v);
        r |= (uint64_t)p << (i * 8);
        v = MM_W(b, i);         p = (uint8_t)(v < 0 ? 0 : v > 255 ? 255 : v);
        r |= (uint64_t)p << (32 + i * 8);
    }
    return r;
}
static inline uint64_t mmx_pcmpeqw(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 4; i++) r |= MM_PUT_W(i, MM_W(a,i) == MM_W(b,i) ? 0xFFFF : 0);
    return r;
}
static inline uint64_t mmx_pcmpgtw(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 4; i++) r |= MM_PUT_W(i, MM_W(a,i) > MM_W(b,i) ? 0xFFFF : 0);
    return r;
}
static inline uint64_t mmx_pcmpeqd(uint64_t a, uint64_t b) {
    return MM_PUT_D(0, MM_D(a,0) == MM_D(b,0) ? -1 : 0) | MM_PUT_D(1, MM_D(a,1) == MM_D(b,1) ? -1 : 0);
}
static inline uint64_t mmx_pcmpgtd(uint64_t a, uint64_t b) {
    return MM_PUT_D(0, MM_D(a,0) > MM_D(b,0) ? -1 : 0) | MM_PUT_D(1, MM_D(a,1) > MM_D(b,1) ? -1 : 0);
}

/* Bytes, and the unsigned-saturating forms. A software renderer's translucency
 * is one paddusb per pixel: the texel's colour added to the screen's, each
 * channel stopping at 255. */
#define MM_B(v, i)     ((int8_t)((uint64_t)(v) >> ((i) * 8)))
#define MM_UB(v, i)    ((uint8_t)((uint64_t)(v) >> ((i) * 8)))
#define MM_UW(v, i)    ((uint16_t)((uint64_t)(v) >> ((i) * 16)))
#define MM_PUT_B(i, x) ((uint64_t)(uint8_t)(x) << ((i) * 8))
#define MMX_LANES(n, put, expr) do { for (int i = 0; i < (n); i++) r |= put(i, (expr)); } while (0)
static inline int mmx_clamp(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }

static inline uint64_t mmx_paddb(uint64_t a, uint64_t b)   { uint64_t r = 0; MMX_LANES(8, MM_PUT_B, MM_UB(a,i) + MM_UB(b,i)); return r; }
static inline uint64_t mmx_psubb(uint64_t a, uint64_t b)   { uint64_t r = 0; MMX_LANES(8, MM_PUT_B, MM_UB(a,i) - MM_UB(b,i)); return r; }
static inline uint64_t mmx_paddsb(uint64_t a, uint64_t b)  { uint64_t r = 0; MMX_LANES(8, MM_PUT_B, mmx_clamp(MM_B(a,i) + MM_B(b,i), -128, 127)); return r; }
static inline uint64_t mmx_psubsb(uint64_t a, uint64_t b)  { uint64_t r = 0; MMX_LANES(8, MM_PUT_B, mmx_clamp(MM_B(a,i) - MM_B(b,i), -128, 127)); return r; }
static inline uint64_t mmx_paddusb(uint64_t a, uint64_t b) { uint64_t r = 0; MMX_LANES(8, MM_PUT_B, mmx_clamp(MM_UB(a,i) + MM_UB(b,i), 0, 255)); return r; }
static inline uint64_t mmx_psubusb(uint64_t a, uint64_t b) { uint64_t r = 0; MMX_LANES(8, MM_PUT_B, mmx_clamp(MM_UB(a,i) - MM_UB(b,i), 0, 255)); return r; }
static inline uint64_t mmx_paddusw(uint64_t a, uint64_t b) { uint64_t r = 0; MMX_LANES(4, MM_PUT_W, mmx_clamp(MM_UW(a,i) + MM_UW(b,i), 0, 65535)); return r; }
static inline uint64_t mmx_psubusw(uint64_t a, uint64_t b) { uint64_t r = 0; MMX_LANES(4, MM_PUT_W, mmx_clamp(MM_UW(a,i) - MM_UW(b,i), 0, 65535)); return r; }
static inline uint64_t mmx_pcmpeqb(uint64_t a, uint64_t b) { uint64_t r = 0; MMX_LANES(8, MM_PUT_B, MM_UB(a,i) == MM_UB(b,i) ? 0xFF : 0); return r; }
static inline uint64_t mmx_pcmpgtb(uint64_t a, uint64_t b) { uint64_t r = 0; MMX_LANES(8, MM_PUT_B, MM_B(a,i) > MM_B(b,i) ? 0xFF : 0); return r; }
/* The four SSE added for mm registers: signed words, unsigned bytes. */
static inline uint64_t mmx_pmaxsw(uint64_t a, uint64_t b) { uint64_t r = 0; MMX_LANES(4, MM_PUT_W, MM_W(a,i) > MM_W(b,i) ? MM_W(a,i) : MM_W(b,i)); return r; }
static inline uint64_t mmx_pminsw(uint64_t a, uint64_t b) { uint64_t r = 0; MMX_LANES(4, MM_PUT_W, MM_W(a,i) < MM_W(b,i) ? MM_W(a,i) : MM_W(b,i)); return r; }
static inline uint64_t mmx_pmaxub(uint64_t a, uint64_t b) { uint64_t r = 0; MMX_LANES(8, MM_PUT_B, MM_UB(a,i) > MM_UB(b,i) ? MM_UB(a,i) : MM_UB(b,i)); return r; }
static inline uint64_t mmx_pminub(uint64_t a, uint64_t b) { uint64_t r = 0; MMX_LANES(8, MM_PUT_B, MM_UB(a,i) < MM_UB(b,i) ? MM_UB(a,i) : MM_UB(b,i)); return r; }
/* Signed words to signed bytes with saturation, a's elements low. */
static inline uint64_t mmx_packsswb(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    MMX_LANES(4, MM_PUT_B, mmx_clamp(MM_W(a,i), -128, 127));
    for (int i = 0; i < 4; i++) r |= MM_PUT_B(4 + i, mmx_clamp(MM_W(b,i), -128, 127));
    return r;
}

/* ============================================================
 * SSE / SSE2
 *
 * Eight 128-bit registers, global like the rest of the register file; the
 * lifter emits _xmm[n] (tools/lift/lift32_sse.py has the instruction side).
 * Lanes are read through the union, so a register holds whatever bits were
 * put in it and a float lane never passes through the x87.
 *
 * MXCSR is kept for ldmxcsr/stmxcsr and its rounding field drives cvtss2si,
 * cvtsd2si and cvtps2pi. Exceptions stay masked, FTZ/DAZ are not modelled.
 * ============================================================ */

typedef union {
    float    f32[4];
    double   f64[2];
    uint64_t u64[2];
    uint32_t u32[4];
    int32_t  i32[4];
    uint16_t u16[8];
    int16_t  i16[8];
    uint8_t  u8[16];
} xmm_t;

extern RECOMP_HOSTDATA xmm_t    g_xmm[8];
extern RECOMP_HOSTDATA uint32_t g_mxcsr;

static inline xmm_t xmm_ld(uint32_t a) { xmm_t v; memcpy(&v, (const void*)ADDR(a), 16); return v; }
static inline void  xmm_st(uint32_t a, xmm_t v) { memcpy((void*)ADDR(a), &v, 16); }
static inline float    sse_f32(uint32_t u) { float f; memcpy(&f, &u, 4); return f; }
static inline uint32_t sse_u32(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
static inline double   sse_f64(uint64_t u) { double d; memcpy(&d, &u, 8); return d; }
static inline uint64_t sse_u64(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }

/* float/double -> int32 as cvt(t)ss2si does: NaN or out of range gives the
 * "integer indefinite" 0x80000000. Rounding is MXCSR's (bits 13-14), or
 * toward zero for the cvtt forms. */
static inline int32_t sse_cvt_i32(double v, int chop) {
    if (!chop)
        switch ((g_mxcsr >> 13) & 3) {
        case 0: v = nearbyint(v); break;            /* the host's default: nearest-even */
        case 1: v = floor(v); break;
        case 2: v = ceil(v); break;
        default: v = trunc(v); break;
        }
    if (!(v > -2147483649.0 && v < 2147483648.0)) return (int32_t)0x80000000u;
    return (int32_t)v;
}

/* minss/maxss: the SECOND operand whenever the compare is false, NaN or
 * equal (+0 vs -0) included. A C fminf/fmaxf would not. */
static inline float  sse_minf(float a, float b) { return a < b ? a : b; }
static inline float  sse_maxf(float a, float b) { return a > b ? a : b; }
static inline double sse_mind(double a, double b) { return a < b ? a : b; }
static inline double sse_maxd(double a, double b) { return a > b ? a : b; }

/* comiss/ucomiss/comisd/ucomisd and fcomi: the EFLAGS word, ZF PF CF, with
 * OF SF AF clear. Unordered sets all three. */
#define SSE_COMI(a, b) ((a) < (b) ? 0x01u : (a) > (b) ? 0x00u : (a) == (b) ? 0x40u : 0x45u)

/* cmpXXps/ss predicates 0-7: eq lt le unord neq nlt nle ord. */
static inline uint32_t sse_cmp_pred(double a, double b, int p) {
    int r;
    switch (p & 7) {
    case 0: r = a == b; break;
    case 1: r = a < b; break;
    case 2: r = a <= b; break;
    case 3: r = a != a || b != b; break;
    case 4: r = !(a == b); break;
    case 5: r = !(a < b); break;
    case 6: r = !(a <= b); break;
    default: r = a == a && b == b; break;
    }
    return r ? 0xFFFFFFFFu : 0;
}

/* ============================================================
 * FPU Stack Helpers
 * ============================================================ */

/* The x87 register is 80 bits with a 64-bit mantissa; ours is a double with 53.
 * That is invisible for arithmetic but not for `fild qword / fistp qword`, the
 * era's idiom for moving 8 bytes (a packed x,y pair, a 64-bit counter): through
 * a double, a large high dword rounds away the low bits. Nocturne's clipper
 * copies vertices that way and got x = -20/65536 where the original had 0, then
 * filled a 65535-pixel span. So each slot shadows the exact int64 `fild qword`
 * loaded, and `fistp qword` stores the shadow while the slot's double still
 * equals it (nothing has computed on it since).
 *
 * selectany/weak: one shared instance, defined by the header itself, so no
 * project runtime has to grow a definition for it. */
#if defined(_WIN32)   /* mingw too, as RECOMP_WEAK */
#define RECOMP_SHARED_DATA __declspec(selectany)
#else
#define RECOMP_SHARED_DATA __attribute__((weak))
#endif
#ifdef RECOMP_X87_RING
/* The x87 stack as a pointer into a long buffer, as the FPU's TOP is: a push
 * moves it down one, a pop up one, st(i) is g_stp[i]. The eight-register
 * shuffle of fp_push_impl (sixteen moves a push or pop, through globals the
 * compiler cannot keep in registers) was most of the cost of x87-heavy lifted
 * code. The pointer is moved back to the middle (the eight live values with
 * it) when it nears an end. Host: g_stbuf/g_sti64buf/g_stp/g_sti64p and
 * recomp_x87_recentre (win32hle host_lite.c). */
#define X87_RING 4096
extern RECOMP_HOSTDATA double  g_stbuf[X87_RING];
extern RECOMP_HOSTDATA int64_t g_sti64buf[X87_RING];
#ifndef RECOMP_REG_STRUCT
extern RECOMP_HOSTDATA double  *g_stp;
extern RECOMP_HOSTDATA int64_t *g_sti64p;
#endif
void recomp_x87_recentre(void);
#define g_st_i64 g_sti64p
static inline void fp_push_ring(double val, int64_t shadow) {
    if (__builtin_expect(g_stp == g_stbuf, 0)) recomp_x87_recentre();
    --g_stp, --g_sti64p;
    g_stp[0] = val, g_sti64p[0] = shadow;
}
static inline double fp_pop_ring(void) {
    double v = g_stp[0];
    ++g_stp, ++g_sti64p;
    if (__builtin_expect(g_stp >= g_stbuf + X87_RING - 8, 0)) recomp_x87_recentre();
    return v;
}
#else
RECOMP_SHARED_DATA int64_t g_st_i64[8] = {0};
#endif

static inline void fp_push_impl(double* st, int* top, double val) {
    /* Shift stack down, push new value */
    for (int i = 7; i > 0; i--) { st[i] = st[i-1]; g_st_i64[i] = g_st_i64[i-1]; }
    st[0] = val;
    g_st_i64[0] = 0;
    (*top)++;
}

static inline double fp_pop_impl(double* st, int* top) {
    double val = st[0];
    for (int i = 0; i < 7; i++) { st[i] = st[i+1]; g_st_i64[i] = g_st_i64[i+1]; }
    st[7] = 0.0;
    g_st_i64[7] = 0;
    (*top)--;
    return val;
}

#if defined(RECOMP_X87_LOCAL) && defined(RECOMP_GENERATED_CODE) && defined(RECOMP_LOCAL_REGS)
/* st(i) and its shadow: a local while the function pushed it, else the ring */
#define _ST(i)  (*((_xk - 1 - (i)) >= 0 ? &_xs[_xk - 1 - (i)] : &g_stp[(i) - _xk]))
#define _STI(i) (*((_xk - 1 - (i)) >= 0 ? &_xsi[_xk - 1 - (i)] : &g_sti64p[(i) - _xk]))
/* (eight locals at most: a ninth push hands them to the ring first) */
#define fp_push(val) do { double _pv_ = (val); if (_xk >= 8) RECOMP_X87_FLUSH(); \
    _xs[_xk] = _pv_, _xsi[_xk] = 0, _xk++; } while (0)
#define fp_pop()     (_xk > 0 ? _xs[--_xk] : fp_pop_ring())
#elif defined(RECOMP_X87_RING)
#define _ST(i)  _st[i]
#define _STI(i) g_st_i64[i]
#define fp_push(val) fp_push_ring((val), 0)
#define fp_pop()     fp_pop_ring()
#else
#define _ST(i)  _st[i]
#define _STI(i) g_st_i64[i]
#define fp_push(val) fp_push_impl(_st, &_fp_top, (val))
#define fp_pop()     fp_pop_impl(_st, &_fp_top)
#endif

/* fild qword: push with the exact value shadowed. */
#define fp_push_i64(v) do { int64_t _pv = (int64_t)(v); \
    fp_push((double)_pv); _STI(0) = _pv; } while (0)
/* fxch st(i), keeping each slot's shadow with its value. */
#define fp_xch(i) do { double _t = _ST(0); _ST(0) = _ST(i); _ST(i) = _t; \
    int64_t _ti = _STI(0); _STI(0) = _STI(i); _STI(i) = _ti; } while (0)

/* fist/fistp round by the control word's RC field (bits 10-11), not by C's
 * truncating cast. MSVC's __ftol sets chop before its fistp, so a plain cast
 * looked right for years; Quake-lineage rasterisers deliberately run fistp in
 * nearest (the default), floor or ceil mode, and a cast shifts every span and
 * texture coordinate by up to one. */
static inline double fp_round_cw(double v, uint16_t cw) {
    switch ((cw >> 10) & 3) {
    case 0:  return nearbyint(v);   /* nearest-even: the host default mode */
    case 1:  return floor(v);
    case 2:  return ceil(v);
    default: return trunc(v);
    }
}
#define fp_to_int(v) fp_round_cw((v), _fpu_cw)
/* A value the integer cannot hold, or NaN, stores the "integer indefinite", the
 * most negative one. A C cast leaves that case undefined: x86 hosts happened to
 * get 32 and 64 bits right and 16 bits wrong, arm64 ones saturate. */
static inline uint16_t fp_fit16(double r) { return r >= -32768.0 && r < 32768.0 ? (uint16_t)(int32_t)r : 0x8000u; }
static inline uint32_t fp_fit32(double r) { return r >= -2147483648.0 && r < 2147483648.0 ? (uint32_t)(int32_t)r : 0x80000000u; }
static inline int64_t  fp_fit64(double r) {
    return r >= -9223372036854775808.0 && r < 9223372036854775808.0 ? (int64_t)r : INT64_MIN;
}

/* fistp qword: the exact shadow while st0 is still the value fild loaded.
 * The test rounds the shadow through a double in memory, as the push stored
 * it: on a host compiled for the x87 (clang-cl for i686 has no SSE2 unless
 * asked) a plain (double)shadow stays in a register with all 64 bits, never
 * equals the rounded st0 past 2^53, and the fistp wrote the rounded value.
 * Watcom copies structs 8 bytes at a time through fild/fistp: a vertex's
 * sx = -1 ("project me") with sy above it came out as sx = 0, sy + 1, and
 * Nocturne's rasterizer read a span 65,535 pixels long. */
static inline int64_t fp_st0_to_i64(double v0, int64_t shadow, uint16_t cw) {
    volatile double as_pushed = (double)shadow;
    return (v0 == as_pushed) ? shadow : fp_fit64(fp_round_cw(v0, cw));
}

/* The 80-bit extended format, for `fld/fstp xword`. The model's stack is
 * double, so a load rounds to double and a store widens. The CRT keeps 2*pi
 * and friends as xword constants; a load that pushed 0.0 made sin/cos reduce
 * by fmod(x, 0) = NaN, and Gunman's AngleVectors drew nothing. */
static inline double fp_ld80(const uint8_t* p) {
    uint64_t m; uint16_t se;
    memcpy(&m, p, 8); memcpy(&se, p + 8, 2);
    int e = se & 0x7FFF;
    double v;
    if (e == 0x7FFF)
        v = (m << 1) ? NAN : INFINITY;
    else
        v = ldexp((double)m, (e ? e : 1) - 16383 - 63);
    return (se & 0x8000) ? -v : v;
}
static inline void fp_st80(uint8_t* p, double v) {
    uint64_t m = 0; uint16_t se = signbit(v) ? 0x8000 : 0;
    if (isnan(v)) { se |= 0x7FFF; m = 0xC000000000000000ull; }
    else if (isinf(v)) { se |= 0x7FFF; m = 0x8000000000000000ull; }
    else if (v != 0.0) {
        int e; double f = frexp(fabs(v), &e);      /* f in [0.5, 1) */
        m = (uint64_t)ldexp(f, 64);                /* exact: 53 bits */
        se |= (uint16_t)(e - 1 + 16383);
    }
    memcpy(p, &m, 8); memcpy(p + 8, &se, 2);
}

/* Packed BCD (fbld/fbstp tbyte): 18 digits, two per byte from the low end,
 * the sign in bit 7 of byte 9. CodeWarrior's strtod (__dec2num) loads its
 * digit string this way; lifted as nothing, every atof returned 0 and Tribes 2
 * read each "1" in its prefs as false. */
static inline int64_t fp_bcd_ld(const uint8_t* p) {
    int64_t v = 0;
    for (int i = 8; i >= 0; i--) v = v * 100 + (p[i] >> 4) * 10 + (p[i] & 15);
    return (p[9] & 0x80) ? -v : v;
}
static inline void fp_bcd_st(uint8_t* p, int64_t v) {
    uint64_t u = v < 0 ? (uint64_t)-v : (uint64_t)v;
    for (int i = 0; i < 9; i++) { p[i] = (uint8_t)(u % 10 | (u / 10 % 10) << 4); u /= 100; }
    p[9] = v < 0 ? 0x80 : 0;
}

/* ============================================================
 * CPUID stub
 * ============================================================ */

/* Feature bits the guest may see, ANDed into leaf 1 (edx/ecx) and leaf
 * 0x80000001 (edx: 3DNow!). All ones by default. Libraries that dispatch on
 * CPUID -- D3DX above all -- pick SSE/3DNow! paths on a modern host, and the
 * global-register lifter does not implement most of those instructions; a
 * host that clears the bits gets the x87 paths instead (The Movies: 16,977
 * unimplemented SIMD sites against a handful of x87 ones). */
RECOMP_WEAK uint32_t g_cpuid_edx1 RECOMP_WEAK_INIT(0xFFFFFFFFu), g_cpuid_ecx1 RECOMP_WEAK_INIT(0xFFFFFFFFu);
RECOMP_WEAK uint32_t g_cpuid_edx_ext RECOMP_WEAK_INIT(0xFFFFFFFFu);
/* Leaf 7 subleaf 0 ebx: AVX2, BMI, SHA (bit 29) and the rest. MSVC 14 CRTs and
 * crypto code dispatch on these too (Sven Co-op: sha256rnds2, vpxor paths). */
RECOMP_WEAK uint32_t g_cpuid_ebx7 RECOMP_WEAK_INIT(0xFFFFFFFFu);
/* Nonzero replaces leaf 1's family/model/stepping (eax). Some libraries pick
 * SIMD paths by family alone (Crypto++ on family 0xF), past the feature bits. */
RECOMP_WEAK uint32_t g_cpuid_signature RECOMP_WEAK_INIT(0);

static inline void CPUID_impl(uint32_t eax_val, uint32_t ebx_val, uint32_t ecx_val, uint32_t edx_val) {
#ifdef _MSC_VER
    int info[4];
    __cpuidex(info, eax_val, ecx_val);
    g_eax = info[0]; g_ebx = info[1]; g_ecx = info[2]; g_edx = info[3];
    if (eax_val == 1) { g_edx &= g_cpuid_edx1; g_ecx &= g_cpuid_ecx1;
                        if (g_cpuid_signature) g_eax = g_cpuid_signature; }
    if (eax_val == 0x80000001u) g_edx &= g_cpuid_edx_ext;
    if (eax_val == 7 && ecx_val == 0) g_ebx &= g_cpuid_ebx7;
    (void)ebx_val; (void)edx_val;
#else
    (void)eax_val; (void)ebx_val; (void)ecx_val; (void)edx_val;
#endif
}

/* CPUID_impl writes the global registers */
#define CPUID(a, b, c, d) do { RECOMP_REGS_OUT(); CPUID_impl(a, b, c, d); RECOMP_REGS_IN(); } while (0)

/* ============================================================
 * Indirect Call Dispatch
 * ============================================================ */

/* The VA of the function currently executing (see RECOMP_ENTER below); an
 * unresolved dispatch is far more useful with its caller named. */
#ifndef RECOMP_REG_STRUCT
extern RECOMP_HOSTDATA uint32_t g_cur_func;
#endif

/* Enter a lifted body at an address inside it, not at its start. An alias
 * entry (a catalog entry inside another function's code) lifts as a stub that
 * sets this and calls the body that owns the code; the body's prologue jumps
 * to the label and clears it (generate.alias_stub, lift_function_linear's
 * alias_entries). Without it every alias is a second copy of the rest of its
 * parent. One instance is enough: it is set and read with no guest code in
 * between, under the machine lock. */
#ifndef RECOMP_REG_STRUCT
RECOMP_WEAK uint32_t g_alias_entry;
#endif

/* ICALL trace ring buffer for crash diagnostics.
 *
 * Both halves matter. A target on its own says which vtable slot ran; the
 * CALLER is what you actually need, because an indirect call is how a null
 * `this` or a null argument gets handed across a module boundary, and the
 * function that built the argument is the one to read. Recovering it by hand
 * means a --calltrace and guessing which nearby entry was still on the stack,
 * and the entry ring is no help when the answer is 33 entries back. */
/* 32 was too small the first time it mattered: a method that makes a few
 * indirect calls of its own scrolls its own entry out of the ring, so the
 * report showed it as a caller and never as a target, and the function that
 * handed it a null argument was already gone. 128 costs a kilobyte. */
#define ICALL_TRACE_SIZE 128
extern RECOMP_HOSTDATA uint32_t g_icall_trace[ICALL_TRACE_SIZE];
extern RECOMP_HOSTDATA uint32_t g_icall_from[ICALL_TRACE_SIZE];
extern RECOMP_HOSTDATA uint32_t g_icall_trace_idx;
extern RECOMP_HOSTDATA uint32_t g_icall_count;

/* Lookup functions */
recomp_func_t recomp_lookup(uint32_t va);          /* binary search in dispatch table */
recomp_func_t recomp_lookup_manual(uint32_t va);    /* manual overrides */
recomp_func_t recomp_lookup_import(uint32_t va);    /* import bridges */

/* An import bridge's VA, if the host says (win32hle sets it): its lookup can
 * depend on more than the VA (a shared entry that reads which import was
 * asked), so it is never cached, and it is looked up first, before the
 * search of the lifted functions that cannot hold it. A host that sets it
 * keeps its manual overrides off the import VAs. */
RECOMP_WEAK int (*recomp_is_import)(uint32_t va) RECOMP_WEAK_INIT(0);

/* An indirect call's target: manual overrides, the dispatch table (a binary
 * search), then the imports. A host where one thread at a time runs lifted
 * code (win32hle's machine lock) can define RECOMP_RESOLVE_CACHE, a power of
 * two, for a direct-mapped cache of the lifted answers in front of the first
 * two: a C++ program makes millions of virtual calls a second. Imports are
 * looked up every time (the lookup names the shim about to run). */
#ifdef RECOMP_RESOLVE_CACHE
typedef struct { uint32_t va; recomp_func_t fn; } recomp_resolve_slot_t;
RECOMP_WEAK recomp_resolve_slot_t g_resolve_cache[RECOMP_RESOLVE_CACHE] RECOMP_WEAK_INIT({ { 0 } });
#endif
static inline recomp_func_t recomp_resolve(uint32_t va) {
    if (recomp_is_import && recomp_is_import(va)) return recomp_lookup_import(va);
#ifdef RECOMP_RESOLVE_CACHE
    recomp_resolve_slot_t *slot = &g_resolve_cache[(va ^ (va >> 14)) & (RECOMP_RESOLVE_CACHE - 1)];
    if (slot->va == va && slot->fn) return slot->fn;
#endif
    recomp_func_t f = recomp_lookup_manual(va);
    if (!f) f = recomp_lookup(va);
    if (f) {
#ifdef RECOMP_RESOLVE_CACHE
        slot->va = va, slot->fn = f;
#endif
        return f;
    }
    return recomp_lookup_import(va);
}

/* The dummy return address pushed before a recompiled call. The callee's lifted
 * `ret` pops it. 0xDEAD0000 is a recognizable marker, but if a stack imbalance
 * ever leaks it into a value (e.g. a size argument) the high bits are destructive.
 * Projects that have hit such a leak can define RECOMP_RETADDR=0u so a leak is
 * benign while it's tracked down. */
#ifndef RECOMP_RETADDR
#define RECOMP_RETADDR 0xDEAD0000u
#endif

/* Flags cross every transfer, as on the CPU: each call and tail hands the
 * caller's flags over (RECOMP_FLAGS_OUT), every function starts from them
 * (RECOMP_ENTER), and `ret` hands the callee's back. Without the first two, a
 * function reached by a tail jump started from FK_NONE, and one whose first
 * conditional reads flags its predecessor set took an arbitrary branch: the
 * MSVC CRT's `cos` runs a load helper, then falls into `_CIcos`, a separate
 * function whose first `je` tests the helper's ZF (Bunghole in One's ball
 * never moved). */

/* The indirect-call trace ring (above): two stores and two counters a call,
 * millions a second in a game. RECOMP_NO_ICALL_TRACE leaves it out (a crash
 * report then has no ring). */
#ifdef RECOMP_NO_ICALL_TRACE
#define RECOMP_ICALL_TRACE(va) ((void)0)
#else
#define RECOMP_ICALL_TRACE(va) do { \
    g_icall_trace[g_icall_trace_idx & (ICALL_TRACE_SIZE-1)] = (va); \
    g_icall_from[g_icall_trace_idx & (ICALL_TRACE_SIZE-1)] = g_cur_func; \
    g_icall_trace_idx++; \
    g_icall_count++; \
} while (0)
#endif

/* RECOMP_ICALL_SITE_CACHE (with RECOMP_RESOLVE_CACHE's single-thread rule, and
 * a host that sets recomp_is_import): each indirect call site keeps the last
 * target it resolved (most sites always call the same one), so the common
 * case is a compare instead of a call into recomp_resolve. Imports are not
 * kept. One 64-bit word a site, read and written whole: the guest VA, and the
 * host function as an offset from recomp_resolve (one executable: it fits 32
 * bits). Uses a GCC/Clang statement expression. */
#ifdef RECOMP_ICALL_SITE_CACHE
#define RECOMP_RESOLVE_SITE(va) ({ \
    static uint64_t _sc; \
    uint64_t _e = _sc; \
    recomp_func_t _rf; \
    if (_e && (uint32_t)(_e >> 32) == (va)) \
        _rf = (recomp_func_t)((uintptr_t)recomp_resolve + (uintptr_t)(intptr_t)(int32_t)(uint32_t)_e); \
    else { \
        _rf = recomp_resolve(va); \
        intptr_t _o = _rf ? (intptr_t)_rf - (intptr_t)recomp_resolve : 0; \
        if (_rf && _o == (intptr_t)(int32_t)_o && recomp_is_import && !recomp_is_import(va)) \
            _sc = ((uint64_t)(va) << 32) | (uint32_t)(int32_t)_o; \
    } \
    _rf; })
#else
#define RECOMP_RESOLVE_SITE(va) recomp_resolve(va)
#endif

/* Direct call to a known recompiled function. The _SS forms are for a
 * function LIFT32_W9X sees load ss (generate.py): the dummy return goes on the
 * stack ss names, not at flat esp (a 16-bit esp there is a low linear address). */
#define RECOMP_CALL(func) RECOMP_CALL_P(func, PUSH32)
#define RECOMP_CALL_SS(func) RECOMP_CALL_P(func, PUSH32_SS)
#define RECOMP_CALL_P(func, PUSHM) do { \
    uint32_t _caller = g_cur_func; \
    PUSHM(esp, RECOMP_RETADDR); /* dummy return address */ \
    RECOMP_FLAGS_OUT(); \
    RECOMP_REGS_OUT(); \
    func(); \
    RECOMP_REGS_IN(); \
    g_cur_func = _caller;  /* the callee RECOMP_ENTER clobbered it */ \
} while(0)

/* RECOMP_CALL_K(func, k): a direct call to a callee that keeps the
 * callee-saved registers in k (1 ebx, 2 esi, 4 edi, 8 ebp; generate.py
 * LIFT32_ABI proves it). Those are not reloaded: the caller's locals still
 * hold them. RECOMP_ABI_CHECK reloads them anyway and reports a callee that
 * broke the claim (recomp_abi_violation, native32.c). */
#if defined(RECOMP_LOCAL_REGS) && !defined(RECOMP_ABI_CHECK)
#define RECOMP_REGS_IN_K(k) (l_eax = g_eax, l_ecx = g_ecx, l_edx = g_edx, l_esp = g_esp, \
    ((k) & 1 ? 0 : (l_ebx = g_ebx)), ((k) & 2 ? 0 : (l_esi = g_esi)), \
    ((k) & 4 ? 0 : (l_edi = g_edi)), ((k) & 8 ? 0 : (l_ebp = g_ebp)))
#elif defined(RECOMP_LOCAL_REGS)
void recomp_abi_violation(uint32_t caller, uint32_t mask);
#define RECOMP_REGS_IN_K(k) do { uint32_t _bad = \
    (((k) & 1) && g_ebx != l_ebx) | (((k) & 2) && g_esi != l_esi) << 1 | \
    (((k) & 4) && g_edi != l_edi) << 2 | (((k) & 8) && g_ebp != l_ebp) << 3; \
    if (_bad) recomp_abi_violation(_caller, _bad); RECOMP_REGS_IN(); } while (0)
#else
#define RECOMP_REGS_IN_K(k) ((void)0)
#endif
#define RECOMP_CALL_K(func, k) do { \
    uint32_t _caller = g_cur_func; \
    PUSH32(esp, RECOMP_RETADDR); \
    RECOMP_FLAGS_OUT(); \
    RECOMP_REGS_OUT(); \
    func(); \
    RECOMP_REGS_IN_K(k); \
    g_cur_func = _caller; \
} while(0)
/* The same to a callee that reads no flags of its caller's, so none are handed
 * over (tools/lift/flags_plan.py). k is 0 for what was a plain RECOMP_CALL. */
#define RECOMP_CALL_F(func, k) do { \
    uint32_t _caller = g_cur_func; \
    PUSH32(esp, RECOMP_RETADDR); \
    RECOMP_FLAGS_DROP(); \
    RECOMP_REGS_OUT(); \
    func(); \
    RECOMP_REGS_IN_K(k); \
    g_cur_func = _caller; \
} while(0)

/* An indirect call or jump to an address that is no function entry may be a
 * guest exception handler continuing inside a body further up the host stack
 * (RECOMP_EH_FRAME). The hook longjmps there if a frame owns both the address
 * and the guest's ebp, and returns 0 otherwise. native32 sets it (eh32.c). */
RECOMP_WEAK int (*recomp_eh_jump_hook)(uint32_t va);
#define RECOMP_EH_MISS(va_) (recomp_eh_jump_hook && \
    (RECOMP_FLAGS_OUT(), RECOMP_REGS_OUT(), recomp_eh_jump_hook(va_)))

/* A software interrupt in Win32 code (`int 1`, `int 0x68`, `int1`): on NT it
 * faults, and protection code relies on that, wrapping one in __try and
 * taking the __except block as "no debugger" (a debugger would swallow it).
 * Lifted as a no-op it looked like a debugger. The hook offers the fault to
 * the guest's own SEH chain (seh32.c), whose handler normally unwinds and
 * jumps into the __except block, so it does not return; it returns if no
 * guest frame took it, or one asked to continue. native32 sets it. */
RECOMP_WEAK void (*recomp_trap_hook)(uint32_t code, uint32_t va);
#define RECOMP_TRAP(code_, va_) do { if (recomp_trap_hook) { \
    RECOMP_FLAGS_OUT(); RECOMP_REGS_OUT(); recomp_trap_hook(code_, va_); RECOMP_REGS_IN(); } } while (0)

/* Indirect call through dispatch */
#define RECOMP_ICALL(target_va) RECOMP_ICALL_P(target_va, PUSH32)
#define RECOMP_ICALL_SS(target_va) RECOMP_ICALL_P(target_va, PUSH32_SS)
#define RECOMP_ICALL_P(target_va, PUSHM) do { \
    uint32_t _va = (uint32_t)(target_va); \
    RECOMP_ICALL_TRACE(_va); \
    recomp_func_t _fn = RECOMP_RESOLVE_SITE(_va); \
    if (_fn) { \
        uint32_t _caller = g_cur_func; \
        PUSHM(esp, RECOMP_RETADDR); \
        RECOMP_FLAGS_OUT(); \
        RECOMP_REGS_OUT(); \
        _fn(); \
        RECOMP_REGS_IN(); \
        g_cur_func = _caller;  /* the callee RECOMP_ENTER clobbered it */ \
    } else { \
        /* Nothing was pushed on this path, so there is nothing to pop: an \
         * `esp += 4` here shifted the caller's stack by one slot per miss. \
         * (Nocturne's CRT init runner lost its saved registers that way and \
         * skipped ~90 static constructors after its first unlifted entry.) */ \
        if (!RECOMP_EH_MISS(_va)) \
        fprintf(stderr, "ICALL: unresolved VA 0x%08X from 0x%08X\n", _va, g_cur_func); \
        eax = 0; \
    } \
} while(0)

/* Indirect tail call (jmp through dispatch) */
/* The report out of line: an fprintf inside the macro gives every lifted
 * function a stack frame to pop after the call, so the call is no longer a
 * tail call. Native compilers jump anyway; wasm (-mtail-call) does not, and a
 * loop split across functions then overflows the browser's stack. */
/* A lifted RECOMP_ITAIL is always followed by a return (lift32, generate),
 * so the call may return for it: clang's musttail makes it a jump, which wasm
 * needs (-mtail-call) and native code gets anyway. The registers are already
 * out, so skipping the caller's RECOMP_REGS_IN/OUT changes nothing. */
#if defined(__clang__) && defined(__has_attribute)
#if __has_attribute(musttail)
#define RECOMP_TAIL_CALL(fn) __attribute__((musttail)) return (fn)()
#endif
#endif
#ifndef RECOMP_TAIL_CALL
#define RECOMP_TAIL_CALL(fn) do { (fn)(); RECOMP_REGS_IN(); } while (0)
#endif
#ifdef _MSC_VER
static __declspec(noinline) void recomp_itail_miss(uint32_t va) {
#else
static __attribute__((noinline, cold, unused)) void recomp_itail_miss(uint32_t va) {
#endif
    fprintf(stderr, "ITAIL: unresolved VA 0x%08X from 0x%08X\n", va, g_cur_func);
}
/* It counts as a back-edge too (RECOMP_BACKEDGE): a loop whose body the catalog cut into several
 * entries goes round by tail calls alone, and never let the host in (Jagged Alliance's main menu:
 * no timer, no keyboard, no mouse). The registers are in the globals already; the flags go out after
 * the hook, which may run another guest thread, for the entry jumped to may read them. */
#define RECOMP_ITAIL(target_va) do { \
    uint32_t _va = (uint32_t)(target_va); \
    RECOMP_ICALL_TRACE(_va); \
    recomp_func_t _fn = RECOMP_RESOLVE_SITE(_va); \
    if (_fn) { RECOMP_REGS_OUT(); \
        if (++g_backedges >= RECOMP_YIELD_EVERY && recomp_yield_hook) { g_backedges = 0; recomp_yield_hook(); } \
        RECOMP_FLAGS_OUT(); RECOMP_TAIL_CALL(_fn); } \
    else if (_va == RECOMP_RETADDR) { /* setjmp and friends return by jumping \
        to the saved return address; that is a return, not a missing target. */ } \
    else if (!RECOMP_EH_MISS(_va)) recomp_itail_miss(_va); \
} while(0)

/* `push target; ret` (Lifter dos=True): a jump to a computed address. Its own
 * name, so generate.py does not take it for an intra-function indirect jump. */
#define RECOMP_RET_JUMP(target_va) RECOMP_ITAIL(target_va)

/* ============================================================
 * Optional function-entry tracer (enable with -DRECOMP_TRACE).
 *
 * Each lifted function records its VA into a ring buffer on entry, so a crash
 * or unexpected exit can dump the last N functions that ran -- a poor-man's
 * backtrace when no debugger is available. Zero cost unless RECOMP_TRACE is set.
 * ============================================================ */
/* Always-on: the VA of the function currently executing. A plain global store
 * (no call), so unlike the ring tracer below it doesn't force register reloads --
 * useful for pinning a crash to a function without perturbing codegen. */
#ifndef RECOMP_REG_STRUCT
extern RECOMP_HOSTDATA uint32_t g_cur_func;
#endif

#ifdef RECOMP_TRACE
#define RECOMP_ENTER_SIZE 1024
extern RECOMP_HOSTDATA uint32_t g_enter_trace[RECOMP_ENTER_SIZE];
extern RECOMP_HOSTDATA uint32_t g_enter_idx;
void recomp_trace_enter(uint32_t va);
#define RECOMP_ENTER(va) do { g_cur_func = (va); RECOMP_FLAGS_IN(); recomp_trace_enter(va); } while (0)
#else
#define RECOMP_ENTER(va) (g_cur_func = (va), RECOMP_FLAGS_IN())
#endif

/* Guest C++ exceptions (runtime/native32/eh32.c). A lifted function whose
 * prologue installs an MSVC EH frame gets a host landing pad: on a caught
 * throw the runtime longjmps here with the guest registers set for the
 * catch's continuation, and the local dispatch goes to its label.
 * entry_esp is esp at entry (at the return address): the frame's ebp + 4. */
#include <setjmp.h>
typedef struct recomp_ehframe {
    struct recomp_ehframe* prev;
    jmp_buf  jb;
    uint32_t entry_esp;
    uint32_t resume;
    uint32_t func;      /* the lifted function that owns the frame */
    /* An MSVC EH frame's own (RECOMP_EH_FRAME): where its handlers put ebp,
     * relative to entry_esp (entry_esp - off), and the addresses inside the
     * body that a handler may continue at with that ebp (0-terminated).
     * NULL for a plain setjmp landing pad. */
    uint32_t off;
    const uint32_t* resume_at;
} recomp_ehframe_t;
void recomp_eh_push(recomp_ehframe_t* f);
void recomp_eh_pop(recomp_ehframe_t* f);
/* A guest longjmp (setjmp's other half): the frame whose body owns guest
 * stack address esp, and the jump back into it at resume, with the guest
 * registers already set. Never returns. */
recomp_ehframe_t* recomp_eh_owner(uint32_t sp);
void recomp_eh_resume(recomp_ehframe_t* f, uint32_t resume);
#define RECOMP_EH_ENTER() RECOMP_EH_FRAME(4u, NULL)
/* A body that installs an MSVC exception frame (__try or C++ try): `off` and
 * `list` as in recomp_ehframe_t (tools/lift/eh32.py works them out). A guest
 * handler that continues inside the body -- _except_handler3 calling an
 * __except block, __CxxFrameHandler's jump to a catch's continuation -- is an
 * indirect call or jump to an address that has no dispatch entry; the miss
 * goes to recomp_eh_jump_hook, which longjmps here. */
#define RECOMP_EH_FRAME(off_, list_)                                          \
    RECOMP_VOLATILE_MEMORY                                                    \
    recomp_ehframe_t _ehf;                                                    \
    _ehf.entry_esp = g_esp;                                                   \
    _ehf.func = g_cur_func;                                                   \
    _ehf.off = (off_);                                                        \
    _ehf.resume_at = (list_);                                                 \
    recomp_eh_push(&_ehf);                                                    \
    if (setjmp(_ehf.jb)) { RECOMP_REGS_IN(); _flag_k = FK_NONE; RECOMP_X87_CLEAR(); \
                           _itail_tgt = _ehf.resume; goto _ljump; }
#define RECOMP_EH_LEAVE() recomp_eh_pop(&_ehf)
/* A backward branch in lifted code: a loop. Every RECOMP_YIELD_EVERY of them,
 * hand the machine to other guest threads if the host has a way to
 * (native32_yield). A lifted spin-wait makes no native call, and native32
 * hands its machine lock over only at native calls, so a loop waiting on
 * another guest thread's flag never let that thread run: Yuri's Revenge's
 * exit spins until its sound thread acknowledges a stop (0x0040A047) and hung
 * there. The registers go back to the globals around the hand-over, which is
 * all a native call does. The counter is global and unsynchronised on purpose:
 * only the thread holding the machine runs lifted code. */
RECOMP_WEAK void (*recomp_yield_hook)(void);
#ifndef RECOMP_REG_STRUCT
RECOMP_WEAK uint32_t g_backedges;
#endif
#ifndef RECOMP_YIELD_EVERY
#define RECOMP_YIELD_EVERY 0x10000u
#endif
#define RECOMP_BACKEDGE() do { \
    RECOMP_LOOP_BARRIER(); \
    if (++g_backedges >= RECOMP_YIELD_EVERY && recomp_yield_hook) { \
        g_backedges = 0; \
        RECOMP_REGS_OUT_ONLY(); recomp_yield_hook(); RECOMP_REGS_IN(); \
    } } while (0)

/* Always-callable trace dump (no-op unless RECOMP_TRACE). */
void recomp_dump_trace(const char* why);

/* Stub macro for unimplemented imports */
#define STUB(name) do { \
    static int _warned = 0; \
    if (!_warned) { fprintf(stderr, "STUB: %s called\n", name); _warned = 1; } \
} while(0)

#endif /* RECOMP_TYPES_H */
