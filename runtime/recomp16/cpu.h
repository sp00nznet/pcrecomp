/*
 * cpu.h - 8086/8088 CPU State for Static Recompilation
 *
 * This struct represents the complete CPU state that recompiled code
 * operates on. Each recompiled function takes a pointer to this struct
 * and manipulates it directly, preserving the exact behavior of the
 * original 16-bit x86 code.
 *
 * Memory model: The original game runs in 16-bit real mode with a
 * 1 MB address space (20-bit physical = segment << 4 + offset).
 * We allocate a flat 1 MB + 64K buffer and translate segment:offset
 * addresses to flat offsets at runtime.
 *
 * Part of the Civ Recomp project (sp00nznet/civ)
 */

#ifndef CIV_RECOMP_CPU_H
#define CIV_RECOMP_CPU_H

#include <stdint.h>
#include <string.h>

/* ---------- Flag bits ---------- */
#define FLAG_CF  0x0001  /* Carry */
#define FLAG_PF  0x0004  /* Parity */
#define FLAG_AF  0x0010  /* Auxiliary carry */
#define FLAG_ZF  0x0040  /* Zero */
#define FLAG_SF  0x0080  /* Sign */
#define FLAG_TF  0x0100  /* Trap */
#define FLAG_IF  0x0200  /* Interrupt enable */
#define FLAG_DF  0x0400  /* Direction */
#define FLAG_OF  0x0800  /* Overflow */

/* ---------- Memory constants ---------- */
#define MEM_SIZE          (1024 * 1024 + 65536)  /* 1 MB + 64 KB overflow */
#define VGA_SEGMENT       0xA000
#define VGA_FRAMEBUFFER   (VGA_SEGMENT << 4)     /* 0xA0000 */
#define VGA_FB_SIZE       65536
#define BIOS_DATA_SEG     0x0040
#define DOS_PSP_SIZE      256

/* ---------- CPU State ---------- */
typedef struct CPU {
    /* General-purpose registers (low byte, high byte, word access) */
    union { struct { uint8_t al, ah; }; uint16_t ax; uint32_t eax; };
    union { struct { uint8_t bl, bh; }; uint16_t bx; uint32_t ebx; };
    union { struct { uint8_t cl, ch; }; uint16_t cx; uint32_t ecx; };
    union { struct { uint8_t dl, dh; }; uint16_t dx; uint32_t edx; };

    /* Index and pointer registers. A 386 running 16-bit code can use the
     * 32-bit forms with an operand-size prefix, and engines written for one
     * do -- the JAM/Wolf3D-family raycasters step ESI/EDI/EBP through their
     * column loops. Writing the 16-bit half leaves the top half alone, as on
     * the hardware. */
    union { uint16_t si; uint32_t esi; };
    union { uint16_t di; uint32_t edi; };
    union { uint16_t bp; uint32_t ebp; };
    union { uint16_t sp; uint32_t esp; };

    /* Segment registers */
    uint16_t cs;
    uint16_t ds;
    uint16_t es;
    uint16_t ss;
    /* A 386 in a 16-bit segment can carry an FS/GS override, and the
     * decoder emits one wherever it reads a 0x64/0x65 byte -- including
     * in the data the linear scan walks through between functions. */
    uint16_t fs;
    uint16_t gs;

    /* Instruction pointer (for debugging/tracing) */
    uint16_t ip;

    /* Flags register */
    uint16_t flags;

    /* Flat memory (1 MB address space) */
    uint8_t *mem;

    /* Direction flag cache (1 = decrement, 0 = increment) for string ops */
    int dir;

    /* Halt flag (set by HLT or INT 20h / program exit) */
    int halted;
    uint16_t ret_ip;   /* the offset an iret popped (lift16 iret_frame) */

} CPU;

/* ---------- Segment:offset → flat address ---------- */
/* Real mode multiplies the segment by 16, which is what a DOS binary means
 * and what this defaults to. Protected mode does not: a selector is an index
 * into a descriptor table and its base has nothing to do with its numeric
 * value, so a Windows NE needs a lookup instead. Defining SEG_OFF before
 * including this header replaces the rule and nothing else - the accessors
 * below, and every lifted `mem_read16(cpu, cpu->ds, off)`, are unchanged. */
#ifndef SEG_OFF
#define SEG_OFF(seg, off) ((((uint32_t)(uint16_t)(seg)) << 4) + (uint32_t)(uint16_t)(off))
#endif

static inline uint32_t seg_off(uint16_t seg, uint16_t off)
{
    return SEG_OFF(seg, off);
}

/* Not all of the address space is plain memory. A planar VGA in an unchained
 * mode turns one byte address into four pixels, one per plane, chosen by the
 * Map Mask -- so a write there cannot be a store and a read cannot be a load.
 * Defining RECOMP_MEM_HOOK before including this header routes byte accesses
 * through a pair the project supplies; returning 0 from the write hook means
 * `not mine, store it normally`. Everything else, including every lifted
 * mem_read16, is unchanged. Costs one predictable branch per byte access, and
 * only when a project asks for it. */
#ifdef RECOMP_MEM_HOOK
int recomp_mem_write8(CPU *cpu, uint32_t addr, uint8_t val);   /* 1 = handled */
int recomp_mem_read8(CPU *cpu, uint32_t addr, uint8_t *out);   /* 1 = handled */
#endif

/* ---------- Memory access ---------- */
/* Truncate the effective offset once, before translating it. The bytes
 * of one operand are consecutive in the flat real-mode memory model.
 * Keep hook calls in increasing address order for devices with latches. */
static inline uint8_t mem_read8_at(CPU *cpu, uint32_t addr)
{
#ifdef RECOMP_MEM_HOOK
    uint8_t v;
    if (recomp_mem_read8(cpu, addr, &v)) return v;
#endif
    return cpu->mem[addr];
}

static inline uint16_t mem_read16_at(CPU *cpu, uint32_t addr)
{
    uint16_t lo = mem_read8_at(cpu, addr);
    return lo | ((uint16_t)mem_read8_at(cpu, addr + 1) << 8);
}

static inline void mem_write8_at(CPU *cpu, uint32_t addr, uint8_t val)
{
#ifdef RECOMP_MEM_HOOK
    if (recomp_mem_write8(cpu, addr, val)) return;
#endif
    cpu->mem[addr] = val;
}

static inline void mem_write16_at(CPU *cpu, uint32_t addr, uint16_t val)
{
    mem_write8_at(cpu, addr, (uint8_t)val);
    mem_write8_at(cpu, addr + 1, (uint8_t)(val >> 8));
}

static inline uint8_t mem_read8(CPU *cpu, uint16_t seg, uint16_t off)
{
    return mem_read8_at(cpu, seg_off(seg, off));
}

static inline uint16_t mem_read16(CPU *cpu, uint16_t seg, uint16_t off)
{
    return mem_read16_at(cpu, seg_off(seg, off));
}

static inline void mem_write8(CPU *cpu, uint16_t seg, uint16_t off, uint8_t val)
{
    mem_write8_at(cpu, seg_off(seg, off), val);
}

static inline void mem_write16(CPU *cpu, uint16_t seg, uint16_t off, uint16_t val)
{
    mem_write16_at(cpu, seg_off(seg, off), val);
}

/* 32-bit memory access from a 16-bit segment. A 386 in 16-bit code reads
 * and writes dwords with an operand-size prefix, and code that handles
 * far pointers or 32-bit fields does it constantly. The offset still wraps
 * at 16 bits, so it is computed as uint16_t on purpose. */
static inline uint32_t mem_read32(CPU *cpu, uint16_t seg, uint16_t off)
{
    uint32_t addr = seg_off(seg, off);
    uint32_t lo = mem_read16_at(cpu, addr);
    uint32_t hi = mem_read16_at(cpu, addr + 2);
    return lo | (hi << 16);
}

static inline void mem_write32(CPU *cpu, uint16_t seg, uint16_t off, uint32_t val)
{
    uint32_t addr = seg_off(seg, off);
    mem_write16_at(cpu, addr, (uint16_t)val);
    mem_write16_at(cpu, addr + 2, (uint16_t)(val >> 16));
}

/* Data segment shortcuts (most common) */
static inline uint8_t ds_read8(CPU *cpu, uint16_t off)
{
    return mem_read8(cpu, cpu->ds, off);
}

static inline uint16_t ds_read16(CPU *cpu, uint16_t off)
{
    return mem_read16(cpu, cpu->ds, off);
}

static inline void ds_write8(CPU *cpu, uint16_t off, uint8_t val)
{
    mem_write8(cpu, cpu->ds, off, val);
}

static inline void ds_write16(CPU *cpu, uint16_t off, uint16_t val)
{
    mem_write16(cpu, cpu->ds, off, val);
}

/* Stack operations */
static inline void push16(CPU *cpu, uint16_t val)
{
    cpu->sp -= 2;
    mem_write16(cpu, cpu->ss, cpu->sp, val);
}

static inline uint16_t pop16(CPU *cpu)
{
    uint16_t val = mem_read16(cpu, cpu->ss, cpu->sp);
    cpu->sp += 2;
    return val;
}

/* 32-bit stack operations in a 16-bit segment.
 *
 * Not a contradiction: a 16-bit code segment on a 386 can carry an
 * operand-size prefix and push a dword, and real code does - IR32's 16-bit
 * half passes 32-bit arguments to its 32-bit half that way. SP is still a
 * 16-bit offset into SS and still wraps as one, so the arithmetic is done
 * in uint16_t deliberately. */
static inline void push32(CPU *cpu, uint32_t val)
{
    cpu->sp = (uint16_t)(cpu->sp - 4);
    mem_write32(cpu, cpu->ss, cpu->sp, val);
}

static inline uint32_t pop32(CPU *cpu)
{
    uint32_t val = mem_read32(cpu, cpu->ss, cpu->sp);
    cpu->sp = (uint16_t)(cpu->sp + 4);
    return val;
}

/* The internal mask need not store the fixed bit, but every FLAGS image
 * visible on the guest stack has bit 1 set. */
static inline uint16_t cpu_flags16(const CPU *cpu)
{
    return cpu->flags | 0x0002;
}

/* Transfer to a real-mode guest vector. The caller supplies the return
 * IP, which can point into the instruction for inline 8087 operands. */
static inline void cpu_interrupt16(CPU *cpu, uint8_t vector, uint16_t resume)
{
    push16(cpu, cpu_flags16(cpu));
    cpu->flags &= ~(FLAG_IF | FLAG_TF);
    push16(cpu, cpu->cs);
    push16(cpu, resume);
    uint32_t target = mem_read32(cpu, 0, vector * 4);
    cpu->ip = (uint16_t)target;
    cpu->cs = (uint16_t)(target >> 16);
}

/* ---------- Flags computation ---------- */

/* Parity lookup table (1 if even number of set bits in low byte) */
static inline int parity8(uint8_t v)
{
    v ^= v >> 4;
    v ^= v >> 2;
    v ^= v >> 1;
    return (~v) & 1;
}

/* Set SF, ZF, PF based on result (8-bit) */
static inline void set_szp8(CPU *cpu, uint8_t result)
{
    cpu->flags &= ~(FLAG_SF | FLAG_ZF | FLAG_PF);
    if (result == 0)           cpu->flags |= FLAG_ZF;
    if (result & 0x80)         cpu->flags |= FLAG_SF;
    if (parity8(result))       cpu->flags |= FLAG_PF;
}

/* Set SF, ZF, PF based on result (16-bit) */
static inline void set_szp16(CPU *cpu, uint16_t result)
{
    cpu->flags &= ~(FLAG_SF | FLAG_ZF | FLAG_PF);
    if (result == 0)             cpu->flags |= FLAG_ZF;
    if (result & 0x8000)         cpu->flags |= FLAG_SF;
    if (parity8(result & 0xFF))  cpu->flags |= FLAG_PF;
}

/* Full flags for ADD (8-bit) */
static inline uint8_t flags_add8(CPU *cpu, uint8_t a, uint8_t b)
{
    uint16_t r = (uint16_t)a + b;
    uint8_t result = (uint8_t)r;
    cpu->flags &= ~(FLAG_CF | FLAG_OF | FLAG_AF | FLAG_SF | FLAG_ZF | FLAG_PF);
    if (r > 0xFF)                              cpu->flags |= FLAG_CF;
    if (((a ^ b ^ 0x80) & (a ^ result)) & 0x80) cpu->flags |= FLAG_OF;  /* wrong */
    /* Corrected OF: signed overflow when both operands same sign but result differs */
    cpu->flags &= ~FLAG_OF;
    if (((~(a ^ b)) & (a ^ result)) & 0x80)   cpu->flags |= FLAG_OF;
    if ((a ^ b ^ result) & 0x10)               cpu->flags |= FLAG_AF;
    set_szp8(cpu, result);
    return result;
}

/* Full flags for ADD (16-bit) */
static inline uint16_t flags_add16(CPU *cpu, uint16_t a, uint16_t b)
{
    uint32_t r = (uint32_t)a + b;
    uint16_t result = (uint16_t)r;
    cpu->flags &= ~(FLAG_CF | FLAG_OF | FLAG_AF | FLAG_SF | FLAG_ZF | FLAG_PF);
    if (r > 0xFFFF)                                cpu->flags |= FLAG_CF;
    if (((~(a ^ b)) & (a ^ result)) & 0x8000)     cpu->flags |= FLAG_OF;
    if ((a ^ b ^ result) & 0x10)                   cpu->flags |= FLAG_AF;
    set_szp16(cpu, result);
    return result;
}

/* Full flags for SUB (8-bit) */
static inline uint8_t flags_sub8(CPU *cpu, uint8_t a, uint8_t b)
{
    uint16_t r = (uint16_t)a - b;
    uint8_t result = (uint8_t)r;
    cpu->flags &= ~(FLAG_CF | FLAG_OF | FLAG_AF | FLAG_SF | FLAG_ZF | FLAG_PF);
    if (a < b)                                     cpu->flags |= FLAG_CF;
    if (((a ^ b) & (a ^ result)) & 0x80)           cpu->flags |= FLAG_OF;
    if ((a ^ b ^ result) & 0x10)                   cpu->flags |= FLAG_AF;
    set_szp8(cpu, result);
    return result;
}

/* Full flags for SUB (16-bit) */
static inline uint16_t flags_sub16(CPU *cpu, uint16_t a, uint16_t b)
{
    uint32_t r = (uint32_t)a - b;
    uint16_t result = (uint16_t)r;
    cpu->flags &= ~(FLAG_CF | FLAG_OF | FLAG_AF | FLAG_SF | FLAG_ZF | FLAG_PF);
    if (a < b)                                       cpu->flags |= FLAG_CF;
    if (((a ^ b) & (a ^ result)) & 0x8000)           cpu->flags |= FLAG_OF;
    if ((a ^ b ^ result) & 0x10)                     cpu->flags |= FLAG_AF;
    set_szp16(cpu, result);
    return result;
}

/* Flags-only CMP (doesn't store result) */
static inline void flags_cmp8(CPU *cpu, uint8_t a, uint8_t b)
{
    flags_sub8(cpu, a, b);
}

static inline void flags_cmp16(CPU *cpu, uint16_t a, uint16_t b)
{
    flags_sub16(cpu, a, b);
}

/* Logical operation flags (CF=0, OF=0) */
static inline void flags_logic8(CPU *cpu, uint8_t result)
{
    cpu->flags &= ~(FLAG_CF | FLAG_OF);
    set_szp8(cpu, result);
}

static inline void flags_logic16(CPU *cpu, uint16_t result)
{
    cpu->flags &= ~(FLAG_CF | FLAG_OF);
    set_szp16(cpu, result);
}

/* Shift/rotate flags (partial - CF set by caller) */
static inline void flags_shift8(CPU *cpu, uint8_t result)
{
    set_szp8(cpu, result);
}

static inline void flags_shift16(CPU *cpu, uint16_t result)
{
    set_szp16(cpu, result);
}

/* ---------- 32-bit arithmetic from 16-bit code ----------
 *
 * A 386 running a 16-bit segment does 32-bit arithmetic with an operand-size
 * prefix, and 16-bit code that handles far pointers, file offsets or 32-bit
 * fields does it often. Same rules as the 16-bit forms with the sign bit and
 * the carry boundary moved: SF is bit 31, and CF for ADD is the carry out of
 * bit 31, which needs a 64-bit intermediate to see.
 *
 * SZP is set from the 32-bit result, and PF - as on real hardware - is the
 * parity of the LOW BYTE only, not of the whole result. */
static inline void set_szp32(CPU *cpu, uint32_t v)
{
    cpu->flags &= ~(FLAG_SF | FLAG_ZF | FLAG_PF);
    if (v & 0x80000000u) cpu->flags |= FLAG_SF;
    if (v == 0)          cpu->flags |= FLAG_ZF;
    uint8_t low = (uint8_t)v;
    low ^= (uint8_t)(low >> 4);
    low ^= (uint8_t)(low >> 2);
    low ^= (uint8_t)(low >> 1);
    if (!(low & 1)) cpu->flags |= FLAG_PF;
}

static inline uint32_t flags_add32(CPU *cpu, uint32_t a, uint32_t b)
{
    uint64_t r = (uint64_t)a + b;
    uint32_t result = (uint32_t)r;
    cpu->flags &= ~(FLAG_CF | FLAG_OF | FLAG_AF | FLAG_SF | FLAG_ZF | FLAG_PF);
    if (r > 0xFFFFFFFFu)                                cpu->flags |= FLAG_CF;
    if (((~(a ^ b)) & (a ^ result)) & 0x80000000u)      cpu->flags |= FLAG_OF;
    if ((a ^ b ^ result) & 0x10)                        cpu->flags |= FLAG_AF;
    set_szp32(cpu, result);
    return result;
}

static inline uint32_t flags_sub32(CPU *cpu, uint32_t a, uint32_t b)
{
    uint32_t result = a - b;
    cpu->flags &= ~(FLAG_CF | FLAG_OF | FLAG_AF | FLAG_SF | FLAG_ZF | FLAG_PF);
    if (a < b)                                       cpu->flags |= FLAG_CF;
    if (((a ^ b) & (a ^ result)) & 0x80000000u)      cpu->flags |= FLAG_OF;
    if ((a ^ b ^ result) & 0x10)                     cpu->flags |= FLAG_AF;
    set_szp32(cpu, result);
    return result;
}

static inline void flags_cmp32(CPU *cpu, uint32_t a, uint32_t b)
{
    flags_sub32(cpu, a, b);
}

static inline void flags_logic32(CPU *cpu, uint32_t result)
{
    cpu->flags &= ~(FLAG_CF | FLAG_OF);
    set_szp32(cpu, result);
}

static inline void flags_shift32(CPU *cpu, uint32_t result)
{
    set_szp32(cpu, result);
}


/* ---------- Flag test helpers ---------- */
static inline int cf(CPU *cpu) { return (cpu->flags & FLAG_CF) != 0; }
static inline int zf(CPU *cpu) { return (cpu->flags & FLAG_ZF) != 0; }
static inline int sf(CPU *cpu) { return (cpu->flags & FLAG_SF) != 0; }
static inline int of(CPU *cpu) { return (cpu->flags & FLAG_OF) != 0; }
static inline int pf(CPU *cpu) { return (cpu->flags & FLAG_PF) != 0; }
static inline int af(CPU *cpu) { return (cpu->flags & FLAG_AF) != 0; }
static inline int df(CPU *cpu) { return (cpu->flags & FLAG_DF) != 0; }

/* ---------- ADC / SBB ----------
 *
 * The carry is a THIRD input, and folding it into the source loses it:
 * `flags_add16(a, b + cf)` with b = 0FFFFh and CF set adds zero and reports no
 * carry out, so the high word of every long addition that happened to hit
 * all-ones came out wrong -- silently, with a plausible number. One function
 * per operation instead of one per width; `bits` picks the masks.
 */
static inline uint32_t flags_adc(CPU *cpu, uint32_t a, uint32_t b, int bits)
{
    uint32_t mask   = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    uint32_t sign   = 1u << (bits - 1);
    uint64_t c      = (cpu->flags & FLAG_CF) ? 1u : 0u;
    uint64_t wide   = (uint64_t)(a & mask) + (uint64_t)(b & mask) + c;
    uint32_t result = (uint32_t)wide & mask;

    a &= mask; b &= mask;
    cpu->flags &= ~(FLAG_CF | FLAG_OF | FLAG_AF | FLAG_SF | FLAG_ZF | FLAG_PF);
    if (wide > (uint64_t)mask)              cpu->flags |= FLAG_CF;
    if ((~(a ^ b) & (a ^ result)) & sign)   cpu->flags |= FLAG_OF;
    if ((a ^ b ^ result) & 0x10)            cpu->flags |= FLAG_AF;
    if (result == 0)                        cpu->flags |= FLAG_ZF;
    if (result & sign)                      cpu->flags |= FLAG_SF;
    if (parity8((uint8_t)result))           cpu->flags |= FLAG_PF;
    return result;
}

static inline uint32_t flags_sbb(CPU *cpu, uint32_t a, uint32_t b, int bits)
{
    uint32_t mask   = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    uint32_t sign   = 1u << (bits - 1);
    uint64_t c      = (cpu->flags & FLAG_CF) ? 1u : 0u;
    uint32_t result;

    a &= mask; b &= mask;
    result = (uint32_t)((uint64_t)a - (uint64_t)b - c) & mask;
    cpu->flags &= ~(FLAG_CF | FLAG_OF | FLAG_AF | FLAG_SF | FLAG_ZF | FLAG_PF);
    if ((uint64_t)a < (uint64_t)b + c)      cpu->flags |= FLAG_CF;
    if (((a ^ b) & (a ^ result)) & sign)    cpu->flags |= FLAG_OF;
    if ((a ^ b ^ result) & 0x10)            cpu->flags |= FLAG_AF;
    if (result == 0)                        cpu->flags |= FLAG_ZF;
    if (result & sign)                      cpu->flags |= FLAG_SF;
    if (parity8((uint8_t)result))           cpu->flags |= FLAG_PF;
    return result;
}

/* ---------- Packed / unpacked BCD ----------
 *
 * C compilers never emit these, so it is tempting to leave them out -- but
 * MSC and Borland's own integer-to-decimal routines are hand-written assembly
 * and AAM is how they split a byte into digits. Stubbed out, a game does not
 * crash: it prints the wrong numbers. AF is a real input here (DAA, DAS, AAA
 * and AAS all read it), which is why the 16-bit CPU carries it.
 *
 * Intel's pseudocode, followed literally, including DAA's second branch
 * clearing CF where DAS's does not.
 */
static inline void bcd_daa(CPU *cpu)
{
    uint8_t old_al = cpu->al;
    int old_cf = (cpu->flags & FLAG_CF) != 0;

    cpu->flags &= ~FLAG_CF;
    if ((cpu->al & 0x0F) > 9 || (cpu->flags & FLAG_AF)) {
        cpu->al = (uint8_t)(cpu->al + 6);
        cpu->flags |= FLAG_AF;
    } else {
        cpu->flags &= ~FLAG_AF;
    }
    if (old_al > 0x99 || old_cf) {
        cpu->al = (uint8_t)(cpu->al + 0x60);
        cpu->flags |= FLAG_CF;
    }
    set_szp8(cpu, cpu->al);
}

static inline void bcd_das(CPU *cpu)
{
    uint8_t old_al = cpu->al;
    int old_cf = (cpu->flags & FLAG_CF) != 0;

    cpu->flags &= ~FLAG_CF;
    if ((cpu->al & 0x0F) > 9 || (cpu->flags & FLAG_AF)) {
        if (old_al < 6) cpu->flags |= FLAG_CF;   /* borrow out of AL - 6 */
        if (old_cf)     cpu->flags |= FLAG_CF;
        cpu->al = (uint8_t)(cpu->al - 6);
        cpu->flags |= FLAG_AF;
    } else {
        cpu->flags &= ~FLAG_AF;
    }
    if (old_al > 0x99 || old_cf) {
        cpu->al = (uint8_t)(cpu->al - 0x60);
        cpu->flags |= FLAG_CF;
    }
    set_szp8(cpu, cpu->al);
}

static inline void bcd_aaa(CPU *cpu)
{
    if ((cpu->al & 0x0F) > 9 || (cpu->flags & FLAG_AF)) {
        /* AX += 106h, not AL += 6 and AH += 1 separately: the carry out of AL
           propagates into AH, so AL = 0FFh lands on AH + 2. */
        cpu->ax = (uint16_t)(cpu->ax + 0x106);
        cpu->flags |= (FLAG_AF | FLAG_CF);
    } else {
        cpu->flags &= ~(FLAG_AF | FLAG_CF);
    }
    cpu->al &= 0x0F;
}

static inline void bcd_aas(CPU *cpu)
{
    if ((cpu->al & 0x0F) > 9 || (cpu->flags & FLAG_AF)) {
        /* AX -= 106h for the same reason: a borrow out of AL takes AH with it. */
        cpu->ax = (uint16_t)(cpu->ax - 0x106);
        cpu->flags |= (FLAG_AF | FLAG_CF);
    } else {
        cpu->flags &= ~(FLAG_AF | FLAG_CF);
    }
    cpu->al &= 0x0F;
}

/* AAM's divisor is an operand, not always 10: `aam 16` is how assembly splits
 * a byte into hex nibbles for display. A zero divisor is a divide-by-zero
 * fault on hardware; leave AX alone rather than trap the host. */
static inline void bcd_aam(CPU *cpu, uint8_t base)
{
    if (base == 0) return;
    cpu->ah = (uint8_t)(cpu->al / base);
    cpu->al = (uint8_t)(cpu->al % base);
    set_szp8(cpu, cpu->al);
}

static inline void bcd_aad(CPU *cpu, uint8_t base)
{
    cpu->al = (uint8_t)(cpu->al + cpu->ah * base);
    cpu->ah = 0;
    set_szp8(cpu, cpu->al);
}

/* Condition code tests (matching x86 Jcc encodings) */
static inline int cc_o(CPU *cpu)  { return of(cpu); }
static inline int cc_no(CPU *cpu) { return !of(cpu); }
static inline int cc_b(CPU *cpu)  { return cf(cpu); }         /* below / carry */
static inline int cc_ae(CPU *cpu) { return !cf(cpu); }        /* above-or-equal */
static inline int cc_e(CPU *cpu)  { return zf(cpu); }         /* equal / zero */
static inline int cc_ne(CPU *cpu) { return !zf(cpu); }        /* not equal */
static inline int cc_be(CPU *cpu) { return cf(cpu) || zf(cpu); } /* below-or-equal */
static inline int cc_a(CPU *cpu)  { return !cf(cpu) && !zf(cpu); } /* above */
static inline int cc_s(CPU *cpu)  { return sf(cpu); }         /* sign */
static inline int cc_ns(CPU *cpu) { return !sf(cpu); }        /* not sign */
static inline int cc_p(CPU *cpu)  { return pf(cpu); }         /* parity even */
static inline int cc_np(CPU *cpu) { return !pf(cpu); }        /* parity odd */
static inline int cc_l(CPU *cpu)  { return sf(cpu) != of(cpu); } /* less */
static inline int cc_ge(CPU *cpu) { return sf(cpu) == of(cpu); } /* greater-or-equal */
static inline int cc_le(CPU *cpu) { return zf(cpu) || (sf(cpu) != of(cpu)); } /* less-or-equal */
static inline int cc_g(CPU *cpu)  { return !zf(cpu) && (sf(cpu) == of(cpu)); } /* greater */

/* A conditional jump whose opcode the program rewrites at run time: the
 * condition is the low nibble of 7x (short) or 0F 8x (near). */
static inline int cc_dyn(CPU *cpu, uint8_t opcode)
{
    switch (opcode & 0x0F) {
    case 0x0: return cc_o(cpu);  case 0x1: return cc_no(cpu);
    case 0x2: return cc_b(cpu);  case 0x3: return cc_ae(cpu);
    case 0x4: return cc_e(cpu);  case 0x5: return cc_ne(cpu);
    case 0x6: return cc_be(cpu); case 0x7: return cc_a(cpu);
    case 0x8: return cc_s(cpu);  case 0x9: return cc_ns(cpu);
    case 0xA: return cc_p(cpu);  case 0xB: return cc_np(cpu);
    case 0xC: return cc_l(cpu);  case 0xD: return cc_ge(cpu);
    case 0xE: return cc_le(cpu); default:  return cc_g(cpu);
    }
}

/* ---------- CPU lifecycle ---------- */

/* Initialize CPU state */
static inline void cpu_init(CPU *cpu)
{
    memset(cpu, 0, sizeof(*cpu));
    cpu->mem = NULL;
    cpu->flags = 0x0002; /* bit 1 always set on 8086 */
}

/* Allocate flat memory */
/* ---------- Interrupt poll ----------
 *
 * Lifted code runs to completion inside one C call: a guest loop is a C loop,
 * and nothing outside it gets a turn. That is fatal for a DOS program, which
 * routinely spins on a counter its own timer ISR increments and expects the
 * hardware to interrupt it. The lifter emits RECOMP_TICK on every loop
 * back-edge; the project implements recomp_tick to run whatever the guest is
 * waiting for -- its timer handler, the host event pump.
 *
 * A budget rather than a clock read: the common case is one decrement. Set the
 * budget from recomp_tick itself (it is re-armed there, not here) so the
 * project picks its own poll rate. Built out entirely without RECOMP_IRQ. */
#ifdef RECOMP_IRQ
extern int g_recomp_tick_budget;
void recomp_tick(CPU *cpu);
#define RECOMP_TICK(cpu) do { if (--g_recomp_tick_budget <= 0) recomp_tick(cpu); } while (0)
#else
#define RECOMP_TICK(cpu) ((void)0)
#endif

/* ---------- Entry trace ----------
 *
 * Lifted code gives a host debugger nothing to work with: every frame is a
 * function called sub_01A2F4 inside a generated file, and a runaway recursion
 * blows the stack long before you can read one. Each lifted body announces
 * itself here instead, into a ring buffer that is dumped when the C stack gets
 * too deep -- which turns "it died somewhere" into the repeating cycle itself.
 *
 * Off unless the project is built with RECOMP_TRACE, and then it is one call
 * and one compare per lifted function. No init call: the first entry records
 * the stack base it measures against. */
#ifdef RECOMP_TRACE
void recomp_enter(const char *fn);
void recomp_trace_dump(const char *why);
#define RECOMP_ENTER(name) recomp_enter(name)
#else
#define RECOMP_ENTER(name) ((void)0)
#endif

int cpu_alloc_mem(CPU *cpu);

/* Free CPU resources */
void cpu_free(CPU *cpu);

/* Load binary into memory at segment:offset */
int cpu_load(CPU *cpu, const char *path, uint16_t seg, uint16_t off);


/* 32-bit offsets (ADDR32, a 386 `[edi]` in 16-bit code): real mode cuts them
 * to 16 bits, as the CPU's 64 KB segment limit would fault on anything past. */
#define ADDR32(x) ((uint16_t)(x))
#define mem_read8_32(c, s, o)      mem_read8((c), (s), (uint16_t)(o))
#define mem_read16_32(c, s, o)     mem_read16((c), (s), (uint16_t)(o))
#define mem_read32_32(c, s, o)     mem_read32((c), (s), (uint16_t)(o))
#define mem_write8_32(c, s, o, v)  mem_write8((c), (s), (uint16_t)(o), (v))
#define mem_write16_32(c, s, o, v) mem_write16((c), (s), (uint16_t)(o), (v))
#define mem_write32_32(c, s, o, v) mem_write32((c), (s), (uint16_t)(o), (v))

#endif /* CIV_RECOMP_CPU_H */
