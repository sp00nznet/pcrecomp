/*
 * ems.h - EMS 4.0 (LIM) for a real-mode guest. Four 16 KB windows at E000h over 4 MB by
 * default. Define EMS_FRAME, EMS_PAGES or EMS_HANDLES before inclusion to override the
 * segment, page count or handle table size (including reserved handle zero).
 *
 *   ems_int67(mem, &ax, &bx, &dx)   INT 67h functions 40h-4Ch; AH comes back as the status
 *   ems_physical_pages(pairs)       5800h segment/page pairs, or pass NULL for 5801h
 *   ems_handle_name(h, name, set)   53h: the eight bytes at ES:DI (AL=0) or from DS:SI (AL=1);
 *                                   returns AH. Programs that start each other find the
 *                                   other's pages by it (Master of Orion)
 *
 * The windows are plain guest memory, so DOS reads into the frame and the lifted code's own
 * stores need nothing special: mapping a page copies it into its window. On every INT 67h the
 * bytes the guest changed in each window (those that differ from the window as it was loaded) go
 * back to their page, then every mapped window is loaded again. So a page mapped into two windows
 * at once reads the same in both from the next call on, and a window holding an old copy never
 * writes it back over newer data. Before, a window's writes went back only when that window was
 * remapped: SCI (Space Quest I) swapped a script out through windows 0-2, read part of it back by
 * mapping the same page into window 0 while window 1 still held it, got the page as it was before
 * the swap, and ran garbage (SCI error 1, bad opcode).
 *
 * ponytail: coherent at each INT 67h, not between: a write through one window is seen through
 * another holding the same page only after the next call. Real EMS pages the frame; routing
 * E0000-EFFFF through RECOMP_MEM_HOOK would too, at a branch per byte and with DOS's own
 * transfers into the frame to redirect. No guest seen so far needs it.
 *
 *   cc -DEMS_SELFTEST -x c ems.h -o t && ./t
 */
#ifndef RECOMP16_EMS_H
#define RECOMP16_EMS_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef EMS_FRAME
#define EMS_FRAME   0xE000
#endif
#ifndef EMS_PAGES
#define EMS_PAGES   256
#endif
#ifndef EMS_HANDLES
#define EMS_HANDLES 32
#endif
#if EMS_FRAME < 0 || EMS_FRAME > 0xF000
#error "EMS frame must fit in the first megabyte"
#endif
#if EMS_PAGES < 1 || EMS_PAGES > 32768 || EMS_HANDLES < 2 || EMS_HANDLES > 32768
#error "EMS page and handle indices must fit in a signed 16-bit word"
#endif

/* Return CX and optionally fill four (segment, physical page) word pairs.
 * The caller writes them to ES:DI using the guest's memory accessors. */
static inline uint16_t ems_physical_pages(uint16_t *pairs)
{
    if (pairs) {
        for (int i = 0; i < 4; ++i) {
            pairs[2 * i] = (uint16_t)(EMS_FRAME + i * 0x400);
            pairs[2 * i + 1] = (uint16_t)i;
        }
    }
    return 4;
}

static struct {
    uint8_t *pool, (*shadow)[0x4000];   /* the pages; each window as last loaded */
    int16_t owner[EMS_PAGES];           /* handle owning each page, -1 free */
    int16_t list[EMS_HANDLES][EMS_PAGES]; /* handle -> its pages, in order */
    uint16_t count[EMS_HANDLES];
    uint8_t used[EMS_HANDLES], name[EMS_HANDLES][8];
    int16_t map[4], saved[4];           /* window -> pool page, -1 none */
} ems_s;

static inline uint8_t ems_handle_name(unsigned h, uint8_t *name, int set)
{
    if (h >= EMS_HANDLES || !ems_s.used[h]) return 0x83;
    memcpy(set ? ems_s.name[h] : name, set ? name : ems_s.name[h], 8);
    return 0;
}

static uint8_t *ems_win(uint8_t *mem, int w) { return mem + EMS_FRAME * 16 + w * 0x4000; }

static void ems_sync_out(uint8_t *mem)   /* the guest's writes, into the pages */
{
    for (int w = 0; w < 4; w++) {
        if (ems_s.map[w] < 0) continue;
        uint8_t *win = ems_win(mem, w), *sh = ems_s.shadow[w], *pg = ems_s.pool + ems_s.map[w] * 0x4000;
        for (int i = 0; i < 0x4000; i++) if (win[i] != sh[i]) pg[i] = win[i];
    }
}

static void ems_sync_in(uint8_t *mem)    /* every window from its page */
{
    for (int w = 0; w < 4; w++) {
        if (ems_s.map[w] < 0) continue;
        memcpy(ems_win(mem, w), ems_s.pool + ems_s.map[w] * 0x4000, 0x4000);
        memcpy(ems_s.shadow[w], ems_win(mem, w), 0x4000);
    }
}

static unsigned ems_free_pages(void)
{
    unsigned n = 0;
    for (int i = 0; i < EMS_PAGES; i++) n += ems_s.owner[i] < 0;
    return n;
}

static void ems_int67(uint8_t *mem, uint16_t *ax, uint16_t *bx, uint16_t *dx)
{
    if (!ems_s.pool) {
        ems_s.pool = (uint8_t *)calloc(EMS_PAGES, 0x4000);
        ems_s.shadow = (uint8_t (*)[0x4000])calloc(4, 0x4000);
        for (int i = 0; i < EMS_PAGES; i++) ems_s.owner[i] = -1;
        for (int w = 0; w < 4; w++) ems_s.map[w] = ems_s.saved[w] = -1;
    }
    uint8_t fn = (uint8_t)(*ax >> 8), al = (uint8_t)*ax, st = 0;
    unsigned h = *dx;
    int bad_h = h >= EMS_HANDLES || !ems_s.used[h];
    ems_sync_out(mem);
    switch (fn) {
    case 0x40: break;                                             /* status */
    case 0x41: *bx = EMS_FRAME; break;                            /* page frame */
    case 0x42: *bx = (uint16_t)ems_free_pages(); *dx = EMS_PAGES; break;
    case 0x43: {                                                  /* allocate BX pages */
        if (*bx > ems_free_pages()) { st = 0x88; break; }
        int nh = 1;                                               /* 0 is the OS handle */
        while (nh < EMS_HANDLES && ems_s.used[nh]) nh++;
        if (nh == EMS_HANDLES) { st = 0x85; break; }
        ems_s.used[nh] = 1; ems_s.count[nh] = 0; memset(ems_s.name[nh], 0, 8);
        for (int i = 0; i < EMS_PAGES && ems_s.count[nh] < *bx; i++)
            if (ems_s.owner[i] < 0) { ems_s.owner[i] = (int16_t)nh; ems_s.list[nh][ems_s.count[nh]++] = (int16_t)i; }
        *dx = (uint16_t)nh;
        break;
    }
    case 0x44:                                                    /* map: AL window, BX logical */
        if (bad_h) { st = 0x83; break; }
        if (al > 3) { st = 0x8B; break; }
        if (*bx == 0xFFFF) { ems_s.map[al] = -1; break; }
        if (*bx >= ems_s.count[h]) { st = 0x8A; break; }
        ems_s.map[al] = ems_s.list[h][*bx];
        break;
    case 0x45:                                                    /* free */
        if (bad_h) { st = 0x83; break; }
        for (int w = 0; w < 4; w++)
            for (unsigned k = 0; k < ems_s.count[h]; k++)
                if (ems_s.map[w] == ems_s.list[h][k]) ems_s.map[w] = -1;
        for (unsigned k = 0; k < ems_s.count[h]; k++) ems_s.owner[ems_s.list[h][k]] = -1;
        ems_s.used[h] = 0; ems_s.count[h] = 0;
        break;
    case 0x46: al = 0x40; break;                                  /* version 4.0 */
    case 0x47: memcpy(ems_s.saved, ems_s.map, sizeof ems_s.saved); break;
    case 0x48: memcpy(ems_s.map, ems_s.saved, sizeof ems_s.map); break;
    case 0x4B: { unsigned n = 0; for (int i = 0; i < EMS_HANDLES; i++) n += ems_s.used[i]; *bx = (uint16_t)n; break; }
    case 0x4C: if (bad_h) { st = 0x83; break; } *bx = ems_s.count[h]; break;
    default: st = 0x84;                                           /* not supported */
    }
    ems_sync_in(mem);
    *ax = (uint16_t)(st << 8 | al);
}

#ifdef EMS_SELFTEST
#include <assert.h>
#include <stdio.h>
static void ems_call(uint8_t *m, uint16_t ax, uint16_t bx, uint16_t dx, uint16_t *rbx, uint16_t *rdx)
{
    ems_int67(m, &ax, &bx, &dx);
    assert((ax >> 8) == 0);
    if (rbx) *rbx = bx;
    if (rdx) *rdx = dx;
}
int main(void)
{
    uint8_t *m = (uint8_t *)calloc(1, 0x110000);
    uint8_t *w0 = m + EMS_FRAME * 16, *w1 = w0 + 0x4000, *w2 = w1 + 0x4000;
    uint16_t h, f, total, pairs[8];
    ems_call(m, 0x4100, 0, 0, &f, NULL); assert(f == EMS_FRAME);
    assert(ems_physical_pages(NULL) == 4);
    assert(ems_physical_pages(pairs) == 4);
    for (int i = 0; i < 4; ++i) {
        assert(pairs[2 * i] == f + 0x400 * i);
        assert(pairs[2 * i + 1] == i);
    }
    ems_call(m, 0x4200, 0, 0, &f, &total); assert(f == EMS_PAGES && total == EMS_PAGES);
    ems_call(m, 0x4300, 4, 0, NULL, &h);
    ems_call(m, 0x4200, 0, 0, &f, &total); assert(f == EMS_PAGES - 4 && total == EMS_PAGES);
    uint8_t name[8];
    assert(ems_handle_name(h, name, 0) == 0 && !name[0]);
    assert(ems_handle_name(h, (uint8_t *)"ORION\0\0", 1) == 0 && ems_handle_name(h, name, 0) == 0 && !memcmp(name, "ORION\0\0", 8));
    assert(ems_handle_name(h + 1, name, 0) == 0x83);
    ems_call(m, 0x4401, 1, h, NULL, NULL);          /* page 1 in window 1, written */
    w1[5] = 0xAA;
    ems_call(m, 0x4400, 1, h, NULL, NULL);          /* the same page in window 0: the write is there */
    assert(w0[5] == 0xAA);
    w0[6] = 0xBB;                                   /* written through window 0 ... */
    ems_call(m, 0x4400, 2, h, NULL, NULL);          /* ... and window 1's older copy does not undo it */
    assert(w1[6] == 0xBB && w1[5] == 0xAA && w0[5] == 0);
    ems_call(m, 0x4401, 3, h, NULL, NULL);
    ems_call(m, 0x4402, 1, h, NULL, NULL);
    assert(w2[5] == 0xAA && w2[6] == 0xBB);
    uint16_t ax = 0x4400, bx = 9, dx = h;           /* past the handle's pages */
    ems_int67(m, &ax, &bx, &dx); assert((ax >> 8) == 0x8A);
    ems_call(m, 0x4500, 0, h, NULL, NULL);
    ems_call(m, 0x4200, 0, 0, &f, NULL); assert(f == EMS_PAGES);
    /* Fill the handle table while pages remain. Handle zero stays reserved. */
    if (EMS_HANDLES <= EMS_PAGES) {
        for (int i = 1; i < EMS_HANDLES; ++i) {
            ems_call(m, 0x4300, 1, 0, NULL, &h);
            assert(h == i);
        }
        ax = 0x4300; bx = 1;
        ems_int67(m, &ax, &bx, &dx); assert((ax >> 8) == 0x85);
    }
    free(ems_s.pool);
    free(ems_s.shadow);
    free(m);
    puts("ems selftest: ok");
    return 0;
}
#endif
#endif
