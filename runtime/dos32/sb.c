/*
 * sb.c - a Sound Blaster Pro on the bus, for a program that drives the card itself (X-COM's
 * own sound code) or through drivers lifted with it (Sierra's SCI drivers): the DSP's 8-bit
 * DMA playback, the 8237 DMA controller's channels 0-3, the card's interrupt, and the FM chip
 * at 388h-38Bh, base+0..3 and base+8..9 (opl3.cpp's OPL3, which takes an OPL2's writes as one
 * does). Opt-in: a host links sb.c, opl3.cpp and ymfm, opens the mixer (audio_init) and calls
 * sb_init(0x220, 7, 1). dos32 then hands the card's ports here, with the DMA controller's and
 * the page registers' (dos32_port_in, dos32_port_out), and the card's interrupt is raised on
 * the guest thread (dos32_on_poll, dos32_irq).
 *
 * The card plays as the mixer pulls it. One generator voice (audio_play_gen) reads the DMA
 * channel at the DSP's rate and runs the FM chip at its own, both taken to the output's rate
 * by linear interpolation. A block ends when the mixer has taken its last byte; the program's
 * handler sees the interrupt at its next poll. FM writes keep their timing within a block:
 * each is stamped with the clock and played at its place between two mixes, a block late.
 *
 * Blocks shorter than the mixer's pull are read on the guest's thread instead, by the clock (feed).
 *
 * ponytail: an FM timer reads as expired as soon as it is started: detection code waits
 * ~80 us in a loop of port reads, which takes no time here. No timer interrupts (a
 * Sound Blaster never wired them). Not here: 16-bit DMA and the SB16's commands for it,
 * recording, ADPCM, the MPU-401, and the mixer chip's volumes (kept, not applied).
 */
#include "compat.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dos32.h"
#include "audio.h"
#include "opl3.h"
#include "sb.h"

static CRITICAL_SECTION lock;
static int base = 0x220, irq_line = 7, dma_ch = 1;
static int trace;                                        /* SB_LOG=1: what the program asks of the card */
static unsigned fm_writes;
static void (*next_poll)(void);

static double clock_s(void) {
    static LARGE_INTEGER f;
    LARGE_INTEGER t;
    if (!f.QuadPart) QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    return (double)t.QuadPart / (double)f.QuadPart;
}

/* ---- the 8237: channels 0-3 -------------------------------------------------------------- */

typedef struct { uint16_t base_addr, addr, base_count, count; uint8_t page, mode, masked, tc; } dmach_t;
static dmach_t ch[4];
static int flip;                                         /* the low/high byte flip-flop */
static const uint8_t page_port[4] = { 0x87, 0x83, 0x81, 0x82 };

/* The next byte channel c reads from memory for the card, or -1 when it is masked. In DOS
 * memory, physical addresses are the program's linear ones. */
static int dma_read(int c) {
    dmach_t* d = &ch[c];
    if (d->masked) return -1;
    int v = *dos32_mem((uint32_t)d->page << 16 | d->addr);
    d->addr = (uint16_t)(d->addr + ((d->mode & 0x20) ? -1 : 1));
    if (d->count-- == 0) {                               /* the terminal count */
        d->tc = 1;
        if (d->mode & 0x10) { d->addr = d->base_addr; d->count = d->base_count; }   /* auto-init */
        else d->masked = 1;
    }
    return v;
}

static int dma_port(uint32_t p) {
    if (p <= 0x0F) return 1;
    for (int c = 0; c < 4; c++) if (p == page_port[c]) return 1;
    return 0;
}

static uint8_t dma_in(uint32_t p) {
    if (p < 8) {                                         /* current address or count, low then high */
        dmach_t* d = &ch[p >> 1];
        uint16_t v = (p & 1) ? d->count : d->addr;
        flip ^= 1;
        return (uint8_t)(flip ? v : v >> 8);
    }
    if (p == 8) {                                        /* status: terminal counts, read once */
        uint8_t v = 0;
        for (int c = 0; c < 4; c++) { v |= ch[c].tc << c; ch[c].tc = 0; }
        return v;
    }
    for (int c = 0; c < 4; c++) if (p == page_port[c]) return ch[c].page;
    return 0xFF;
}

static void dma_out(uint32_t p, uint8_t v) {
    if (p < 8) {
        dmach_t* d = &ch[p >> 1];
        uint16_t* r = (p & 1) ? &d->base_count : &d->base_addr;
        *r = flip ? (uint16_t)((*r & 0x00FF) | v << 8) : (uint16_t)((*r & 0xFF00) | v);
        flip ^= 1;
        if (p & 1) d->count = d->base_count; else d->addr = d->base_addr;
        return;
    }
    switch (p) {
    case 0x0A: ch[v & 3].masked = (v >> 2) & 1; return;
    case 0x0B: ch[v & 3].mode = v; return;
    case 0x0C: flip = 0; return;
    case 0x0D: flip = 0; for (int c = 0; c < 4; c++) ch[c].masked = 1; return;   /* master clear */
    case 0x0E: for (int c = 0; c < 4; c++) ch[c].masked = 0; return;
    case 0x0F: for (int c = 0; c < 4; c++) ch[c].masked = (v >> c) & 1; return;
    }
    for (int c = 0; c < 4; c++) if (p == page_port[c]) ch[c].page = v;
}

/* ---- the DSP ------------------------------------------------------------------------------ */

enum { IDLE, SINGLE, AUTO, SILENCE };
static struct {
    int resetting;
    uint8_t q[64], last;                                 /* what it has for the program to read */
    int qr, qw;
    uint8_t cmd, arg[3];                                 /* a command, and its arguments as they come */
    int need, got;
    int rate;                                            /* samples a second: 40h's or 41h's */
    uint32_t block;                                      /* 48h: the auto-init and high-speed block */
    int speaker, test;
    int mode, stop_after, paused, is_signed, stereo;
    uint32_t left;                                       /* bytes of this block still to play */
    uint32_t len;                                        /* the block's length */
    double pos;                                          /* between prev and cur, 0..1 */
    int prev[2], cur[2];
    volatile LONG irq;                                   /* a block ended: raise the interrupt */
    uint8_t mix_idx, mix[256];
} dsp;

/* The queue short blocks go through: feed(), below. */
static struct { int s[8192][2]; unsigned r, w; int primed; double t; } que;

static void reply(uint8_t v) { dsp.q[dsp.qw++ & 63] = v; }

static void start(int mode, uint32_t len, int is_signed, int stereo) {
    dsp.mode = mode; dsp.len = dsp.left = len ? len : 1; dsp.stop_after = 0; dsp.paused = 0;
    dsp.is_signed = is_signed; dsp.stereo = stereo;
    que.r = que.w; que.primed = 0; que.t = clock_s();
    /* A block shorter than 2 ms ends at once: a driver finding its IRQ plays a byte and waits
       less than the mixer takes to come round (DACBLAST.DRV: 2048 turns of a loop). */
    if (mode == SINGLE && dsp.rate > 0 && dsp.len * 500u < (uint32_t)dsp.rate) {
        while (dsp.left && dma_read(dma_ch) >= 0) dsp.left--;
        dsp.mode = IDLE; dsp.irq = 1;
    }
}

static void run(void) {
    uint32_t n = (uint32_t)dsp.arg[0] | (uint32_t)dsp.arg[1] << 8;
    if (trace) fprintf(stderr, "[sb] DSP %02X %02X %02X %02X (rate %d, block %u; DMA %d at %X, count %u, mode %02X%s)\n",
                       dsp.cmd, dsp.arg[0], dsp.arg[1], dsp.arg[2], dsp.rate, dsp.block, dma_ch,
                       (unsigned)ch[dma_ch].page << 16 | ch[dma_ch].base_addr, (unsigned)ch[dma_ch].base_count,
                       ch[dma_ch].mode, ch[dma_ch].masked ? ", masked" : "");
    switch (dsp.cmd) {
    case 0x14: case 0x91: start(SINGLE, dsp.cmd == 0x14 ? n + 1 : dsp.block + 1, 0, (dsp.mix[0x0E] >> 1) & 1); break;
    case 0x1C: case 0x90: start(AUTO, dsp.block + 1, 0, (dsp.mix[0x0E] >> 1) & 1); break;
    case 0x20: reply(0x80); break;                       /* direct input: silence */
    case 0x40: dsp.rate = 1000000 / (256 - dsp.arg[0]); break;
    case 0x41: case 0x42: dsp.rate = dsp.arg[0] << 8 | dsp.arg[1]; break;
    case 0x48: dsp.block = n; break;
    case 0x80: start(SILENCE, n + 1, 0, 0); break;
    case 0xD0: dsp.paused = 1; break;
    case 0xD1: dsp.speaker = 1; break;
    case 0xD3: dsp.speaker = 0; break;
    case 0xD4: dsp.paused = 0; break;
    case 0xD8: reply(dsp.speaker ? 0xFF : 0x00); break;
    case 0xDA: dsp.stop_after = 1; break;
    case 0xE0: reply((uint8_t)~dsp.arg[0]); break;
    case 0xE1: reply(3); reply(2); break;                /* DSP 3.02: a Sound Blaster Pro 2 */
    case 0xE3: for (const char* s = "COPYRIGHT (C) CREATIVE TECHNOLOGY LTD, 1992."; ; s++) { reply((uint8_t)*s); if (!*s) break; } break;
    case 0xE4: dsp.test = dsp.arg[0]; break;
    case 0xE8: reply((uint8_t)dsp.test); break;
    case 0xF2: dsp.irq = 1; break;                       /* the program finding its interrupt */
    case 0xF8: reply(0); break;
    default:
        if (dsp.cmd >= 0xC0 && dsp.cmd <= 0xCF) {        /* SB16's 8-bit commands: mode, length */
            n = (uint32_t)dsp.arg[1] | (uint32_t)dsp.arg[2] << 8;
            start(dsp.cmd & 4 ? AUTO : SINGLE, n + 1, (dsp.arg[0] >> 4) & 1, (dsp.arg[0] >> 5) & 1);
        }
        break;
    }
}

static int args(uint8_t c) {
    switch (c) {
    case 0x10: case 0x38: case 0x40: case 0xE0: case 0xE2: case 0xE4: return 1;
    case 0x14: case 0x16: case 0x17: case 0x24: case 0x41: case 0x42: case 0x48: case 0x74: case 0x75:
    case 0x76: case 0x77: case 0x80: return 2;
    }
    return c >= 0xB0 && c <= 0xCF ? 3 : 0;
}

static void dsp_write(uint8_t v) {
    if (dsp.need) {
        dsp.arg[dsp.got++] = v;
        if (--dsp.need == 0) run();
        return;
    }
    dsp.cmd = v; dsp.got = 0;
    if (!(dsp.need = args(v))) run();
}

static void dsp_reset(void) {
    dsp.mode = IDLE; dsp.paused = 0; dsp.need = 0; dsp.speaker = 0; dsp.irq = 0;
    dsp.qr = dsp.qw = 0;
    reply(0xAA);
}

/* One frame from memory, and the block's end. */
static void read_frame(int* out) {
    for (int c = 0; c <= dsp.stereo; c++) {
        int v = dsp.mode == SILENCE ? 0x80 : dma_read(dma_ch);
        if (v < 0) v = dsp.is_signed ? 0 : 0x80;         /* the channel is masked: nothing */
        out[c] = (dsp.is_signed ? (int)(int8_t)v : v - 128) * 256;
        if (dsp.left && --dsp.left == 0) {
            dsp.irq = 1;
            if (dsp.mode == AUTO && !dsp.stop_after) dsp.left = dsp.len;
            else { dsp.mode = IDLE; break; }
        }
    }
    if (!dsp.stereo) out[1] = out[0];
}

/* Blocks shorter than the mixer's pull (audio.c's 23 ms): pulled by the mixer, several would go by
 * before the program refilled one (Micro Machines 2 keeps 14 ms ones). Those are read on the
 * program's thread instead, by the clock, each block's interrupt taken before the next is read, and
 * reach the mixer through a queue some 50 ms long. */
#define QUEUED (que.w - que.r)
static int dsp_frames(void) { return dsp.rate / (dsp.stereo ? 2 : 1); }
static int short_blocks(void) { return dsp.mode == AUTO && dsp.rate > 0 && dsp.len < 0.03 * dsp.rate; }

/* The next frame of the transfer into cur[]: on the mixer's thread, or feed's. */
static void fetch(void) {
    dsp.prev[0] = dsp.cur[0]; dsp.prev[1] = dsp.cur[1];
    if (short_blocks()) {
        if (!que.primed) { if (QUEUED < dsp_frames() / 20u) return; que.primed = 1; }
        if (!QUEUED) { que.primed = 0; return; }         /* ran dry: hold the level until there is enough */
        int* q = que.s[que.r++ & 8191];
        dsp.cur[0] = q[0]; dsp.cur[1] = q[1];
        return;
    }
    read_frame(dsp.cur);
}

/* ---- the FM chip -------------------------------------------------------------------------- */

static struct { int index[2]; uint8_t status, masks; } fm;
static struct { double t; uint16_t reg; uint8_t v; } wq[8192];
static int wq_r, wq_w;
static int fm_rate, fm_a[2], fm_b[2];
static uint32_t fm_phase;
static double mixed_at;

static uint8_t fm_status(void) { return fm.status; }

static void fm_write(int bank, uint8_t v) {
    int reg = bank << 8 | fm.index[bank];
    fm_writes++;
    if (trace > 1) fprintf(stderr, "[sb] FM %03X=%02X\n", reg, v);
    if (reg == 0x004) {                                  /* the timers' control */
        if (v & 0x80) fm.status = 0;                     /* reset the flags */
        else {
            fm.masks = v & 0x60;
            if ((v & 1) && !(v & 0x40)) fm.status |= 0xC0;   /* timer 1 started: expired (above) */
            if ((v & 2) && !(v & 0x20)) fm.status |= 0xA0;
        }
    }
    if (wq_w - wq_r < (int)(sizeof wq / sizeof wq[0])) {
        int k = wq_w++ & (int)(sizeof wq / sizeof wq[0] - 1);
        wq[k].t = clock_s(); wq[k].reg = (uint16_t)reg; wq[k].v = v;
    }
}

/* ---- the card's voice --------------------------------------------------------------------- */

static void render(int16_t* out, int frames, void* user) {
    int orate = audio_rate();
    double now = clock_s(), from = mixed_at > now - 0.5 ? mixed_at : now - (double)frames / orate;
    (void)user;
    EnterCriticalSection(&lock);
    for (int f = 0; f < frames; f++) {
        double t = from + (now - from) * (f + 1) / frames;
        while (wq_r < wq_w && wq[wq_r & (int)(sizeof wq / sizeof wq[0] - 1)].t <= t) {
            int k = wq_r++ & (int)(sizeof wq / sizeof wq[0] - 1);
            opl3_write(wq[k].reg, wq[k].v);
        }
        for (fm_phase += (uint32_t)fm_rate; fm_phase >= (uint32_t)orate; fm_phase -= (uint32_t)orate) {
            fm_a[0] = fm_b[0]; fm_a[1] = fm_b[1];
            opl3_frame(&fm_b[0], &fm_b[1]);
        }
        int s[2];
        for (int c = 0; c < 2; c++) s[c] = fm_a[c] + (int)((int64_t)(fm_b[c] - fm_a[c]) * fm_phase / orate);
        if (dsp.mode != IDLE && !dsp.paused && dsp.rate > 0) {
            for (dsp.pos += (double)dsp.rate / (dsp.stereo ? 2 : 1) / orate; dsp.pos >= 1.0; dsp.pos -= 1.0) fetch();
            if (dsp.speaker)
                for (int c = 0; c < 2; c++) s[c] += dsp.prev[c] + (int)((dsp.cur[c] - dsp.prev[c]) * dsp.pos);
        }
        for (int c = 0; c < 2; c++) out[f * 2 + c] = (int16_t)(s[c] > 32767 ? 32767 : s[c] < -32768 ? -32768 : s[c]);
    }
    mixed_at = now;
    LeaveCriticalSection(&lock);
}

/* The card's interrupt, on the guest thread: once a block has ended, until it is taken. */
static void take_irq(void) {
    if (dsp.irq) {
        int r = dos32_irq(irq_line);
        if (trace && r) fprintf(stderr, "[sb] IRQ %d: %s\n", irq_line, r > 0 ? "taken" : "no handler");
        if (r) dsp.irq = 0;
    }
}

/* Short blocks, up to now (above). */
static void feed(void) {
    double now = clock_s();
    EnterCriticalSection(&lock);
    if (!short_blocks() || dsp.paused) que.t = now;
    if (now - que.t > 0.1) que.t = now - 0.1;            /* a long stall: go on from here */
    while (short_blocks() && !dsp.irq && que.t + 1.0 / dsp_frames() <= now) {
        que.t += 1.0 / dsp_frames();
        if (QUEUED > dsp_frames() / 6u) que.r += (unsigned)dsp_frames() / 12;   /* the output's clock is behind ours */
        read_frame(que.s[que.w++ & 8191]);
        if (dsp.irq) {
            LeaveCriticalSection(&lock);
            take_irq();
            EnterCriticalSection(&lock);
        }
    }
    LeaveCriticalSection(&lock);
}

static void poll(void) {
    take_irq();
    feed();
    if (trace) {
        static double last;
        double t = clock_s();
        if (t - last >= 1.0) { if (fm_writes) fprintf(stderr, "[sb] FM: %u writes\n", fm_writes); fm_writes = 0; last = t; }
    }
    if (next_poll) next_poll();
}

/* ---- the ports ---------------------------------------------------------------------------- */

static int port_in(uint32_t p, uint8_t* v) {
    int r = 1;
    EnterCriticalSection(&lock);
    if (dma_port(p)) *v = dma_in(p);
    else if (p == 0x388 || p == 0x38A || p == (uint32_t)base || p == (uint32_t)base + 2 || p == (uint32_t)base + 8)
        *v = fm_status();
    else if (p == (uint32_t)base + 0x0A) { if (dsp.qr != dsp.qw) dsp.last = dsp.q[dsp.qr++ & 63]; *v = dsp.last; }
    else if (p == (uint32_t)base + 0x0C) *v = 0x7F;      /* ready for a command */
    else if (p == (uint32_t)base + 0x0E) *v = (dsp.qr != dsp.qw ? 0x80 : 0) | 0x7F;   /* and the interrupt taken */
    else if (p == (uint32_t)base + 0x0F) *v = 0xFF;
    else if (p == (uint32_t)base + 0x05) *v = dsp.mix[dsp.mix_idx];
    else if (p >= (uint32_t)base && p <= (uint32_t)base + 0x0F) *v = 0xFF;
    else r = 0;
    LeaveCriticalSection(&lock);
    return r;
}

static int port_out(uint32_t p, uint8_t v) {
    int r = 1;
    EnterCriticalSection(&lock);
    if (dma_port(p)) dma_out(p, v);
    else if (p == 0x388 || p == (uint32_t)base || p == (uint32_t)base + 8) fm.index[0] = v;
    else if (p == 0x389 || p == (uint32_t)base + 1 || p == (uint32_t)base + 9) fm_write(0, v);
    else if (p == 0x38A || p == (uint32_t)base + 2) fm.index[1] = v;
    else if (p == 0x38B || p == (uint32_t)base + 3) fm_write(1, v);
    else if (p == (uint32_t)base + 0x06) {
        if (v & 1) dsp.resetting = 1;
        else if (dsp.resetting) { dsp.resetting = 0; dsp_reset(); }
    }
    else if (p == (uint32_t)base + 0x0C) dsp_write(v);
    else if (p == (uint32_t)base + 0x04) dsp.mix_idx = v;
    else if (p == (uint32_t)base + 0x05) dsp.mix[dsp.mix_idx] = v;
    else if (!(p >= (uint32_t)base && p <= (uint32_t)base + 0x0F)) r = 0;
    LeaveCriticalSection(&lock);
    /* F2h's interrupt comes at once, as the card's does: a driver finding its IRQ hooks the
       candidates, sends it, waits a moment and puts the vectors back (DACBLAST.DRV) */
    if (p == (uint32_t)base + 0x0C) take_irq();
    return r;
}

void sb_init(int port, int irq, int dma) {
    base = port; irq_line = irq; dma_ch = dma & 3;
    trace = getenv("SB_LOG") && atoi(getenv("SB_LOG"));
    InitializeCriticalSection(&lock);
    for (int c = 0; c < 4; c++) ch[c].masked = 1;
    fm_rate = opl3_init();
    dsp_reset();
    dsp.qr = dsp.qw;                                     /* nothing to read until the program resets it */
    dos32_port_in = port_in;
    dos32_port_out = port_out;
    next_poll = dos32_on_poll;
    dos32_on_poll = poll;
    audio_play_gen(render, NULL, 127);
    fprintf(stderr, "[sb] Sound Blaster Pro at %Xh, IRQ %d, DMA %d; FM on an emulated OPL3\n", port, irq, dma);
}
