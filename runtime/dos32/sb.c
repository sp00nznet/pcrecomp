/*
 * sb.c - a Sound Blaster Pro or 16 on the bus, for a program that drives the card itself (X-COM's
 * own sound code) or through drivers lifted with it (Sierra's SCI drivers): the DSP's 8-bit
 * and 16-bit DMA playback, the two 8237 DMA controllers, the card's interrupt, and the FM chip
 * at 388h-38Bh, base+0..3 and base+8..9 (opl3.cpp's OPL3, which takes an OPL2's writes as one
 * does). Opt-in: a host links sb.c, opl3.cpp and ymfm, opens the mixer (audio_init) and calls
 * sb_init(0x220, 7, 1), or sb16_init(0x220, 5, 1, 5) for the 16. dos32 then hands the card's ports here, with the DMA controller's and
 * the page registers' (dos32_port_in, dos32_port_out), and the card's interrupt is raised on
 * the guest thread (dos32_on_poll, dos32_irq).
 *
 * The card plays as the mixer pulls it. One generator voice (audio_play_gen) reads the DMA
 * channel at the DSP's rate and runs the FM chip at its own, both taken to the output's rate
 * by linear interpolation. The 4-bit ADPCM path holds each decoded sample for one DSP period.
 * A block ends when the mixer has taken its last sample. The program's
 * handler sees the interrupt at its next poll. FM writes keep their timing within a block:
 * each is stamped with the clock and played at its place between two mixes, a block late.
 *
 * Blocks shorter than the mixer's pull are read on the guest's thread instead, by the clock (feed).
 *
 * ponytail: an FM timer reads as expired as soon as it is started: detection code waits
 * ~80 us in a loop of port reads, which takes no time here. No timer interrupts (a
 * Sound Blaster never wired them). Not here: recording, 2- and 3-bit ADPCM,
 * the MPU-401, the mixer chip's volumes (kept, not applied) and moving the card's interrupt or
 * DMA through the mixer's 80h and 81h (they read as the host set them).
 */
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include "compat.h"
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dos32.h"
#include "audio.h"
#include "opl3.h"
#include "sb.h"
#include "sb_adpcm.h"

static CRITICAL_SECTION lock;
static int base = 0x220, irq_line = 7, dma_ch = 1, dma16_ch;   /* dma16_ch 0: a Pro */
static int trace;                                        /* SB_LOG=1: what the program asks of the card */
static unsigned fm_writes;
static void (*next_poll)(void);

static double clock_s(void) {
    if (dos32_virtual_clock) return dos32_time();
    static LARGE_INTEGER f;
    LARGE_INTEGER t;
    if (!f.QuadPart) QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    return (double)t.QuadPart / (double)f.QuadPart;
}

/* ---- the 8237s: channels 0-3 move bytes, 5-7 words ----------------------------------------- */

typedef struct { uint16_t base_addr, addr, base_count, count; uint8_t page, mode, masked, tc; } dmach_t;
static dmach_t ch[8];
static int flip[2];                                      /* each controller's low/high byte flip-flop */
static const uint8_t page_port[8] = { 0x87, 0x83, 0x81, 0x82, 0x8F, 0x8B, 0x89, 0x8A };

/* The next byte (word on 5-7, whose addresses and counts are in words) channel c reads from memory
 * for the card, or -1 when it is masked. In DOS memory, physical addresses are the program's linear ones. */
static int dma_read(int c) {
    dmach_t* d = &ch[c];
    if (d->masked) return -1;
    int v = c < 4 ? *dos32_mem((uint32_t)d->page << 16 | d->addr)
                  : *(uint16_t*)dos32_mem((uint32_t)(d->page & 0xFE) << 16 | (uint32_t)d->addr << 1);
    d->addr = (uint16_t)(d->addr + ((d->mode & 0x20) ? -1 : 1));
    if (d->count-- == 0) {                               /* the terminal count */
        d->tc = 1;
        if (d->mode & 0x10) { d->addr = d->base_addr; d->count = d->base_count; }   /* auto-init */
        else d->masked = 1;
    }
    return v;
}

static int dma_port(uint32_t p) {
    if (p <= 0x0F || (p >= 0xC0 && p <= 0xDF)) return 1;
    for (int c = 0; c < 8; c++) if (p == page_port[c]) return 1;
    return 0;
}

static uint8_t dma_in(uint32_t p) {
    for (int c = 0; c < 8; c++) if (p == page_port[c]) return ch[c].page;
    int hi = p >= 0xC0;                                  /* the second one's ports are two apart */
    dmach_t* k = ch + hi * 4;
    if (hi) p = (p - 0xC0) >> 1;
    if (p < 8) {                                         /* current address or count, low then high */
        uint16_t v = (p & 1) ? k[p >> 1].count : k[p >> 1].addr;
        flip[hi] ^= 1;
        return (uint8_t)(flip[hi] ? v : v >> 8);
    }
    if (p == 8) {                                        /* status: terminal counts, read once */
        uint8_t v = 0;
        for (int c = 0; c < 4; c++) { v |= k[c].tc << c; k[c].tc = 0; }
        return v;
    }
    return 0xFF;
}

static void dma_out(uint32_t p, uint8_t v) {
    for (int c = 0; c < 8; c++) if (p == page_port[c]) { ch[c].page = v; return; }
    int hi = p >= 0xC0;
    dmach_t* k = ch + hi * 4;
    if (hi) p = (p - 0xC0) >> 1;
    if (p < 8) {
        dmach_t* d = &k[p >> 1];
        uint16_t* r = (p & 1) ? &d->base_count : &d->base_addr;
        *r = flip[hi] ? (uint16_t)((*r & 0x00FF) | v << 8) : (uint16_t)((*r & 0xFF00) | v);
        flip[hi] ^= 1;
        if (p & 1) d->count = d->base_count; else d->addr = d->base_addr;
        return;
    }
    switch (p) {
    case 0x0A: k[v & 3].masked = (v >> 2) & 1; return;
    case 0x0B: k[v & 3].mode = v; return;
    case 0x0C: flip[hi] = 0; return;
    case 0x0D: flip[hi] = 0; for (int c = 0; c < 4; c++) k[c].masked = 1; return;   /* master clear */
    case 0x0E: for (int c = 0; c < 4; c++) k[c].masked = 0; return;
    case 0x0F: for (int c = 0; c < 4; c++) k[c].masked = (v >> c) & 1; return;
    }
}

/* ---- the DSP ------------------------------------------------------------------------------ */

enum { IDLE, SINGLE, AUTO, SILENCE, ADPCM4 };
static struct {
    int resetting;
    uint8_t q[64], last;                                 /* what it has for the program to read */
    int qr, qw;
    uint8_t cmd, arg[3];                                 /* a command, and its arguments as they come */
    int need, got;
    int rate, frames;                                    /* samples a second (40h), or frames: 41h on a 16 */
    uint32_t block;                                      /* 48h: the auto-init and high-speed block */
    int speaker, test;
    int mode, stop_after, paused, is_signed, stereo, wide;   /* wide: 16-bit samples */
    uint32_t left;                                       /* samples of this block still to play */
    uint32_t len;                                        /* the block's length */
    double pos;                                          /* between prev and cur, 0..1 */
    int prev[2], cur[2];
    sb_adpcm4 decoder;
    int adpcm_ticks;  /* remaining sample time, in 1 / (rate * mixer rate) seconds */
    int reference;
    volatile LONG irq;                                   /* a block ended: raise the interrupt */
    int pending;                                         /* the 16's mixer register 82h: 1 the 8-bit one, 2 the 16-bit */
    uint8_t mix_idx, mix[256];
} dsp;

/* The queue short blocks go through: feed(), below. */
static struct { int s[8192][2]; unsigned r, w; int primed; double t; } que;

static void reply(uint8_t v) { dsp.q[dsp.qw++ & 63] = v; }

static int dsp_frames(void) { return dsp.rate / (dsp.stereo && !dsp.frames ? 2 : 1); }

static void block_end(void) { dsp.irq = 1; dsp.pending |= dsp.wide ? 2 : 1; }

/* The next sample's bits, or -1. A 16 told to use an 8-bit channel for its 16-bit sound takes two bytes. */
static int sample(void) {
    if (!dsp.wide) return dma_read(dma_ch);
    int v = dma_read(dma16_ch);
    if (dma16_ch >= 4 || v < 0) return v;
    int h = dma_read(dma16_ch);
    return h < 0 ? h : v | h << 8;
}

static void start(int mode, uint32_t len, int is_signed, int stereo, int wide) {
    dsp.mode = mode; dsp.len = dsp.left = len ? len : 1; dsp.stop_after = 0; dsp.paused = 0;
    dsp.is_signed = is_signed; dsp.stereo = stereo; dsp.wide = wide;
    que.r = que.w; que.primed = 0; que.t = clock_s();
    /* A block shorter than 2 ms ends at once: a driver finding its IRQ plays a byte and waits
       less than the mixer takes to come round (DACBLAST.DRV: 2048 turns of a loop). */
    if (mode == SINGLE && dsp.rate > 0 && dsp.len * 500u < (uint32_t)dsp.rate) {
        while (dsp.left && sample() >= 0) dsp.left--;
        dsp.mode = IDLE; block_end();
    }
}

static void run(void) {
    uint32_t n = (uint32_t)dsp.arg[0] | (uint32_t)dsp.arg[1] << 8;
    int d = dma16_ch && dsp.cmd >= 0xB0 && dsp.cmd <= 0xBF ? dma16_ch : dma_ch, pro = dma16_ch ? 0 : (dsp.mix[0x0E] >> 1) & 1;
    if (trace) fprintf(stderr, "[sb] DSP %02X %02X %02X %02X (rate %d, block %u; DMA %d at %X, count %u, mode %02X%s)\n",
                       dsp.cmd, dsp.arg[0], dsp.arg[1], dsp.arg[2], dsp.rate, dsp.block, d,
                       (unsigned)ch[d].page << 16 | (unsigned)ch[d].base_addr << (d > 3), (unsigned)ch[d].base_count,
                       ch[d].mode, ch[d].masked ? ", masked" : "");
    switch (dsp.cmd) {
    case 0x14: case 0x91: start(SINGLE, dsp.cmd == 0x14 ? n + 1 : dsp.block + 1, 0, pro, 0); break;
    case 0x1C: case 0x90: start(AUTO, dsp.block + 1, 0, pro, 0); break;
    case 0x20: reply(0x80); break;                       /* direct input: silence */
    case 0x40: dsp.rate = 1000000 / (256 - dsp.arg[0]); dsp.frames = 0; break;
    case 0x41: case 0x42: dsp.rate = dsp.arg[0] << 8 | dsp.arg[1]; dsp.frames = dma16_ch != 0; break;
    case 0x48: dsp.block = n; break;
    case 0x74: case 0x75:
        start(ADPCM4, n + 1, 0, 0, 0);
        dsp.reference = dsp.cmd == 0x75;
        sb_adpcm4_start(&dsp.decoder, -1);
        dsp.adpcm_ticks = 0;
        break;
    case 0x80: start(SILENCE, n + 1, 0, 0, 0); break;
    case 0xD0: case 0xD5: dsp.paused = 1; break;
    case 0xD1: dsp.speaker = 1; break;
    case 0xD3: dsp.speaker = dma16_ch != 0; break;      /* the 16 has no such switch */
    case 0xD4: case 0xD6: dsp.paused = 0; break;
    case 0xD8: reply(dsp.speaker ? 0xFF : 0x00); break;
    case 0xD9: case 0xDA: dsp.stop_after = 1; break;
    case 0xE0: reply((uint8_t)~dsp.arg[0]); break;
    case 0xE1: reply(dma16_ch ? 4 : 3); reply(dma16_ch ? 5 : 2); break;   /* DSP 3.02: a Sound Blaster Pro 2; 4.05: a 16 */
    case 0xE3: for (const char* s = "COPYRIGHT (C) CREATIVE TECHNOLOGY LTD, 1992."; ; s++) { reply((uint8_t)*s); if (!*s) break; } break;
    case 0xE4: dsp.test = dsp.arg[0]; break;
    case 0xE8: reply((uint8_t)dsp.test); break;
    case 0xF2: dsp.irq = 1; dsp.pending |= 1; break;     /* the program finding its interrupt */
    case 0xF3: if (dma16_ch) { dsp.irq = 1; dsp.pending |= 2; } break;
    case 0xF8: reply(0); break;
    default:
        if (dsp.cmd >= (dma16_ch ? 0xB0 : 0xC0) && dsp.cmd <= 0xCF) {   /* SB16's 16-bit (Bx) and 8-bit commands: mode, length in samples */
            n = (uint32_t)dsp.arg[1] | (uint32_t)dsp.arg[2] << 8;
            start(dsp.cmd & 4 ? AUTO : SINGLE, n + 1, (dsp.arg[0] >> 4) & 1, (dsp.arg[0] >> 5) & 1, dsp.cmd < 0xC0);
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
    dsp.mode = IDLE; dsp.paused = 0; dsp.need = 0; dsp.speaker = dma16_ch != 0; dsp.irq = 0; dsp.pending = 0;
    sb_adpcm4_start(&dsp.decoder, 128);
    dsp.qr = dsp.qw = 0;
    reply(0xAA);
}

/* One frame from memory, and the block's end. */
static void read_frame(int* out) {
    for (int c = 0; c <= dsp.stereo; c++) {
        int v = dsp.mode == SILENCE ? 0x80 : sample();
        if (v < 0) out[c] = 0;                           /* the channel is masked: nothing */
        else if (dsp.wide) out[c] = dsp.is_signed ? (int)(int16_t)v : v - 32768;
        else out[c] = (dsp.is_signed ? (int)(int8_t)v : v - 128) * 256;
        if (dsp.left && --dsp.left == 0) {
            block_end();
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
static int short_blocks(void) { return dsp.mode == AUTO && dsp.rate > 0 && dsp.len < 0.03 * dsp_frames() * (dsp.stereo + 1); }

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

/* Hold each nibble for one sample period. The reference counts towards
 * the DMA length but produces no sample. Keep the low nibble even after
 * the DMA controller has reached terminal count and masked the channel. */
static int adpcm_frame(int orate) {
    if (dsp.reference) {
        int v = dma_read(dma_ch);
        if (v < 0) return 0;
        sb_adpcm4_start(&dsp.decoder, v);
        dsp.reference = 0;
        --dsp.left;
    }
    /* One decoder sample spans orate ticks, one output frame spans rate.
     * Use integer time so a fractional ratio cannot delay the final IRQ. */
    while (dsp.adpcm_ticks < dsp.rate && (dsp.left || dsp.decoder.pending)) {
        int v = 0;
        if (!dsp.decoder.pending) {
            v = dma_read(dma_ch);
            if (v < 0) return 0;
            --dsp.left;
        }
        sb_adpcm4_next(&dsp.decoder, v);
        dsp.adpcm_ticks += orate;
    }
    int sample = dsp.adpcm_ticks ? (dsp.decoder.sample - 128) * 256 : 0;
    dsp.adpcm_ticks -= dsp.rate;
    if (dsp.adpcm_ticks <= 0 && !dsp.left && !dsp.decoder.pending) {
        dsp.mode = IDLE;
        block_end();
    }
    return sample;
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
            if (dsp.mode == ADPCM4) {
                int sample = adpcm_frame(orate);
                if (dsp.speaker) { s[0] += sample; s[1] += sample; }
            } else {
                for (dsp.pos += (double)dsp_frames() / orate; dsp.pos >= 1.0; dsp.pos -= 1.0) fetch();
                if (dsp.speaker)
                    for (int c = 0; c < 2; c++) s[c] += dsp.prev[c] + (int)((dsp.cur[c] - dsp.prev[c]) * dsp.pos);
            }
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

/* Under the virtual clock nothing pulls the mix: it is made here, on the program's thread, as guest time
 * passes, so a block's interrupt comes at the same point of every run. The host opens no device and does
 * not call audio_pump. The clock starts with the first poll. */
static void pull(void) {
    enum { N = 128 };                                    /* frames: 3 ms at 44100 */
    static double due;
    static int16_t mix[N * 2];
    double now = clock_s();
    if (!due || now - due > 0.5) due = now;
    for (; due <= now; due += (double)N / audio_rate()) { audio_render(mix, N); take_irq(); }
}

static void poll(void) {
    if (dos32_virtual_clock) pull();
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
    else if (p == (uint32_t)base + 0x0E) { *v = (dsp.qr != dsp.qw ? 0x80 : 0) | 0x7F; dsp.pending &= ~1; }   /* and the interrupt taken */
    else if (p == (uint32_t)base + 0x0F) { *v = 0xFF; dsp.pending &= ~2; }   /* the 16-bit one's */
    else if (p == (uint32_t)base + 0x05) *v = dma16_ch && dsp.mix_idx == 0x82 ? (uint8_t)dsp.pending : dsp.mix[dsp.mix_idx];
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
    else if (p == (uint32_t)base + 0x05) { if (!dma16_ch || (dsp.mix_idx & 0xFE) != 0x80) dsp.mix[dsp.mix_idx] = v; }
    else if (!(p >= (uint32_t)base && p <= (uint32_t)base + 0x0F)) r = 0;
    LeaveCriticalSection(&lock);
    /* F2h's interrupt comes at once, as the card's does: a driver finding its IRQ hooks the
       candidates, sends it, waits a moment and puts the vectors back (DACBLAST.DRV) */
    if (p == (uint32_t)base + 0x0C) take_irq();
    return r;
}

static void init(int port, int irq, int dma, int dma16) {
    base = port; irq_line = irq; dma_ch = dma & 3; dma16_ch = dma16 & 7;
    if (dma16_ch) dsp.mix[0x80] = irq == 5 ? 2 : irq == 7 ? 4 : irq == 10 ? 8 : 1;   /* the 16's: its interrupt and DMA channels */
    if (dma16_ch) dsp.mix[0x81] = (uint8_t)(1 << dma_ch | 1 << dma16_ch);
    trace = getenv("SB_LOG") && atoi(getenv("SB_LOG"));
    InitializeCriticalSection(&lock);
    for (int c = 0; c < 8; c++) ch[c].masked = 1;
    fm_rate = opl3_init();
    dsp_reset();
    dsp.qr = dsp.qw;                                     /* nothing to read until the program resets it */
    dos32_port_in = port_in;
    dos32_port_out = port_out;
    next_poll = dos32_on_poll;
    dos32_on_poll = poll;
    audio_play_gen(render, NULL, 127);
    char d16[16] = "";
    if (dma16_ch) snprintf(d16, sizeof d16, " and %d", dma16_ch);
    fprintf(stderr, "[sb] Sound Blaster %s at %Xh, IRQ %d, DMA %d%s; FM on an emulated OPL3\n", dma16_ch ? "16" : "Pro", port, irq, dma, d16);
}

void sb_init(int port, int irq, int dma) { init(port, irq, dma, 0); }
void sb16_init(int port, int irq, int dma, int dma16) { init(port, irq, dma, dma16); }
