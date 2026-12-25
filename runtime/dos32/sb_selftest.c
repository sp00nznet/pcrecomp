/*
 * sb_selftest.c - the Sound Blaster 16's 16-bit DMA, and the Pro beside it, with no game and no sound.
 *
 *   clang-cl /I<a folder with compat.h> sb_selftest.c
 *
 * compat.h is the host's: it includes windows.h.
 */
#include "sb.c"

static uint8_t mem[0x40000];
uint8_t* dos32_mem(uint32_t va) { return mem + va; }
int (*dos32_port_in)(uint32_t, uint8_t*);
int (*dos32_port_out)(uint32_t, uint8_t);
void (*dos32_on_poll)(void);
int dos32_virtual_clock;
static double at;
double dos32_time(void) { return at; }
static void render(int16_t* out, int frames, void* user);
void audio_render(int16_t* out, int frames) { render(out, frames, NULL); }
static int irqs;
int dos32_irq(int n) { irqs += n == 5; return 1; }
int audio_rate(void) { return 22050; }
int audio_play_gen(void (*gen)(int16_t*, int, void*), void* u, int vol) { (void)gen; (void)u; (void)vol; return 1; }
int opl3_init(void) { return 49716; }
void opl3_write(int reg, uint8_t v) { (void)reg; (void)v; }
void opl3_frame(int* l, int* r) { *l = *r = 0; }

static int fails;
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); fails++; } } while (0)

static void o(uint32_t p, int v) { CHECK(dos32_port_out(p, (uint8_t)v)); }
static int i(uint32_t p) { uint8_t v = 0; CHECK(dos32_port_in(p, &v)); return v; }
static void cmd(int n, const uint8_t* b) { while (n--) o(0x22C, *b++); }
#define CMD(...) do { const uint8_t b[] = { __VA_ARGS__ }; cmd(sizeof b, b); } while (0)
static int mixer(int r) { o(0x224, r); return i(0x225); }
static int version(void) {
    o(0x226, 1); o(0x226, 0);
    CHECK(i(0x22E) & 0x80 && i(0x22A) == 0xAA);
    CMD(0xE1);
    int v = i(0x22A) << 8;
    return v | i(0x22A);
}
static void dma16(int c, uint32_t at, int words, int mode) {
    o(0xD4, 4 | (c & 3)); o(0xD8, 0); o(0xD6, mode | (c & 3));
    o(0xC0 + (c - 4) * 4, at >> 1); o(0xC0 + (c - 4) * 4, at >> 9);
    o(page_port[c], at >> 16);
    o(0xC2 + (c - 4) * 4, words - 1); o(0xC2 + (c - 4) * 4, (words - 1) >> 8);
    o(0xD4, c & 3);
}
static int count16(int c) { o(0xD8, 0); int v = i(0xC2 + (c - 4) * 4); return v | i(0xC2 + (c - 4) * 4) << 8; }

int main(void) {
    static int16_t out[8192];
    int16_t* w = (int16_t*)(mem + 0x21000);

    /* The 16: DSP 4.05, and its interrupt and DMA channels in the mixer, which writing leaves alone. */
    sb16_init(0x220, 5, 1, 5);
    CHECK(version() == 0x0405);
    CHECK(mixer(0x80) == 2 && mixer(0x81) == 0x22);
    o(0x225, 0); CHECK(mixer(0x81) == 0x22);

    /* Need for Speed's: 1000h words on channel 5, signed stereo at 22050 frames, blocks of 64K samples. */
    for (int k = 0; k < 0x1000; k++) w[k] = (int16_t)(k & 1 ? -k : k * 3);
    dma16(5, 0x21000, 0x1000, 0x58);
    CMD(0x41, 0x56, 0x22, 0xB6, 0x30, 0xFF, 0xFF);
    render(out, 1000, NULL);
    /* one frame of the source for one of the output, one frame late */
    for (int f = 2; f < 1000; f++) CHECK(out[f * 2] == (f - 1) * 6 && out[f * 2 + 1] == -((f - 1) * 2 + 1));
    CHECK(count16(5) == 0x1000 - 1 - 2000);
    CHECK(!dsp.irq);
    render(out, 1048, NULL);
    CHECK(count16(5) == 0x0FFF);                  /* round to its start */
    CHECK(i(0xD0) == 2 && i(0xD0) == 0);          /* channel 5's terminal count, read once */
    CHECK(mixer(0x82) == 0);
    for (int n = 0; n < 15; n++) render(out, 2048, NULL);
    CHECK(mixer(0x82) == 2 && dsp.irq);           /* and the 64K block's interrupt, the 16-bit one */
    dos32_on_poll();
    CHECK(irqs == 1 && !dsp.irq);
    i(0x22E); CHECK(mixer(0x82) == 2);
    i(0x22F); CHECK(mixer(0x82) == 0);
    CMD(0xD5); render(out, 64, NULL); CHECK(count16(5) == 0x0FFF);   /* paused */
    CMD(0xD6); render(out, 64, NULL); CHECK(count16(5) == 0x0FFF - 128);
    o(0xD4, 5); render(out, 64, NULL); CHECK(out[127] == 0);          /* masked: silence */

    /* 8-bit on the same card: unsigned mono by the time constant, the speaker always on. */
    version();
    memset(mem + 0x1000, 0xC0, 0x800);
    CMD(0xD3, 0x40, 211, 0x48, 0xFF, 0x03);
    o(0x0A, 5); o(0x0C, 0); o(0x0B, 0x59); o(0x02, 0); o(0x02, 0x10); o(0x83, 0); o(0x03, 0xFF); o(0x03, 0x07); o(0x0A, 1);
    CMD(0x1C);
    render(out, 1200, NULL);
    CHECK(out[200] == 0x4000 && out[201] == 0x4000 && mixer(0x82) == 1);
    i(0x22E); CHECK(mixer(0x82) == 0);
    /* 16-bit on an 8-bit channel (H1): two bytes a sample. */
    dma16_ch = 1; *(int16_t*)(mem + 0x1000) = 0x1234;
    ch[1].addr = 0x1000; dsp.wide = 1;
    CHECK(sample() == 0x1234 && ch[1].addr == 0x1002);

    /* ADPCM on the 16 uses the 8-bit interrupt, even after a 16-bit transfer. */
    mem[0x1000] = 128; mem[0x1001] = 0x12;
    ch[1].addr = 0x1000;
    CMD(0x41, 0x56, 0x22, 0x75, 1, 0);
    render(out, 1, NULL); CHECK(out[0] == 256 && mixer(0x82) == 0);
    render(out, 1, NULL); CHECK(out[0] == 768 && mixer(0x82) == 1);
    i(0x22F); CHECK(mixer(0x82) == 1);
    i(0x22E); CHECK(mixer(0x82) == 0);

    /* The Pro: 3.02, no 16-bit commands, silent until D1, stereo by the mixer, two bytes of rate a frame. */
    memset(&dsp, 0, sizeof dsp);
    dos32_on_poll = NULL; irqs = 0;
    sb_init(0x220, 5, 1);
    CHECK(version() == 0x0302);
    CMD(0xB6, 0x30, 0xFF, 0xFF); CHECK(dsp.mode == IDLE);
    for (int k = 0; k < 0x800; k++) mem[0x1000 + k] = k & 1 ? 0x40 : 0xC0;
    o(0x224, 0x0E); o(0x225, 2);
    CMD(0x40, 233, 0x48, 0xFF, 0x07);
    o(0x0A, 5); o(0x0C, 0); o(0x0B, 0x59); o(0x02, 0); o(0x02, 0x10); o(0x03, 0xFF); o(0x03, 0x07); o(0x0A, 1);
    CMD(0x90);
    render(out, 400, NULL); CHECK(out[300] == 0);
    CMD(0xD1);
    render(out, 400, NULL); CHECK(out[300] == 0x4000 && out[301] == -0x4000);
    CHECK(dsp_frames() == 21739 && !dsp.irq);
    render(out, 400, NULL); CHECK(dsp.irq);

    /* The virtual clock: the program's polls play the card, as far as guest time has come. */
    dos32_virtual_clock = 1; irqs = 0; dsp.irq = 0;
    at = 1; dos32_on_poll();
    uint32_t left = dsp.left;
    dos32_on_poll(); CHECK(dsp.left == left);
    for (int k = 0; k < 100; k++) { at += 0.01; dos32_on_poll(); }
    CHECK(irqs == 21739 * 2 / 0x800);

    printf("sb selftest: %s\n", fails ? "FAILED" : "ok");
    return fails != 0;
}
