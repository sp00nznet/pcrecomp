/* Synthetic DMA transfers. On Windows: clang sb.c test_sb.c -o test_sb.exe */
#undef NDEBUG    /* the asserts are the test */
#include <assert.h>
#include "audio.h"
#include "dos32.h"
#include "opl3.h"
#include "sb.h"

static uint8_t data[16];
static unsigned irqs, reads;
static void (*mix)(int16_t *, int, void *);
void (*dos32_on_poll)(void);
int (*dos32_port_in)(uint32_t, uint8_t *);
int (*dos32_port_out)(uint32_t, uint8_t);

uint8_t *dos32_mem(uint32_t addr) {
    assert(addr < sizeof data);
    ++reads;
    return data + addr;
}
int dos32_irq(int n) { assert(n == 7); ++irqs; return 1; }
int opl3_init(void) { return 16000; }
void opl3_write(int reg, uint8_t v) { (void)reg; (void)v; }
void opl3_frame(int *l, int *r) { *l = *r = 0; }
int dos32_virtual_clock;
double dos32_time(void) { return 0; }
void audio_render(int16_t *out, int frames) { mix(out, frames, NULL); }
int audio_rate(void) { return 16000; }
int audio_play_gen(void (*gen)(int16_t *, int, void *), void *user, int vol) {
    (void)user; (void)vol;
    mix = gen;
    return 1;
}

static void out(int port, int v) {
    int ok = dos32_port_out(port, (uint8_t)v);
    assert(ok);
}

static void block(int cmd, unsigned bytes) {
    out(0x0C, 0);
    out(2, 0); out(2, 0);
    out(3, bytes - 1); out(3, 0);
    out(0x0A, 1);
    out(0x22C, cmd); out(0x22C, bytes - 1); out(0x22C, 0);
}

static void frame(int sample, unsigned expected_irqs) {
    int16_t buf[2];
    mix(buf, 1, NULL);
    dos32_on_poll();
    assert(buf[0] == (sample - 128) * 256 && buf[1] == buf[0]);
    assert(irqs == expected_irqs);
}

int main(void) {
    sb_init(0x220, 7, 1);
    out(0x22C, 0xD1);
    out(0x22C, 0x41); out(0x22C, 8000 >> 8); out(0x22C, 8000);
    data[0] = 128; data[1] = 0x45; data[2] = 0x67;
    block(0x75, 3);
    frame(132, 0); frame(132, 0);
    frame(137, 0); frame(137, 0);
    frame(150, 0); frame(150, 0);
    frame(180, 0); frame(180, 1);
    assert(reads == 3);

    /* Continue at the largest step, saturate and shrink the step again. */
    data[0] = 0x77; data[1] = 0xFF; data[2] = 0xFF;
    data[3] = 0xF0; data[4] = 0x80;
    block(0x74, 5);
    const int levels[] = {240, 255, 195, 135, 75, 15, 0, 4, 2, 3};
    for (int i = 0; i < 10; ++i) {
        frame(levels[i], 1);
        frame(levels[i], i == 9 ? 2 : 1);
    }
    assert(reads == 8);
    data[0] = 64;
    block(0x75, 1);
    frame(128, 3);
    data[0] = 0x59;
    block(0x74, 1);
    frame(69, 3); frame(69, 3);
    frame(66, 3); frame(66, 4);
    assert(reads == 10);

    /* A frame can consume both nibbles, or only part of a nibble. */
    out(0x22C, 0x41); out(0x22C, 32000 >> 8); out(0x22C, 32000);
    data[0] = 128; data[1] = 0x12; data[2] = 0x34;
    block(0x75, 3);
    frame(131, 4); frame(138, 5);
    out(0x22C, 0x41); out(0x22C, 12000 >> 8); out(0x22C, 12000);
    block(0x75, 3);
    frame(129, 5); frame(131, 5); frame(134, 5);
    frame(134, 5); frame(138, 5); frame(138, 6);
    assert(reads == 16);
    return 0;
}
