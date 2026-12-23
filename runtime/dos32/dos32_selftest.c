/*
 * dos32_selftest.c - the keyboard controller (ports 60h and 64h) the timer's counter 0 and mode X's CRTC, with no game.
 *
 *   clang-cl /I. /I..\recomp32 dos32_selftest.c user32.lib winmm.lib
 *
 * Bit 0 of port 64h says a byte waits. It is set when int 9 runs and cleared by
 * reading port 60h, whoever reads it: the program's handler, or the BIOS's when
 * the program has none or chains to it.
 */
#include "dos32.c"

static int fails, runs, saw, reads;
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); fails++; } } while (0)

static void key_isr(void) {            /* a program's int 9, with or without the read of port 60h */
    runs++;
    saw = in8(0x64) & 1;
    if (reads) in8(0x60); else recomp_lookup_manual(HOSTVEC_VA + 9)();
    if (reads) g_esp += 12;            /* iretd */
}
const recomp_dispatch_entry_t recomp_dispatch_table[] = { { 0x5000, key_isr } };
const uint32_t recomp_dispatch_count = 1;

int main(void) {
    static dos32_config cfg;
    C = &cfg;
    dispatch = recomp_dispatch_table; dispatch_n = 1;
    M = calloc(1, 0x10000);
    g_mem_base = (uintptr_t)M;
    InitializeCriticalSection(&input_lock);
    InitializeCriticalSection(&video_lock);
    g_esp = 0x8000; g_if = 1;
    pmvec[9].off = HOSTVEC_VA + 9;

    dos32_key(0x1E, 1);                /* no int 9 of its own: the BIOS takes the byte */
    poll_input();
    CHECK(kb_r != kb_w && !(in8(0x64) & 1));

    pmvec[9].off = 0x5000;
    reads = 1;
    dos32_key(0x1F, 1);                /* a handler that checks bit 0 first, then reads */
    poll_input();
    CHECK(runs == 1 && saw && !(in8(0x64) & 1) && in8(0x60) == 0x1F);

    reads = 0;                         /* one that only chains to the BIOS's */
    dos32_key(0x20, 1);
    poll_input();
    CHECK(runs == 2 && saw && !(in8(0x64) & 1));

    reads = 1;                         /* a reset is answered: ACK, then self-test passed */
    out8(0x60, 0xFF);
    poll_input();
    CHECK(runs == 4 && in8(0x60) == 0xAA);

    /* Mode X: the BIOS's CRTC is 320x200 at 70 Hz; the usual 320x240 is at 60. Chained, neither counts. */
    static const uint8_t x240[][2] = { { 6, 0x0D }, { 7, 0x3E }, { 0x12, 0xDF } };
    vmode = 0x13; memcpy(crtc, crtc13, sizeof crtc13);
    seq[4] = 6; crtc_geometry();
    CHECK(vw == 320 && vh == 200 && frame_hz == 70.0);
    for (int i = 0; i < 3; i++) { out8(0x3D4, x240[i][0]); out8(0x3D5, x240[i][1]); }
    CHECK(vw == 320 && vh == 240 && frame_hz > 59.6 && frame_hz < 59.8);
    seq[4] = 14; crtc_geometry();
    CHECK(vw == 320 && vh == 200 && frame_hz == 70.0);

    /* Counter 0: latched, low byte first, down from what the program set, also with a tick overdue. */
    out8(0x43, 0x36); out8(0x40, 0x34); out8(0x40, 0x12);
    pit_next = gtime() + 0x1200 / 1193182.0;
    out8(0x43, 0x00);
    uint32_t c0 = in8(0x40); c0 |= in8(0x40) << 8;
    CHECK(c0 <= 0x1200 && c0 > 0x0800);
    pit_next = gtime() - 5.0;
    CHECK(pit_count() <= 0x1234);
    pit_div = 0;
    pit_count();                       /* comes back */

    printf("dos32 selftest: %s\n", fails ? "FAILED" : "ok");
    return fails != 0;
}
