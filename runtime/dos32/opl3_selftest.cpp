// opl3_selftest.cpp - keys moved twice between two frames: a note that died away sounds again, a short one sounds.
//
//   clang-cl /I../../third_party/ymfm opl3_selftest.cpp opl3.cpp ../../third_party/ymfm/ymfm_opl.cpp \
//            ../../third_party/ymfm/ymfm_adpcm.cpp ../../third_party/ymfm/ymfm_pcm.cpp
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include "opl3.h"

static int fails;
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); fails++; } } while (0)

static int loudest(int frames)
{
    int top = 0, l, r;
    while (frames--) { opl3_frame(&l, &r); if (abs(l) > top) top = abs(l); }
    return top;
}

int main(void)
{
    int second = opl3_init();
    opl3_write(0x105, 0x01);
    for (int bank = 0; bank < 0x200; bank += 0x100) {
        opl3_write(bank + 0x20, 0x01); opl3_write(bank + 0x23, 0x01);
        opl3_write(bank + 0x40, 0x3F); opl3_write(bank + 0x43, 0x00);
        opl3_write(bank + 0x60, 0xF8); opl3_write(bank + 0x63, 0xF8);
        opl3_write(bank + 0x80, 0xFF); opl3_write(bank + 0x83, 0xF2);
        opl3_write(bank + 0xC0, 0x30);
        opl3_write(bank + 0xA0, 0x44); opl3_write(bank + 0xB0, 0x32);
        CHECK(loudest(second) > 1000);
        CHECK(loudest(second) < 50);
        opl3_write(bank + 0xB0, 0x12); opl3_write(bank + 0xB0, 0x32);
        CHECK(loudest(second / 10) > 1000);
        loudest(second);
        opl3_write(bank + 0xB0, 0x32);          // still held: no new note
        CHECK(loudest(second / 10) < 50);
        opl3_write(bank + 0xB0, 0x12); loudest(20 * second);
        opl3_write(bank + 0xB0, 0x32); opl3_write(bank + 0xB0, 0x12);
        CHECK(loudest(second / 10) > 1000);
        loudest(20 * second);                   // it rings on into the other bank's part
    }
    puts(fails ? "opl3_selftest: FAILED" : "opl3_selftest: all passed");
    return fails != 0;
}
