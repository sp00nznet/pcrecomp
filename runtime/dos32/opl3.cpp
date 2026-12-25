// opl3.cpp - a Yamaha YMF262 (OPL3, the FM chip of a Sound Blaster Pro 2 and 16), emulated by
// Aaron Giles' ymfm (BSD-3-Clause, third_party/ymfm), behind a C face for mss_xmidi.c.
//
// Nothing here is timed against the guest: the chip is written and run by the music player on
// the mixer's thread, so its timers and status register are never needed.
#include "ymfm_opl.h"
#include <stdint.h>
#include <string.h>

#include "opl3.h"

namespace {
ymfm::ymfm_interface g_iface;
ymfm::ymf262* g_chip;

// The chip looks at the keys once a frame. A driver that repeats a note by key-off and key-on
// takes some 30 us a write on a PC and next to none here, so both can reach the chip between two
// frames, and the note would never sound again. A key's second move gets a frame before it,
// which is not played: the chip runs 20 us ahead.
uint8_t g_keys[32], g_moved[32];   // by register B0-BF of each bank: the keys down, those moved since the last frame
uint8_t key_bits(int reg) { return (reg & 0xFF) >= 0xB0 && (reg & 0xFF) <= 0xB8 ? 0x20 : reg == 0xBD ? 0x1F : 0; }
}

extern "C" int opl3_init(void)
{
    if (!g_chip) g_chip = new ymfm::ymf262(g_iface);
    g_chip->reset();
    memset(g_keys, 0, sizeof g_keys);
    memset(g_moved, 0, sizeof g_moved);
    return (int)g_chip->sample_rate(OPL3_CLOCK);
}

// reg 0x000-0x0FF is the first register bank, 0x100-0x1FF the second.
extern "C" void opl3_write(int reg, uint8_t v)
{
    if (uint8_t bits = key_bits(reg)) {
        int i = (reg >> 4 & 16) | (reg & 15), l, r;
        if ((v ^ g_keys[i]) & g_moved[i]) opl3_frame(&l, &r);
        g_moved[i] |= (v ^ g_keys[i]) & bits;
        g_keys[i] = v & bits;
    }
    g_chip->write((reg & 0x100) ? 2 : 0, (uint8_t)reg);
    g_chip->write((reg & 0x100) ? 3 : 1, v);
}

// One stereo frame at the chip's rate (opl3_init's): outputs A and B, the left and right.
extern "C" void opl3_frame(int* left, int* right)
{
    ymfm::ymf262::output_data o;
    g_chip->generate(&o);
    memset(g_moved, 0, sizeof g_moved);
    *left = o.data[0];
    *right = o.data[1];
}
