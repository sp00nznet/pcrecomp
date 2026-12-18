/*
 * waveout_selftest.c - waveOut as a game's own mixer uses it, through the
 * shims as a guest calls them:
 *
 *   - buffers written to the device come back one at a time, in the order
 *     written and as they are played (not at once: a mixer thread that waits
 *     for WHDR_DONE keeps the sound's pace), each with a WOM_DONE to the
 *     open's callback function, or its event set;
 *   - waveOutReset gives back what is still queued, and waveOutClose refuses
 *     (WAVERR_STILLPLAYING) until then;
 *   - an unprepared header and a format that is not PCM are refused, and
 *     WAVE_FORMAT_QUERY opens nothing.
 *
 * Hellbender and Fury3 stream their 11 kHz mix this way (their bring-up
 * logs). With SDL's dummy audio driver the stream is played in real time,
 * unheard.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "win32hle.h"
#include "host.h"

static int fails;
static void ok(const char *what, int cond) { if (!cond) { printf("FAIL %s\n", what); fails++; } }
static uint32_t call(const char *name, int n, const uint32_t *a) { return hle_call_guest(hle_resolve(name), n, a); }
#define A(p) hle_va(p)                               /* what the guest is handed lives in guest memory */

const recomp_dispatch_entry_t recomp_dispatch_table[1];
const uint32_t recomp_dispatch_count = 0;

#define WHDR_DONE     1u
#define WHDR_PREPARED 2u
#define WHDR_INQUEUE  0x10u
#define RATE 11025u

/* The game's callback: (hwo, msg, instance, header, 0). */
static volatile int g_opened, g_closed, g_done;
static uint32_t g_done_hdr[8], g_inst;
static void wave_callback(void) {
    uint32_t msg = A32(1);
    g_inst = A32(2);
    if (msg == 0x3BBu) g_opened++;
    if (msg == 0x3BCu) g_closed++;
    if (msg == 0x3BDu && g_done < 8) g_done_hdr[g_done] = A32(3), g_done++;
    RET(0, 5);
}
static const win32hle_shim g_callbacks[] = { { "selftest.wave_callback", wave_callback }, { 0, 0 } };

/* A WAVEHDR over `frames` of 8-bit stereo silence. */
static uint32_t *header(uint32_t frames) {
    uint32_t *h = (uint32_t *)hle_alloc(32);
    uint8_t *data = (uint8_t *)hle_alloc(frames * 2);
    memset(h, 0, 32);
    memset(data, 0x80, frames * 2);
    h[0] = A(data), h[1] = frames * 2;
    return h;
}

int main(void) {
    recomp_host_init();
    win32hle_register(g_callbacks);
    hle_dsound_set_master(0.0f);

    uint8_t *fmt = (uint8_t *)hle_alloc(18);         /* PCM, stereo, 11025 Hz, 8-bit */
    memset(fmt, 0, 18);
    fmt[0] = 1, fmt[2] = 2, fmt[12] = 2, fmt[14] = 8;
    *(uint32_t *)(fmt + 4) = RATE, *(uint32_t *)(fmt + 8) = RATE * 2;
    uint32_t *ph = (uint32_t *)hle_alloc(4);
    *ph = 0;

    ok("WAVE_FORMAT_QUERY", call("waveOutOpen", 6, (uint32_t[]){ A(ph), 0xFFFFFFFFu, A(fmt), 0, 0, 1 }) == 0 && *ph == 0);
    fmt[0] = 2;                                      /* ADPCM */
    ok("not PCM: WAVERR_BADFORMAT", call("waveOutOpen", 6, (uint32_t[]){ A(ph), 0xFFFFFFFFu, A(fmt), 0, 0, 0 }) == 32);
    fmt[0] = 1;

    uint8_t *caps = (uint8_t *)hle_alloc(52);
    memset(caps, 0xEE, 52);
    ok("waveOutGetDevCapsA", call("waveOutGetDevCapsA", 3, (uint32_t[]){ 0, A(caps), 52 }) == 0 && caps[44] == 2 &&
                             caps[8] && strlen((char *)caps + 8) < 32);

    /* a callback function */
    uint32_t cb = hle_resolve("selftest.wave_callback");
    ok("waveOutOpen", call("waveOutOpen", 6, (uint32_t[]){ A(ph), 0xFFFFFFFFu, A(fmt), cb, 0x1234, 0x00030000u }) == 0 && *ph);
    uint32_t hwo = *ph;
    ok("WOM_OPEN, with the instance", g_opened == 1 && g_inst == 0x1234);

    uint32_t *h[3];
    for (int i = 0; i < 3; i++) h[i] = header(RATE / 10);   /* a tenth of a second each */
    ok("unprepared: WAVERR_UNPREPARED", call("waveOutWrite", 3, (uint32_t[]){ hwo, A(h[0]), 32 }) == 34);
    for (int i = 0; i < 3; i++) call("waveOutPrepareHeader", 3, (uint32_t[]){ hwo, A(h[i]), 32 });
    ok("prepared", h[0][4] & WHDR_PREPARED);
    uint32_t t0 = hle_ticks_ms();
    for (int i = 0; i < 3; i++) ok("waveOutWrite", call("waveOutWrite", 3, (uint32_t[]){ hwo, A(h[i]), 32 }) == 0);
    ok("queued, not done at once", g_done == 0 && (h[0][4] & WHDR_INQUEUE) && !(h[2][4] & WHDR_DONE));
    ok("still playing: unprepare refused", call("waveOutUnprepareHeader", 3, (uint32_t[]){ hwo, A(h[2]), 32 }) == 33);
    uint32_t first = 0, last = 0;
    while (hle_ticks_ms() - t0 < 4000 && g_done < 3) {
        usleep(2000);
        if (g_done >= 1 && !first) first = hle_ticks_ms() - t0;
    }
    last = hle_ticks_ms() - t0;
    ok("all three came back", g_done == 3);
    ok("in the order written", g_done_hdr[0] == A(h[0]) && g_done_hdr[1] == A(h[1]) && g_done_hdr[2] == A(h[2]));
    ok("done and out of the queue", (h[2][4] & WHDR_DONE) && !(h[2][4] & WHDR_INQUEUE));
    ok("as they were played, not at once", first >= 40 && last >= 200 && last >= first + 100);
    if (fails) printf("  first back after %u ms, last after %u ms\n", first, last);
    uint32_t *mt = (uint32_t *)hle_alloc(12);
    mt[0] = 2, mt[1] = 0;                            /* TIME_SAMPLES */
    ok("waveOutGetPosition", call("waveOutGetPosition", 3, (uint32_t[]){ hwo, A(mt), 12 }) == 0 && mt[1] == 3 * (RATE / 10));

    /* a second of sound, and a reset in the middle of it */
    uint32_t *lng = header(RATE);
    call("waveOutPrepareHeader", 3, (uint32_t[]){ hwo, A(lng), 32 });
    call("waveOutWrite", 3, (uint32_t[]){ hwo, A(lng), 32 });
    ok("still playing: close refused", call("waveOutClose", 1, &hwo) == 33);
    ok("waveOutReset", call("waveOutReset", 1, &hwo) == 0 && g_done == 4 && (lng[4] & WHDR_DONE) && !(lng[4] & WHDR_INQUEUE));
    ok("waveOutUnprepareHeader", call("waveOutUnprepareHeader", 3, (uint32_t[]){ hwo, A(lng), 32 }) == 0 && !(lng[4] & WHDR_PREPARED));
    ok("waveOutClose", call("waveOutClose", 1, &hwo) == 0 && g_closed == 1);
    ok("closed: not a handle", call("waveOutReset", 1, &hwo) == 5);

    /* an event: set at the open, and at each buffer played */
    uint32_t ev = call("CreateEventA", 4, (uint32_t[]){ 0, 0, 0, 0 });   /* auto-reset */
    ok("open with an event", ev && call("waveOutOpen", 6, (uint32_t[]){ A(ph), 0, A(fmt), ev, 0, 0x00050000u }) == 0);
    hwo = *ph;
    ok("set at the open", call("WaitForSingleObject", 2, (uint32_t[]){ ev, 0 }) == 0);
    uint32_t *e = header(RATE / 20);
    call("waveOutPrepareHeader", 3, (uint32_t[]){ hwo, A(e), 32 });
    call("waveOutWrite", 3, (uint32_t[]){ hwo, A(e), 32 });
    ok("set when the buffer is played", call("WaitForSingleObject", 2, (uint32_t[]){ ev, 3000 }) == 0 && (e[4] & WHDR_DONE));
    ok("close", call("waveOutClose", 1, &hwo) == 0);

    printf(fails ? "waveout_selftest: %d FAILED\n" : "waveout_selftest: ok\n", fails);
    return fails != 0;
}
