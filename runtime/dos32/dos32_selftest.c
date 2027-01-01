/*
 * dos32_selftest.c - the keyboard controller (ports 60h and 64h), the timer's counter 0, mode X's CRTC and the CD by
 * sector, with no game.
 *
 *   clang-cl /I. /I..\recomp32 dos32_selftest.c user32.lib winmm.lib
 *
 * Bit 0 of port 64h says a byte waits. It is set when int 9 runs and cleared by
 * reading port 60h, whoever reads it: the program's handler, or the BIOS's when
 * the program has none or chains to it.
 */
#include "dos32.c"

static int fails, runs, saw, reads;
static uint16_t last_keys;
static double key_due;
static void a_key(void) { if (key_due && guest_time >= key_due) { key_due = 0; dos32_key(0x1C, 1); } }
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); fails++; } } while (0)

static void key_isr(void) {            /* a program's int 9, with or without the read of port 60h */
    runs++;
    saw = in8(0x64) & 1;
    if (reads) last_keys = (uint16_t)((last_keys << 8) | in8(0x60));
    else recomp_lookup_manual(DOS32_HOSTVEC_VA + 9)();
    if (reads) g_esp += 12;            /* iretd */
}

static int ticks;
static void timer_isr(void) { ticks++; g_esp += 12; }
const recomp_dispatch_entry_t recomp_dispatch_table[] = { { 0x5000, key_isr }, { 0x5100, timer_isr } };
const uint32_t recomp_dispatch_count = 2;

static uint32_t asked;
static void own_code(void) { }
static recomp_func_t code_at(uint32_t va) { asked = va; return va == 0x9000 ? own_code : NULL; }

static int real_n, real_takes, real_irq;
static int real_int(int n, dos32_rmregs* q) {
    real_n = n; real_irq = !q && in_irq && !g_if && pic_isr[0] == 0x20;
    if (real_takes && q) q->eax = 0x1234;
    return real_takes;
}

static int cd_l, cd_r;
static void cd_vol(int l, int r) { cd_l = l; cd_r = r; }
static int pics, pic_pan;
static void a_picture(void) { pics++; pic_pan = attr_pan; }

int main(void) {
    static dos32_config cfg;
    C = &cfg;
    dispatch = recomp_dispatch_table; dispatch_n = recomp_dispatch_count;
    M = calloc(1, 0xB0000);          /* to the end of the video window */
    g_mem_base = (uintptr_t)M;
    InitializeCriticalSection(&input_lock);
    InitializeCriticalSection(&video_lock);
    g_esp = 0x8000; g_if = 1;
    pmvec[9].off = DOS32_HOSTVEC_VA + 9;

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

    /* A poll between CLI and STI must leave both bytes for the program's int 9. */
    int written = kb_w;
    dos32_virtual_clock = 1;
    bios_next = pit_next = guest_time + 1;
    recomp_cli();
    dos32_key(0x1E, 1);
    dos32_key(0x1E, 0);
    poll_input();
    CHECK(runs == 4 && kb_w == written);
    recomp_sti();
    CHECK(runs == 6 && last_keys == 0x1E9E && kb_w == written);
    dos32_virtual_clock = 0;

    /* Mode X: the BIOS's CRTC is 320x200 at 70 Hz; the usual 320x240 is at 60. Chained, neither counts. */
    static const uint8_t x240[][2] = { { 6, 0x0D }, { 7, 0x3E }, { 0x12, 0xDF } };
    vmode = 0x13; memcpy(crtc, crtc13, sizeof crtc13);
    /* An SVGA probe must not read vertical retrace start as a chip ID
     * or overwrite the line compare register when unlocking extensions. */
    out8(0x3D4, 0x38); out8(0x3D5, 0x48);
    out8(0x3D4, 0x30); CHECK(in8(0x3D5) == 0xFF);
    out8(0x3D4, 0x18); CHECK(in8(0x3D5) == crtc13[0x18]);
    out8(0x3D4, 0x10); CHECK(in8(0x3D5) == crtc13[0x10]);
    seq[4] = 6; crtc_geometry();
    CHECK(vw == 320 && vh == 200 && frame_hz == 70.0);
    for (int i = 0; i < 3; i++) { out8(0x3D4, x240[i][0]); out8(0x3D5, x240[i][1]); }
    CHECK(vw == 320 && vh == 240 && frame_hz > 59.6 && frame_hz < 59.8);
    seq[4] = 14; crtc_geometry();
    CHECK(vw == 320 && vh == 200 && frame_hz == 70.0);

    /* The split screen: 320x400, the picture from 1000h, and from scan line 346 on from 0 (Extreme Pinball's). */
    static const uint8_t split[][2] = { { 9, 0 }, { 0x18, 345 & 255 }, { 7, 0x1F }, { 0x0C, 0x10 }, { 0x0D, 0 } };
    static uint32_t px[400 * 600];
    int fw, fh;
    memcpy(crtc, crtc13, sizeof crtc13);
    seq[4] = 6; vram = calloc(1, VRAM_SIZE); xw = 0; seq[2] = 1; dac[7][0] = 63;
    for (int i = 0; i < 5; i++) { out8(0x3D4, split[i][0]); out8(0x3D5, split[i][1]); }
    R8(0xA0000 + 79) = 7;                                 /* plane 0, the first row's last four pixels */
    CHECK(dos32_frame(px, 400, 600, &fw, &fh) && fw == 320 && fh == 400);
    CHECK(px[346 * 320 + 316] == 0xFF0000 && !px[345 * 320 + 316] && !px[347 * 320 + 316] && !px[316]);
    out8(0x3C0, 0x33); out8(0x3C0, 2);                    /* panned by a pixel: both parts, unless 10h bit 5 is set */
    CHECK(dos32_frame(px, 400, 600, &fw, &fh) && px[346 * 320 + 315] == 0xFF0000 && !px[346 * 320 + 316]);
    out8(0x3C0, 0x30); out8(0x3C0, 0x61);
    CHECK(dos32_frame(px, 400, 600, &fw, &fh) && px[346 * 320 + 316] == 0xFF0000 && !px[346 * 320 + 315]);
    R8(0xA0000 + 0x1000 + 79) = 7;                        /* the first row still pans */
    CHECK(dos32_frame(px, 400, 600, &fw, &fh) && px[315] == 0xFF0000 && !px[316]);
    R8(0xA0000 + 0x1000 + 79) = 0; attr_pan = 0; attr_mode = 0x41; pan_late = 0;
    memcpy(crtc, crtc13, sizeof crtc13); crtc_geometry(); /* the BIOS's Line Compare splits nothing */
    R8(0xA0000 + 79) = 7;
    CHECK(dos32_frame(px, 400, 600, &fw, &fh) && fh == 200 && px[316] == 0xFF0000);
    for (int y = 1; y < 200; y++) CHECK(!px[y * 320 + 316]);
    R8(0xA0000 + 79) = 0; free(vram); vram = NULL; seq[2] = 15; seq[4] = 14; vmode = 0x13; crtc_geometry();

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

    /* The game port: nothing until a stick is given; then each axis's one-shot by the clock. */
    CHECK(in8(0x201) == 0xF0);
    dos32_joystick(0, 1, -1.0, 1.0, 1);
    joy_fired = gtime() - 0.0005;      /* half a millisecond in: left is over, down is not; no second stick */
    CHECK(in8(0x201) == (0xE0 | 0x0E));
    joy_fired = gtime() - 0.01;
    CHECK(in8(0x201) == (0xE0 | 0x0C));
    dos32_joystick(1, 1, 0, 0, 2);
    CHECK(in8(0x201) == 0x60);
    out8(0x201, 0);                    /* fired: every axis high at once */
    CHECK((in8(0x201) & 0x0F) == 0x0F);
    /* Sampled from the tick, 3 kHz, all run late together: right is high for 3, the middle for 1, left for none. */
    in_irq = in_tick = 1;
    for (int p = -1; p <= 1; p++) {
        int high = 0;
        dos32_joystick(0, 1, p, 0, 0);
        joy_fired = 100.0;
        for (int k = 1; k <= 15; k++) { tick_due = 100.0 + k * 397 / 1193182.0; high += in8(0x201) & 1; }
        CHECK(high == (p < 0 ? 0 : p ? 3 : 1));
    }
    in_irq = in_tick = 0;
    /* Timed in a plain loop, by the clock: 0.57 ms in the middle, 24 us at the left, whatever ticks were dropped. */
    for (int p = -1; p <= 1; p++) {
        double t0, t1, want = 24.2e-6 + 0.55e-3 * (1 + p);
        dos32_virtual_clock = 1;       /* the clock moves by the reads alone */
        dos32_joystick(0, 1, p, 0, 0);
        out8(0x201, 0);
        joy_lost = 1.0;
        t0 = guest_time;
        while (in8(0x201) & 1) {}
        t1 = guest_time - t0;
        CHECK(t1 > want - 3e-6 && t1 < want + 3e-6);
        dos32_virtual_clock = 0;
    }
    /* Counted, by the real clock: no more than a read a microsecond, as on the ISA bus. */
    {
        int n = 0;
        joy_lost = 0;
        dos32_joystick(0, 1, 0, 0, 0);
        out8(0x201, 0);
        while (in8(0x201) & 1) n++;
        CHECK(n > 0 && n <= 576);
    }

    /* The CD by sector: a file's directory entry (150Fh), then its second sector (request 80h). */
    {
        FILE* f = fopen("cdtest.tmp", "wb");
        for (int i = 0; i < 3000; i++) fputc(i / 2048 + 1, f);
        fclose(f);
        cfg.cd = "."; cfg.root = "nowhere";
        regs_t r = { 0 };
        strcpy((char*)LIN(0x3000), "\\cdtest.tmp");
        r.rm = 1; r.eax = 0x150F; r.ecx = CD_DRIVE; r.es = 0x300; r.esi = 0x310; r.edi = 0;
        int2f_cd(&r);
        CHECK(!(r.flags & CF) && R32(0x3100 + 10) == 3000 && R8(0x3100 + 32) == 10);
        uint32_t lba = R32(0x3100 + 2);
        memset(LIN(0x3200), 0, 32);
        R8(0x3202) = 0x80; R32(0x320E) = 0x04000000; R16(0x3212) = 1; R32(0x3214) = lba + 1;
        r.eax = 0x1510; r.es = 0x320;
        int2f_cd(&r);
        CHECK(R16(0x3203) == 0x0100 && R8(0x4000) == 2 && R8(0x4000 + 951) == 2 && R8(0x4000 + 952) == 0);
        R32(0x3214) = lba + 2;             /* past its end */
        int2f_cd(&r);
        CHECK(R16(0x3203) & 0x8000);
        /* more than guest memory holds: refused, nothing written */
        CHECK(!cd_read(lba, 65535, COMMIT_SIZE - 4096) && !cd_read(lba, 1, 0xFFFFF800) && !cd_read(lba, 1, LFB_VA - 1));
        f = fopen("cdtest2.tmp", "wb");    /* and on into the next file */
        fputc(7, f);
        fclose(f);
        strcpy((char*)LIN(0x3000), "\\cdtest2.tmp");
        r.eax = 0x150F; r.es = 0x300;
        int2f_cd(&r);
        CHECK(!(r.flags & CF) && R32(0x3100 + 2) == lba + 2);
        memset(LIN(0x5000), 9, 4 * 2048);
        CHECK(cd_read(lba + 1, 3, 0x5000) && R8(0x5000) == 2 && R8(0x5000 + 952) == 0 && R8(0x5800) == 7 && R8(0x5801) == 0 &&
              R8(0x6000) == 0 && R8(0x6800) == 9);
        r.eax = 0x150F; r.es = 0x300; R8(0x3001) = 'x';
        int2f_cd(&r);
        CHECK(r.flags & CF);
        if (cd_fd >= 0) _close(cd_fd);
        remove("cdtest.tmp"); remove("cdtest2.tmp");
    }
    /* The disc's volume label: found by a search for one on D:, and only there. */
    regs_t r = { 0 };
    cfg.root = cfg.cd = "."; cfg.cd_label = "EWJ1";
    dta = 0x6000;
    strcpy((char*)M + 0x7000, "D:\\*.*");
    r.eax = 0x4E00; r.ecx = 8; r.edx = 0x7000;
    int21(&r);
    CHECK(!(r.flags & CF) && M[0x6015] == 8 && !strcmp((char*)M + 0x601E, "EWJ1"));
    r.eax = 0x4F00;                    /* one, and no more */
    int21(&r);
    CHECK(r.flags & CF);
    cfg.cd_label = "ELEVENCHARS";
    r.eax = 0x4E00;
    int21(&r);
    CHECK(!strcmp((char*)M + 0x601E, "ELEVENCH.ARS"));

    /* Code the program wrote: the host is asked last, for an address nothing else answers. */
    CHECK(!recomp_lookup_manual(0x9000));
    dos32_code_at = code_at;
    CHECK(recomp_lookup_manual(0x9000) == own_code && !recomp_lookup_manual(0x9001) && asked == 0x9001);
    asked = 0;
    CHECK(recomp_lookup_manual(DOS32_HOSTVEC_VA + 9) == hostvec_default && !asked);

    /* Real-mode code beside the program: without it nothing changes; with it, it is asked first. */
    pmvec[13].off = DOS32_HOSTVEC_VA + 13; pic_mask[0] = 0; pic_isr[0] = 0; g_if = 1;   /* IRQ 5, no handler */
    CHECK(dos32_irq(5) == -1);
    regs_t d = { 0 };
    memset(M + 0x7300, 0, 0x32); R32(0x7300 + 28) = 0x3000;                       /* int 21h 30h: DOS's version */
    d.edi = 0x7300; d.eax = 0x300; d.ebx = 0x21; int31(&d);
    CHECK(!(d.flags & CF) && R16(0x7300 + 28) == 6);
    dos32_on_real_int = real_int;
    CHECK(dos32_irq(5) == -1 && real_n == 13 && real_irq);
    real_takes = 1;
    CHECK(dos32_irq(5) == 1 && !in_irq && g_if && !pic_isr[0]);
    g_if = 0; CHECK(dos32_irq(5) == 0); g_if = 1;
    d.eax = 0x300; int31(&d);
    CHECK(!(d.flags & CF) && real_n == 0x21 && R16(0x7300 + 28) == 0x1234);
    real_takes = 0; R32(0x7300 + 28) = 0x3000; d.eax = 0x300; int31(&d);          /* left to DOS */
    CHECK(R16(0x7300 + 28) == 6);
    dos32_on_real_int = NULL;
    dos32_rmregs q = { 0 };
    q.eax = 0x3000; dos32_real_int(0x21, &q);
    CHECK((q.eax & 0xFFFF) == 6);

    /* The CD's volume: MSCDEX IOCTL output 3 reaches the host. */
    dos32_cd_volume = cd_vol;
    memcpy(M + 0x7100, "\x18\0\x0C", 3); R32(0x7100 + 14) = 0x07200000u;   /* the block at 0720:0000 */
    memcpy(M + 0x7200, "\3\0\x40\1\x80", 5);
    r.eax = 0x1510; r.ebx = 0x7100;
    int2f_cd(&r);
    CHECK(cd_l == 0x40 && cd_r == 0x80);

    /* Pel panning written once the retrace has begun belongs to the picture of that retrace. */
    dos32_virtual_clock = 1; dos32_on_retrace = a_picture;
    frame_hz = 72.0; pan_late = pic_due = 0; attr_data = 0;
    for (int k = 0; k < 4; k++) {
        guest_time = 200.0 + (k + 0.9) / 72.0;
        in8(0x3DA);
        pics = 0;
        while (!(in8(0x3DA) & 8)) {}
        out8(0x3C0, 0x33); out8(0x3C0, (uint8_t)(k * 2));
        guest_time = 200.0 + (k + 1.5) / 72.0;
        in8(0x3DA);
        CHECK(pics == 1 && (!k || pic_pan == k * 2));   /* the first shows the program does it */
    }
    guest_time = 200.0 + 5.01 / 72.0;      /* none this time: at the retrace's end, once */
    pics = 0; in8(0x3DA); CHECK(!pics);
    guest_time = 200.0 + 5.06 / 72.0;
    in8(0x3DA); in8(0x3DA); CHECK(pics == 1);
    for (int k = 0; k <= PAN_WAIT; k++) {  /* and never again: the picture is back at the retrace's start */
        guest_time = 201.0 + (k + 0.01) / 72.0; pics = 0;
        in8(0x3DA); CHECK(pics == (k >= PAN_WAIT - 2));
        guest_time = 201.0 + (k + 0.5) / 72.0;
        in8(0x3DA); CHECK(pics == 1);
    }
    dos32_on_retrace = NULL;

    /* A wait for a key passes time on the virtual clock, so what comes later can come. */
    pmvec[9].off = DOS32_HOSTVEC_VA + 9; kbc_full = 0;
    kb_r = kb_w; key_due = guest_time + 0.5; dos32_on_poll = a_key;
    q.eax = 0; dos32_real_int(0x16, &q);
    CHECK((q.eax & 0xFFFF) == 0x1C0D && !key_due);
    dos32_on_poll = NULL;

    /* One PIT tick falls inside CLI/STI. Deliver it once and keep the next deadline. */
    pmvec[8].off = 0x5100;
    pit_div = 65536;
    double period = pit_div / 1193182.0;
    pit_next = guest_time + period;
    recomp_cli();
    dos32_advance(1.2 * period);
    CHECK(ticks == 0);
    recomp_sti();
    CHECK(ticks == 1);
    dos32_advance(0.5 * period);
    CHECK(ticks == 1);
    dos32_advance(0.4 * period);
    CHECK(ticks == 2);
    dos32_virtual_clock = 0;

    printf("dos32 selftest: %s\n", fails ? "FAILED" : "ok");
    return fails != 0;
}
