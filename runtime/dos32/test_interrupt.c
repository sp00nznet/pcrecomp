/* Synthetic guest. From runtime/dos32 on Windows:
 * clang-cl /I../recomp32 dos32.c test_interrupt.c /link winmm.lib
 * On Linux: cc -I../recomp32 dos32.c test_interrupt.c -pthread -lm
 */
#undef NDEBUG    /* the asserts are the test */
#include <assert.h>
#define RECOMP_DOS32_VGA
#include "recomp_types.h"
#include "dos32.h"

static int seen;
static uint16_t expected_segment;

static uint8_t sample(double seconds, uint32_t divisor, int second) {
    assert(seconds >= 0 && divisor == 0x1234);
    return second ? 0xab : 0xcd;
}

static int service(int vector, dos32_regs* r) {
    if (vector != 0x60) return 0;    /* the host still handles DPMI and exit */
    assert(r->eax == 0x1234);
    seen |= r->rm ? 2 : 1;
    r->eax = 0x5678;
    r->flags |= 1;
    return 1;
}

static void video(uint32_t ax, uint32_t bx, uint32_t cx, uint32_t dx, int ok) {
    g_eax = ax; g_ebx = bx; g_ecx = cx; g_edx = dx;
    recomp_int(0x10);
    assert((uint16_t)g_eax == (ok ? 0x004f : 0x014f));
}

static void scanlines(void) {
    static uint32_t pixels[640 * 480];
    int w, h;
    video(0x4f02, 0x101, 0, 0, 1);
    video(0x4f06, 0, 1024, 0, 1);
    assert(g_ebx == 1024 && g_ecx == 1024 && g_edx == 4096);
    video(0x4f06, 0, 639, 0, 0);
    video(0x4f06, 2, 9000, 0, 0);
    video(0x4f06, 4, 640, 0, 0);
    video(0x4f06, 3, 0, 0, 1);
    assert(g_ebx == 4194304 / 480 && g_ecx == g_ebx && g_edx == 480);
    video(0x4f06, 1, 0, 0, 1);
    assert(g_ebx == 1024 && g_ecx == 1024 && g_edx == 4096);

    /* Row 64 starts at the next bank, while the visible width stays 640. */
    recomp_out8(0x3c8, 1);
    recomp_out8(0x3c9, 63); recomp_out8(0x3c9, 0); recomp_out8(0x3c9, 0);
    video(0x4f05, 0, 0, 1, 1);
    MEM8(0xa0000) = 1;
    video(0x4f05, 0, 0, 0, 1);
    assert(dos32_frame(pixels, 640, 480, &w, &h));
    assert(w == 640 && h == 480 && pixels[64 * w] == 0xff0000);

    video(0x4f02, 0x4101, 0, 0, 1);
    video(0x4f06, 1, 0, 0, 1);
    assert(g_ebx == 640 && g_ecx == 640);
    g_edi = 0x22000;
    video(0x4f01, 0, 0x101, 0, 1);
    uint32_t lfb = MEM32(0x22000 + 40);
    video(0x4f06, 2, 800, 0, 1);
    assert(g_ebx == 800 && g_ecx == 800);
    MEM8(lfb + 800) = 1;
    assert(dos32_frame(pixels, 640, 480, &w, &h) && pixels[w] == 0xff0000);
    g_eax = 3;
    recomp_int(0x10);
    video(0x4f06, 1, 0, 0, 0);
}

static void mouse_bounds(void) {
    g_eax = 7; g_ecx = 500; g_edx = (uint16_t)-5; recomp_int(0x33);
    g_eax = 8; g_ecx = 20; g_edx = 240; recomp_int(0x33);
    g_eax = 0x12340031; g_ebx = 0x23450000; g_ecx = g_edx = 0;
    recomp_int(0x33);
    assert(g_eax == 0x1234fffb && g_ebx == 0x23450014 && g_ecx == 500 && g_edx == 240);
}

static void planar(void) {
    const uint32_t v = 0xa0000;
    static uint32_t pixels[640 * 480];
    int w, h;
    g_eax = 0x12; recomp_int(0x10);
    recomp_out8(0x3c8, 5);
    recomp_out8(0x3c9, 0); recomp_out8(0x3c9, 63); recomp_out8(0x3c9, 0);
    recomp_out16(0x3ce, 0x0205);  /* expand colour 5 into planes 0 and 2 */
    recomp_out16(0x3ce, 0x8008);
    recomp_vga_write8(v, 5);
    assert(dos32_frame(pixels, 640, 480, &w, &h) && pixels[0] == 0x00ff00);
    for (int p = 0; p < 4; ++p) {
        recomp_out16(0x3ce, (p << 8) | 4);
        assert(recomp_vga_read8(v) == (p % 2 ? 0 : 0x80));
    }
    recomp_out16(0x3ce, 0x4008);
    recomp_vga_write8(v, 3);  /* preserve the previous pixel via latches */
    recomp_out16(0x3ce, 0x0105);
    recomp_rep_movs(v + 1, v, 1, 1, 1);
    recomp_out16(0x3ce, 4);
    assert(recomp_vga_read8(v + 1) == 0xc0);
    recomp_out16(0x3ce, 0x0104);
    assert(recomp_vga_read8(v + 1) == 0x40);
    recomp_out16(0x3ce, 0x0204);
    assert(recomp_vga_read8(v + 1) == 0x80);
    recomp_out16(0x3ce, 5);
    recomp_out16(0x3ce, 0xff08);
    recomp_out16(0x3c4, 0x0402);
    MEM8(0x28000) = 0xaa; MEM8(0x28001) = 0x55;
    recomp_rep_movs(v + 1, 0x28001, 2, 1, -1);
    recomp_rep_movs(0x28002, v, 1, 2, 1);
    assert(MEM16(0x28002) == 0x55aa);
    recomp_out16(0x3ce, 4);
    assert(recomp_vga_read8(v) == 0xc0);  /* unselected plane */
    recomp_out16(0x3c4, 0x0102);
    recomp_out16(0x3ce, 0x1803);  /* XOR */
    recomp_vga_write8(v, 0xf0);
    assert(recomp_vga_read8(v) == 0x30);
    recomp_out16(0x3ce, 3);
    recomp_out16(0x3ce, 0x0100);  /* set/reset */
    recomp_out16(0x3ce, 0x0305);
    recomp_vga_write8(v, 0x08);
    assert(recomp_vga_read8(v) == 0x38);
    recomp_out16(0x3ce, 0x0805);  /* colour compare on plane zero */
    recomp_out16(0x3ce, 0x0107);
    recomp_out16(0x3ce, 0x0002);
    assert(recomp_vga_read8(v) == 0xc7);
    recomp_out16(0x3ce, 0x0005);
    recomp_out16(0x3ce, 0x0103);  /* rotate right one bit */
    recomp_vga_write8(v, 1);
    assert(recomp_vga_read8(v) == 0x80);
    recomp_out16(0x3ce, 0x0101);
    recomp_vga_write8(v, 0);
    assert(recomp_vga_read8(v) == 0xff);
    recomp_vga_write8(0x9ffff, 0x37);
    assert(MEM8(0x9ffff) == 0x37);
    g_eax = 3; recomp_int(0x10);
    recomp_vga_write8(v, 0x63);
    assert(MEM8(v) == 0x63 && recomp_vga_read8(v) == 0x63);
}

static void entry(void) {
    uint32_t limit;
    assert(dos32_selector_limit(g_seg_ds, &limit) && limit == UINT32_MAX);
    assert(!dos32_selector_limit(0xFFFF, &limit));
    assert(MEM16(0x44A) == 80 && MEM8(0x484) == 24);

    g_eax = 0x100; g_ebx = 1;
    recomp_int(0x31);
    assert(!g_flag_cf && (uint16_t)g_eax == expected_segment);

    for (int n = 0; n < 256; n++) {
        g_eax = 0x204; g_ebx = n;
        recomp_int(0x31);
        assert(!g_flag_cf && g_edx < 65536 && dos32_default_vector(g_edx) == n);
        assert(recomp_lookup_manual(g_edx));
    }
    assert(dos32_default_vector(g_edx + 1) == -1);
    assert(dos32_default_vector(g_edx - 256) == -1);

    recomp_out8(0x43, 0x36);
    recomp_out8(0x40, 0x34);
    recomp_out8(0x40, 0x12);
    assert(recomp_in8(0x40) == 0xcd);
    recomp_out8(0x43, 0);
    assert(recomp_in8(0x40) == 0xcd);
    assert(recomp_in8(0x40) == 0xab);
    assert(recomp_in8(0x40) == 0xcd);

    g_eax = 0x1234;
    recomp_int(0x60);
    assert(g_eax == 0x5678 && g_flag_cf);
    recomp_set_seg(0, g_seg_ds);
    g_edi = 0x20000;
    MEM32(g_edi + 28) = 0x1234;
    g_eax = 0x300;
    g_ebx = 0x60;
    g_ecx = 0;
    recomp_int(0x31);
    assert(!g_flag_cf && MEM32(g_edi + 28) == 0x5678);
    assert(MEM16(g_edi + 32) & 1);

    mouse_bounds();
    planar();
    scanlines();
    g_eax = 0x4C00;
    recomp_int(0x21);
}

const recomp_dispatch_entry_t recomp_dispatch_table[] = {{0x400000, entry}};
const uint32_t recomp_dispatch_count = 1;

int main(void) {
    static const uint8_t image[4096] = {0};
    dos32_config cfg = {
        .root = ".", .cwd = "\\", .progname = "C:\\TEST.EXE", .args = "",
        .image = image, .image_base = 0x400000, .image_size = sizeof image,
        .entry = 0x400000, .stack = 0x401000, .interrupt = service, .pit_read = sample
    };
    cfg.planar_vga = 1;
    cfg.conv_segment = 0xff;
    if (dos32_run(&cfg) != 255) return 1;
    cfg.conv_segment = 0x9f00;
    if (dos32_run(&cfg) != 255) return 1;
    cfg.conv_segment = expected_segment = 0x100;
    if (dos32_run(&cfg) || seen != 3) return 1;
    seen = 0;
    cfg.conv_segment = 0;
    expected_segment = 0x800;
    return dos32_run(&cfg) || seen != 3;
}
