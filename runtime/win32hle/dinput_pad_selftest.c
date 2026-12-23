/*
 * dinput_pad_selftest.c - the game controller DirectInput shows for a host's
 * hle_input_pad, through the shims as a guest calls them:
 *
 *   - it is enumerated only while the host says one is connected, with
 *     DirectInput 8's type or the older one, and is made from the GUID
 *     EnumDevices gave;
 *   - the state follows the game's data format: DIJOYSTATE's sticks,
 *     triggers, hat and buttons, at the range asked for;
 *   - a dead zone centres a small push;
 *   - a buffered read gets a button's press and release;
 *   - a format or a property naming an axis past the pad's is answered, not
 *     read past the end of anything.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "win32hle.h"
#include "host.h"

static int fails;
static void ok(const char *what, int cond) { if (!cond) { printf("FAIL %s\n", what); fails++; } }
static uint32_t call(const char *name, int n, const uint32_t *a) { return hle_call_guest(hle_resolve(name), n, a); }
#define A(p) hle_va(p)

const recomp_dispatch_entry_t recomp_dispatch_table[1];
const uint32_t recomp_dispatch_count = 0;

#define DIERR_OBJECTNOTFOUND 0x80070002u

typedef struct { uint32_t n, type; uint8_t guid[16]; } seen_t;
static void enum_cb(void) {                               /* stdcall (instance, ctx) */
    seen_t *s = (seen_t *)hle_ptr(A32(1));
    s->n++, s->type = MEM32(A32(0) + 36);
    memcpy(s->guid, hle_ptr(A32(0) + 4), 16);
    RET(1, 2);
}
static uint32_t cb_va(void) {
    static const win32hle_shim t[] = { { "dinput_pad_selftest_enum", enum_cb }, { 0, 0 } };
    static uint32_t va;
    if (!va) { win32hle_register(t); va = hle_resolve("dinput_pad_selftest_enum"); }
    return va;
}
static seen_t *enumerate(uint32_t di) {
    seen_t *s = (seen_t *)hle_alloc(sizeof *s);
    memset(s, 0, sizeof *s);
    uint32_t e[5] = { di, 4 /* DI8DEVCLASS_GAMECTRL, DIDEVTYPE_JOYSTICK */, cb_va(), A(s), 1 };
    ok("EnumDevices", call("IDirectInputA::EnumDevices", 5, e) == 0);
    return s;
}

static uint32_t *g_objs;
static int g_n;
static void obj(uint8_t g0, uint32_t ofs, uint32_t type) {   /* DIOBJECTDATAFORMAT: guid, offset, type, flags */
    uint8_t *g = NULL;
    if (g0) {
        static const uint8_t base[16] = { 0, 0x02, 0x6D, 0xA3, 0xF3, 0xC9, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0, 0 };
        g = (uint8_t *)hle_alloc(16);
        memcpy(g, base, 16);
        g[0] = g0;
    }
    uint32_t *o = g_objs + 4 * g_n++;
    o[0] = g ? A(g) : 0, o[1] = ofs, o[2] = type, o[3] = 0;
}
static uint32_t property(const char *name, uint32_t dev, uint32_t id, uint32_t ob, uint32_t how, uint32_t *a, uint32_t *b) {
    uint32_t *p = (uint32_t *)hle_alloc(24), c[3] = { dev, id, A(p) };
    p[0] = 24, p[1] = 16, p[2] = ob, p[3] = how, p[4] = *a, p[5] = *b;
    uint32_t hr = call(name, 3, c);
    *a = p[4], *b = p[5];
    return hr;
}

int main(void) {
    recomp_host_init();
    uint32_t *out = (uint32_t *)hle_alloc(4), *iid = (uint32_t *)hle_alloc(16);
    memset(iid, 0, 16);
    iid[0] = 0xBF798030u;                                 /* IID_IDirectInput8A */
    uint32_t a8[5] = { 0, 0x800, A(iid), A(out), 0 }, a5[4] = { 0, 0x500, A(out), 0 };
    ok("DirectInput8Create", call("DirectInput8Create", 5, a8) == 0 && *out);
    uint32_t di8 = *out;
    ok("DirectInputCreateA", call("DirectInputCreateA", 4, a5) == 0 && *out);
    uint32_t di = *out;

    ok("no controller, none enumerated", enumerate(di8)->n == 0);
    hle_pad_t pad;
    memset(&pad, 0, sizeof pad);
    pad.connected = 1;
    hle_input_pad(&pad);
    ok("...DirectInput 5's, DIDEVTYPE_JOYSTICK", (enumerate(di)->type & 0xFF) == 0x04);
    seen_t *s = enumerate(di8);
    ok("a controller, one enumerated, DI8DEVTYPE_GAMEPAD", s->n == 1 && (s->type & 0xFF) == 0x15);

    uint8_t *guid = (uint8_t *)hle_alloc(16);
    memcpy(guid, s->guid, 16);
    uint32_t cd[4] = { di8, A(guid), A(out), 0 };
    ok("CreateDevice from its GUID", call("IDirectInput8A::CreateDevice", 4, cd) == 0 && *out);
    uint32_t dev = *out;

    /* DIJOYSTATE (80 bytes): X Y Z Rx Ry at 0..16, a hat at 32, ten buttons at 48; and one axis
     * by its number alone, 200, which no pad has, at 24 */
    g_objs = (uint32_t *)hle_alloc(16 * 32);
    obj(0xE0, 0, 0xFFFF03), obj(0xE1, 4, 0xFFFF03), obj(0xE2, 8, 0xFFFF03), obj(0xF4, 12, 0xFFFF03), obj(0xF5, 16, 0xFFFF03);
    obj(0, 24, 3 | 200u << 8);
    obj(0xF2, 32, 0xFFFF10);
    for (uint32_t i = 0; i < 10; i++) obj(0, 48 + i, 0xFFFF0C);
    uint32_t *fmt = (uint32_t *)hle_alloc(24), sf[2] = { dev, A(fmt) };
    fmt[0] = 24, fmt[1] = 16, fmt[2] = 1, fmt[3] = 80, fmt[4] = (uint32_t)g_n, fmt[5] = A(g_objs);
    ok("SetDataFormat", call("IDirectInputDeviceA::SetDataFormat", 2, sf) == 0);

    uint32_t lo = (uint32_t)-1000, hi = 1000;
    ok("DIPROP_RANGE, the whole device", property("IDirectInputDeviceA::SetProperty", dev, 4, 0, 0, &lo, &hi) == 0);
    lo = hi = 0;
    ok("...read back, for X by its offset", property("IDirectInputDeviceA::GetProperty", dev, 4, 0, 1, &lo, &hi) == 0 &&
       (int32_t)lo == -1000 && hi == 1000);
    ok("...an axis past the pad's is not found", property("IDirectInputDeviceA::GetProperty", dev, 4, 3 | 200u << 8, 2, &lo, &hi) == DIERR_OBJECTNOTFOUND &&
       property("IDirectInputDeviceA::SetProperty", dev, 4, 3 | 200u << 8, 2, &lo, &hi) == DIERR_OBJECTNOTFOUND);
    uint32_t n = 32, z = 0;
    property("IDirectInputDeviceA::SetProperty", dev, 1, 0, 0, &n, &z);
    ok("Acquire", call("IDirectInputDeviceA::Acquire", 1, &dev) == 0);

    int32_t *st = (int32_t *)hle_alloc(80);
    uint32_t gs[3] = { dev, 80, A(st) };
    ok("at rest: the middle, the hat centred", call("IDirectInputDeviceA::GetDeviceState", 3, gs) == 0 &&
       st[0] == 0 && st[1] == 0 && st[2] == 0 && st[6] == 0 && (uint32_t)st[8] == 0xFFFFFFFFu);

    pad.lx = 32767, pad.ly = -32768, pad.lt = 255, pad.buttons = HLE_PAD_B | HLE_PAD_RIGHT | HLE_PAD_DOWN;
    hle_input_pad(&pad);
    call("IDirectInputDeviceA::GetDeviceState", 3, gs);
    ok("the left stick, right and up", st[0] == 1000 && st[1] == -1000);
    ok("the left trigger, up from the middle", st[2] > 900);
    ok("the hat, down and right", st[8] == 13500);
    ok("the second button alone", ((uint8_t *)st)[49] == 0x80 && ((uint8_t *)st)[48] == 0 && ((uint8_t *)st)[50] == 0);

    uint32_t *io = (uint32_t *)hle_alloc(4), *buf = (uint32_t *)hle_alloc(16 * 32);
    uint32_t gd[5] = { dev, 16, A(buf), A(io), 0 };
    *io = 32, call("IDirectInputDeviceA::GetDeviceData", 5, gd);
    pad.buttons |= HLE_PAD_A, hle_input_pad(&pad);
    pad.buttons &= (uint16_t)~HLE_PAD_A, hle_input_pad(&pad);
    *io = 32;
    ok("a press and release, buffered", call("IDirectInputDeviceA::GetDeviceData", 5, gd) == 0 && *io == 2 &&
       buf[0] == 48 && buf[1] == 0x80 && buf[4] == 48 && buf[5] == 0);

    uint32_t dead = 2500;
    ok("DIPROP_DEADZONE", property("IDirectInputDeviceA::SetProperty", dev, 5, 0, 0, &dead, &z) == 0);
    pad.lx = 6000, hle_input_pad(&pad);
    call("IDirectInputDeviceA::GetDeviceState", 3, gs);
    ok("a small push is the middle", st[0] == 0);

    /* an axis the format puts past the end (ofs + 4 wraps to 0) is not written */
    g_n = 0, obj(0xE0, 0xFFFFFFFCu, 0xFFFF03);
    fmt[4] = 1, fmt[5] = A(g_objs);
    call("IDirectInputDeviceA::SetDataFormat", 2, sf);
    st[0] = 0x55555555, gs[1] = 76, gs[2] = A(st + 1);
    call("IDirectInputDeviceA::GetDeviceState", 3, gs);
    ok("an offset past the state writes nothing", st[0] == 0x55555555);

    pad.connected = 0, hle_input_pad(&pad);
    ok("unplugged, none enumerated", enumerate(di8)->n == 0);

    if (fails) { printf("dinput_pad_selftest: %d failed\n", fails); return 1; }
    printf("dinput_pad_selftest: ok\n");
    return 0;
}
