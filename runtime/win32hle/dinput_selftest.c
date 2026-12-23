/*
 * dinput_selftest.c - DirectInput's buffered data, through the shims as a
 * guest calls them (hle_call_guest on their import VAs), fed by the input a
 * host gives (hle_input_mouse, hle_input_key):
 *
 *   - a buffered mouse reports movement and buttons as events, in
 *     order, and does so with no window to message (input before a game's
 *     window, or over none of it);
 *   - DIGDD_PEEK leaves the events queued; a read takes as many as asked,
 *     oldest first; a count (no buffer) says how many wait, and without
 *     DIGDD_PEEK flushes them;
 *   - a read without a count to read up to is DIERR_INVALIDPARAM, and leaves
 *     the queue alone;
 *   - DIPROP_AXISMODE: relative (1) axes report movement, absolute (0) ones
 *     where the cursor is; GetProperty says which;
 *   - a relative mouse held non-exclusively gets movement alone only when the
 *     host asks for it (hle_dinput_relative_shared);
 *   - a buffered keyboard reports a key's DIK code going down and up;
 *   - DirectInput 8 enumerates its devices with its own types (a DirectX 8
 *     game makes no device from DIDEVTYPE_MOUSE), and makes them
 *     IDirectInputDevice8A, which reads the same input.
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

#define WM_MOUSEMOVE   0x0200u
#define WM_LBUTTONDOWN 0x0201u
#define WM_LBUTTONUP   0x0202u
#define INFINITE       0xFFFFFFFFu
#define DIGDD_PEEK     1u
#define DI_NOEFFECT    1u
#define DIERR_INVALIDPARAM 0x80070057u

typedef struct { uint32_t ofs, data, time, seq; } dod_t;   /* DIDEVICEOBJECTDATA */

/* A device of the system's (GUID_SysMouse or GUID_SysKeyboard, by their
 * first word), its data format set, buffered for 32 events, acquired. */
static uint32_t device(uint32_t di, uint32_t guid_d1, uint32_t data_size, uint32_t nobjs) {
    uint32_t *guid = (uint32_t *)hle_alloc(16), *out = (uint32_t *)hle_alloc(4);
    memset(guid, 0, 16);
    guid[0] = guid_d1;
    uint32_t a[4] = { di, A(guid), A(out), 0 };
    ok("CreateDevice", call("IDirectInputA::CreateDevice", 4, a) == 0 && *out);
    uint32_t dev = *out;
    uint32_t *fmt = (uint32_t *)hle_alloc(24);           /* DIDATAFORMAT: size, objsize, flags (relative), datasize, nobjs, objs */
    fmt[0] = 24, fmt[1] = 16, fmt[2] = 2, fmt[3] = data_size, fmt[4] = nobjs, fmt[5] = 0;
    uint32_t f[2] = { dev, A(fmt) };
    ok("SetDataFormat", call("IDirectInputDeviceA::SetDataFormat", 2, f) == 0);
    uint32_t *prop = (uint32_t *)hle_alloc(20);          /* DIPROPDWORD: header (size, header size, obj, how), data */
    prop[0] = 20, prop[1] = 16, prop[2] = 0, prop[3] = 0, prop[4] = 32;
    uint32_t p[3] = { dev, 1 /* DIPROP_BUFFERSIZE */, A(prop) };
    ok("SetProperty(DIPROP_BUFFERSIZE)", call("IDirectInputDeviceA::SetProperty", 3, p) == 0);
    uint32_t c[3] = { dev, 0, 0x5 /* DISCL_EXCLUSIVE | DISCL_FOREGROUND */ };
    call("IDirectInputDeviceA::SetCooperativeLevel", 3, c);
    ok("Acquire", call("IDirectInputDeviceA::Acquire", 1, &dev) == 0);
    return dev;
}
/* GetDeviceData into buf (or a count, buf 0), *io in and out. */
static uint32_t data(uint32_t dev, dod_t *buf, uint32_t *io, uint32_t flags) {
    uint32_t a[5] = { dev, 16, buf ? A(buf) : 0, io ? A(io) : 0, flags };
    return call("IDirectInputDeviceA::GetDeviceData", 5, a);
}

/* DIPROP_AXISMODE set (the device let go first: Windows refuses it acquired),
 * then read back. */
static uint32_t axis_mode(uint32_t dev, uint32_t mode) {
    uint32_t *prop = (uint32_t *)hle_alloc(20), p[3] = { dev, 2, A(prop) };
    prop[0] = 20, prop[1] = 16, prop[2] = 0, prop[3] = 0, prop[4] = mode;
    call("IDirectInputDeviceA::Unacquire", 1, &dev);
    ok("SetProperty(DIPROP_AXISMODE)", call("IDirectInputDeviceA::SetProperty", 3, p) == 0);
    prop[4] = 99;
    ok("GetProperty(DIPROP_AXISMODE)", call("IDirectInputDeviceA::GetProperty", 3, p) == 0);
    call("IDirectInputDeviceA::Acquire", 1, &dev);
    return prop[4];
}

static void enum_cb(void) {                               /* stdcall (instance, ctx) */
    MEM32(A32(1)) = MEM32(A32(0) + 36);                  /* dwDevType */
    RET(1, 2);                                           /* DIENUM_CONTINUE */
}
uint32_t hle_selftest_enum_cb(void) {
    static uint32_t va;
    if (!va) {
        static const win32hle_shim t[] = { { "dinput_selftest_enum", enum_cb }, { 0, 0 } };
        win32hle_register(t);
        va = hle_resolve("dinput_selftest_enum");
    }
    return va;
}

static int g_relative = -1;
static void relative_hook(int on) { g_relative = on; }

int main(void) {
    recomp_host_init();
    uint32_t *out = (uint32_t *)hle_alloc(4);
    uint32_t a0[4] = { 0, 0x500, A(out), 0 };
    ok("DirectInputCreateA", call("DirectInputCreateA", 4, a0) == 0 && *out);
    uint32_t di = *out;
    dod_t *buf = (dod_t *)hle_alloc(16 * sizeof(dod_t));
    uint32_t *io = (uint32_t *)hle_alloc(4);

    /* the mouse: movement and a click, with no window anywhere */
    uint32_t mouse = device(di, 0x6F1D2B60u, 16, 7);
    hle_input_mouse(WM_MOUSEMOVE, 10, 5);
    hle_input_mouse(WM_LBUTTONDOWN, 10, 5);
    hle_input_mouse(WM_LBUTTONUP, 10, 5);

    *io = INFINITE;
    ok("a count, peeking", data(mouse, NULL, io, DIGDD_PEEK) == 0 && *io == 4);
    *io = 16;
    ok("a peek", data(mouse, buf, io, DIGDD_PEEK) == 0 && *io == 4);
    ok("...x moved 10, y 5, the button down then up, in order",
       buf[0].ofs == 0 && buf[0].data == 10 && buf[1].ofs == 4 && buf[1].data == 5 &&
       buf[2].ofs == 12 && buf[2].data == 0x80 && buf[3].ofs == 12 && buf[3].data == 0);
    ok("...each later than the one before", buf[1].seq > buf[0].seq && buf[3].seq > buf[2].seq);
    *io = 16;
    ok("a peek leaves them", data(mouse, buf, io, DIGDD_PEEK) == 0 && *io == 4 && buf[0].ofs == 0);

    ok("a read without a count is DIERR_INVALIDPARAM", data(mouse, buf, NULL, 0) == DIERR_INVALIDPARAM);
    *io = INFINITE;
    ok("...and leaves the queue alone", data(mouse, NULL, io, DIGDD_PEEK) == 0 && *io == 4);

    *io = 2;
    ok("a read of two", data(mouse, buf, io, 0) == 0 && *io == 2 && buf[0].ofs == 0 && buf[1].ofs == 4);
    *io = 16;
    ok("...takes the oldest two", data(mouse, buf, io, DIGDD_PEEK) == 0 && *io == 2 && buf[0].ofs == 12);

    *io = INFINITE;
    ok("a flush says how many went", data(mouse, NULL, io, 0) == 0 && *io == 2);
    *io = INFINITE;
    ok("...and none are left", data(mouse, NULL, io, DIGDD_PEEK) == 0 && *io == 0);

    /* Acquire / Unacquire: DI_NOEFFECT (S_FALSE) when already in that state */
    hle_input_mouse(WM_MOUSEMOVE, 14, 5);
    ok("Acquire when already acquired is DI_NOEFFECT", call("IDirectInputDeviceA::Acquire", 1, &mouse) == DI_NOEFFECT);
    *io = INFINITE;
    ok("...and leaves queued events alone", data(mouse, NULL, io, 0) == 0 && *io == 1);
    ok("Unacquire when acquired is DI_OK", call("IDirectInputDeviceA::Unacquire", 1, &mouse) == 0);
    ok("Unacquire when already unacquired is DI_NOEFFECT", call("IDirectInputDeviceA::Unacquire", 1, &mouse) == DI_NOEFFECT);
    ok("Acquire after Unacquire is DI_OK", call("IDirectInputDeviceA::Acquire", 1, &mouse) == 0);

    /* the axes, relative then absolute: DIMOUSESTATE's lX and lY */
    int32_t *st = (int32_t *)hle_alloc(16);
    uint32_t sa[3] = { mouse, 16, A(st) };
    ok("relative axes say so", axis_mode(mouse, 1) == 1);
    hle_input_mouse(WM_MOUSEMOVE, 34, 25);              /* from 14,5 */
    ok("...and report movement", call("IDirectInputDeviceA::GetDeviceState", 3, sa) == 0 && st[0] == 20 && st[1] == 20);
    ok("...once", call("IDirectInputDeviceA::GetDeviceState", 3, sa) == 0 && st[0] == 0 && st[1] == 0);
    hle_input_mouse(WM_MOUSEMOVE, 27, 24);
    ok("...backwards too", call("IDirectInputDeviceA::GetDeviceState", 3, sa) == 0 && st[0] == -7 && st[1] == -1);
    ok("absolute axes say so", axis_mode(mouse, 0) == 0);
    ok("...and report the place", call("IDirectInputDeviceA::GetDeviceState", 3, sa) == 0 && st[0] == 27 && st[1] == 24);
    ok("...again", call("IDirectInputDeviceA::GetDeviceState", 3, sa) == 0 && st[0] == 27 && st[1] == 24);

    /* a relative mouse held non-exclusively: the host gives movement alone
     * only once it has asked to (hle_dinput_relative_shared) */
    hle_input_relative_hook = relative_hook;
    axis_mode(mouse, 1);
    ok("an exclusive relative mouse: movement alone", g_relative == 1);
    uint32_t sc[3] = { mouse, 0, 0xA /* DISCL_NONEXCLUSIVE | DISCL_BACKGROUND */ };
    call("IDirectInputDeviceA::SetCooperativeLevel", 3, sc);
    ok("...a non-exclusive one: the pointer too", g_relative == 0);
    hle_dinput_relative_shared(1);
    ok("...unless the host shares it", g_relative == 1);
    hle_dinput_relative_shared(0);
    ok("...and not after", g_relative == 0);
    axis_mode(mouse, 0);

    /* the keyboard: a key down and up, by its DIK code */
    uint32_t keyboard = device(di, 0x6F1D2B61u, 256, 256);
    hle_input_key(1, 0x41, 0x1E);                         /* 'A' */
    hle_input_key(0, 0x41, 0x1E);
    *io = 16;
    ok("a key down and up", data(keyboard, buf, io, 0) == 0 && *io == 2 &&
       buf[0].ofs == 0x1E && (buf[0].data & 0x80) && buf[1].ofs == 0x1E && !(buf[1].data & 0x80));

    /* DirectInput 8: its types, its interface, the same mouse */
    uint32_t *iid8 = (uint32_t *)hle_alloc(16);
    memset(iid8, 0, 16);
    iid8[0] = 0xBF798030u;                                /* IID_IDirectInput8A */
    uint32_t a8[5] = { 0, 0x800, A(iid8), A(out), 0 };
    ok("DirectInput8Create", call("DirectInput8Create", 5, a8) == 0 && *out);
    uint32_t di8 = *out;
    uint32_t *seen = (uint32_t *)hle_alloc(8);
    /* The callback is a host shim (enum_cb): what EnumDevices hands it is read back. */
    uint32_t e8[5] = { di8, 2 /* DI8DEVCLASS_POINTER */, hle_selftest_enum_cb(), A(seen), 1 /* DIEDFL_ATTACHEDONLY */ };
    ok("IDirectInput8A::EnumDevices", call("IDirectInput8A::EnumDevices", 5, e8) == 0);
    ok("...the mouse, as DI8DEVTYPE_MOUSE", (seen[0] & 0xFF) == 0x12);
    uint32_t e3[5] = { di, 2 /* DIDEVTYPE_MOUSE */, hle_selftest_enum_cb(), A(seen), 1 };
    call("IDirectInputA::EnumDevices", 5, e3);
    ok("...DirectInput 5's, as DIDEVTYPE_MOUSE", (seen[0] & 0xFF) == 0x02);

    uint32_t *guid = (uint32_t *)hle_alloc(16), *dout = (uint32_t *)hle_alloc(4);
    memset(guid, 0, 16);
    guid[0] = 0x6F1D2B60u;                                /* GUID_SysMouse */
    uint32_t cd[4] = { di8, A(guid), A(dout), 0 };
    ok("IDirectInput8A::CreateDevice", call("IDirectInput8A::CreateDevice", 4, cd) == 0 && *dout);
    uint32_t m8 = *dout;
    uint32_t *qiid = (uint32_t *)hle_alloc(16), *qout = (uint32_t *)hle_alloc(4);
    memset(qiid, 0, 16);
    qiid[0] = 0x54D41080u;                                /* IID_IDirectInputDevice8A */
    uint32_t qi[3] = { m8, A(qiid), A(qout) };
    ok("...an IDirectInputDevice8A", call("IDirectInputDeviceA::QueryInterface", 3, qi) == 0 && *qout == m8);
    ok("...with its five more slots (GetImageInfo is the 32nd)", MEM32(MEM32(m8) + 4 * 31) != 0 && MEM32(MEM32(m8) + 4 * 31) != MEM32(MEM32(m8) + 4 * 30));
    uint32_t *caps = (uint32_t *)hle_alloc(24);
    caps[0] = 24;
    uint32_t gc[2] = { m8, A(caps) };
    ok("...whose capabilities say DI8DEVTYPE_MOUSE", call("IDirectInputDeviceA::GetCapabilities", 2, gc) == 0 && (caps[2] & 0xFF) == 0x12);
    uint32_t *fmt = (uint32_t *)hle_alloc(24);
    fmt[0] = 24, fmt[1] = 16, fmt[2] = 2, fmt[3] = 16, fmt[4] = 7, fmt[5] = 0;
    uint32_t sf[2] = { m8, A(fmt) };
    call("IDirectInputDeviceA::SetDataFormat", 2, sf);
    call("IDirectInputDeviceA::Acquire", 1, &m8);
    uint32_t sa8[3] = { m8, 16, A(st) };
    call("IDirectInputDeviceA::GetDeviceState", 3, sa8);
    hle_input_mouse(WM_MOUSEMOVE, 37, 30);               /* from 27,24 */
    ok("...and reads the mouse's movement", call("IDirectInputDeviceA::GetDeviceState", 3, sa8) == 0 && st[0] == 10 && st[1] == 6);

    if (fails) { printf("dinput_selftest: %d failed\n", fails); return 1; }
    printf("dinput_selftest: ok\n");
    return 0;
}
