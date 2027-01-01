/*
 * dinput32.c - synthetic DirectInput input for a host harness, included by
 * native32.c (native32_input_*).
 *
 * A game that reads the mouse and keyboard through DirectInput cannot be
 * driven by posted window messages, and under native32_headless its devices
 * do not work at all: the private desktop is never in the foreground, so
 * SetCooperativeLevel and Acquire fail and GetDeviceState answers
 * DIERR_NOTACQUIRED. Once synthetic input is on (native32_input_synthetic,
 * or by default under native32_headless), every system mouse and keyboard the
 * guest creates reads from here instead: the host moves the mouse, presses
 * its buttons and keys, and the device's next GetDeviceState sees it.
 *
 * Patched in dinput's own device vtable (shared by all of a version's
 * devices) from IDirectInput::CreateDevice, which di_wrap patches beside
 * EnumDevices. Buffered readers (GetDeviceData) get the same input as
 * events from a ring per device kind; each device keeps its own read cursor.
 * ponytail: 256 events per kind, older ones are dropped by a slow reader.
 */
#include <limits.h>
#define DIRECTINPUT_VERSION 0x0700
#include <dinput.h>
typedef HRESULT (WINAPI *di_create_dev_t)(void*, const GUID*, void**, void*);
typedef HRESULT (WINAPI *di_dev1_t)(void*);
typedef HRESULT (WINAPI *di_state_t)(void*, DWORD, void*);
typedef HRESULT (WINAPI *di_data_t)(void*, DWORD, void*, DWORD*, DWORD);
typedef HRESULT (WINAPI *di_coop_t)(void*, HWND, DWORD);
static di_create_dev_t g_di_create_dev[2];
static di_dev1_t g_di_acquire, g_di_unacquire;
static di_state_t g_di_state;
static di_data_t g_di_data;
static di_coop_t g_di_coop;
static int g_di_synth = -1;                 /* -1: decide at first use (on under headless) */
static struct { void* dev; int kind; HANDLE ev; LONG seq; } g_di_devs[16];
typedef struct { DWORD ofs, data, time, seq; } di_evt_t;
static di_evt_t g_di_ring[3][256];
static volatile LONG g_di_seq[3];
DWORD (*native32_input_clock)(void);
static void di_push(int kind, DWORD ofs, DWORD data) {
    LONG s = InterlockedIncrement(&g_di_seq[kind]);
    di_evt_t* e = &g_di_ring[kind][s & 255];
    e->ofs = ofs; e->data = data; e->time = native32_input_clock ? native32_input_clock() : GetTickCount(); e->seq = (DWORD)s;
}   /* kind 1 mouse, 2 keyboard */
typedef HRESULT (WINAPI *di_event_t)(void*, HANDLE);
static di_event_t g_di_event;
static volatile LONG g_mouse_dx, g_mouse_dy, g_mouse_dz;
static volatile uint8_t g_mouse_btn[8], g_keys256[256];

void native32_input_synthetic(int on) { g_di_synth = on; }
static int g_di_keep;
void native32_input_reacquire(int on) { g_di_keep = on; }
/* A device the guest waits on (SetEventNotification) is told input arrived. */
static void di_signal(int kind) {
    for (int i = 0; i < 16; i++) if (g_di_devs[i].kind == kind && g_di_devs[i].ev) SetEvent(g_di_devs[i].ev);
}
static volatile LONG g_cur_dx, g_cur_dy;     /* for the virtual cursor (below) */
void native32_input_mouse(int dx, int dy, int dz) {
    InterlockedExchangeAdd(&g_cur_dx, dx);
    InterlockedExchangeAdd(&g_cur_dy, dy);
    InterlockedExchangeAdd(&g_mouse_dx, dx);
    InterlockedExchangeAdd(&g_mouse_dy, dy);
    InterlockedExchangeAdd(&g_mouse_dz, dz);
    if (dx) di_push(1, 0, (DWORD)dx);
    if (dy) di_push(1, 4, (DWORD)dy);
    if (dz) di_push(1, 8, (DWORD)dz);
    di_signal(1);
}
void native32_input_button(int b, int down) {
    if (b < 0 || b >= 8) return;
    g_mouse_btn[b] = down ? 0x80 : 0;
    di_push(1, 12 + b, down ? 0x80 : 0);
    di_signal(1);
}
void native32_input_key(int dik, int down) {
    if (dik < 0 || dik >= 256) return;
    g_keys256[dik] = down ? 0x80 : 0;
    di_push(2, (DWORD)dik, down ? 0x80 : 0);
    di_signal(2);
}

static int di_synth(void) {
    if (g_di_synth < 0) g_di_synth = GetEnvironmentVariableA("NATIVE32_HEADLESS", NULL, 0) != 0;
    return g_di_synth;
}

/* A virtual cursor under synthetic input. A game that reads the mouse the
 * Win32 way (Quake 3 engines: GetCursorPos against the window's centre, then
 * SetCursorPos back to it) saw a cursor it could not move on the headless
 * desktop, and turned at full speed every frame (Enemy Territory looked
 * straight up within a second); its SetCursorPos could also move the user's
 * own cursor. Here SetCursorPos only sets the virtual cursor, and
 * GetCursorPos answers it plus the host's synthetic mouse motion. */
static LONG g_cur_x = LONG_MIN, g_cur_y;
static void shim_GetCursorPos(void) {
    POINT* p = (POINT*)(uintptr_t)MEM32(g_esp + 4);
    if (!di_synth()) {
        g_eax = GetCursorPos(p);
    } else {
        if (g_cur_x == LONG_MIN) {
            POINT r = { 0, 0 };
            GetCursorPos(&r);
            g_cur_x = r.x, g_cur_y = r.y;
        }
        g_cur_x += InterlockedExchange(&g_cur_dx, 0);
        g_cur_y += InterlockedExchange(&g_cur_dy, 0);
        if (p) p->x = g_cur_x, p->y = g_cur_y;
        g_eax = 1;
    }
    g_esp += 4 + 4;
}
/* The host puts the virtual cursor somewhere (a scripted click lands where
 * it points, and an edge-scrolling game is not left scrolling toward wherever
 * the user's real cursor happened to be). Screen coordinates. */
void native32_input_cursor(int x, int y) {
    InterlockedExchange(&g_cur_dx, 0);
    InterlockedExchange(&g_cur_dy, 0);
    g_cur_x = x, g_cur_y = y;
}
static void shim_SetCursorPos(void) {
    if (!di_synth()) {
        g_eax = SetCursorPos((int)MEM32(g_esp + 4), (int)MEM32(g_esp + 8));
    } else {
        g_cur_x = (LONG)MEM32(g_esp + 4), g_cur_y = (LONG)MEM32(g_esp + 8);
        g_eax = 1;
    }
    g_esp += 4 + 8;
}

static int di_kind(void* dev) {
    for (int i = 0; i < 16; i++) if (g_di_devs[i].dev == dev) return g_di_devs[i].kind;
    return 0;
}

static HRESULT WINAPI di_acquire(void* self) {
    HRESULT hr = g_di_acquire(self);
    if (g_di_keep && hr == E_ACCESSDENIED) hr = 0;      /* not in front: di_data tries again */
    return di_synth() && di_kind(self) ? 0 : hr;
}
static HRESULT WINAPI di_unacquire(void* self) {
    HRESULT hr = g_di_unacquire(self);
    return di_synth() && di_kind(self) ? 0 : hr;
}
/* A 1999 game may ask for the mouse EXCLUSIVE|BACKGROUND (Zipper's GameZ),
 * which DirectInput has refused since Windows 2000 (E_NOTIMPL): then it gets
 * NONEXCLUSIVE|FOREGROUND, the same deltas without a grab. */
static HRESULT WINAPI di_coop(void* self, HWND w, DWORD flags) {
    HRESULT hr = g_di_coop(self, w, flags);
    if (hr < 0 && (flags & 9) == 9) hr = g_di_coop(self, w, (flags & ~9u) | 6);
    return di_synth() && di_kind(self) ? 0 : hr;
}
static HRESULT WINAPI di_state(void* self, DWORD cb, void* out) {
    int kind = di_synth() ? di_kind(self) : 0;
    if (!kind || !out) {
        HRESULT hr = g_di_state(self, cb, out);
        if (g_di_keep && out && (hr == DIERR_NOTACQUIRED || hr == DIERR_INPUTLOST)) {
            hr = g_di_acquire(self) >= 0 ? g_di_state(self, cb, out) : hr;
            if (hr == DIERR_NOTACQUIRED || hr == DIERR_INPUTLOST) memset(out, 0, cb), hr = 0;   /* not in front: nothing is held */
        }
        return hr;
    }
    memset(out, 0, cb);
    if (kind == 2) {
        memcpy(out, (const void*)g_keys256, cb < 256 ? cb : 256);
    } else if (cb >= 16) {                  /* DIMOUSESTATE / DIMOUSESTATE2 */
        LONG* axes = (LONG*)out;
        axes[0] = InterlockedExchange(&g_mouse_dx, 0);
        axes[1] = InterlockedExchange(&g_mouse_dy, 0);
        axes[2] = InterlockedExchange(&g_mouse_dz, 0);
        memcpy((uint8_t*)out + 12, (const void*)g_mouse_btn, cb - 12 < 8 ? cb - 12 : 8);
    }
    return 0;
}
static HRESULT WINAPI di_event(void* self, HANDLE ev) {
    for (int i = 0; i < 16; i++) if (g_di_devs[i].dev == self) g_di_devs[i].ev = ev;
    return g_di_event(self, ev);
}
static HRESULT WINAPI di_data(void* self, DWORD cb, void* rg, DWORD* n, DWORD flags) {
    int kind = di_synth() ? di_kind(self) : 0, i;
    if (!kind) {
        DWORD want = n ? *n : 0;
        HRESULT hr = g_di_data(self, cb, rg, n, flags);
        if (g_di_keep && (hr == DIERR_NOTACQUIRED || hr == DIERR_INPUTLOST) && g_di_acquire(self) >= 0) {
            if (n) *n = want;
            hr = g_di_data(self, cb, rg, n, flags);
        }
        return hr;
    }
    if (!n) return E_POINTER;
    for (i = 0; i < 16 && g_di_devs[i].dev != self; i++) ;
    LONG last = g_di_seq[kind], cur = g_di_devs[i].seq;
    if (last - cur > 256) cur = last - 256;
    DWORD want = *n, got = 0;
    for (; cur != last && got < want; got++) {          /* rg NULL: flush */
        const di_evt_t* e = &g_di_ring[kind][(cur + 1) & 255];
        if (rg) { memset((uint8_t*)rg + got * cb, 0, cb); memcpy((uint8_t*)rg + got * cb, e, cb < 16 ? cb : 16); }
        cur++;
    }
    if (!(flags & 1)) g_di_devs[i].seq = cur;           /* DIGDD_PEEK leaves them */
    *n = got;
    return 0;
}

/* ---- the host's joystick (native32_input_joystick) ------------------------
 * An IDirectInputDevice(2/7) of our own, so a pad's analog stick reaches the
 * game through the joystick code it already has, and a headless run can steer.
 * ponytail: the standard data formats only (c_dfDIJoystick, c_dfDIJoystick2),
 * no buffered data and no force feedback: polling games, which is most. */
static const GUID g_joy_guid = { 0x70637265, 0x636f, 0x6d70, { 'n', 'a', 't', 'i', 'v', 'e', 'j', 'y' } };
static char g_joy_name[MAX_PATH];
static struct { float ax[6]; unsigned btn; int hat; } g_joy = { { 0 }, 0, -1 };
static LONG g_joy_lo[6], g_joy_hi[6];                /* DIPROP_RANGE */
static void* g_joy_vt[29];
static struct { void** vt; LONG refs; } g_joy_dev = { g_joy_vt, 0 };
enum { JOY_BUTTONS = 16 };

static int di_joy_on(void) { return g_joy_name[0] != 0; }
void native32_input_joystick(const char* name) { lstrcpynA(g_joy_name, name, sizeof g_joy_name); }
void native32_input_joy(const float ax[6], unsigned buttons, int hat) {
    memcpy(g_joy.ax, ax, sizeof g_joy.ax);
    g_joy.btn = buttons;
    g_joy.hat = hat;
}
/* A device DirectInput lists that XInput also has: by its raw input name,
 * which holds "IG_" (Microsoft's own test), and the ids in guidProduct. */
static int di_joy_hides(const void* ddi) {
    DWORD id = ((const DIDEVICEINSTANCEA*)ddi)->guidProduct.Data1;
    static RAWINPUTDEVICELIST dev[128];
    UINT n = 128;
    if (!di_joy_on() || (((const DIDEVICEINSTANCEA*)ddi)->dwDevType & 0xFF) != DIDEVTYPE_JOYSTICK) return 0;
    n = GetRawInputDeviceList(dev, &n, sizeof dev[0]);
    for (UINT i = 0; n != (UINT)-1 && i < n; i++) {
        char name[512] = "";
        RID_DEVICE_INFO info = { sizeof info };
        UINT cn = sizeof name, ci = sizeof info;
        if (dev[i].dwType != RIM_TYPEHID || (int)GetRawInputDeviceInfoA(dev[i].hDevice, RIDI_DEVICENAME, name, &cn) <= 0 ||
            !strstr(name, "IG_") || (int)GetRawInputDeviceInfoA(dev[i].hDevice, RIDI_DEVICEINFO, &info, &ci) <= 0) continue;
        if (MAKELONG(info.hid.dwVendorId, info.hid.dwProductId) == (LONG)id) return 1;
    }
    return 0;
}
static const void* di_joy_instance(int w) {
    static DIDEVICEINSTANCEA a;
    static DIDEVICEINSTANCEW u;
    if (!w) {
        a.dwSize = sizeof a; a.guidInstance = a.guidProduct = g_joy_guid;
        a.dwDevType = DIDEVTYPE_JOYSTICK | DIDEVTYPEJOYSTICK_GAMEPAD << 8;
        strcpy(a.tszInstanceName, g_joy_name); strcpy(a.tszProductName, g_joy_name);
        return &a;
    }
    u.dwSize = sizeof u; u.guidInstance = u.guidProduct = g_joy_guid;
    u.dwDevType = DIDEVTYPE_JOYSTICK | DIDEVTYPEJOYSTICK_GAMEPAD << 8;
    MultiByteToWideChar(CP_ACP, 0, g_joy_name, -1, u.tszInstanceName, MAX_PATH);
    wcscpy(u.tszProductName, u.tszInstanceName);
    return &u;
}

static HRESULT WINAPI joy_qi(void* s, const GUID* g, void** o) { (void)g; if (!o) return E_POINTER; *o = s; InterlockedIncrement(&g_joy_dev.refs); return 0; }
static ULONG WINAPI joy_addref(void* s) { (void)s; return InterlockedIncrement(&g_joy_dev.refs); }
static ULONG WINAPI joy_release(void* s) { (void)s; return InterlockedDecrement(&g_joy_dev.refs); }   /* static: never freed */
static HRESULT WINAPI joy_caps(void* s, DIDEVCAPS* c) {
    DWORD size = c->dwSize;
    (void)s;
    if (size < 24 || size > sizeof *c) return DIERR_INVALIDPARAM;   /* DX3's stops after dwPOVs */
    memset(c, 0, size);
    c->dwSize = size;
    c->dwFlags = DIDC_ATTACHED | DIDC_POLLEDDEVICE;
    c->dwDevType = DIDEVTYPE_JOYSTICK | DIDEVTYPEJOYSTICK_GAMEPAD << 8;
    c->dwAxes = 6; c->dwButtons = JOY_BUTTONS; c->dwPOVs = 1;
    return 0;
}
static HRESULT joy_objects(int w, void* cb, void* ref, DWORD want) {
    static const GUID axis[8] = {
        { 0xA36D02E0, 0xC9F3, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0, 0 } }, { 0xA36D02E1, 0xC9F3, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0, 0 } },
        { 0xA36D02E2, 0xC9F3, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0, 0 } }, { 0xA36D02F4, 0xC9F3, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0, 0 } },
        { 0xA36D02F5, 0xC9F3, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0, 0 } }, { 0xA36D02E3, 0xC9F3, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0, 0 } },
        { 0xA36D02F2, 0xC9F3, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0, 0 } }, { 0xA36D02F0, 0xC9F3, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0, 0 } } };
    static const char* names[7] = { "X Axis", "Y Axis", "Z Axis", "X Rotation", "Y Rotation", "Z Rotation", "Hat Switch" };
    for (int i = 0; i < 7 + JOY_BUTTONS; i++) {     /* six axes, the hat, the buttons */
        union { DIDEVICEOBJECTINSTANCEA a; DIDEVICEOBJECTINSTANCEW w; } o = { 0 };
        DWORD type = i < 6 ? DIDFT_ABSAXIS | DIDFT_MAKEINSTANCE(i) : i == 6 ? DIDFT_POV : DIDFT_PSHBUTTON | DIDFT_MAKEINSTANCE(i - 7);
        char name[32];
        if ((want & 0xFF) && !(type & want & 0xFF)) continue;
        o.a.dwSize = w ? sizeof o.w : sizeof o.a;
        o.a.guidType = axis[i < 7 ? i : 7];
        o.a.dwOfs = i < 7 ? 4 * i + (i == 6 ? 8 : 0) : 48 + i - 7;
        o.a.dwType = type;
        if (i < 7) strcpy(name, names[i]); else sprintf(name, "Button %d", i - 7);
        if (w) MultiByteToWideChar(CP_ACP, 0, name, -1, o.w.tszName, MAX_PATH); else strcpy(o.a.tszName, name);
        if (!((di_cb_t)cb)(&o, ref)) break;
    }
    return 0;
}
static int g_joy_wide;
static HRESULT WINAPI joy_enum(void* s, void* cb, void* ref, DWORD want) { (void)s; return joy_objects(g_joy_wide, cb, ref, want); }
/* The axes a DIPROPHEADER names, as bits: by offset, by id, or all of them. */
static unsigned joy_axes(const DIPROPHEADER* h) {
    unsigned a = h->dwHow == DIPH_DEVICE ? 0x3F : h->dwHow == DIPH_BYOFFSET && h->dwObj < 24 ? 1u << h->dwObj / 4
               : h->dwHow == DIPH_BYID && (h->dwObj & DIDFT_AXIS) ? 1u << DIDFT_GETINSTANCE(h->dwObj) : 0;
    return a & 0x3F;
}
static HRESULT WINAPI joy_getprop(void* s, const GUID* p, DIPROPHEADER* h) {
    unsigned a = joy_axes(h);
    (void)s;
    if (!a) return DIERR_OBJECTNOTFOUND;
    if ((uintptr_t)p == 4) {                         /* DIPROP_RANGE */
        int i = 0;
        while (!(a >> i & 1)) i++;
        ((DIPROPRANGE*)h)->lMin = g_joy_lo[i]; ((DIPROPRANGE*)h)->lMax = g_joy_hi[i];
        return 0;
    }
    ((DIPROPDWORD*)h)->dwData = (uintptr_t)p == 6 ? 10000 : 0;   /* DIPROP_SATURATION; the others are 0 */
    return 0;
}
static HRESULT WINAPI joy_setprop(void* s, const GUID* p, const DIPROPHEADER* h) {
    (void)s;
    if ((uintptr_t)p == 4)
        for (int i = 0; i < 6; i++)
            if (joy_axes(h) >> i & 1) g_joy_lo[i] = ((const DIPROPRANGE*)h)->lMin, g_joy_hi[i] = ((const DIPROPRANGE*)h)->lMax;
    return 0;
}
static HRESULT WINAPI joy_ok1(void* s) { (void)s; return 0; }
static HRESULT WINAPI joy_ok2(void* s, void* a) { (void)s; (void)a; return 0; }
static HRESULT WINAPI joy_ok3(void* s, void* a, void* b) { (void)s; (void)a; (void)b; return 0; }
static HRESULT WINAPI joy_ok4(void* s, void* a, void* b, void* c) { (void)s; (void)a; (void)b; (void)c; return 0; }
static HRESULT WINAPI joy_no2(void* s, void* a) { (void)s; (void)a; return DIERR_UNSUPPORTED; }
static HRESULT WINAPI joy_no3(void* s, void* a, void* b) { (void)s; (void)a; (void)b; return DIERR_UNSUPPORTED; }
static HRESULT WINAPI joy_no4(void* s, void* a, void* b, void* c) { (void)s; (void)a; (void)b; (void)c; return DIERR_UNSUPPORTED; }
static HRESULT WINAPI joy_no5(void* s, void* a, void* b, void* c, void* d) { (void)s; (void)a; (void)b; (void)c; (void)d; return DIERR_UNSUPPORTED; }
static HRESULT WINAPI joy_state(void* s, DWORD cb, void* out) {
    DIJOYSTATE2 j = { 0 };
    LONG* ax = &j.lX;                                /* lX, lY, lZ, lRx, lRy, lRz */
    (void)s;
    if (!out || (cb != sizeof(DIJOYSTATE) && cb != sizeof(DIJOYSTATE2))) return DIERR_INVALIDPARAM;
    for (int i = 0; i < 6; i++) {
        float v = g_joy.ax[i] < -1 ? -1 : g_joy.ax[i] > 1 ? 1 : g_joy.ax[i];
        ax[i] = g_joy_lo[i] + (LONG)((v + 1) / 2 * (g_joy_hi[i] - g_joy_lo[i]) + 0.5f);
    }
    for (int i = 0; i < 4; i++) j.rgdwPOV[i] = i ? (DWORD)-1 : (DWORD)g_joy.hat;
    for (int i = 0; i < JOY_BUTTONS; i++) j.rgbButtons[i] = g_joy.btn >> i & 1 ? 0x80 : 0;
    memcpy(out, &j, cb);                             /* DIJOYSTATE is DIJOYSTATE2's start */
    return 0;
}
static HRESULT WINAPI joy_data(void* s, DWORD cb, void* rg, DWORD* n, DWORD f) { (void)s; (void)cb; (void)rg; (void)f; if (n) *n = 0; return 0; }
static HRESULT WINAPI joy_info(void* s, void* out) {
    DWORD size = *(DWORD*)out;                       /* DX3's shorter structure is the start of the later one */
    const void* i = di_joy_instance(g_joy_wide);
    (void)s;
    if (size > *(const DWORD*)i) return DIERR_INVALIDPARAM;
    memcpy(out, i, size);
    *(DWORD*)out = size;
    return 0;
}
static void* di_joy_device(int w) {
    static void* const vt[29] = {
        joy_qi, joy_addref, joy_release, joy_caps, joy_enum, joy_getprop, joy_setprop, joy_ok1, joy_ok1,
        joy_state, joy_data, joy_ok2 /* SetDataFormat */, joy_ok2 /* SetEventNotification */, joy_ok3 /* SetCooperativeLevel */,
        joy_no4 /* GetObjectInfo */, joy_info, joy_ok3 /* RunControlPanel */, joy_ok4 /* Initialize */, joy_no5 /* CreateEffect */,
        joy_ok4 /* EnumEffects: none */, joy_no3, joy_no2, joy_no2, joy_ok4, joy_no2, joy_ok1 /* Poll */, joy_no5, joy_no5, joy_no5 };
    if (!g_joy_vt[0]) for (int i = 0; i < 6; i++) g_joy_lo[i] = 0, g_joy_hi[i] = 65535;   /* DirectInput's own default */
    memcpy(g_joy_vt, vt, sizeof vt);
    g_joy_wide = w;
    InterlockedIncrement(&g_joy_dev.refs);
    return &g_joy_dev;
}

/* CreateDevice, or with a riid IDirectInput7's CreateDeviceEx. */
typedef HRESULT (WINAPI *di_create_ex_t)(void*, const GUID*, const GUID*, void**, void*);
static di_create_ex_t g_di_create_ex[2];
static HRESULT di_create_dev(int w, void* self, const GUID* g, const GUID* riid, void** out, void* outer) {
    static const GUID mouse = { 0x6f1d2b60, 0xd5a0, 0x11cf, { 0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
    static const GUID kbd = { 0x6f1d2b61, 0xd5a0, 0x11cf, { 0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
    if (di_joy_on() && out && !memcmp(g, &g_joy_guid, sizeof *g)) { *out = di_joy_device(w); return 0; }
    HRESULT hr = riid ? g_di_create_ex[w](self, g, riid, out, outer) : g_di_create_dev[w](self, g, out, outer);
    int kind = !memcmp(g, &mouse, sizeof mouse) ? 1 : !memcmp(g, &kbd, sizeof kbd) ? 2 : 0;
    if (hr < 0 || !out || !*out || !kind) return hr;
    for (int i = 0; i < 16; i++)     /* a released device's entry, its address used again: it is that one no more */
        if (g_di_devs[i].dev == *out) memset(&g_di_devs[i], 0, sizeof g_di_devs[i]);
    for (int i = 0; i < 16; i++)
        if (!g_di_devs[i].dev) { g_di_devs[i].dev = *out; g_di_devs[i].kind = kind; g_di_devs[i].seq = g_di_seq[kind]; break; }
    void** vt = *(void***)*out;
    dd_patch(&vt[7], (void*)di_acquire, (void**)&g_di_acquire);
    dd_patch(&vt[8], (void*)di_unacquire, (void**)&g_di_unacquire);
    dd_patch(&vt[9], (void*)di_state, (void**)&g_di_state);
    dd_patch(&vt[10], (void*)di_data, (void**)&g_di_data);
    dd_patch(&vt[12], (void*)di_event, (void**)&g_di_event);
    dd_patch(&vt[13], (void*)di_coop, (void**)&g_di_coop);
    return hr;
}
static HRESULT WINAPI di_create_dev_a(void* s, const GUID* g, void** o, void* u) { return di_create_dev(0, s, g, NULL, o, u); }
static HRESULT WINAPI di_create_dev_w(void* s, const GUID* g, void** o, void* u) { return di_create_dev(1, s, g, NULL, o, u); }
static HRESULT WINAPI di_create_ex_a(void* s, const GUID* g, const GUID* r, void** o, void* u) { return di_create_dev(0, s, g, r, o, u); }
static HRESULT WINAPI di_create_ex_w(void* s, const GUID* g, const GUID* r, void** o, void* u) { return di_create_dev(1, s, g, r, o, u); }

static void di_wrap_ex(void*** di, int w) {
    dd_patch(&(*di)[9], w ? (void*)di_create_ex_w : (void*)di_create_ex_a, (void**)&g_di_create_ex[w]);
}
static void di_wrap_devices(void*** di, int w) {
    dd_patch(&(*di)[3], w ? (void*)di_create_dev_w : (void*)di_create_dev_a, (void**)&g_di_create_dev[w]);
}
