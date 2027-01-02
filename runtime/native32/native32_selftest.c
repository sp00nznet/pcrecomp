/*
 * native32 selftest: the bridge's purge measurement and st(0) transfer,
 * without a game. Build from an x86 prompt (vcvarsall x86):
 *
 *   cl /nologo /I. /I..\recomp32 native32_selftest.c native32.c ..\recomp32\image_loader.c ..\recomp32\recomp_trace.c user32.lib gdi32.lib advapi32.lib
 *   native32_selftest.exe
 */
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "native32.h"

void recomp_eh_longjmp(void);           /* eh32.c; drive32 names it in the lifted C */

/* Two "lifted" guest SEH handlers at made-up addresses (seh32.c's check). */
static uint32_t seh_seen, seh_unwinds;
static void seh_skip(void) {           /* ExceptionContinueSearch; counts unwinds */
    uint32_t er = MEM32(g_esp + 4);
    if (MEM32(er + 4) & 2) seh_unwinds++;
    g_eax = 1; g_esp += 4;
}
static void seh_take(void) {           /* ExceptionContinueExecution */
    seh_seen = MEM32(MEM32(g_esp + 4));
    g_eax = 0; g_esp += 4;
}
const recomp_dispatch_entry_t recomp_dispatch_table[2] = {
    { 0x7FFE0000u, seh_skip }, { 0x7FFE0010u, seh_take } };
const uint32_t recomp_dispatch_count = 2;
recomp_func_t recomp_lookup_manual(uint32_t va) { (void)va; return NULL; }

/* A thread that makes native calls in a row, with work (0.1-0.5 ms) between. */
static volatile LONG busy_stop, busy_in;
static DWORD WINAPI busy_thread(LPVOID u) {
    (void)u;
    while (!busy_stop) { mach_enter(); busy_in++; g_st_i64[0] = -1; for (volatile int i = 0; i < 200000; i++) { } mach_leave(); }
    return 0;
}

/* A native32 shim called the way a guest thread calls it: arguments above a return address. */
static uint32_t shim2(const char* name, HANDLE h, uint32_t a) {
    static __declspec(thread) uint32_t stk[8];
    mach_enter();
    uint32_t esp = g_esp, r;
    stk[1] = (uint32_t)(uintptr_t)h, stk[2] = a, g_esp = (uint32_t)(uintptr_t)stk;
    native32_shim(name)();
    r = g_eax, g_esp = esp;
    mach_leave();
    return r;
}
static DWORD WINAPI resume_thread(LPVOID h) { return shim2("ResumeThread", h, 0); }
/* A thread that ends on its own, 100 ms after its last lifted code. */
static DWORD WINAPI brief_thread(LPVOID u) { mach_enter(); busy_in++; mach_leave(); Sleep(100); return (DWORD)(uintptr_t)u; }

static int __stdcall add3(int a, int b, int c) { return a + b * 10 + c * 100; }
static int __cdecl sub2(int a, int b) { return a - b; }
static int __fastcall this_plus(int self, int unused, int x) { (void)unused; return self + x; }
static double __cdecl half(int a) { return a / 2.0; }
static void lifted_float(void) { X87_PUSH(2.5); g_esp += 4; }        /* a lifted callback returning a float */
static double __cdecl twice(double (__cdecl* f)(void)) { return f() * 2; }
/* What Direct3D does at CreateDevice without FPU_PRESERVE: 24-bit precision */
static int __stdcall to_single(int unused) {
    unsigned short cw = 0x007F;
    (void)unused;
    __asm { fldcw cw }
    return 0;
}

static int g_paints;
static LRESULT CALLBACK paint_count_proc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    if (m == WM_PAINT) { PAINTSTRUCT ps; BeginPaint(w, &ps); EndPaint(w, &ps); g_paints++; return 0; }
    return DefWindowProcA(w, m, wp, lp);
}

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* What a lifted `push args...; call [slot]` does: args, dummy ret, ICALL. */
static uint32_t call(void* fn, int n, const uint32_t* args, uint32_t* esp_after) {
    for (int i = n - 1; i >= 0; i--) PUSH32(g_esp, args[i]);
    recomp_func_t f = recomp_lookup_import((uint32_t)(uintptr_t)fn);   /* RECOMP_ICALL, by hand */
    CHECK(f != NULL);
    PUSH32(g_esp, RECOMP_RETADDR);
    f();
    *esp_after = g_esp;
    return g_eax;
}

/* A thread's own registers across hand-overs: every file filled from k, and read back. */
static void own_fill(uint32_t k) {
    g_ebx = k; g_esi = k + 1; g_edi = k + 2; g_ebp = k + 3;
    for (int i = 0; i < 8; i++) {
        X87_ST[i] = k + i * 0.25; g_st_i64[i] = ((int64_t)k << 32) + i;
        g_mm[i] = ((uint64_t)k << 32) + 16 + i;
        memset(&g_xmm[i], (int)(k * 8 + i), sizeof g_xmm[i]);
    }
}
static int own_same(uint32_t k) {
    int ok = g_ebx == k && g_esi == k + 1 && g_edi == k + 2 && g_ebp == k + 3;
    for (int i = 0; i < 8; i++) {
        xmm_t x;
        memset(&x, (int)(k * 8 + i), sizeof x);
        ok &= X87_ST[i] == k + i * 0.25 && g_st_i64[i] == ((int64_t)k << 32) + i;
        ok &= g_mm[i] == ((uint64_t)k << 32) + 16 + i && !memcmp(&x, &g_xmm[i], sizeof x);
    }
    return ok;
}
#define OWN_TURNS 2000
typedef struct { HANDLE mine, other; uint32_t k; int second, bad, late; } own_t;
static DWORD __stdcall own_turn(HANDLE mine, HANDLE other) { SetEvent(other); return WaitForSingleObject(mine, 10000); }
/* Two of these pass the machine to and fro: in a native call, and in native32_wait. */
static DWORD WINAPI own_thread(LPVOID u) {
    own_t* o = (own_t*)u;
    uint32_t a[] = {(uint32_t)(uintptr_t)o->mine, (uint32_t)(uintptr_t)o->other}, after;
    if (o->second) WaitForSingleObject(o->mine, 10000);     /* one of the two at a time */
    mach_enter();
    uint32_t esp = g_esp;
    for (uint32_t i = 0; i < (o->k & 3); i++) X87_PUSH(0);      /* another depth each */
    int top = x87_depth();
    for (int i = 0; i < OWN_TURNS && !o->late; i++) {
        uint32_t k = o->k + i * 4;
        own_fill(k);
        if (i & 1) o->late = call(own_turn, 2, a, &after) != 0;
        else { SetEvent(o->other); o->late = native32_wait(o->mine, 10000) != 0; }
        if (!own_same(k) || g_esp != esp || x87_depth() != top) o->bad++;
    }
    mach_leave();
    SetEvent(o->other);
    return 0;
}
/* Ends with its registers still in the machine; with an event, sleeps in a native call until it is killed. */
static DWORD WINAPI own_last(LPVOID ev) {
    uint32_t a[] = {(uint32_t)(uintptr_t)GetCurrentThread(), (uint32_t)(uintptr_t)ev}, after;
    mach_enter();
    own_fill(77);
    if (ev) for (;;) call(own_turn, 2, a, &after);
    mach_leave();
    return 0;
}

static GUID joy_id;                    /* the last joystick EnumDevices listed */
static int joy_n;
static BOOL WINAPI joy_seen(const void* ddi, void* ref) {
    (void)ref; joy_n++;
    memcpy(&joy_id, (const char*)ddi + 4, sizeof joy_id);
    return TRUE;
}

/* --oom: a guest thread's first entry with no address space left. Exits 1 with
 * a message (native32.c's need). */
static int oom(void) {
    for (SIZE_T n = 1u << 30; n >= 0x1000; n >>= 1) while (VirtualAlloc(NULL, n, MEM_RESERVE, PAGE_NOACCESS)) { }
    for (size_t n = 1u << 20; n; n >>= 1) while (malloc(n)) { }
    mach_enter();
    return 2;
}

int main(int argc, char** argv) {
    setvbuf(stdout, NULL, _IONBF, 0);       /* a hang keeps what it printed */
    native32_init();
    if (argc > 1 && !strcmp(argv[1], "--oom")) return oom();
    {
        char cmd[MAX_PATH + 16];
        _snprintf(cmd, sizeof cmd, "\"%s\" --oom", argv[0]);
        CHECK(system(cmd) == 1);
    }
    mach_enter();                       /* a guest stack and TIB for this thread */
    uint32_t esp0 = g_esp, after, eax = 0;

    uint32_t a3[] = {1, 2, 3};
    eax = call(add3, 3, a3, &after);
    CHECK(eax == 321);
    CHECK(after == esp0);               /* stdcall: callee popped 12 */

    g_esp = esp0;
    uint32_t a2[] = {9, 4};
    eax = call(sub2, 2, a2, &after);
    CHECK(eax == 5);
    CHECK(after == esp0 - 8);           /* cdecl: the lifted caller pops its args */

    g_esp = esp0;
    g_ecx = 40; g_edx = 0;              /* fastcall stands in for thiscall's ecx */
    uint32_t a1[] = {2};
    eax = call(this_plus, 1, a1, &after);
    CHECK(eax == 42);
    CHECK(after == esp0);

    g_esp = esp0;
    int top = x87_depth();
    uint32_t h[] = {7};
    call(half, 1, h, &after);
    CHECK(x87_depth() == top + 1);          /* one value pushed on the lifted x87 */
    CHECK(X87_ST[0] == 3.5);

    g_esp = esp0;                        /* the host's control word survives a callee's */
    unsigned short cw0, cw1;
    __asm fnstcw cw0
    call(to_single, 1, h, &after);
    __asm fnstcw cw1
    CHECK(cw1 == cw0);

    /* The host's joystick: listed by DirectInput, and its state in the range set. */
    native32_input_joystick("Test pad");
    void **di = NULL, **dev = NULL;
    uint32_t joy_esp = g_esp;
    g_esp -= 20;
    MEM32(g_esp + 4) = (uint32_t)(uintptr_t)GetModuleHandleA(NULL);
    MEM32(g_esp + 8) = 0x500;
    MEM32(g_esp + 12) = (uint32_t)(uintptr_t)&di;
    MEM32(g_esp + 16) = 0;
    native32_shim("DirectInputCreateA")();
    CHECK(g_eax == 0 && di);
    if (g_eax == 0 && di) {
        void** vt = *(void***)di;
        ((HRESULT (WINAPI*)(void*, DWORD, void*, void*, DWORD))vt[4])(di, 4, (void*)joy_seen, NULL, 1);
        CHECK(joy_n >= 1);
        CHECK(((HRESULT (WINAPI*)(void*, const GUID*, void***, void*))vt[3])(di, &joy_id, &dev, NULL) == 0 && dev);
        if (dev) {
            float ax[6] = { -1, 1, 0, 0, 0, 0 };
            LONG st[20], range[6] = { 24, 16, 4, 1, -100, 100 };   /* DIPROPRANGE: the axis at offset 4 */
            vt = *(void***)dev;
            ((HRESULT (WINAPI*)(void*, uintptr_t, void*))vt[6])(dev, 4, range);
            native32_input_joy(ax, 1u << 2, 9000);
            CHECK(((HRESULT (WINAPI*)(void*, DWORD, void*))vt[9])(dev, sizeof st, st) == 0);
            CHECK(st[0] == 0 && st[1] == 100 && st[2] == 32768 && st[8] == 9000);
            CHECK(((uint8_t*)st)[48 + 2] == 0x80 && ((uint8_t*)st)[48] == 0);
        }
    }
    g_esp = joy_esp;

    /* Synthetic input reaches a DirectInput 8 mouse. */
    {
        static const GUID di8w = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
        static const GUID mouse = { 0x6f1d2b60, 0xd5a0, 0x11cf, { 0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
        LONG st[4] = { 0 };
        di = dev = NULL;
        g_esp -= 24;
        MEM32(g_esp + 4) = (uint32_t)(uintptr_t)GetModuleHandleA(NULL);
        MEM32(g_esp + 8) = 0x800;
        MEM32(g_esp + 12) = (uint32_t)(uintptr_t)&di8w;
        MEM32(g_esp + 16) = (uint32_t)(uintptr_t)&di;
        MEM32(g_esp + 20) = 0;
        native32_shim("DirectInput8Create")();
        CHECK(g_eax == 0 && di);
        if (di) ((HRESULT (WINAPI*)(void*, const GUID*, void***, void*))(*(void***)di)[3])(di, &mouse, &dev, NULL);
        if (!dev) printf("no mouse in this session: the DirectInput 8 check is skipped\n");
        native32_input_synthetic(1);
        native32_input_mouse(7, -9, 0);
        if (dev) CHECK(((HRESULT (WINAPI*)(void*, DWORD, void*))(*(void***)dev)[9])(dev, sizeof st, st) == 0);
        CHECK(!dev || (st[0] == 7 && st[1] == -9));
        native32_input_synthetic(0);
        g_esp = joy_esp;
    }

    mach_leave();

    /* Guest modules by name, and their exports by name and ordinal. Any DLL
     * with exports will do; version.dll is small and on every Windows. */
    char sys[MAX_PATH];
    GetSystemDirectoryA(sys, MAX_PATH);
    strcat(sys, "\\version.dll");
    uint32_t base = 0x20000000u, gva;
    if (!native32_map(sys, base)) {     /* everything below reads the mapping */
        printf("FAIL: cannot map %s at 0x%08X\n", sys, base);
        return 1;
    }
    CHECK(native32_module("VERSION.DLL") == base);
    CHECK(native32_module("c:\\anywhere\\version.dll") == base);
    CHECK(native32_module("kernel32.dll") == 0);
    gva = native32_export(base, "GetFileVersionInfoSizeA");
    CHECK(gva > base && native32_in_guest(gva));
    {
        IMAGE_NT_HEADERS32* nt = (IMAGE_NT_HEADERS32*)(uintptr_t)(base + ((IMAGE_DOS_HEADER*)(uintptr_t)base)->e_lfanew);
        IMAGE_EXPORT_DIRECTORY* e = (IMAGE_EXPORT_DIRECTORY*)(uintptr_t)(base +
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
        uint16_t ord = ((uint16_t*)(uintptr_t)(base + e->AddressOfNameOrdinals))[0];
        const char* first = (const char*)(uintptr_t)(base + ((uint32_t*)(uintptr_t)(base + e->AddressOfNames))[0]);
        CHECK(native32_export(base, (const char*)(uintptr_t)(e->Base + ord)) == native32_export(base, first));
    }
    CHECK(native32_export(base, "NoSuchExport") == 0);

    /* Two modules bound with one shim array: a shim only the first imports
     * still resolves after the second bind (each bind rebuilds the table). */
    {
        IMAGE_NT_HEADERS32* nt = (IMAGE_NT_HEADERS32*)(uintptr_t)(base + ((IMAGE_DOS_HEADER*)(uintptr_t)base)->e_lfanew);
        IMAGE_IMPORT_DESCRIPTOR* d = (IMAGE_IMPORT_DESCRIPTOR*)(uintptr_t)(base +
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        uint32_t* ilt = (uint32_t*)(uintptr_t)(base + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
        uint32_t* slot = (uint32_t*)(uintptr_t)(base + d->FirstThunk);
        static native32_shim_t shims[1];
        char sys2[MAX_PATH];
        shims[0].name = (const char*)(uintptr_t)(base + *ilt + 2);   /* version.dll's first import */
        shims[0].fn = (recomp_func_t)add3;
        native32_bind(base, shims, 1);
        uint32_t va1 = *slot;
        GetSystemDirectoryA(sys2, MAX_PATH);
        strcat(sys2, "\\msimg32.dll");             /* small, and imports none of version.dll's */
        CHECK(native32_map(sys2, 0x21000000u) != 0);
        native32_bind(0x21000000u, shims, 1);
        CHECK(recomp_lookup_import(va1) == (recomp_func_t)add3);
        /* GetProcAddress's answer (native32_shim_va): the host's shim, a
         * built-in one (DirectDrawCreateEx, for a game that loads ddraw.dll
         * itself), and nothing for a name no shim takes. */
        CHECK(native32_shim_va(shims[0].name) == va1);
        CHECK(native32_shim_va("DirectDrawCreateEx") != 0);
        CHECK(native32_shim_va("NoFunctionIsCalledThis") == 0);
        /* A host's redirect goes ahead of the built-in shim of that name. */
        CHECK(native32_shim_va("GetForegroundWindow") != 0);
        native32_redirect("GetForegroundWindow", (void*)add3);
        native32_bind(0x21000000u, shims, 1);
        CHECK(native32_shim_va("GetForegroundWindow") == 0);

        /* A float out of a lifted callback, for a program that never pops it:
         * the x87 ring moves back to its middle in the course of this. */
        shims[0].name = "LiftedFloat", shims[0].fn = lifted_float;
        native32_bind(0x21000000u, shims, 1);
        uint32_t f[] = { native32_shim_va("LiftedFloat") };
        int n = 0;
        mach_enter();
        x87_depth_set(0);
        do g_esp = esp0, X87_ST[0] = 0, call(twice, 1, f, &after);
        while (X87_ST[0] == 5 && x87_depth() == ++n && n < 5000);
        CHECK(n == 5000 && X87_ST[0] == 5);
        for (; n > -5000; n--) (void)X87_POP();
        CHECK(x87_depth() == n);
        x87_depth_set(0);
        g_esp = esp0;
        mach_leave();
    }

    /* native32_direct_calls: a constant pointer's call is redirected; the bytes
     * of a `call` to the same function inside another instruction (the E8 of
     * a shr eax, 1Fh) are not touched. */
    {
        uint8_t* d = VirtualAlloc(NULL, 0x2000, MEM_COMMIT, PAGE_READWRITE);
        IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(d + 0x40);
        ((IMAGE_DOS_HEADER*)d)->e_lfanew = 0x40;
        nt->FileHeader.NumberOfSections = 1;
        nt->FileHeader.SizeOfOptionalHeader = sizeof nt->OptionalHeader;
        IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        sec->Characteristics = IMAGE_SCN_MEM_EXECUTE;
        sec->VirtualAddress = 0x1000; sec->Misc.VirtualSize = 0x100;
        uint8_t* c = d + 0x1000;
        const uint32_t va = 0x21001000u;      /* a function of the module mapped above */
        native32_replace(va, seh_skip);
        c[0] = 0xC1; c[1] = 0xE8; *(uint32_t*)(c + 2) = va - (uint32_t)(uintptr_t)(c + 6);
        c[0x20] = 0xB9; *(uint32_t*)(c + 0x21) = va; c[0x25] = 0xFF; c[0x26] = 0xD1;
        CHECK(native32_direct_calls(d) == 1);
        CHECK(*(uint32_t*)(c + 2) == va - (uint32_t)(uintptr_t)(c + 6));
        CHECK(*(uint32_t*)(c + 0x21) != va);
        VirtualFree(d, 0, MEM_RELEASE);
    }

    /* A DLL every one of whose imports the host shims is never loaded:
     * version.dll's first import descriptor renamed to a DLL this process
     * has not loaded, and all its imports shimmed. */
    {
        IMAGE_NT_HEADERS32* nt = (IMAGE_NT_HEADERS32*)(uintptr_t)(base + ((IMAGE_DOS_HEADER*)(uintptr_t)base)->e_lfanew);
        IMAGE_IMPORT_DESCRIPTOR* d = (IMAGE_IMPORT_DESCRIPTOR*)(uintptr_t)(base +
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        uint32_t* ilt = (uint32_t*)(uintptr_t)(base + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
        char* name = (char*)(uintptr_t)(base + d->Name);
        static native32_shim_t shims[256];
        int n = 0;
        for (; *ilt && n < 256; ilt++)
            if (!(*ilt & 0x80000000u)) {
                shims[n].name = (const char*)(uintptr_t)(base + *ilt + 2);
                shims[n++].fn = (recomp_func_t)add3;
            }
        CHECK(GetModuleHandleA("icm32.dll") == NULL && strlen(name) >= strlen("icm32.dll"));
        strcpy(name, "icm32.dll");
        native32_bind(base, shims, n);
        CHECK(GetModuleHandleA("icm32.dll") == NULL);
    }

    /* RaiseException is a built-in shim: the SetThreadName code returns, as the
     * guest's empty __except would; any other code is raised for real. This
     * exe (its static CRT) imports RaiseException, so bind a copy of it. */
    {
        char self[MAX_PATH];
        GetModuleFileNameA(NULL, self, MAX_PATH);
        uint32_t sb = 0x23000000u;
        CHECK(native32_map(self, sb) != 0);
        native32_bind(sb, NULL, 0);
        uint32_t slot = 0;
        IMAGE_NT_HEADERS32* nt = (IMAGE_NT_HEADERS32*)(uintptr_t)(sb + ((IMAGE_DOS_HEADER*)(uintptr_t)sb)->e_lfanew);
        IMAGE_IMPORT_DESCRIPTOR* d = (IMAGE_IMPORT_DESCRIPTOR*)(uintptr_t)(sb +
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        for (; d->Name && !slot; d++) {
            uint32_t* ilt = (uint32_t*)(uintptr_t)(sb + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
            for (int k = 0; ilt[k] && !slot; k++)
                if (!(ilt[k] & 0x80000000u) && !strcmp((const char*)(uintptr_t)(sb + ilt[k] + 2), "RaiseException"))
                    slot = MEM32(sb + d->FirstThunk + 4 * k);
        }
        CHECK(slot != 0);
        if (slot) {
            mach_enter();
            uint32_t esp0 = g_esp, name[4] = { 0x1000, 0, 0xFFFFFFFFu, 0 };
            uint32_t args[4] = { 0x406D1388u, 0, 4, (uint32_t)(uintptr_t)name };
            uint32_t after;
            call((void*)(uintptr_t)slot, 4, args, &after);     /* returns: the name is swallowed */
            CHECK(after == esp0);
            int raised = 0;
            args[0] = 0xE0001234u;
            __try { call((void*)(uintptr_t)slot, 4, args, &after); }
            __except (GetExceptionCode() == 0xE0001234u) { raised = 1; }
            CHECK(raised);
            g_esp = esp0;                /* the real raise left the shim's pop undone */
            /* With native32_guest_seh the guest's own chain is asked: the
             * first frame passes, the second continues execution. */
            native32_guest_seh = 1;
            uint32_t regs[4] = { 0, 0x7FFE0000u, 0xFFFFFFFFu, 0x7FFE0010u };
            regs[0] = (uint32_t)(uintptr_t)&regs[2];
            uint32_t head = MEM32(g_fs_base);
            MEM32(g_fs_base) = (uint32_t)(uintptr_t)regs;
            args[0] = 0x0EEDFADEu;
            call((void*)(uintptr_t)slot, 4, args, &after);
            CHECK(seh_seen == 0x0EEDFADEu && after == esp0);
            MEM32(g_fs_base) = head;
            native32_guest_seh = 0;
            g_esp = esp0;
            mach_leave();
        }
    }

    /* An import by ordinal binds to a "<dll>#<ordinal>" shim, the DLL name in
     * any case. A copy of this exe with its first import descriptor turned
     * into one ordinal import from a DLL that does not exist: without the
     * shim it is unresolved, with it the slot is the shim. */
    {
        char self[MAX_PATH];
        GetModuleFileNameA(NULL, self, MAX_PATH);
        uint32_t ob = 0x27000000u;
        CHECK(native32_map(self, ob) != 0);
        IMAGE_NT_HEADERS32* nt = (IMAGE_NT_HEADERS32*)(uintptr_t)(ob + ((IMAGE_DOS_HEADER*)(uintptr_t)ob)->e_lfanew);
        IMAGE_IMPORT_DESCRIPTOR* d = (IMAGE_IMPORT_DESCRIPTOR*)(uintptr_t)(ob +
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        uint32_t* ilt = (uint32_t*)(uintptr_t)(ob + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
        uint32_t* slot = (uint32_t*)(uintptr_t)(ob + d->FirstThunk);
        char* name = (char*)(uintptr_t)(ob + d->Name);
        CHECK(strlen(name) >= strlen("nodll.dll"));
        strcpy(name, "nodll.dll");
        ilt[0] = 0x80000000u | 7;
        ilt[1] = 0;
        d[1].Name = 0;                          /* only this descriptor */
        CHECK(native32_bind(ob, NULL, 0) == 1); /* no shim: unresolved */
        static native32_shim_t shims[1] = { { "NODLL.DLL#7", (recomp_func_t)add3 } };
        CHECK(native32_bind(ob, shims, 1) == 0);
        CHECK(recomp_lookup_import(*slot) == (recomp_func_t)add3);
    }

    /* A guest longjmp: the frame that owns a saved esp is the newest one
     * entered above it, and resuming it lands in its setjmp with its function
     * current again. */
    {
        static recomp_ehframe_t outer, inner;
        outer.entry_esp = 0x1000, outer.func = 0x00401000u;
        inner.entry_esp = 0x0F00, inner.func = 0x00402000u;
        recomp_eh_push(&outer);
        recomp_eh_push(&inner);
        CHECK(recomp_eh_owner(0x0F80) == &outer);
        CHECK(recomp_eh_owner(0x0E00) == &inner);
        CHECK(recomp_eh_owner(0x2000) == NULL);
        if (!setjmp(outer.jb)) {
            recomp_eh_resume(&outer, 0x00401234u);
            CHECK(!"recomp_eh_resume returned");
        } else {
            CHECK(outer.resume == 0x00401234u && g_cur_func == 0x00401000u);
            CHECK(recomp_eh_owner(0x0E00) == &outer);     /* the inner frame is gone */
        }
        recomp_eh_pop(&outer);
    }

    /* A statically linked CRT's longjmp (recomp_eh_longjmp): the registers
     * from the jmp_buf its lifted _setjmp3 filled, at the call's return. */
    {
        static const uint32_t at[] = { 0x00404010u, 0x00404020u, 0 };
        static recomp_ehframe_t f;
        static uint32_t jb[16], stk[3], tib[1];
        uint32_t fs = g_fs_base, esp = g_esp;
        memset(&f, 0, sizeof f);
        f.entry_esp = 0x3000, f.func = 0x00404000u, f.resume_at = at;
        jb[0] = 0x2FF0, jb[1] = 11, jb[2] = 12, jb[3] = 13, jb[4] = 0x2F00, jb[5] = 0x00404020u, jb[6] = 0x77;
        stk[1] = (uint32_t)(uintptr_t)jb, stk[2] = 0;       /* longjmp(jb, 0) returns 1 */
        g_fs_base = (uint32_t)(uintptr_t)tib;
        recomp_eh_push(&f);
        if (!setjmp(f.jb)) {
            g_esp = (uint32_t)(uintptr_t)stk;
            recomp_eh_longjmp();
            CHECK(!"recomp_eh_longjmp returned");
        } else {
            CHECK(f.resume == 0x00404020u && g_eax == 1 && g_esp == 0x2F04 && g_ebp == 0x2FF0);
            CHECK(g_ebx == 11 && g_edi == 12 && g_esi == 13 && tib[0] == 0x77);
        }
        recomp_eh_pop(&f);
        g_fs_base = fs, g_esp = esp;
    }

    /* The machine lock takes turns: a thread making native calls in a row does
     * not keep another waiting. */
    {
        int held = mach_release();
        HANDLE t = CreateThread(NULL, 0, busy_thread, NULL, 0, NULL);
        LARGE_INTEGER f, t0, t1;
        LONGLONG all = 0;
        while (busy_in < 10) Sleep(1);
        QueryPerformanceFrequency(&f);
        for (int i = 0; i < 200; i++) {
            QueryPerformanceCounter(&t0);
            mach_enter();
            QueryPerformanceCounter(&t1);
            CHECK(!i || g_st_i64[0] == i);          /* fild's shadow is this thread's own */
            g_st_i64[0] = i + 1;
            mach_leave();
            all += t1.QuadPart - t0.QuadPart;
            Sleep(1);
        }
        /* Suspended by another guest thread, it takes no step until its last resume, and holds nothing. */
        static uint32_t stk[64];
        mach_enter();
        uint32_t esp = g_esp;
        for (int k = 0; k < 4; k++) {
            stk[1] = (uint32_t)(uintptr_t)t, g_esp = (uint32_t)(uintptr_t)stk;
            native32_shim(k < 2 ? "SuspendThread" : "ResumeThread")();
            CHECK(g_eax == (uint32_t)(k < 2 ? k : 4 - k) && g_esp == (uint32_t)(uintptr_t)(stk + 2));
            int was = busy_in;
            g_esp = esp;
            mach_leave();
            Sleep(50);
            CHECK(k < 3 ? busy_in == was : busy_in > was);
            mach_enter();
        }
        mach_leave();
        /* Resumed by a third thread. */
        DWORD code = 99;
        CHECK(shim2("SuspendThread", t, 0) == 0);
        int was = busy_in;
        HANDLE r = CreateThread(NULL, 0, resume_thread, t, 0, NULL);
        CHECK(WaitForSingleObject(r, 5000) == 0 && GetExitCodeThread(r, &code) && code == 1);
        Sleep(50);
        CHECK(busy_in > was);
        /* Ended while suspended: by TerminateThread, and on its own. Its slot suspends no later thread. */
        HANDLE e = CreateThread(NULL, 0, busy_thread, NULL, 0, NULL);
        Sleep(50);
        CHECK(shim2("SuspendThread", e, 0) == 0 && shim2("TerminateThread", e, 7) == 1);
        CHECK(WaitForSingleObject(e, 5000) == 0 && GetExitCodeThread(e, &code) && code == 7);
        shim2("ResumeThread", e, 0);
        for (int i = 0; i < 3; i++) {
            if (!i) busy_stop = 1, WaitForSingleObject(t, INFINITE);
            was = busy_in;
            e = CreateThread(NULL, 0, brief_thread, (LPVOID)5, 0, NULL);
            while (busy_in == was && WaitForSingleObject(e, 0)) Sleep(1);
            CHECK(busy_in == was + 1);
            CHECK(shim2("SuspendThread", e, 0) == 0);
            CHECK(WaitForSingleObject(e, 5000) == 0 && GetExitCodeThread(e, &code) && code == 5);
            shim2("ResumeThread", e, 0);
        }
        printf("mean wait for the machine lock: %.2f ms\n", all * 5.0 / f.QuadPart);
        CHECK(all * 5 / f.QuadPart < 3);
        if (held) mach_reacquire(held);
    }

    /* Registers stay in the machine until another thread takes it: each
     * thread finds its own after any number of hand-overs, and after a thread
     * that ended, or was killed, with its registers still there. */
    {
        mach_enter();
        uint32_t esp = g_esp, ebx = g_ebx, esi = g_esi, edi = g_edi, ebp = g_ebp;
        int top0 = x87_depth();
        HANDLE ev[2] = { CreateEventA(NULL, 0, 0, NULL), CreateEventA(NULL, 0, 0, NULL) }, t[2];
        own_t o[2] = { { ev[0], ev[1], 0x10001, 0, 0, 0 }, { ev[1], ev[0], 0x20002, 1, 0, 0 } };
        own_fill(5);
        DWORD t0 = GetTickCount();
        for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, own_thread, &o[i], 0, NULL);
        for (int i = 0; i < 2; i++) CHECK(native32_wait(t[i], 60000) == 0 && !o[i].bad && !o[i].late);
        printf("%d hand-overs of the registers: %lu ms\n", 2 * OWN_TURNS, GetTickCount() - t0);
        CHECK(own_same(5) && g_esp == esp && x87_depth() == top0);
        ResetEvent(ev[0]);
        for (uint32_t i = 0; i < 40; i++) {
            own_fill(i);
            HANDLE e = CreateThread(NULL, 0, own_last, i % 4 == 3 ? ev[0] : NULL, 0, NULL);
            if (i % 4 == 3) {
                CHECK(native32_wait(ev[0], 10000) == 0);
                CHECK(own_same(i) && shim2("TerminateThread", e, 7) == 1);
            }
            uint32_t a[] = {(uint32_t)(uintptr_t)e, (uint32_t)(uintptr_t)ev[1]};
            CHECK((i & 1 ? native32_wait(e, 10000) : call(own_turn, 2, a, &after)) == 0);
            CHECK(own_same(i) && g_esp == esp && x87_depth() == top0);
            CloseHandle(e);
        }
        g_ebx = ebx, g_esi = esi, g_edi = edi, g_ebp = ebp;
        mach_leave();
    }

    /* An MSVC exception frame's landing pad (RECOMP_EH_FRAME): a guest
     * handler's call or jump into the body -- an __except block entered by
     * _except_handler3, here in a frame-pointer-omitted function, whose
     * handlers' ebp is its entry esp -- comes back to it. An address the
     * frame does not list, or another ebp, is not taken. */
    {
        static const uint32_t at[] = { 0x00403010u, 0 };
        static recomp_ehframe_t f;
        memset(&f, 0, sizeof f);
        f.entry_esp = 0x2000, f.func = 0x00403000u, f.off = 0, f.resume_at = at;
        recomp_eh_push(&f);
        CHECK(recomp_eh_jump_hook != NULL);
        g_ebp = 0x2000;
        CHECK(recomp_eh_jump_hook(0x00403020u) == 0);
        g_ebp = 0x2004;
        CHECK(recomp_eh_jump_hook(0x00403010u) == 0);
        g_ebp = 0x2000;
        if (!setjmp(f.jb)) {
            recomp_eh_jump_hook(0x00403010u);
            CHECK(!"recomp_eh_jump returned");
        } else {
            CHECK(f.resume == 0x00403010u && g_cur_func == 0x00403000u);
        }
        recomp_eh_pop(&f);
    }

    /* Code the guest generates: entered with its registers, not the C ABI.
     * Inputs in esi, edi, a stack argument and mm1; outputs in eax, ebx and
     * mm1; `ret 4` pops its argument. ebp is changed and must come back to
     * the guest, not the host. */
    {
        static const uint8_t gen[] = {
            0x89, 0xF0,                     /* mov eax, esi          */
            0x01, 0xF8,                     /* add eax, edi          */
            0x03, 0x44, 0x24, 0x04,         /* add eax, [esp+4]      */
            0x0F, 0x7E, 0xC9,               /* movd ecx, mm1         */
            0x01, 0xC8,                     /* add eax, ecx          */
            0xBB, 0x34, 0x12, 0x00, 0x00,   /* mov ebx, 0x1234       */
            0xBD, 0x78, 0x56, 0x00, 0x00,   /* mov ebp, 0x5678       */
            0x0F, 0xFE, 0xC9,               /* paddd mm1, mm1        */
            0xC2, 0x04, 0x00,               /* ret 4                 */
        };
        uint8_t* code = (uint8_t*)VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        memcpy(code, gen, sizeof gen);
        uint32_t va = (uint32_t)(uintptr_t)code, after, arg = 1000;
        CHECK(!native32_is_generated(va));
        CHECK(recomp_lookup_import(va) != NULL);         /* before: an ordinary native call */
        native32_add_generated(va, 4096);
        CHECK(native32_is_generated(va + 100) && !native32_is_generated(va + 4096));
        uint32_t ebp0 = g_ebp, esp0 = g_esp;
        g_esi = 1; g_edi = 20; g_mm[1] = 300; g_ebx = 0;
        uint32_t eax = call(code, 1, &arg, &after);
        CHECK(eax == 1321);
        CHECK(g_ebx == 0x1234 && g_ebp == 0x5678 && g_mm[1] == 600);
        CHECK(after == esp0);                            /* ret 4: the callee popped its argument */
        g_ebp = ebp0;
        VirtualFree(code, 0, MEM_RELEASE);
    }

    /* native32_headless's child: RedrawWindow(RDW_INVALIDATE | RDW_UPDATENOW) paints at once
     * even where Windows would not (a hidden window here, any window on that desktop). */
    {
        uint32_t codepage_func(const char* name);
        WNDCLASSA wc = { 0 };
        wc.lpfnWndProc = paint_count_proc, wc.lpszClassName = "native32-selftest-paint";
        RegisterClassA(&wc);
        HWND w = CreateWindowA(wc.lpszClassName, "", WS_OVERLAPPED, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        CHECK(w && codepage_func("RedrawWindow") == 0);              /* off outside the child */
        SetEnvironmentVariableA("NATIVE32_HEADLESS", "selftest");
        uint32_t rw = codepage_func("RedrawWindow"), after;
        CHECK(rw && codepage_func("InvalidateRect") && codepage_func("UpdateWindow") == 0);
        uint32_t a[4] = { (uint32_t)(uintptr_t)w, 0, 0, RDW_INVALIDATE | RDW_UPDATENOW };
        g_paints = 0;
        CHECK(rw && call((void*)(uintptr_t)rw, 4, a, &after) && g_paints == 1);
        SetEnvironmentVariableA("NATIVE32_HEADLESS", NULL);
        DestroyWindow(w);
    }

    /* Code page 932 for the guest: "\x93\xfa\x96\x7b" is Shift-JIS for U+65E5 U+672C,
     * whatever the system's ANSI code page is. */
    {
        uint32_t codepage_func(const char* name);
        CHECK(codepage_func("MultiByteToWideChar") == 0);          /* off by default */
        native32_set_codepage(932);
        uint32_t mb = codepage_func("MultiByteToWideChar"), acp = codepage_func("GetACP");
        uint32_t ext = codepage_func("GetTextExtentPoint32A");
        CHECK(mb && acp && ext && codepage_func("lstrlenA") == 0);
        WCHAR w[8] = { 0 };
        uint32_t a[6] = { CP_ACP, 0, (uint32_t)(uintptr_t)"\x93\xfa\x96\x7b", 4,
                          (uint32_t)(uintptr_t)w, 8 }, after;
        CHECK(call((void*)(uintptr_t)mb, 6, a, &after) == 2 && w[0] == 0x65E5 && w[1] == 0x672C);
        CHECK(call((void*)(uintptr_t)acp, 0, a, &after) == 932);
        /* Two DBCS characters measure as two glyphs of the same width, not four bytes. */
        HDC dc = CreateCompatibleDC(NULL);
        HFONT f = CreateFontA(16, 0, 0, 0, 0, 0, 0, 0, SHIFTJIS_CHARSET, 0, 0, 0, FIXED_PITCH, NULL);
        SelectObject(dc, f);
        SIZE one, two;
        uint32_t b[4] = { (uint32_t)(uintptr_t)dc, (uint32_t)(uintptr_t)"\x93\xfa", 2, (uint32_t)(uintptr_t)&one };
        call((void*)(uintptr_t)ext, 4, b, &after);
        b[1] = (uint32_t)(uintptr_t)"\x93\xfa\x96\x7b"; b[2] = 4; b[3] = (uint32_t)(uintptr_t)&two;
        call((void*)(uintptr_t)ext, 4, b, &after);
        CHECK(one.cx > 0 && two.cx == 2 * one.cx);
        DeleteDC(dc);
        DeleteObject(f);
        /* A folder named U+65E5 U+672C: the paths Windows hands back are in 932 too. */
        {
            WCHAR tmp[MAX_PATH], dir[MAX_PATH], old[MAX_PATH];
            char got[MAX_PATH * 2], full[MAX_PATH * 2], *part = NULL;
            GetTempPathW(MAX_PATH, tmp);
            _snwprintf(dir, MAX_PATH, L"%s\x65E5\x672C%lu", tmp, GetCurrentProcessId());
            GetCurrentDirectoryW(MAX_PATH, old);
            CHECK(CreateDirectoryW(dir, NULL) && SetCurrentDirectoryW(dir));
            uint32_t gcd = codepage_func("GetCurrentDirectoryA"), gfp = codepage_func("GetFullPathNameA");
            uint32_t c[2] = { sizeof got, (uint32_t)(uintptr_t)got };
            uint32_t n = call((void*)(uintptr_t)gcd, 2, c, &after);
            CHECK(n == strlen(got) && strstr(got, "\x93\xfa\x96\x7b") != NULL);
            uint32_t d[4] = { (uint32_t)(uintptr_t)"a.txt", sizeof full, (uint32_t)(uintptr_t)full,
                              (uint32_t)(uintptr_t)&part };
            n = call((void*)(uintptr_t)gfp, 4, d, &after);
            CHECK(n == strlen(full) && part && !strcmp(part, "a.txt") && !strncmp(full, got, strlen(got)));
            c[0] = 4;   /* too small: the size needed, NUL included */
            CHECK(call((void*)(uintptr_t)gcd, 2, c, &after) == strlen(got) + 1);
            SetCurrentDirectoryW(old);
            RemoveDirectoryW(dir);
        }
        native32_set_codepage(0);
    }

    /* The palette device: 8 bits with a palette, the static colours, and a
     * realized identity palette's animation in the system palette. */
    {
        uint32_t codepage_func(const char* name);
        native32_palette_device();
        typedef int (WINAPI *caps_t)(HDC, int);
        typedef UINT (WINAPI *sys_t)(HDC, UINT, UINT, LPPALETTEENTRY);
        typedef UINT (WINAPI *real_t)(HDC);
        typedef BOOL (WINAPI *anim_t)(HPALETTE, UINT, UINT, const PALETTEENTRY*);
        caps_t caps = (caps_t)(uintptr_t)codepage_func("GetDeviceCaps");
        sys_t sys = (sys_t)(uintptr_t)codepage_func("GetSystemPaletteEntries");
        real_t real = (real_t)(uintptr_t)codepage_func("RealizePalette");
        anim_t anim = (anim_t)(uintptr_t)codepage_func("AnimatePalette");
        CHECK(caps && sys && real && anim);
        if (caps && sys && real && anim) {
            HDC dc = GetDC(NULL);
            PALETTEENTRY pe[256];
            struct { WORD ver, n; PALETTEENTRY e[256]; } lp = { 0x300, 256 };
            CHECK(caps(dc, BITSPIXEL) == 8 && caps(dc, SIZEPALETTE) == 256 && (caps(dc, RASTERCAPS) & RC_PALETTE));
            CHECK(sys(dc, 0, 256, pe) == 256 && pe[250].peGreen == 255 && pe[250].peRed == 0 && pe[7].peRed == 192);
            for (int i = 10; i < 246; i++) lp.e[i].peRed = (BYTE)i, lp.e[i].peFlags = PC_RESERVED;
            HPALETTE hp = CreatePalette((LOGPALETTE*)&lp), old = SelectPalette(dc, hp, FALSE);
            real(dc);
            CHECK(sys(dc, 100, 1, pe) == 1 && pe[0].peRed == 100);
            PALETTEENTRY to = { 1, 2, 3, PC_RESERVED };
            anim(hp, 100, 1, &to);
            CHECK(sys(dc, 100, 1, pe) == 1 && pe[0].peRed == 1 && pe[0].peGreen == 2 && pe[0].peBlue == 3);
            uint32_t xrgb[256];
            native32_system_palette(xrgb);
            CHECK(xrgb[100] == 0x010203 && xrgb[255] == 0xFFFFFF);
            SelectPalette(dc, old, FALSE);
            DeleteObject(hp);
            ReleaseDC(NULL, dc);
        }
    }

    printf("native32 selftest: %s\n", fails ? "FAILED" : "ok");
    return fails != 0;
}
