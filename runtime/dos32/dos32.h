/*
 * dos32 - a DOS/4GW-style host for lifted 32-bit DOS-extender programs.
 *
 * Lifted with Lifter(dos=True), an LE program's int, in/out, cli/sti and
 * segment loads call into this host (recomp_types.h, "DOS-extender hooks").
 * It provides what DOS/4GW, DOS and the BIOS gave the program: a flat 32-bit
 * address space with conventional memory and the VGA window in it, DPMI
 * (int 31h), DOS files (int 21h), video (int 10h), keyboard (int 16h, IRQ 1,
 * port 60h), mouse (int 33h) and the timer (PIT, IRQ 0).
 *
 * Nothing here draws or plays: the platform layer (the game's host) reads the
 * screen with dos32_frame, and feeds keys and the mouse in. It runs the guest
 * on a thread of its own; dos32_* calls from other threads are safe.
 *
 * docs: pcrecomp docs/DOS32.md
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Code a program loads from a file at run time (a driver), lifted ahead of
 * time with its offset 0 at vbase. size/bytes are the file's. */
#define DOS32_MAX_MODULES 16
typedef struct { uint32_t vbase, size; const uint8_t* bytes; } dos32_module;
/* A module the program does not read in one piece (a C library's buffered reads, a loader that
 * strips a header): give it no bytes, and say from an override of the loader that cfg->modules[m]
 * is now at p. */
void dos32_module_at(int m, uint32_t p);

/* The default interrupt handlers' addresses, one per vector: nothing is stored there. Below 64K as
 * DOS/4GW's are: a program that saves a vector with int 21h 35h and puts it back while it keeps only
 * DX expects EDX's high half to stay 0 (Jagged Alliance's keyboard, in its atexit list). */
#define DOS32_HOSTVEC_VA   0x00000E00u

/* For a flat dispatcher chaining to a saved protected-mode handler.
 * Return its interrupt number, or -1 for any other address. */
static inline int dos32_default_vector(uint32_t va) {
    uint32_t n = va - DOS32_HOSTVEC_VA;
    return n < 256 ? (int)n : -1;
}

/* An optional interrupt service runs for direct interrupts and DPMI real-mode
 * calls alike. Return nonzero to supply the result, zero for the usual host. */
typedef struct {
    uint32_t eax, ebx, ecx, edx, esi, edi, ebp, flags;
    uint16_t ds, es;
    int rm;     /* real-mode pointers use segment:offset */
} dos32_regs;

int dos32_selector_limit(uint16_t selector, uint32_t* limit);

typedef struct {
    const char* root;      /* host folder that is drive C: */
    const char* overlay;   /* optional: a folder laid over root for files opened
                            * read-only (mods); same layout, missing files fall
                            * through to root */
    const char* cwd;       /* DOS current directory, e.g. "\\GAME" */
    const char* progname;  /* DOS path of the program, e.g. "C:\\GAME\\MAIN.EXE" */
    const char* args;      /* command tail, without the program name */
    const uint8_t* image;  /* the relocated LE image (tools/le/le_parse.py) */
    uint32_t image_base, image_size, entry, stack;
    int log;               /* 1: log every int and unknown port to stderr */
    /* optional: the program's dispatch table (sorted by address), for a host
     * that links more than one lifted program; NULL = recomp_dispatch_table */
    const void* dispatch;  /* const recomp_dispatch_entry_t* */
    uint32_t dispatch_count;
    const dos32_module* modules;   /* optional, see dos32_module */
    int module_count;
    const char* cd;        /* optional: host folder with the game disc's files, seen as D:
                            * (MSCDEX's drive), read-only. NULL: D: is root, like every drive */
    int mouse_confine;     /* 1: int 33h 7/8 keep an absolute pointer inside their range, as a real
                            * driver; 0: the screen maps onto the range */
    const char* env;       /* optional: one more environment string, "BLASTER=A220 I5 D1" (the
                            * whole environment must fit in 128 bytes) */
    const char* cd_label;  /* optional: the disc's volume label, which int 21h 4Eh finds on D: when asked
                            * for one (CX=8). NULL: such a search finds the first file, as before */
    int (*interrupt)(int vector, dos32_regs* regs);
    int planar_vga;       /* 1: use latched A000 byte helpers for mode 12h */
    /* Optional replay source for port 40h. Sample on each read instead
     * of latching the count. A counter 0 command restarts the byte pair. */
    uint8_t (*pit_read)(double seconds, uint32_t divisor, int second_byte);
    uint16_t conv_segment; /* first DPMI 0100h paragraph, 0 for the usual 0800h */
} dos32_config;

/* Map guest memory, load the image, and run the program to its exit on the
 * calling thread. Returns the program's exit code. A host may call it again
 * afterwards, with the same program or another (DOS ran one, then the next):
 * each run starts on a fresh machine, with the guest clock running on. */
int dos32_run(const dos32_config* cfg);

/* One VESA mode of the host's own size, as mode 0x17F (8-bit, banked or
 * linear, like the standard ones): for a host that has a program draw at a
 * size of its choosing. Up to 4 MB of pixels; 0x0 takes it away again. */
void dos32_vesa_custom(int w, int h);

/* The host file a DOS path names, as the program's own opens find it (the
 * drive letter dropped, relative to the current directory, under root). For
 * host code that reads a program's files: a sound driver's data. */
void dos32_host_path(const char* dos, char* out, size_t n);

/* Guest memory, for the platform layer (game-specific readers, mods). */
uint8_t* dos32_mem(uint32_t va);

/* The screen as 0x00RRGGBB pixels, at most maxw*maxh. Returns 0 while the
 * program is still in a text mode. Safe from any thread (it may tear). */
int dos32_frame(uint32_t* out, int maxw, int maxh, int* w, int* h);
int dos32_video_mode(void);
/* The 256 colours dos32_frame draws with now, 0x00RRGGBB: for a host that draws more of a
 * program's own picture than the program shows. */
void dos32_palette(uint32_t pal[256]);

/* Input from the platform layer. scancode is a set-1 make code; extended
 * keys carry 0xE0 in bits 8-15. Mouse position is in screen pixels. */
void dos32_key(int scancode, int down);
void dos32_mouse(int x, int y, int buttons);
/* The mouse as relative motion (screen pixels, fractions kept): what a game
 * that reads motion and moves the cursor itself (int 33h AX=04h) needs, and
 * what keeps working at the edge of the screen. The host captures the
 * pointer to feed it. dos32_mouse switches back to absolute. */
void dos32_mouse_move(double dx, double dy, int buttons);

/* The game port (201h): stick n (0 or 1; buttons bits 0 and 1) as it is now, x and y -1..1 with y
 * down. A write to the port starts each axis's one-shot, which ends after 24 us (left, up) to
 * 1.12 ms (right, down), as the 100k sticks of the time: the program times it itself, in a loop or
 * from its timer's ticks. A stick not connected never ends its one-shots, as an empty port. Until
 * the first call the port reads as it did without this (0xF0). */
void dos32_joystick(int n, int connected, double x, double y, int buttons);

/* Pace: the guest thread calls this between frames when it waits on the
 * retrace; the platform layer may set it to throttle or to speed up. */
extern double dos32_speed;        /* 1.0 = the PIT runs at its real rate */
extern volatile int dos32_quit;   /* set to ask the program to stop */
/* Seconds each keyboard poll (int 21h AH=0Bh) takes; 0 (default) = none.
 * Paces a program whose loop runs as fast as the CPU between polls. */
extern double dos32_kbhit_idle;

/* Wait `seconds` of real time on the guest thread, still delivering timer,
 * keyboard and mouse interrupts: how a host paces a program that ran flat
 * out on the CPUs of its day. */
void dos32_idle(double seconds);

/* The DPMI heap (int 31h 0501h), for a host that needs to hold memory back
 * from a program that grabs all it can. 0 if there is none. */
uint32_t dos32_heap_alloc(uint32_t bytes);
void     dos32_heap_free(uint32_t va);

/* Virtual clock: guest time moves only by dos32_advance (and a fixed sliver
 * per read), never by the host's clock. For reproducible headless runs. */
extern int dos32_virtual_clock;
void dos32_advance(double seconds);
double dos32_time(void);          /* guest time now, in seconds; reading it does not move it */

/* Save states: the whole machine to a file and back (about 8 MB for a game
 * that grabbed 64 MB, as all-zero pages are left out). Call both on the guest
 * thread, from the same function of a host hook the program calls every frame:
 * lifted code runs on the host's own call stack, so a state only loads where
 * it was saved. `where` names the hook; a load also needs the host's stack
 * depth and the guest's stack pointer to match. Returns 0; -1 for a missing,
 * foreign or unwritable file; -2 for a state saved somewhere else (nothing is
 * changed). */
int dos32_state_save(const char* path, uint32_t where);
int dos32_state_load(const char* path, uint32_t where);

/* CD audio for MSCDEX's play requests. The host gives the disc's tracks as
 * sector counts (track 1 first, the data track; the rest audio, 2352 bytes a
 * sector), and plays what the program asks for: from `offset` sectors into
 * `track` (1-based), `count` sectors; track 0 stops. Called on the guest
 * thread. NULL plays nothing (the program still sees the disc playing). */
void dos32_cd_tracks(int n, const uint32_t* sectors);
extern void (*dos32_cd_play)(int track, uint32_t offset, uint32_t count);

/* The CD's volume, 0 to 255 for the left and the right output, when the program sets it. NULL: let be. */
extern void (*dos32_cd_volume)(int left, int right);

/* Called on the guest thread where interrupts are delivered (interrupts on,
 * none in progress), as often as the timer's: for host work that calls back
 * into the program, as a sound driver's interrupt would. May be NULL. */
extern void (*dos32_on_poll)(void);

/* A device's interrupt request, IRQ n (0-15), from host code on the guest
 * thread (dos32_on_poll): the program's handler runs now. 1 if it ran; 0 if
 * it can't yet (interrupts off, the line masked at the PIC, one in progress);
 * -1 if the program has no handler for it. */
int dos32_irq(int n);

/* A call or jump to an address with no lifted code: the host may name a function for it (NULL:
 * there is none). For code the program writes itself (compiled sprites): the function gets the
 * registers in g_*, with the return address on the guest stack, and runs the bytes as it can. */
extern void (*(*dos32_code_at)(uint32_t va))(void);

/* Real-mode code beside the program: a loader or a sound driver that stays resident and is called
 * through an interrupt (Extreme Pinball's, lifted with lift16). The host runs it on a 16-bit CPU of
 * its own over the same low memory (dos32_mem(0)); these are the two ways across.
 * dos32_rmregs is DPMI's real-mode call structure. */
#pragma pack(push, 1)
typedef struct {
    uint32_t edi, esi, ebp, reserved, ebx, edx, ecx, eax;
    uint16_t flags, es, ds, fs, gs, ip, cs, sp, ss;
} dos32_rmregs;
#pragma pack(pop)
/* int n from real mode: DOS and the BIOS answer it here (segment:offset pointers). */
void dos32_real_int(int n, dos32_rmregs* r);
/* The program simulates real-mode int n (int 31h 0300h; r is its structure, in guest memory), or
 * a device's interrupt came that it has no handler for (r NULL, n its vector). 1 if real-mode code
 * took it; 0 leaves it to DOS and the BIOS. May be NULL. */
extern int (*dos32_on_real_int)(int n, dos32_rmregs* r);

/* Ports an emulated device takes (sb.c): called for every port dos32 does not
 * answer itself; 1 if the port was the device's. May be NULL. */
extern int (*dos32_port_in)(uint32_t port, uint8_t* v);
extern int (*dos32_port_out)(uint32_t port, uint8_t v);

/* A cdecl call into the program, from host code on the guest thread (an
 * override, or dos32_on_poll): `n` dword arguments; returns its eax. The
 * registers are as they were after. */
uint32_t dos32_call(uint32_t va, int n, const uint32_t* args);

/* int 21h 4Bh: the program runs another (a DOS path and its command tail,
 * e.g. "C:\COMMAND.COM", "/c intro"). The host runs it and returns its exit
 * code, or -1 for "not found". NULL: every exec fails. */
extern int (*dos32_on_exec)(const char* path, const char* tail);

void dos32_vga_dump(void);   /* debug: the VGA state on stdout */

/* Called on the guest thread at every retrace the program waits for:
 * frame capture for --record, scripted input. May be NULL. */
extern void (*dos32_on_retrace)(void);

#ifdef __cplusplus
}
#endif
