/*
 * win32hle: a portable, *implemented* Win32-subset for recomp32 (global-register
 * model) lifted code. Where native32/ forwards a guest's imports to the real
 * Win32 API (and so only runs on Windows), win32hle answers them itself, on top
 * of libc / POSIX / SDL2, so a lifted Win32 program runs on Linux (or anywhere
 * SDL2 builds). It is the Win32 counterpart of runtime/nextstep/, which already
 * hosts recomp32 code on a non-Windows libsys HLE.
 *
 * The whole layer rests on native32's shim ABI, which needs no inline asm:
 *
 *   An import is a `recomp_func_t` (void(void)) run *inside* the lifted model.
 *   When it is entered, `g_esp` points at [ret][arg0][arg1]...; the shim reads
 *   its stdcall arguments with A32/APTR/ASTR, does the work against libc/SDL2,
 *   returns a value with RET/RETP, and that macro pops `ret + argc*4` (stdcall).
 *
 * Because every import is our own C, native -> guest calls (a WndProc, a thread
 * start) are made explicitly with hle_call_guest(); there is no non-executable
 * .text and no exec-fault trampoline. That is the one thing that makes this
 * portable where native32 is not.
 *
 * The host (host_lite.c) owns the register file, the machine lock, the per-thread
 * TIB (g_fs_base), and recomp_lookup_import(); win32hle registers its shims with
 * it. A real game additionally needs a PE loader to map the image's data and
 * resources at their VAs; that is separate (see ROADMAP) and not needed to
 * exercise the shim layer.  MSVC x86 and gcc/clang -m32 both build this.
 */
#ifndef WIN32HLE_H
#define WIN32HLE_H

#include <stdint.h>
#include <stddef.h>
#include "recomp_types.h"   /* g_eax, g_esp, MEM*, recomp_func_t, the dispatch contract */

/* ---- the Win32 ABI, portably ----
 * Win32 is 32-bit stdcall. HANDLE/HWND/HDC are uint32_t; a guest pointer is a
 * guest address (VA), which hle_ptr turns into a host pointer. */
typedef uint32_t win_handle;   /* HANDLE/HWND/HDC/HMODULE/HBITMAP... */

/* ---- guest addresses and host pointers ----
 * With RECOMP_FLAT_MEMORY (a 32-bit host) a VA is a host address. Without it
 * (a 64-bit host: macOS on arm64, Linux x86-64) the guest's 4 GB is one block
 * at g_mem_base (guest_mem.c), and a VA is an offset into it. hle_ptr and
 * hle_va convert either way; guest NULL is host NULL. Anything the guest is
 * handed an address of must live in that block: allocate it with hle_alloc,
 * hle_vm_reserve or hle_scratch, never malloc or the host's stack. */
#if defined(RECOMP_FLAT_MEMORY) || UINTPTR_MAX == 0xFFFFFFFFu
#define HLE_FLAT 1                                /* any 32-bit host: g_mem_base is 0 */
static inline void    *hle_ptr(uint32_t va)   { return (void *)(uintptr_t)va; }
static inline uint32_t hle_va(const void *p)  { return (uint32_t)(uintptr_t)p; }
#else
uint32_t hle_va_bad(const void *p);            /* fatal: a host pointer handed to the guest */
static inline void *hle_ptr(uint32_t va) { return va ? (void *)ADDR(va) : NULL; }
static inline uint32_t hle_va(const void *p) {
    if (!p) return 0;
    uintptr_t off = (uintptr_t)p - (uintptr_t)g_mem_base;
    return (uint64_t)off >> 32 ? hle_va_bad(p) : (uint32_t)off;
}
#endif

/* Stdcall argument access from inside a shim. g_esp -> [ret][arg0][arg1]...,
 * so argument i (0-based) is at g_esp + 4 + 4*i. */
static inline uint32_t hle_a32(int i) {
    return MEM32(g_esp + 4u + 4u * (uint32_t)i);
}
#define A32(i)   hle_a32(i)                       /* arg i as uint32_t */
#define APTR(i)  hle_ptr(hle_a32(i))              /* arg i as a pointer */
#define ASTR(i)  ((char *)hle_ptr(hle_a32(i)))    /* arg i as a char*  */

/* Return from a stdcall shim: set eax and pop ret + argc args. Every shim ends
 * in exactly one of these; the argc is the callee's own purge. */
#define RET(eax, argc)   do { g_eax = (uint32_t)(eax); g_esp += 4u + 4u * (uint32_t)(argc); return; } while (0)
#define RETV(argc)       RET(0, argc)                       /* void-returning (eax undefined) */
#define RETP(ptr, argc)  RET(hle_va(ptr), argc)

/* ---- guest memory (guest_mem.c) ----
 * Pages: a reservation at va (0: anywhere), zero-filled, 0 on failure. */
void     hle_mem_init(void);                            /* map the guest block; idempotent */
uint32_t hle_vm_reserve(uint32_t va, uint32_t size);
void     hle_vm_release(uint32_t va, uint32_t size);
/* 1 if all of [va, va+n) is reserved guest memory a read will not fault on
 * (based); on a flat host, any address above page zero. */
int      hle_vm_readable(uint32_t va, uint32_t n);
void     hle_vm_zero(uint32_t va, uint32_t size);       /* decommit: reads as zero again */
/* The heap every Heap/Local/Global block comes from: a 16-byte header before
 * each block holds its size. */
void    *hle_heap_alloc(uint32_t n, int zero);
void    *hle_heap_realloc(void *p, uint32_t n, int zero);
void     hle_heap_free(void *p);
int      hle_heap_ok(const void *p);                    /* one of this heap's blocks */
uint32_t hle_heap_size(const void *p);
void     hle_heap_resize(void *p, uint32_t n);          /* shrink in place (the header's size) */
uint32_t hle_guest_strdup(const char *s);               /* a heap copy, for a host string the guest keeps */
/* This thread's scratch in guest memory, for a structure handed to the guest
 * for the length of one call (a CREATESTRUCT, a QueryInterface's out pointer).
 * Last in, first out: take a mark, allocate, release to the mark. */
uint32_t hle_scratch_mark(void);
uint32_t hle_scratch(uint32_t n);                       /* zeroed, 16-byte aligned */
uint32_t hle_scratch_copy(const void *src, uint32_t n);
void     hle_scratch_release(uint32_t mark);
/* printf with a guest format's arguments read from guest memory at args
 * (wsprintfA, a game's debug printf): %s is a VA. Returns the length. */
int      hle_guest_format(char *out, size_t n, const char *fmt, uint32_t args);
/* A guest address for a host string that may already be one (an argument), or
 * an atom (below 64 KB, passed as is); otherwise a copy in this thread's
 * scratch, good until the caller releases its mark. */
uint32_t hle_guest_str_or_atom(const char *s);

/* ---- shim registry ----
 * A shim is named by the Win32 symbol it answers. The host assigns each a
 * synthetic VA at registration and resolves that VA in recomp_lookup_import.
 * A real bind walks the guest IAT and writes these VAs into it; the selftest
 * (and any direct caller) uses hle_resolve() to get one by name. */
typedef struct { const char *name; recomp_func_t fn; } win32hle_shim;

/* Register a NULL-terminated array of shims. Called once per module at startup
 * (kernel32, user32, gdi32, ... each export one). Returns the count added. */
int  win32hle_register(const win32hle_shim *shims);

/* Synthetic VA for a registered shim, or 0 if unknown. */
uint32_t hle_resolve(const char *name);

/* Like hle_resolve, but registers a self-naming "unimplemented" stub for an
 * unknown name and returns its VA (used as the resolver for a permissive bind,
 * so an unresolved import aborts with its name when first called, not at bind). */
uint32_t hle_resolve_or_stub(const char *name);

/* Human name for a synthetic shim VA (for traces/faults), or NULL. */
const char *hle_name(uint32_t va);
/* called when guest memory runs out (the heap or pages): a host's log may
 * want to know */
extern void (*hle_on_alloc_fail)(const char *what, uint32_t n);
/* based hosts: where "anywhere" guest reservations stop (0x7F000000, as for a
 * program that is not large-address-aware; up to 0xFFF00000) */
extern uint32_t hle_vm_any_hi;
/* Per-import time spent (ns) on the main thread (hle_mark_main_thread),
 * indexed like registration order, once hle_shim_timing is set;
 * hle_in_shim_main is the import that thread runs now, -1 in guest code. */
extern int hle_shim_timing;
extern uint64_t hle_shim_ns_main[];
extern volatile int hle_in_shim_main;
int hle_shim_total(void);
const char *hle_shim_name_at(int i);
void hle_mark_main_thread(void);
uint64_t hle_mono_ns(void);                      /* CLOCK_MONOTONIC in ns */
/* short spans, cheaply: hle_ticks_ns(hle_ticks() - t0) is ns. A host calls
 * hle_tsc_calibrate once at start (it waits 20 ms) and may call it again (it
 * refines the scale); before that, ticks are ns. */
uint64_t hle_ticks(void);
uint64_t hle_ticks_ns(uint64_t ticks);
void hle_tsc_calibrate(void);

/* ---- native -> guest ----
 * Run a lifted function (window proc, dialog proc, thread start, timer) from
 * HLE C, pushing `nargs` stdcall args. Returns the guest's eax. Takes the
 * machine lock around the call; nests, so a shim may call it while itself
 * running inside the lifted model. */
uint32_t hle_call_guest(uint32_t va, int nargs, const uint32_t *args);

/* ---- the machine lock ----
 * One lock serialises the global register file. A thread holds it while
 * running lifted code; hle_call_guest takes it, and a host driving lifted
 * code from its own thread must bracket that with these. Nests per thread. */
void  mach_enter(void);
void  mach_leave(void);
/* Inside a shim: give the machine up around a blocking wait, registers saved
 * (begin), and take it back (end). Between them, touch no guest state. */
void  hle_block_begin(void);
void  hle_block_end(void);
/* Inside a shim: hand the machine to a waiting thread, if any. */
void  hle_yield(void);

/* ---- user32 message queue, host-callable ----
 * So the optional SDL present/input layer can inject translated events, and a
 * host can drive the queue, without user32 depending on SDL. */
void     hle_post_message(uint32_t hwnd, uint32_t message, uint32_t wParam, uint32_t lParam);
int      hle_msg_pop(uint32_t *message, uint32_t *wParam, uint32_t *lParam);  /* 1 if one popped */
uint32_t hle_first_hwnd(void);           /* the first created window, or 0 */
void     hle_set_pump_hook(void (*fn)(void)); /* called when the queue is empty (present layer) */
/* The window manager's host side (user32.c): the screen size (the display
 * mode), input as a mouse and keyboard would give it, and what is where. */
void     hle_set_screen_size(int w, int h);
/* LoadImageA(IMAGE_BITMAP, LR_LOADFROMFILE): return NULL and set last error
 * on failure. Off by default for programs that rely on placeholder handles. */
void     hle_set_strict_bitmap_files(int enabled);
void     hle_input_mouse(uint32_t message, int screen_x, int screen_y);   /* WM_MOUSEMOVE, WM_LBUTTONDOWN, ... */
void     hle_input_key(int down, uint32_t vk, uint32_t scan);  /* set-1 code, plus 0x100 for an extended key */
void     hle_input_cursor(int screen_x, int screen_y);                    /* GetCursorPos, without a message */
void     hle_input_key_state(uint32_t vk, int down);                      /* GetKeyState, without a message */
void     hle_input_position(int *screen_x, int *screen_y);                /* where the cursor is */
void     hle_input_motion(int dx, int dy);                                /* a relative mouse moved: the cursor stops at the screen's edge, the count does not */
void     hle_input_wheel(int delta);                                      /* the wheel turned: WHEEL_DELTA (120) a notch, away from the user positive */
int      hle_input_wheel_total(void);                                     /* the wheel's turning so far (DirectInput's z axis) */
/* A game controller, as the host reads it (an Xbox-style pad, from SDL's
 * GameController): DirectInput shows it as Windows shows an Xbox 360
 * controller (dinput.c). The host sets it at each poll, holding the machine;
 * connected 0 when there is none. */
enum { HLE_PAD_A = 1, HLE_PAD_B = 2, HLE_PAD_X = 4, HLE_PAD_Y = 8, HLE_PAD_LB = 16, HLE_PAD_RB = 32,
       HLE_PAD_BACK = 64, HLE_PAD_START = 128, HLE_PAD_LS = 256, HLE_PAD_RS = 512,
       HLE_PAD_UP = 1024, HLE_PAD_DOWN = 2048, HLE_PAD_LEFT = 4096, HLE_PAD_RIGHT = 8192 };
typedef struct {
    int connected;
    char name[64];
    int16_t lx, ly, rx, ry;                  /* the sticks, -32768..32767, right and down positive */
    uint8_t lt, rt;                          /* the triggers, 0..255 */
    uint16_t buttons;                        /* HLE_PAD_* */
} hle_pad_t;
void     hle_input_pad(const hle_pad_t *pad);
void     hle_input_raw(int *x, int *y);                                   /* the mouse's movement so far, edges or not (DirectInput's relative axes) */
extern void (*hle_input_relative_hook)(int on);                           /* a game holds the mouse for its movement alone (an exclusive DirectInput mouse) */
void     hle_dinput_relative_shared(int on);                              /* ...a non-exclusive one too: a game that draws its own cursor */
uint8_t  hle_input_vk(uint32_t vk);                                       /* a key or button's state: bit 7 down */
extern void (*hle_input_hook)(void);                                      /* after hle_input_mouse/_key: the state changed */
uint32_t hle_window_at(int screen_x, int screen_y, int *client_x, int *client_y);
uint32_t hle_focus_window(void);
uint32_t hle_send(uint32_t hwnd, uint32_t msg, uint32_t wParam, uint32_t lParam);   /* SendMessageA */
extern void (*hle_dialog_hook)(uint32_t hwnd, uint32_t resource_id);   /* a dialog made from a resource */
extern void (*hle_cursor_hook)(int x, int y);                          /* the guest moved the cursor */
/* GL mode: set hle_screen_gl before hle_screen_open (1 OpenGL, 2 Vulkan) and
 * the window is made for that API with no SDL renderer; the host's 3D layer
 * draws into it (hle_screen_sdl_window) and says where its picture lies
 * (hle_screen_gl_picture: source size, then the rectangle in drawable
 * pixels), so the mouse maps onto the game's coordinates. */
extern int hle_screen_gl;
struct SDL_Window *hle_screen_sdl_window(void);
void hle_screen_gl_picture(int src_w, int src_h, int x, int y, int w, int h);
/* A cursor from the guest's resources (LoadCursorA), 32x32 monochrome, rows top-down. */
typedef struct { uint32_t handle; int hot_x, hot_y; uint8_t and_mask[128], xor_mask[128]; } hle_cursor_image_t;
const hle_cursor_image_t *hle_cursor_image(uint32_t handle);   /* NULL: not one of those (show the system arrow) */
uint32_t hle_current_cursor(void);                              /* the last SetCursor; 0 if none */
int      hle_cursor_shown(void);                                /* ShowCursor's count is not negative */
extern void (*hle_proc_hook)(uint32_t hwnd, uint32_t msg, uint32_t wParam, uint32_t lParam);   /* every message delivered */
extern uint32_t (*hle_proc_filter)(uint32_t hwnd, uint32_t msg, uint32_t wParam, uint32_t lParam);   /* returns the lParam to deliver */
extern volatile int hle_lbutton_reads;   /* GetKeyState/GetAsyncKeyState(VK_LBUTTON) calls so far */
int         hle_is_window(uint32_t h);
int         hle_window_screen_rect(uint32_t h, int *l, int *t, int *r, int *b);
const char *hle_window_class(uint32_t h);
uint32_t    hle_window_parent(uint32_t h);
uint32_t    hle_window_style(uint32_t h);
uint32_t    hle_dialog_item(uint32_t dlg, uint32_t id);
void        hle_queue_dump(void);              /* the queue, to stderr */

/* ---- gdi32 framebuffer, host-callable ---- */
void            hle_gdi_set_target(uint32_t *pixels, int w, int h); /* the blit destination */
const uint32_t *hle_gdi_framebuffer(int *w, int *h);                /* what present shows */

/* ---- optional SDL2 present/input layer (present.c) ----
 * Shows the gdi32 framebuffer in a window and turns SDL input into WM_*
 * messages. Separate from everything above so the core stays headless and
 * SDL-free; link it only when you want a visible window. */
int   hle_present_open(const char *title, int w, int h);   /* 0 on success */
void  hle_present_frame(const uint32_t *fb);                /* blit a w*h ARGB frame */
void  hle_present_pump(void);                               /* SDL events -> WM_* */
void  hle_present_step(void);                               /* pump + show one frame + yield */
void  hle_present_enable(void);                             /* wire present_step as the pump hook */
void  hle_present_close(void);

/* ---- kernel object handles (host_lite.c) ----
 * Typed: hle_handle_obj(h, type) is NULL for a handle of another type (type 0
 * takes any). CloseHandle calls the type's closer. */
enum { HLE_H_FILE = 1, HLE_H_FIND, HLE_H_EVENT, HLE_H_MUTEX, HLE_H_THREAD, HLE_H_SEMAPHORE,
       HLE_H_REGKEY, HLE_H_SOCKET, HLE_H_OTHER, HLE_H_MAPPING, HLE_H_MMIO, HLE_H_LOCAL };
uint32_t hle_handle_alloc(int type, void *obj);       /* 0 when the table is full */
void    *hle_handle_obj(uint32_t h, int type);
int      hle_handle_type(uint32_t h);
int      hle_handle_close(uint32_t h);                /* 1 if it was a handle */
void     hle_handle_set_closer(int type, void (*fn)(void *));

/* ---- paths (hle_path.c) ----
 * Guest (Windows) paths to host paths: drive letters map to host directories
 * (Z: is /), either slash separates, and components match without case.
 * hle_host_path returns 1 when the path exists. */
void hle_set_drive(char letter, const char *host_root);
int  hle_host_path(const char *guest, char *out, size_t n);
/* A mod's folder over the game's: reads look in overlay first, writes go
 * there, directory listings show both (hle_path.c). NULL turns it off. */
void hle_set_overlay(const char *base, const char *overlay);
/* The executable's static TLS (IMAGE_TLS_DIRECTORY: AddressOfIndex,
 * StartAddressOfRawData, EndAddressOfRawData, SizeOfZeroFill): from then on
 * every thread's TIB has fs:[0x2C] pointing at its own copy, in slot 0.
 * Call it once, after mapping the module and before starting threads. TLS
 * callbacks are the caller's to run. */
void hle_set_static_tls(uint32_t index_va, uint32_t start, uint32_t end, uint32_t zero_fill);
int  hle_overlay_of(const char *host, char *out, size_t n);       /* -1: not under base; else whether it exists there */
int  hle_host_path_for_write(const char *guest, char *out, size_t n, int keep);
int  hle_host_path_base(const char *guest, char *out, size_t n);  /* ignoring the overlay */
void hle_guest_path(const char *host, char *out, size_t n);
void hle_path_changed(void);          /* a file was made, removed or renamed: the kept directory listings go */

/* ---- host services a shim may need (kernel32.c) ---- */
void  hle_set_last_error(uint32_t code);           /* what GetLastError answers next */
uint32_t hle_get_last_error(void);
void  hle_set_command_line(const char *cmdline);   /* what GetCommandLineA answers */
extern void (*hle_on_exit)(int code);              /* run by ExitProcess before the process goes */
void  hle_exit(int code);                          /* flush and leave, once */
uint32_t hle_thread_id(void);                      /* GetCurrentThreadId's answer for this thread */
int   hle_thread_done(uint32_t h);                 /* a CreateThread handle's thread has ended */
uint32_t hle_thread_id_new(void);                  /* an id for a thread about to start (CreateThread's) */
void     hle_thread_id_adopt(uint32_t tid);        /* that thread, first thing: this is its id */
uint32_t hle_ticks_ms(void);                       /* GetTickCount, timeGetTime: 10 to 80 minutes at the start */
void *hle_alloc(uint32_t n);                       /* a zeroed heap block (HeapFree-able), in guest memory */
void  hle_free(void *p);
void  hle_enter_cs(uint32_t cs);                   /* a guest CRITICAL_SECTION */
void  hle_leave_cs(uint32_t cs);
uint32_t hle_wait(int n, const uint32_t *handles, int all, uint32_t timeout_ms);  /* WaitForMultipleObjects */
extern int (*hle_wait_hook)(uint32_t h);           /* a host's own waitable: 1 ready, 0 not, -1 not mine */
void  hle_set_event(uint32_t h);                    /* SetEvent, under the machine */
int   hle_filetrace(void);                         /* HLE_FILETRACE=1: log file opens */
void  hle_set_module_path(const char *real_path);  /* real image path -> GetModuleFileNameA */
int   hle_exe_path(char *out, size_t n);           /* this program's own path (the host's, not the guest's); 0 if unknown */

/* ---- modules and resources (module.c) ----
 * The host adds its main image (main_image 1); LoadLibraryA adds DLLs. A
 * NULL module is the main image. */
int      hle_module_add(const char *guest_path, uint32_t base, uint32_t rsrc_rva, uint32_t rsrc_size, int main_image);
/* PE resource lookups in all modules: exact LANGID, neutral sublanguage,
 * language-neutral, same primary language, then directory order.
 * Zero restores the default (first entry). Does not set the guest locale. */
void     hle_set_resource_language(uint16_t langid);
uint32_t hle_find_resource(uint32_t hmod, uint32_t name, uint32_t type);   /* HRSRC, or 0 */
uint32_t hle_first_resource(uint32_t hmod, uint32_t type);                /* the first of a type: HRSRC, or 0 */
/* The main EXE's own icon, from its first icon group: the largest DIB image
 * as RGBA rows (malloc'd; free it), 0 if none; the largest PNG image as
 * stored, NULL if none. */
int hle_main_icon_rgba(uint8_t **rgba, int *w, int *h);
const uint8_t *hle_main_icon_png(uint32_t *size);
uint32_t hle_resource_data(uint32_t hmod, uint32_t hrsrc, uint32_t *size); /* its bytes' VA */
int      hle_load_string(uint32_t hmod, uint32_t id, char *buf, int n);
uint32_t hle_dialog_resource_id(uint32_t tmpl);   /* the RT_DIALOG id a template came from, or 0 */
void  hle_fatal(const char *fmt, ...);   /* print + abort: an unimplemented path */
extern int win32hle_trace;
extern const char *g_cur_import;          /* the last import entered (fault reports) */               /* env SC2K/HLE trace: one line per shim call */

/* Each module's shim table (defined in its .c, registered by the host). */
extern const win32hle_shim win32hle_kernel32[];
extern const win32hle_shim win32hle_kernel32_ext[];   /* file I/O, Global*, .ini */
extern const win32hle_shim win32hle_kernel32_crt[];   /* CRT startup -> WinMain */
extern const win32hle_shim win32hle_module[];         /* modules, resources, current directory */
extern const win32hle_shim win32hle_eh32[];           /* _CxxThrowException: guest C++ exceptions (eh32.c) */
/* _CxxThrowException as a shim: dispatched to the guest's own catch blocks. */
void hle_eh_throw(void);
void hle_eh_raise(uint32_t n, uint32_t args);          /* RaiseException(0xE06D7363): a throw by a C runtime in the exe */
extern const win32hle_shim win32hle_gdi32[];
extern const win32hle_shim win32hle_gdidc[];          /* DCs, fonts, text (SDL2_ttf) */
/* Optional 256-colour display (default: truecolour). The current system
 * palette is 256 PALETTEENTRYs, R,G,B,0 in memory, or NULL when disabled. */
void     hle_set_palette_device(int enabled);
const uint32_t *hle_gdi_system_palette(void);
uint32_t hle_gdi_surface_dc(uint8_t *px, int w, int h, int pitch, int bpp);   /* a DC drawing into those pixels */
/* A GDI game's screen: the pixels its window DCs (GetDC, BeginPaint) draw
 * into, at the display mode's size; screen.c shows them when there is no
 * DirectDraw primary. seq changes when they may have. */
void     hle_gdi_window_surface(uint8_t *px, int w, int h, int pitch, int bpp);
uint32_t hle_gdi_window_dc(void);
int      hle_gdi_window_frame(const uint8_t **px, int *w, int *h, int *pitch, int *bpp, unsigned *seq);
void     hle_gdi_window_touched(void);                /* drawn into directly (a movie): show it */
void     hle_gdi_window_changed(void);                /* ...drawn into, and the host shows it (hle_screen_flip) */
extern void (*hle_gdi_window_hook)(void);              /* called after a blit to it: screen.c presents */
/* A DIB section's bitmap (gdi32.c's CreateDIBSection): bottom-up unless topdown. */
uint32_t hle_gdi_dib_section(const uint8_t *bmi, uint32_t **bits);   /* CreateDIBSection from the host side */
uint32_t hle_gdi_make_dib(int w, int h, int bpp, uint8_t *bits, int topdown, const uint32_t *ctab, int ncolors, int is555);
void     hle_gdi_release_dc(uint32_t hdc);
extern const win32hle_shim win32hle_user32[];
extern const win32hle_shim win32hle_winmm[];
extern const win32hle_shim win32hle_lz32[];          /* LZOpenFileA & co: SZDD expanded in memory (lz32.c) */
extern const win32hle_shim win32hle_wsock32[];        /* by name and by ordinal */
extern void (*hle_ws_broadcast_hook)(int fd, const void *buf, uint32_t len, unsigned port);   /* after a guest's broadcast sendto */
void hle_ws_poll(void);                                /* the pump: WSAAsyncSelect notifications */
extern const win32hle_shim win32hle_ole32[];          /* OLE32 + OLEAUT32 */
extern const win32hle_shim win32hle_storage[];        /* structured storage: compound files */
extern const win32hle_shim win32hle_dsound[];         /* DirectSound on SDL audio (dsound.c) */
extern const win32hle_shim win32hle_ddraw[];          /* DirectDraw in software (ddraw.c) */
extern const win32hle_shim win32hle_dinput[];         /* DirectInput: the system mouse and keyboard (dinput.c) */
/* The primary surface, for a presenter: 0 until there is one. seq changes
 * when its pixels or palette may have. */
int  hle_dd_frame(const uint8_t **px, int *w, int *h, int *pitch, int *bpp, const uint32_t **palette, unsigned *seq);
void hle_dd_mode(int *w, int *h, int *bpp);
void hle_dd_touch(void);                 /* the host wrote the primary: mark it as a guest blit would */
extern void (*hle_dd_primary_hook)(void);            /* the primary's pixels or palette changed (a blit, an Unlock, a Flip) */
int  hle_dd_flipping(void);                          /* 1 inside that hook for a Flip: a frame to show, each one */
int  hle_dd_surface_pixels(uint32_t obj, uint8_t **px, int *w, int *h, int *pitch, int *bpp);   /* 0: not a surface */
void hle_dsound_set_master(float gain);              /* 0 mutes */
int  hle_dsound_buffer_gains(uint32_t buffer, float *l, float *r);   /* a buffer's (or its 3D interface's) left and right gains, for tests */
/* A host's answer to IDirectDrawSurface::QueryInterface for an interface the
 * surface does not serve itself (a Direct3D texture, a device): the object
 * (AddRef'd), or 0. */
extern uint32_t (*hle_dd_surface_qi_hook)(uint32_t surface, const uint8_t *iid);
/* The same for IDirectDraw::QueryInterface (IDirect3D3, say). */
extern uint32_t (*hle_dd_qi_hook)(const uint8_t *iid);
void hle_dsound_register_com(void);                  /* CoCreateInstance(CLSID_DirectSound) (recomp_host_init) */
/* A host's own sound (a movie's), mixed with the game's buffers: interleaved
 * s16 pushed at its own rate. */
int  hle_audio_stream_open(int rate, int channels);   /* an id, or -1 with no audio */
void hle_audio_stream_push(int id, const int16_t *pcm, int frames);
int  hle_audio_stream_queued(int id);                 /* frames pushed and not yet played */
void hle_audio_stream_gain(int id, float gain);
void hle_audio_stream_close(int id);
/* The mix as it goes out: 16-bit stereo blocks at rate, from the audio
 * thread (dsound.c). NULL (the default) for none. */
extern void (*hle_audio_tap)(const int16_t *stereo, int frames, int rate);
int  hle_file_fd(uint32_t handle);                    /* a file HANDLE's descriptor, or -1 */
extern const win32hle_shim win32hle_mss[];            /* Miles: file helpers, an MP3 ASI codec on ffmpeg (mss.c) */
extern const win32hle_shim win32hle_bink[];           /* binkw32 on ffmpeg (bink.c; stubs without HLE_WITH_FFMPEG) */
/* The SDL2 display and input for a DirectDraw game (screen.c): installs
 * itself as the pump hook. headless: no window (a script drives input). */
int  hle_screen_open(const char *title, int fullscreen, int headless);
void hle_screen_pump(void);
void hle_screen_flip(void);                /* a host's own renderer finished a frame in the window surface: shown, paced as a flip */
extern int (*hle_screen_key_hook)(int sdl_scancode, int down);   /* nonzero: the host took the key */
/* Called on the window's thread at each pump, after the window's events, holding
 * the machine: a host polls what SDL has no events for here (a game controller
 * it turns into the mouse and keys, through hle_input_*). */
extern void (*hle_screen_poll_hook)(void);
/* Whether the window gives the game the mouse's movement alone (SDL's relative
 * mode, for an exclusive DirectInput mouse). */
int hle_screen_relative(void);
void hle_screen_title(const char *title);
extern int (*hle_screen_cursor_hook)(void);   /* nonzero: show the cursor the guest set (its Win32 menus); unset: the game draws its own */
void hle_screen_host_cursor(int on);       /* 1: the host's own pointer for the guest's cursors too, not those in its resources */
/* Optional: a part of the w x h picture to fill the window with (*x, *y, *cw, *ch); nonzero
 * when it should. The whole picture is still drawn, larger, its rest off the window, so
 * the mouse maps through the same rectangle (a Red Alert 2 menu centred on a big screen). */
extern int (*hle_screen_crop_hook)(int w, int h, int *x, int *y, int *cw, int *ch);
extern void (*hle_screen_frame_hook)(const uint8_t *px, int w, int h, int pitch, int bpp);   /* each shown frame */
/* A host that knows its game's frame boundary presents there: hle_screen_hold(ms)
 * leaves the screen to it for that long (flips and the pump present nothing,
 * so a frame the game writes in passes is never shown half-drawn, and the
 * cadence is the game's clock, not wherever the pump happened to run), and
 * hle_screen_present() shows the primary now. Let lapse, presenting is as
 * before -- a menu that does not reach the boundary is unaffected. */
void hle_screen_hold(uint32_t ms);
void hle_screen_present(void);
extern int (*hle_screen_compose_hook)(const uint8_t *px16, int pitch, int w, int h, uint32_t *out);   /* a 2x picture */
/* Preferred over compose_hook when set: the presenter scales the 1x frame and
 * blends this 2w x 2h ARGB8888 overlay (units' 2x pixels, transparent
 * elsewhere) over it, so the CPU does not upscale the whole frame. *dx..*dh
 * get the 2x sub-rect changed since last call. Returns 1 if HD is live. */
extern int (*hle_screen_overlay_hook)(const uint8_t *px16, int pitch, int w, int h,
                                      uint32_t *ov, int *dx, int *dy, int *dw, int *dh);
int  hle_screen_scale(const char *name);   /* sharp, smooth, crt, nearest, integer: 0 if unknown */
void hle_screen_bars(int blur);            /* the bars beside the picture: a blur of it, or black */
extern void (*hle_screen_settings_hook)(const char *scale, int bars, int fullscreen);   /* F11/F12 changed them */
void hle_screen_fullscreen(int on);        /* as F11 does, the settings hook told */
void hle_screen_confine(int on);           /* hold the mouse in the picture: 0 off, 1 while focused (default), 2 in a battle only */
const char *hle_screen_settings(int *bars, int *fullscreen);   /* the scaling now; bars and fullscreen if asked */
/* A popup menu over the picture, the kind the Windows presenter opens on F10:
 * at the mouse, a submenu beside its item, the arrow keys, Enter and a click
 * to choose, Esc or a click outside to close. The game has no input while it
 * is open. The items are the caller's and must outlive the menu; chosen(id)
 * runs on the game's thread, after the menu has closed. No-op headless. */
typedef struct hle_menu_item {
    const char *label;                     /* NULL: a separator */
    const char *hint;                      /* right-aligned (its key: "F12"), or NULL */
    int id;                                /* given to chosen(); 0 without a submenu: grayed */
    int checked;
    const struct hle_menu_item *sub;       /* a submenu of nsub items, instead of an id */
    int nsub;
} hle_menu_item_t;
void hle_screen_menu(const hle_menu_item_t *items, int n, void (*chosen)(int id));
int  hle_screen_menu_open(void);
int  hle_screen_desktop(int *w, int *h);  /* the display's size (logical on a Mac); 0 headless */
/* The display modes DirectDraw offers (ddraw.c), smallest first, with a
 * display of dw x dh among them (0 x 0: none); returns how many. */
#define HLE_DD_MAX_MODES 32
int  hle_dd_modes(int dw, int dh, int (*out)[2]);
const char *hle_font_file(const char *face, int bold, int italic);   /* a TrueType file for a Windows face (gdidc.c) */
extern const win32hle_shim win32hle_advapi32[];       /* the registry; COMCTL32, VERSION, SHELL32 */
/* The registry (advapi32.c), in memory: seeded by the host, optionally saved
 * to a file on every write. Roots are the HKEY_ values (HKLM 0x80000002). */
void hle_reg_set_string(uint32_t root, const char *path, const char *name, const char *value);
void hle_reg_set_dword(uint32_t root, const char *path, const char *name, uint32_t value);
void hle_reg_load(const char *file);

/* ---- COM objects served by the host (ole32.c) ----
 * A vtable is built from a shim table (each method a stdcall shim whose arg 0
 * is `this`); an object is its vtable pointer, a count at +4, then host state.
 * hle_com_QueryInterface/AddRef/Release are an IUnknown for such objects. */
uint32_t hle_com_vtable(const win32hle_shim *methods);
/* Two tables concatenated: an interface that extends another's, its own
 * slots last (DirectDraw7 on DirectDraw4's). */
uint32_t hle_com_vtable_ext(const win32hle_shim *base, const win32hle_shim *ext);
uint32_t hle_com_new(uint32_t vtable, uint32_t size);
void     hle_com_free(uint32_t obj);                  /* the last Release of an hle_com_new object */
void     hle_com_register_class(const uint8_t *clsid, uint32_t (*create)(const uint8_t *iid, uint32_t *out));
void     hle_com_QueryInterface(void);
void     hle_com_AddRef(void);
void     hle_com_Release(void);
void     hle_guid_string(const uint8_t *guid, char *out);   /* 39 bytes: {...} */

#endif /* WIN32HLE_H */
