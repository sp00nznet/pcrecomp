/*
 * eh32: guest C++ exceptions for lifted x86-32 code (MSVC's frame-based EH).
 *
 * A guest `throw` reaches _CxxThrowException, which would RaiseException on
 * the host and walk the host's SEH chain: it has never heard of the guest's
 * frames, so a throw the guest would catch one frame up kills the process.
 * That is not an edge case. Unreal signals recoverable failures by throwing
 * (UObject::StaticLoadObject catches its own "can't resolve package name"),
 * and every `guard`/`unguard` is a try/catch.
 *
 * x86 MSVC registers its handlers on the stack, so the guest describes its own
 * frames: fs:[0] heads a chain of {next, handler} records that the lifted
 * prologues build in guest memory exactly as the original did. A C++ frame's
 * handler is a stub `mov eax, FuncInfo; jmp __CxxFrameHandler`, and FuncInfo
 * holds the unwind map (state -> destructor funclet) and the try blocks. The
 * frame's state index is at record+8 and its ebp is record+12. So the throw is
 * dispatched here, entirely from guest data, the way __CxxFrameHandler would:
 *
 *   1. walk the chain for a try block that covers its frame's state and has a
 *      catch matching a type in the ThrowInfo (by decorated name, since the
 *      thrower and the catcher can be different modules);
 *   2. run every unwind funclet between the throw and that frame, and the
 *      catching frame's own down to the try block;
 *   3. store the exception object in the catch's variable, run the catch
 *      funclet as guest code (ebp = the frame's), which returns where the
 *      function continues;
 *   4. longjmp into the lifted body that owns the frame. generate.py gives
 *      every function that installs a handler a setjmp landing pad at entry
 *      (RECOMP_EH_ENTER) and a label at each continuation (tools/lift/eh32.py).
 *
 * A throw nothing in the guest catches goes to the real _CxxThrowException,
 * so the host's crash report sees it as before.
 *
 * Included at the end of native32.c, so hosts need no change to their build.
 * Another recomp32 host (Gunman's, Sven Co-op's) compiles it on its own with
 * EH32_STANDALONE defined, calls eh32_standalone_init() before guest code
 * runs, and sends RaiseException(0xE06D7363, ...) to native32_cxx_raise.
 * native32's __try/__except frames (seh32.c) and callback guards are not
 * there, so only C++ frames are caught.
 *
 * A frame's ebp is the record + 12 whichever way its function was compiled:
 * with `push ebp; mov ebp, esp` first, that is the function's own ebp (entry
 * esp - 4); in a frame-pointer-omitted function (VC6 /O2 builds most C++
 * frames that way: 488 of 489 in Galactic Battlegrounds) it is entry esp
 * itself. The lifter says which (RECOMP_EH_FRAME's `off`).
 *
 * A game with the CRT linked in statically has no _CxxThrowException import:
 * its own copy raises 0xE06D7363 with RaiseException, and native32_cxx_raise
 * takes that to the same dispatch.
 *
 * __try/__except (_except_handler3) frames are guest code end to end, run by
 * seh32.c over the guest's chain. The one step that is not an ordinary call
 * is the handler's entry into the __except block, an indirect call to an
 * address inside the function that installed the frame; recomp_eh_jump below
 * takes it back to that body's landing pad, as it does __CxxFrameHandler's
 * jump to a catch's continuation when the guest's own frame handler runs.
 *
 * ponytail: the C++ dispatch skips __try frames, not asks them: a filter
 * could take a C++ throw, and __finally blocks do not run on the way past.
 * Add when a title catches that way.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

#include "recomp_types.h"

#ifdef EH32_STANDALONE
#include <setjmp.h>
static const int seh_trace = 0;   /* native32's seh32.c */
#endif

#define EH_MAGIC_VC6   0x19930520u
#define EH_MAGIC_VC7   0x19930521u
#define EH_MAGIC_VC8   0x19930522u

static __declspec(thread) recomp_ehframe_t* t_frames;   /* newest first */
/* The catch blocks running on this thread, newest first: what `throw;` throws
 * again, and what ends with the block, as in the C runtime's _CallCatchBlock.
 * A `try` inside a catch block saves its esp over the frame's own at
 * [ebp-10h], so that is put back; and the exception object is destroyed when
 * the last catch that holds it is left, by its end or by another throw. */
typedef struct active_catch {
    struct active_catch* prev;
    uint32_t obj, info, rec, saved_esp;
    int hi, catch_hi, owned;       /* the states inside it: hi < s <= catch_hi */
} active_catch_t;
static __declspec(thread) active_catch_t* t_catch;

static uint32_t call_funclet(uint32_t va, uint32_t frame_ebp);

/* Leave the newest catch; `thrown` is the object now in flight, or 0. */
static void leave_catch(uint32_t thrown) {
    active_catch_t* c = t_catch;
    t_catch = c->prev;
    MEM32(c->rec + 12 - 0x10) = c->saved_esp;
    uint32_t dtor = c->owned && c->info ? MEM32(c->info + 4) : 0;
    if (!dtor || c->obj == thrown) return;
    for (active_catch_t* p = t_catch; p; p = p->prev)
        if (p->obj == c->obj) return;                      /* `throw;` caught inside the catch that holds it */
    uint32_t ecx = g_ecx;
    g_ecx = c->obj;                                         /* thiscall, no arguments */
    call_funclet(dtor, g_ebp);
    g_ecx = ecx;
}

/* A longjmp to host stack address `to` ends the catches that ran below it. */
static void drop_catches(const void* to) {
    while (t_catch && (uintptr_t)t_catch < (uintptr_t)to) t_catch = t_catch->prev;
}

void recomp_eh_push(recomp_ehframe_t* f) { f->prev = t_frames; t_frames = f; }

void recomp_eh_pop(recomp_ehframe_t* f) {
    /* A longjmp past this frame already dropped it. */
    for (recomp_ehframe_t* p = t_frames; p; p = p->prev)
        if (p == f) { t_frames = f->prev; return; }
}

/* Guest setjmp/longjmp. The guest's setjmp saves its caller's registers and
 * esp, and longjmp puts them back and returns from setjmp a second time: in
 * a lifted program that is a jump into the middle of a body further up the
 * host stack. The caller of setjmp gets a landing pad like a catching frame
 * (a label after the call), and the host's longjmp shim finds it here: the
 * newest frame entered above the saved esp is the one that called setjmp.
 * House of the Dead's task scheduler (sub_0043E354) is run this way. */
recomp_ehframe_t* recomp_eh_owner(uint32_t esp) {
    for (recomp_ehframe_t* f = t_frames; f; f = f->prev)
        if (f->entry_esp > esp) return f;
    return NULL;
}

void recomp_eh_resume(recomp_ehframe_t* f, uint32_t resume) {
    t_frames = f;
    drop_catches(f);
    f->resume = resume;
    g_cur_func = f->func;
    longjmp(f->jb, 1);
}

/* A statically linked CRT's longjmp(jmp_buf, value): drive32 gives its body
 * this. The guest's own _setjmp3 ran lifted and filled the buffer: ebp ebx edi
 * esi, its own esp, the address after its call (the landing pad; the call site
 * writes it), and the SEH registration then in force.
 * ponytail: __finally blocks between the two are not run; no title needs it. */
void recomp_eh_longjmp(void) {
    uint32_t jb = MEM32(g_esp + 4), val = MEM32(g_esp + 8), esp = MEM32(jb + 16) + 4;
    recomp_ehframe_t* f = recomp_eh_owner(esp);
    const uint32_t* r = f ? f->resume_at : NULL;
    while (r && *r && *r != MEM32(jb + 20)) r++;
    if (!r || !*r) {
        fprintf(stderr, "[longjmp] buffer 0x%08X (esp 0x%08X): no lifted frame resumes at 0x%08X\n",
                jb, esp, MEM32(jb + 20));
        TerminateProcess(GetCurrentProcess(), 3);
    }
    g_ebp = MEM32(jb), g_ebx = MEM32(jb + 4), g_edi = MEM32(jb + 8), g_esi = MEM32(jb + 12);
    MEM32(g_fs_base) = MEM32(jb + 24);
    g_esp = esp;
    g_eax = val ? val : 1;
    recomp_eh_resume(f, *r);
}

/* The frame whose handlers use guest ebp `ebp`: its body is the one live on
 * the host stack. */
static recomp_ehframe_t* eh_frame_at(uint32_t ebp) {
    for (recomp_ehframe_t* f = t_frames; f; f = f->prev)
        if (f->entry_esp == ebp + f->off) return f;
    return NULL;
}

/* The frame whose body continues at `va` with guest ebp `ebp`, or NULL. */
recomp_ehframe_t* recomp_eh_find(uint32_t va, uint32_t ebp) {
    for (recomp_ehframe_t* f = t_frames; f; f = f->prev) {
        if (!f->resume_at || f->entry_esp != ebp + f->off) continue;
        for (const uint32_t* r = f->resume_at; *r; r++)
            if (*r == va) return f;
    }
    return NULL;
}

static int eh_trace = -1;

/* recomp_eh_jump_hook: a guest handler continuing at `va` with the frame's
 * ebp. Only an address the frame lists, so a genuinely unresolved target is
 * still reported as one. */
static int recomp_eh_jump(uint32_t va) {
    if (eh_trace < 0) eh_trace = getenv("NATIVE32_TRACE_EH") != NULL;
    if (eh_trace > 0 || seh_trace > 0)
        fprintf(stderr, "[eh32] miss at 0x%08X with ebp 0x%08X: is it a handler's continuation?\n", va, g_ebp);
    recomp_ehframe_t* f = recomp_eh_find(va, g_ebp);
    if (!f) return 0;
    if (eh_trace > 0)
        fprintf(stderr, "[eh32] continue at 0x%08X in sub_%08X (ebp 0x%08X)\n", va, f->func, g_ebp);
    recomp_eh_resume(f, va);
    return 0;
}

/* The FuncInfo a C++ frame's handler stub names, or 0 if it is not one. The
 * stub is `mov eax, FuncInfo; jmp __CxxFrameHandler`, after a /GS cookie
 * check in VC8 and later, so the mov is looked for in its first 40 bytes. */
static uint32_t funcinfo(uint32_t handler) {
    /* mov eax, FuncInfo; jmp __CxxFrameHandler. With /GS the stub checks the
     * frame's cookies first, so the mov can sit a few dozen bytes in. */
    const uint8_t* h = (const uint8_t*)(uintptr_t)handler;
    if (handler < 0x10000u || IsBadReadPtr(h, 47)) return 0;
    for (int k = 0; k < 40; k++) {
        if (h[k] != 0xB8 || (h[k + 5] != 0xE9 && !(h[k + 5] == 0xFF && h[k + 6] == 0x25))) continue;
        uint32_t fi = *(const uint32_t*)(h + k + 1);
        if (IsBadReadPtr((void*)(uintptr_t)fi, 20)) continue;
        uint32_t magic = MEM32(fi);
        if (magic == EH_MAGIC_VC6 || magic == EH_MAGIC_VC7 || magic == EH_MAGIC_VC8) return fi;
    }
    return 0;
}

/* Run guest code at va as MSVC's _CallSettingFrame does: ebp = the frame's,
 * on the current guest stack. Returns eax; every other register is kept. */
static uint32_t call_funclet(uint32_t va, uint32_t frame_ebp) {
    recomp_func_t fn = recomp_lookup(va);
    if (!fn) {
        fprintf(stderr, "[eh32] funclet 0x%08X is not lifted\n", va);
        return 0;
    }
    uint32_t esp = g_esp, ebp = g_ebp, ebx = g_ebx, esi = g_esi, edi = g_edi, cur = g_cur_func;
    g_ebp = frame_ebp;
    g_esp -= 4;
    MEM32(g_esp) = 0;                   /* return address: the funclet's ret pops it */
    fn();
    uint32_t eax = g_eax;
    g_esp = esp, g_ebp = ebp, g_ebx = ebx, g_esi = esi, g_edi = edi, g_cur_func = cur;
    return eax;
}

/* Destroy a C++ frame's locals from its current state down to `to`. */
static void unwind_to(uint32_t rec, uint32_t fi, int to) {
    int s = (int)MEM32(rec + 8);
    uint32_t map = MEM32(fi + 8);
    int max = (int)MEM32(fi + 4);
    while (s != to && s >= 0 && s < max) {
        int next = (int)MEM32(map + 8 * s);
        uint32_t action = MEM32(map + 8 * s + 4);
        MEM32(rec + 8) = (uint32_t)next;
        if (action) call_funclet(action, rec + 12);
        s = next;
    }
}

/* The ThrowInfo's CatchableType that a catch of `type` takes, or 0. */
static uint32_t catchable(uint32_t info, uint32_t type) {
    uint32_t arr = MEM32(info + 12);
    int n = (int)MEM32(arr);
    for (int i = 0; i < n; i++) {
        uint32_t ct = MEM32(arr + 4 + 4 * i);
        uint32_t td = MEM32(ct + 4);
        if (td == type || !strcmp((const char*)(uintptr_t)(td + 8), (const char*)(uintptr_t)(type + 8)))
            return ct;
    }
    return 0;
}

/* Store the thrown object into the catch's variable. */
static void bind_catch_object(uint32_t handler, uint32_t ct, uint32_t obj, uint32_t frame_ebp) {
    uint32_t adj = MEM32(handler), disp = MEM32(handler + 8);
    if (!MEM32(handler + 4) || !disp || !ct) return;       /* catch(...) or no variable */
    uint32_t dst = frame_ebp + disp;
    uint32_t src = obj + MEM32(ct + 8);                     /* this-displacement (mdisp) */
    uint32_t size = MEM32(ct + 20), copy = MEM32(ct + 24);
    if (adj & 8) MEM32(dst) = src;                          /* by reference */
    else if (MEM32(ct) & 1 || !copy) memcpy((void*)(uintptr_t)dst, (void*)(uintptr_t)src, size);
    else {                                                  /* copy constructor, thiscall */
        uint32_t ecx = g_ecx;
        g_ecx = dst;
        g_esp -= 4;
        MEM32(g_esp) = src;
        call_funclet(copy, g_ebp);   /* ret 4 pops the argument */
        g_ecx = ecx;
    }
}

/* NATIVE32_TRACE_EH=1: one line per guest throw, and where it lands. */

static const char* throw_type(uint32_t info) {
    uint32_t arr = info ? MEM32(info + 12) : 0;
    return arr && MEM32(arr) ? (const char*)(uintptr_t)(MEM32(MEM32(arr + 4) + 4) + 8) : "?";
}

/* `owned`: the object is ours to destroy (one an exception_ptr holds is not). */
static int dispatch(uint32_t obj, uint32_t info, int owned) {
    uint32_t top = MEM32(g_fs_base);
    for (uint32_t rec = top; rec && rec != 0xFFFFFFFFu; rec = MEM32(rec)) {
        uint32_t fi = funcinfo(MEM32(rec + 4));
        if (!fi) continue;
        int state = (int)MEM32(rec + 8);
        uint32_t tries = MEM32(fi + 16);
        int ntry = (int)MEM32(fi + 12);
        for (int t = 0; t < ntry; t++) {
            uint32_t tb = tries + 20 * t;
            int lo = (int)MEM32(tb), hi = (int)MEM32(tb + 4), ncatch = (int)MEM32(tb + 12);
            if (state < lo || state > hi) continue;
            for (int c = 0; c < ncatch; c++) {
                uint32_t h = MEM32(tb + 16) + 16 * c;
                uint32_t type = MEM32(h + 4);
                uint32_t ct = type ? catchable(info, type) : 0;
                if (type && !ct) continue;
                if (eh_trace)
                    fprintf(stderr, "[eh32] %s caught by the frame at 0x%08X (catch funclet 0x%08X)\n",
                            throw_type(info), rec + 12, MEM32(h + 12));
                /* Caught: unwind everything above, then this frame to the try. */
                for (uint32_t r = top; r != rec; r = MEM32(r)) {
                    uint32_t f = funcinfo(MEM32(r + 4));
                    if (f) unwind_to(r, f, -1);
                }
                unwind_to(rec, fi, lo);
                /* The catches this leaves: in the frames above, and this frame's own unless the try is inside. */
                while (t_catch && (t_catch->rec < rec || (t_catch->rec == rec &&
                                                          !(lo > t_catch->hi && hi <= t_catch->catch_hi))))
                    leave_catch(obj);
                MEM32(g_fs_base) = rec;
                MEM32(rec + 8) = (uint32_t)(hi + 1);
                uint32_t ebp = rec + 12;
                bind_catch_object(h, ct, obj, ebp);
                active_catch_t me = { t_catch, obj, info, rec, MEM32(ebp - 0x10), hi, (int)MEM32(tb + 8), owned };
                t_catch = &me;
                uint32_t resume = call_funclet(MEM32(h + 12), ebp);
                leave_catch(0);
                /* The catch returned: continue in the frame's own function,
                 * on its stack as its prologue left it ([ebp-0x10]). */
                recomp_ehframe_t* f = recomp_eh_find(resume, ebp);
                if (!f) f = eh_frame_at(ebp);
                if (f) {
                    g_ebp = ebp;
                    g_esp = MEM32(ebp - 0x10);
                    g_eax = resume;
                    recomp_eh_resume(f, resume);
                }
                fprintf(stderr, "[eh32] frame 0x%08X caught, but no lifted body owns it (resume 0x%08X)\n",
                        ebp, resume);
                return 0;
            }
        }
    }
    return 0;
}

typedef void (__stdcall *cxx_throw_t)(void*, void*);

/* _CxxThrowException(object, ThrowInfo), stdcall, in the lifted model. */
void native32_shim_CxxThrowException(void) {
    uint32_t obj = MEM32(g_esp + 4), info = MEM32(g_esp + 8);
    if (eh_trace < 0) eh_trace = getenv("NATIVE32_TRACE_EH") != NULL;
    if (eh_trace)
        fprintf(stderr, "[eh32] %s 0x%08X from sub_%08X%s\n", info ? "throw" : "rethrow",
                info ? obj : t_catch ? t_catch->obj : 0, g_cur_func, !info && !t_catch ? " with no exception active" : "");
    int owned = 1;
    if (!info && t_catch) obj = t_catch->obj, info = t_catch->info, owned = t_catch->owned;   /* `throw;` */
    g_esp += 4;                                             /* the call's return address */
    if (info) dispatch(obj, info, owned);
    /* Nothing in the guest catches it: the host's crash report does. */
    if (eh_trace) fprintf(stderr, "[eh32] %s: no guest frame catches it\n", throw_type(info));
    static cxx_throw_t real;
    if (!real) real = (cxx_throw_t)GetProcAddress(LoadLibraryA("msvcrt.dll"), "_CxxThrowException");
    real((void*)(uintptr_t)obj, (void*)(uintptr_t)info);
}

#ifndef EH32_STANDALONE
/* msvcrt's setjmp and longjmp, imported. The real ones save and restore the
 * host's registers at the bridge, so a guest longjmp landed in the host
 * (Unreal Tournament 2004's Karma: qhull reports a degenerate hull with
 * longjmp back to qh_new_qhull's setjmp, and the process faulted). These keep
 * the guest's: setjmp stores its caller's ebx/esi/edi/ebp and the esp it
 * returns with; longjmp puts them back and resumes the body that owns that
 * esp (the newest landing pad entered above it) after its call to setjmp,
 * through the landing
 * pad the lifter gives every setjmp call site (tools/lift/drive32.py puts the
 * site in the body's resume list). The buffer is the guest's own jmp_buf (16
 * dwords); only these two read it.
 * ponytail: one setjmp call site per function is told apart; a function with
 * two resumes at the first. */
static int is_setjmp_site(uint32_t va) {
    static uint32_t sj[3];
    uint32_t slot;
    if (!sj[0]) sj[0] = native32_shim_va("_setjmp3"), sj[1] = native32_shim_va("_setjmp"),
                sj[2] = native32_shim_va("setjmp");
    if (MEM8(va - 6) == 0xFF && MEM8(va - 5) == 0x15) slot = MEM32(va - 4);   /* call dword ptr [slot] */
    else if (MEM8(va - 5) == 0xE8) {                                          /* call thunk: jmp [slot] */
        uint32_t t = va + MEM32(va - 4);
        if (!native32_in_guest(t) || MEM8(t) != 0xFF || MEM8(t + 1) != 0x25) return 0;
        slot = MEM32(t + 2);
    } else return 0;
    uint32_t target = native32_in_guest(slot) ? MEM32(slot) : 0;
    return target && (target == sj[0] || target == sj[1] || target == sj[2]);
}

/* _setjmp3(jmp_buf, count, ...), _setjmp(jmp_buf): cdecl */
void native32_shim_setjmp(void) {
    uint32_t jb = MEM32(g_esp + 4);
    MEM32(jb) = g_ebp, MEM32(jb + 4) = g_ebx, MEM32(jb + 8) = g_edi, MEM32(jb + 12) = g_esi;
    MEM32(jb + 16) = g_esp + 4;                             /* esp once setjmp has returned */
    MEM32(jb + 20) = g_cur_func;                            /* for the report: often the import thunk */
    g_eax = 0;
    g_esp += 4;
}

/* longjmp(jmp_buf, value): cdecl, never returns */
void native32_shim_longjmp(void) {
    uint32_t jb = MEM32(g_esp + 4), val = MEM32(g_esp + 8), esp = MEM32(jb + 16), func = MEM32(jb + 20);
    recomp_ehframe_t* f = recomp_eh_owner(esp);
    uint32_t resume = 0;
    for (const uint32_t* r = f ? f->resume_at : NULL; r && *r && !resume; r++)
        if (is_setjmp_site(*r)) resume = *r;
    if (!resume) {
        fprintf(stderr, "[longjmp] buffer 0x%08X (esp 0x%08X, sub_%08X): no lifted setjmp site to resume\n",
                jb, esp, func);
        TerminateProcess(GetCurrentProcess(), 3);
    }
    g_ebp = MEM32(jb), g_ebx = MEM32(jb + 4), g_edi = MEM32(jb + 8), g_esi = MEM32(jb + 12);
    g_esp = esp;
    g_eax = val ? val : 1;
    recomp_eh_resume(f, resume);
}
#endif

/* RaiseException(0xE06D7363, ...): a throw from a statically linked CRT's
 * _CxxThrowException. ExceptionInformation is {magic, object, ThrowInfo}.
 * Returns only if no guest frame catches it. */
int native32_cxx_raise(uint32_t n, uint32_t args) {
    if (eh_trace < 0) eh_trace = getenv("NATIVE32_TRACE_EH") != NULL;
    if (n < 3 || !args) return 0;
    uint32_t magic = MEM32(args), obj = MEM32(args + 4), info = MEM32(args + 8);
    if (magic != EH_MAGIC_VC6 && magic != EH_MAGIC_VC7 && magic != EH_MAGIC_VC8) return 0;
    if (eh_trace)
        fprintf(stderr, "[eh32] raise %s 0x%08X (first word 0x%08X) from sub_%08X\n",
                info ? throw_type(info) : "(rethrow)", obj, obj ? MEM32(obj) : 0, g_cur_func);
    int owned = 1;
    if (!info && t_catch) obj = t_catch->obj, info = t_catch->info, owned = t_catch->owned;   /* `throw;` */
    if (info) dispatch(obj, info, owned);
    if (eh_trace) fprintf(stderr, "[eh32] %s: no guest frame catches it\n", throw_type(info));
#ifndef EH32_STANDALONE
    if (t_cb_guard) {
        /* Inside a callback: unwind the guest frames it entered and end it
         * (cb_run's guard). */
        cb_guard_t* g = t_cb_guard;
        for (uint32_t r = MEM32(g_fs_base); r && r != 0xFFFFFFFFu && r != g->chain; r = MEM32(r)) {
            uint32_t f = funcinfo(MEM32(r + 4));
            if (f) unwind_to(r, f, -1);
        }
        MEM32(g_fs_base) = g->chain;
        t_frames = g->frames;
        drop_catches(g);
        longjmp(g->jb, 1);
    }
#endif
    return 0;
}

#ifdef EH32_STANDALONE
/* Set once, before any guest code runs. */
void eh32_standalone_init(void) { recomp_eh_jump_hook = recomp_eh_jump; }
#else
static struct recomp_ehframe* eh32_frames(void) { return t_frames; }

/* Set once, before any guest code runs (native32_init). */
static void eh32_init(void) { recomp_eh_jump_hook = recomp_eh_jump; recomp_trap_hook = seh_trap; }

/* std::rethrow_exception: MSVCP140's __ExceptionPtrRethrow(const exception_ptr*),
 * cdecl. A pplx task's get() rethrows what a native worker stored, from
 * native code, so it would walk the host's SEH chain past every guest catch
 * (Rise of Nations EE aborted in SteamAPI_Init's neighbourhood on a cpprest
 * failure the game catches). exception_ptr is {EXCEPTION_RECORD*, refcount};
 * a C++ one carries the object and ThrowInfo in ExceptionInformation[1..2]. */
typedef void (__cdecl *ptr_rethrow_t)(const void*);

void native32_shim_ExceptionPtrRethrow(void) {
    uint32_t p = MEM32(g_esp + 4);
    EXCEPTION_RECORD* er = p ? (EXCEPTION_RECORD*)(uintptr_t)MEM32(p) : NULL;
    if (eh_trace < 0) eh_trace = getenv("NATIVE32_TRACE_EH") != NULL;
    if (er && er->ExceptionCode == 0xE06D7363u && er->NumberParameters >= 3) {
        uint32_t obj = (uint32_t)er->ExceptionInformation[1], info = (uint32_t)er->ExceptionInformation[2];
        if (eh_trace)
            fprintf(stderr, "[eh32] rethrow_exception %s 0x%08X from sub_%08X\n", throw_type(info), obj, g_cur_func);
        uint32_t ret_esp = g_esp;
        g_esp += 4;
        dispatch(obj, info, 0);
        g_esp = ret_esp;
        if (eh_trace) fprintf(stderr, "[eh32] %s: no guest frame catches it\n", throw_type(info));
    }
    static ptr_rethrow_t real;
    if (!real) real = (ptr_rethrow_t)GetProcAddress(LoadLibraryA("msvcp140.dll"), "?__ExceptionPtrRethrow@@YAXPBX@Z");
    real((const void*)(uintptr_t)p);
}
#endif
