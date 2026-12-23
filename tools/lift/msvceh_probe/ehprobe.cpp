// Every MSVC exception shape a lift has to survive; prints one line each.
#include <windows.h>
#include <stdio.h>

struct Tracker { const char* n; Tracker(const char* s) : n(s) {} ~Tracker() { printf("  ~%s\n", n); } };
struct Err { int code; };

__declspec(noinline) void thrower(int v) { Tracker t("thrower"); if (v) throw Err{ v }; }
__declspec(noinline) int fpo_catch(int v) {        // /O2: frame pointer omitted
    try { thrower(v); } catch (const Err& e) { return e.code + 1; }
    return 0;
}
__declspec(noinline) int nested(int v) {
    Tracker t("nested");
    try { try { thrower(v); } catch (int) { return -1; } } catch (Err& e) { return e.code * 10; }
    return 0;
}
__declspec(noinline) int rethrow(int v) {
    try { try { thrower(v); } catch (...) { throw; } } catch (Err& e) { return e.code + 100; }
    return 0;
}
/* A `try` inside a catch block saves esp over the outer one's; Obj counts itself, so a caught object that is
 * never destroyed, or twice, shows. */
static int g_live, g_destroyed;
struct Obj { int code; Obj(int c) : code(c) { g_live++; } Obj(const Obj& o) : code(o.code) { g_live++; }
             ~Obj() { g_live--; g_destroyed++; } };
__declspec(noinline) int use(int a, int b, int c, int d) { return a * 1000 + b * 100 + c * 10 + d; }
__declspec(noinline) void throw_obj(int v) { if (v) throw Obj(v); }
__declspec(noinline) int try_in_catch(int v, int a, int b) {    /* the inner try does not throw */
    int r = 0;
    try { throw_obj(v); }
    catch (const Obj& e) { try { throw_obj(v - e.code); r = e.code; } catch (int) { r = -1; } }
    return use(r, a, b, r) + use(a, b, a, b);
}
__declspec(noinline) int regs_kept(int v, int a, int b) {        /* a wrong esp pops the caller's ebx, esi and edi wrong */
    int x = use(a, 0, 0, b), y = use(b, 0, 0, a), z = use(a, b, a, b), r = 0;
    for (int i = 0; i < 2; i++) { r += try_in_catch(v, a, b); r += x * y + z; x++; y++; z++; }
    return r - 2 * try_in_catch(v, a, b) - x * y + v * 100000000;
}
__declspec(noinline) int throw_in_catch(int v, int a) {         /* the inner try throws, and catches */
    int r = 0;
    try { throw_obj(v); }
    catch (const Obj& e) { try { throw_obj(v + 1); } catch (const Obj& f) { r = e.code * 10 + f.code; } r += a; }
    return use(r, a, 0, 0);
}
__declspec(noinline) int obj_ref(int v) { try { throw_obj(v); } catch (const Obj& e) { return e.code; } return 0; }
__declspec(noinline) int obj_value(int v) { int r = 0; try { throw_obj(v); } catch (Obj e) { r = e.code + g_live * 10; } return r; }
__declspec(noinline) int obj_rethrow(int v) {                   /* `throw;`: the outer catch destroys it, once */
    int r = 0;
    try { try { throw_obj(v); } catch (const Obj&) { throw; } } catch (const Obj& e) { r = e.code + g_live * 10; }
    return r;
}
__declspec(noinline) int obj_replace(int v) {                   /* a new throw out of a catch: both die */
    int r = 0;
    try { try { throw_obj(v); } catch (const Obj&) { throw Obj(v + 1); } } catch (const Obj& e) { r = e.code + g_live * 10; }
    return r;
}
__declspec(noinline) int rethrow_inside(int v) {                /* `throw;` caught again inside the same catch */
    int r = 0;
    try { throw_obj(v); } catch (const Obj& o) { try { throw; } catch (const Obj& e) { r = e.code; } r += o.code * 10 + g_live * 100; }
    return r;
}
__declspec(noinline) int recurse(int d) {
    int r = 0;
    try { throw_obj(d + 1); }
    catch (const Obj& e) { try { if (d) r = recurse(d - 1); throw_obj(e.code); } catch (const Obj& f) { r += f.code * 10; } r += e.code; }
    return r;
}
/* Locals on a realigned stack: the arguments are on ebx, and ebp is not at a fixed distance from the entry esp. */
__declspec(noinline) int sum16(const int* p) { return ((UINT_PTR)p & 15) ? -1000 : p[0] + p[3]; }
__declspec(noinline) int aligned(int v, int w) {
    __declspec(align(16)) int m[4] = { v, 0, 0, w };
    int r = 0;
    try { throw_obj(v); } catch (const Obj& e) { r = e.code * 100 + sum16(m); }
    return r * 10 + sum16(m) + w;
}
/* A /GS cookie before the frame is linked. */
__declspec(noinline) void fill(volatile char* b, int n) { for (int i = 0; i < n; i++) b[i] = (char)i; }
#pragma strict_gs_check(push, on)
__declspec(noinline) int cookie(int v) {
    char b[40];
    int r = 0;
    fill(b, 40);
    try { throw_obj(v); } catch (const Obj& e) { r = e.code * 100 + b[v]; }
    return r + b[7];
}
#pragma strict_gs_check(pop)
struct NoDtor { int a, b; };
__declspec(noinline) int pod(int v) { try { if (v) throw NoDtor{ v, 2 }; } catch (NoDtor n) { return n.a * 10 + n.b; } return 0; }

__declspec(noinline) int seh_raise(DWORD code) {
    __try { RaiseException(code, 0, 0, NULL); return 0; } __except (EXCEPTION_EXECUTE_HANDLER) { return (int)(GetExceptionCode() & 0xFF); }
}
static int g_fin;
__declspec(noinline) void seh_finally_inner(DWORD code) { __try { RaiseException(code, 0, 0, NULL); } __finally { g_fin++; } }
__declspec(noinline) int seh_finally(DWORD code) {
    __try { seh_finally_inner(code); } __except (EXCEPTION_EXECUTE_HANDLER) { return g_fin; }
    return -1;
}

static volatile int g_one = 1;
int main() {
    setvbuf(stdout, NULL, _IONBF, 0);   /* a crash keeps the lines before it */
    int argc = g_one;   /* not the real argc: a host may pass its own arguments */
    int pass = 0, n = 0;
#define T(name, expr, want) do { int r_ = (expr); n++; pass += r_ == (want); \
    printf("%s %s = %d (want %d)\n", r_ == (want) ? "PASS" : "FAIL", name, r_, want); } while (0)
    T("fpo_catch", fpo_catch(argc + 4), 6);
    T("nested", nested(argc + 1), 20);
    T("rethrow", rethrow(argc), 101);
    /* Each line's `left` is live objects * 100 + destructors run. */
#define O(name, expr, want, left) do { g_destroyed = 0; T(name, expr, want); T(name " objects", g_live * 100 + g_destroyed, left); g_live = 0; } while (0)
    O("try_in_catch", try_in_catch(argc + 2, 4, 5), 3000 + 400 + 50 + 3 + 4000 + 500 + 40 + 5, 1);
    T("regs_kept", regs_kept(argc + 2, 4, 5), 320041099);
    O("throw_in_catch", throw_in_catch(argc + 1, 7), (2 * 10 + 3 + 7) * 1000 + 700, 2);
    O("obj_ref", obj_ref(argc + 4), 5, 1);
    O("obj_value", obj_value(argc + 4), 25, 2);
    O("obj_rethrow", obj_rethrow(argc + 4), 15, 1);
    O("obj_replace", obj_replace(argc + 4), 16, 2);
    O("rethrow_inside", rethrow_inside(argc + 4), 155, 1);
    O("recurse", recurse(argc + 1), 66, 6);
    O("aligned", aligned(argc + 2, 4), 3070 + 7 + 4, 1);
    O("cookie", cookie(argc + 2), 310, 1);
    T("pod", pod(argc), 12);
    T("seh_raise", seh_raise(0xE0000042), 0x42);
    T("seh_finally", seh_finally(0xE0000043), 1);
    printf("%d/%d\n", pass, n);
    return pass == n ? 0 : 1;
}
