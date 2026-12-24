"""RECOMP_PLAIN_MEMORY keeps what guest memory was volatile for.

Lifted loops that wait on a word another thread writes must still see it, and
a body with an exception frame must have made its stores by the time one of
them faults. Both are compiled with RECOMP_PLAIN_MEMORY and optimisation and
run. Two controls show the test can fail: the same spin without its
RECOMP_BACKEDGE, and the same faulting body without its frame (reported, not
asserted: a compiler may keep the accesses anyway).

Needs a C compiler on PATH ($RECOMP_CC, cl, clang-cl, clang, gcc or cc).
Run: py -3 tools/lift/test_plain_memory.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capstone  # noqa: E402

from generate import lift_function_linear, linear_disassemble_function  # noqa: E402
from lift32 import Lifter  # noqa: E402
from test_signed_cmp import GLOBALS, HEADERS  # noqa: E402

BASE = 0x401000


def lift(name, code, **kw):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    code = bytes.fromhex(code)
    insns, leaders = linear_disassemble_function(md, code, BASE, BASE, BASE + len(code))
    return lift_function_linear(Lifter(), name, insns, leaders, BASE, **kw)


SPINS = {
    # L: mov eax, [ecx]; test eax, eax; je L; ret
    'spin': '8B01 85C0 74FA C3',
    # L: cmp dword [ecx], 0; je L; ret
    'spin_cmp': '833900 74FB C3',
    # L: inc dword [edx]; mov eax, [ecx]; test eax, eax; je L; ret
    'spin_work': 'FF02 8B01 85C0 74F8 C3',
    # M: mov ebx, 100; L: cmp [ecx], 0; jne out; dec ebx; jne L; jmp M; out: ret
    'spin_nested': 'BB64000000 833900 7505 4B 75F8 EBF1 C3',
}
# mov dword [edx], 0; mov dword [ecx], 1; mov dword [edx], -1; ret: a __try's
# level around a store that faults (the frame's prologue left out)
TRYLEVEL = 'C70200000000 C70101000000 C702FFFFFFFF C3'

HOST = r'''
#include <signal.h>
#ifdef _WIN32
#include <windows.h>
static DWORD WINAPI set_flag(void *p) { Sleep(100); *(volatile uint32_t *)p = 42; return 0; }
static void later(void *p) { CloseHandle(CreateThread(0, 0, set_flag, p, 0, 0)); }
#else
#include <pthread.h>
#include <unistd.h>
static void *set_flag(void *p) { usleep(100000); __atomic_store_n((uint32_t *)p, 42u, __ATOMIC_SEQ_CST); return 0; }
static void later(void *p) { pthread_t t; pthread_create(&t, 0, set_flag, p); pthread_detach(t); }
#endif
void recomp_eh_push(recomp_ehframe_t *f) { (void)f; }
void recomp_eh_pop(recomp_ehframe_t *f) { (void)f; }
static void fault(int s) { (void)s; printf("%d\n", (int)words[32]); fflush(stdout); _exit(0); }
int main(int argc, char **argv) {
    static const struct { const char *n; void (*f)(void); } T[] = { TABLE };
    g_esp = 0x1010; g_ecx = 0x1040; g_edx = 0x1080;
    words[32] = 7;
    if (!strncmp(argv[1], "try", 3)) { signal(SIGSEGV, fault); g_ecx = 0xF0000000u; }
    else later(&words[16]);
#ifndef _WIN32
    signal(SIGBUS, fault);
#endif
    for (int i = 0; i < (int)(sizeof T / sizeof *T); i++) if (!strcmp(T[i].n, argv[1])) T[i].f();
    printf("%d\n", (int)words[16]);
    return argc - 2;
}
'''


def main():
    bodies = [lift(n, c) for n, c in SPINS.items()]
    bodies.append(lift('spin_control', SPINS['spin']).replace('RECOMP_BACKEDGE();', ''))
    bodies.append(lift('try_frame', TRYLEVEL, eh_resume={BASE + 18}, eh_off=4))
    bodies.append(lift('try_control', TRYLEVEL))
    assert 'RECOMP_EH_FRAME' in bodies[-2] and 'RECOMP_BACKEDGE' in bodies[0]
    names = list(SPINS) + ['spin_control', 'try_frame', 'try_control']
    # a constant base, as fast builds have: the compiler then knows equal addresses for equal
    src = ('#include <stdint.h>\nuint32_t words[64];\n#define RECOMP_MEM_BASE ((uintptr_t)words - 0x1000)\n'
           '#define RECOMP_GENERATED_CODE\n#include "recomp_types.h"\n' + GLOBALS + '\n'.join(bodies)
           + HOST.replace('TABLE', ', '.join('{ "%s", %s }' % (n, n) for n in names)))
    tried = [os.environ.get('RECOMP_CC'), 'cl', 'clang-cl', 'clang', 'gcc', 'cc']
    ccs = list(dict.fromkeys(p for p in (shutil.which(n) for n in tried if n) if p))
    ccs = ccs[:1] if os.environ.get('RECOMP_CC') else ccs
    if not ccs:
        print('note: no C compiler, nothing checked')
        return 0
    bad = ran = 0
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        cfile = os.path.join(d, 't.c')
        with open(cfile, 'w') as f:
            f.write(src)
        for cc in ccs:
            msvc = os.path.splitext(os.path.basename(cc))[0].lower() in ('cl', 'clang-cl')
            for opt in ('/O1', '/O2') if msvc else ('-O1', '-O2', '-O3'):
                for regs in ([], ['RECOMP_LOCAL_REGS'], ['RECOMP_LOCAL_REGS', 'RECOMP_REG_STRUCT']):
                    defs = ['RECOMP_PLAIN_MEMORY'] + regs
                    exe = os.path.join(d, 't%d.exe' % len(os.listdir(d)))
                    if msvc:
                        cmd = [cc, '/nologo', '/w', opt, '/I' + HEADERS] + ['/D' + x for x in defs] + [cfile, '/Fe' + exe, '/Fo' + d + '\\']
                    else:
                        cmd = [cc, '-w', opt, '-fno-strict-aliasing', '-I' + HEADERS] + ['-D' + x for x in defs] + [cfile, '-o', exe, '-lm', '-lpthread']
                    r = subprocess.run(cmd, capture_output=True, text=True)
                    if 'stdlib.h' in r.stdout + r.stderr:
                        break              # clang-cl or cl outside a Visual Studio prompt
                    if r.returncode:
                        print('FAIL does not compile (%s %s):\n%s' % (cc, opt, (r.stdout + r.stderr)[:800]))
                        return 1
                    got, ran = {}, ran + 1
                    for n in names:
                        try:
                            got[n] = subprocess.run([exe, n], capture_output=True, text=True, timeout=3).stdout.strip()
                        except subprocess.TimeoutExpired:
                            got[n] = 'hang'
                    want = dict.fromkeys(SPINS, '42')
                    want['try_frame'] = '0'
                    wrong = {n: got[n] for n in want if got[n] != want[n]}
                    bad += len(wrong)
                    print('%s %s %s %s: %s; controls: spin without back-edge %s, faulting store without frame %s'
                          % ('FAIL' if wrong else 'ok', os.path.basename(cc), opt, '+'.join(regs) or '-', wrong or 'all right',
                             got['spin_control'], 'kept' if got['try_control'] == '0' else 'LOST the store before it'))
    print('%s: %d failed' % ('FAIL' if bad else 'ok', bad) if ran else 'note: no working C compiler, nothing checked')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
