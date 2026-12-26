"""An address with a register in it says nothing about the register.

With flat memory MSVC (19.44, /O1 and /O2) takes the register of `[eax + 0x10010000]`
for a pointer, so not 0, and drops the code behind a later `test eax, eax; jz`.
Bink's films ran off the end of their buffers that way. The lifter marks such a
register (RECOMP_INDEX in recomp_types.h). Lifted accesses of every shape, each
followed by a zero test, are compiled and run with cl when it is on PATH (a
Visual Studio prompt); otherwise only the lifted text is checked.

Run: py -3 tools/lift/test_table_index.py
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from generate import LinearInstruction
from lift32 import Lifter
from test_signed_cmp import GLOBALS, HEADERS

T = b"\x00\x00\x01\x10"             # 0x10010000, the table
SHAPES = {                          # eax is the index
    "mov cl, [eax+T]": b"\x8a\x88" + T,
    "mov [eax+T], cl": b"\x88\x88" + T,
    "inc dword [eax+T]": b"\xff\x80" + T,
    "cmp byte [eax+T], 1": b"\x80\xb8" + T + b"\x01",
    "push dword [eax+T]; pop ecx": b"\xff\xb0" + T + b"\x59",
    "mov ecx, [eax*4+T]": b"\x8b\x0c\x85" + T,
    "mov esi, T; mov cl, [eax+esi]": b"\xbe" + T + b"\x8a\x0c\x30",
    "mov esi, T; mov cl, [esi+eax]": b"\xbe" + T + b"\x8a\x0c\x06",
    "mov esi, T; mov cl, [esi+eax+8]": b"\xbe" + T + b"\x8a\x4c\x06\x08",
    "mov esi, T; mov ecx, [esi+eax*4]": b"\xbe" + T + b"\x8b\x0c\x86",
    "mov ebx, T; mov esi, ebx; mov cl, [esi+eax]": b"\xbb" + T + b"\x89\xde\x8a\x0c\x06",
    "mov ebx, T; xchg esi, ebx; mov cl, [eax+esi]": b"\xbb" + T + b"\x87\xde\x8a\x0c\x30",
    "mov ebx, T; lea esi, [ebx+8]; mov cl, [eax+esi]": b"\xbb" + T + b"\x8d\x73\x08\x8a\x0c\x30",
    "mov ebx, T; xlat into cl": b"\xbb" + T + b"\x89\xc2\xd7\x88\xc1\x89\xd0",
    "lea esi, [eax+T]; mov cl, [esi]": b"\x8d\xb0" + T + b"\x8a\x0e",
    "lea esi, [eax+T]; mov cl, [esi+8]": b"\x8d\xb0" + T + b"\x8a\x4e\x08",
    "lea esi, [eax+T]; movsd": b"\x8d\xb0" + T + b"\xbf\x00\x80\x01\x10\xa5",
    "lea esi, [eax+T]; mov ecx, 1; rep movsd": b"\x8d\xb0" + T + b"\xbf\x00\x80\x01\x10\xb9\x01\x00\x00\x00\xf3\xa5",
    "lea esi, [eax+T]; mov ecx, 8; rep movsd": b"\x8d\xb0" + T + b"\xbf\x00\x80\x01\x10\xb9\x08\x00\x00\x00\xf3\xa5",
    "lea edi, [eax+T]; mov ecx, 1; rep movsd": b"\x8d\xb8" + T + b"\xbe\x00\x80\x01\x10\xb9\x01\x00\x00\x00\xf3\xa5",
    "lea edi, [eax+T]; mov ecx, 1; rep stosd": b"\x8d\xb8" + T + b"\xb9\x01\x00\x00\x00\x89\xc2\x31\xc0\xf3\xab\x89\xd0",
    "fld dword [eax+T]; fstp dword [eax+T]": b"\xd9\x80" + T + b"\xd9\x98" + T,
    "fld qword [eax+T]; fstp qword [eax+T]": b"\xdd\x80" + T + b"\xdd\x98" + T,
    "lea esi, [eax+T]; fld qword [esi]; fstp qword [esi]": b"\x8d\xb0" + T + b"\xdd\x06\xdd\x1e",
    "movups xmm0, [eax+T]; movups [eax+T], xmm0": b"\x0f\x10\x80" + T + b"\x0f\x11\x80" + T,
    "lea esi, [eax+T]; movups xmm0, [esi]; movups [esi], xmm0": b"\x8d\xb0" + T + b"\x0f\x10\x06\x0f\x11\x06",
    "movq mm0, [eax+T]; movq [eax+T], mm0": b"\x0f\x6f\x80" + T + b"\x0f\x7f\x80" + T,
}
TESTS = ["TEST_NZ(eax, eax)", "!TEST_Z(eax, eax)", "CMP_NE(eax, 0)", "CMP_A(eax, 0)", "eax - 1u != 0xFFFFFFFFu"]
FPU = "double g_st[8]; int g_fp_top; uint64_t g_mm[8]; xmm_t g_xmm[8];\n#define _st g_st\n#define _fp_top g_fp_top\n#define _mm g_mm\n#define _xmm g_xmm\n"
STATE = ("uint32_t ecx = 0, edx = 0, ebx = 0, esi = 0, edi = 0, ebp = 0, _cf = 0, _flag_a = 0, _flag_b = 0,"
         " _flag_k = 0; int _df = 1, _fpu_cmp = 0; uint32_t esp = 0x1001F000u;")


def lift(encoding, known=True):
    """known: as part of a function, with the registers that hold the table found."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    lifter = Lifter()
    ins = [LinearInstruction(i) for i in md.disasm(encoding, 0x1000)]
    if known:
        lifter._addr_regs = lifter.addr_regs(ins)
    return "\n".join(line for i in ins for line in lifter.lift_instruction(i))


def main():
    bad = 0
    A, S = "RECOMP_INDEX(eax)", "RECOMP_INDEX(esi)"
    for encoding, marked in [(b"\x8a\x88" + T, [A]),                         # [eax + T]
                             (b"\xbe" + T + b"\x8a\x0c\x30", [A]),          # esi = T: [eax + esi]
                             (b"\xbe" + T + b"\x8a\x0c\x06", [A]),          # esi = T: [esi + eax]
                             (b"\x8a\x0c\x30", [S]),                        # [eax + esi]
                             (b"\x8b\x0c\x86", []),                         # [esi + eax*4]
                             (b"\x8b\x46\x08", []),                         # [esi + 8]
                             (b"\x8b\x46\xf8", []),                         # [esi - 8]
                             (b"\x8b\x04\x85" + T, []),                     # [eax*4 + T]
                             (b"\x8d\x80" + T, [])]:                        # lea
        got = re.findall(r"RECOMP_INDEX\(\w+\)", lift(encoding))
        if got != marked:
            print("FAIL marked %s, not %s: %s" % (got, marked, lift(encoding)))
            bad += 1
    if not shutil.which("cl"):
        print("note: no cl on PATH, the lifted text checked only")
    else:
        fns, checks = [], []
        for name, encoding, known in [(n, e, k) for n, e in SHAPES.items() for k in (True, False)]:
            for test in TESTS:
                n = len(fns)
                fns.append("__declspec(noinline) uint32_t f%d(uint32_t eax) { %s\n%s\ng_ecx = ecx + esi + edi + _flag_a + _flag_b + _cf;"
                           " if (%s) return 1; do { MEM8(0x10011000u + eax) = (uint8_t)eax; eax = eax + 1; }"
                           " while (eax < 4u); return 2; }" % (n, STATE, lift(encoding, known), test))
                checks.append("  if (f%d(0) != 2 || f%d(1) != 1) { puts(\"FAIL %s, then %s\"); bad++; }" % (n, n, name, test))
        src = ("#include <windows.h>\n#include \"recomp_types.h\"\n" + GLOBALS + FPU + "\n".join(fns)
               + "\nint main(void) { int bad = 0;\n  VirtualAlloc((void *)0x10010000, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);\n"
               + "\n".join(checks) + "\n  return bad; }\n")
        with tempfile.TemporaryDirectory() as d:
            cfile, exe = os.path.join(d, "t.c"), os.path.join(d, "t.exe")
            with open(cfile, "w") as f:
                f.write(src)
            for opt in ("/Od", "/O1", "/O2"):
                r = subprocess.run(["cl", "/nologo", "/w", opt, "/DRECOMP_FLAT_MEMORY", "/I" + HEADERS, cfile, "/Fe" + exe, "/Fo" + d + "\\"],
                                   capture_output=True, text=True)
                if r.returncode:
                    print("FAIL the check does not compile (%s):\n%s" % (opt, (r.stdout + r.stderr).strip()[:1500]))
                    bad += 1
                    break
                r = subprocess.run([exe], capture_output=True, text=True)
                if r.returncode:
                    print("cl %s\n%s" % (opt, r.stdout.strip() or "exit code 0x%X" % r.returncode))
                    bad += 1
    print("%s: %d failed" % ("FAIL" if bad else "ok", bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
