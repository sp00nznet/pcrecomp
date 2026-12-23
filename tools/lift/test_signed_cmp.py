"""Signed compares of a byte or a word are right for negative values, optimised.

A cmp of words is lifted left-aligned, `(uint32_t)(LO16(eax)) << 16`, and
jl/jge/jg/jle read it as signed. MSVC 19.51 (Visual Studio 2026 18.6) at /O1
and /O2 takes such a value for non-negative as soon as it is cast to int32_t
and compared with a constant: `cmp ax, 0; jl` never jumped. Found on Star Wars:
Galactic Battlegrounds, whose "no unit given" (-1) then indexed the unit list.
cdq read eax's sign the same way.

recomp_types.h's own macros are compiled and run with the host C compiler, for
every byte and word, when one is on PATH (cl from a Visual Studio prompt,
clang-cl, clang, gcc or cc, or $RECOMP_CC); otherwise only cdq's shape is
checked.

Run: py -3 tools/lift/test_signed_cmp.py
"""

import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import capstone

from generate import LinearInstruction
from lift32 import Lifter

HEADERS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "runtime", "recomp32")
CONDITIONS = [("CMP_L", "<"), ("CMP_LE", "<="), ("CMP_G", ">"), ("CMP_GE", ">=")]
WIDTHS = [(16, "uint16_t", "int16_t"), (8, "uint8_t", "int8_t")]
RIGHT = [0, 1, 5, -1, -5, None]     # None: not a constant
# what the header's inline functions refer to, as in flags_selftest.c
GLOBALS = """uint32_t g_eax, g_ecx, g_edx, g_esp, g_ebx, g_esi, g_edi, g_ebp, g_cur_func;
ptrdiff_t g_mem_base;
uint32_t g_icall_trace[ICALL_TRACE_SIZE], g_icall_from[ICALL_TRACE_SIZE], g_icall_trace_idx, g_icall_count;
recomp_func_t recomp_lookup_manual(uint32_t va) { (void)va; return NULL; }
recomp_func_t recomp_lookup(uint32_t va) { (void)va; return NULL; }
recomp_func_t recomp_lookup_import(uint32_t va) { (void)va; return NULL; }
"""


def emit(encoding):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    insn = LinearInstruction(next(iter(md.disasm(encoding, 0x1000))))
    return "\n".join(Lifter().lift_instruction(insn))


def program(cdq):
    """Every condition, width and right-hand side against a compare of volatile ints."""
    functions, checks = [], []
    for name, op in CONDITIONS:
        for bits, unsigned, signed in WIDTHS:
            for right in RIGHT:
                f = "f%d" % len(functions)
                shift = 32 - bits
                b = "y" if right is None else "0x%Xu" % (right & 0xFFFFFFFF)
                functions.append(
                    "NOINLINE int %s(uint32_t x, uint32_t y) { uint32_t a = (uint32_t)((%s)x) << %d,"
                    " b = (uint32_t)((%s)%s) << %d; (void)y; if (%s(a, b)) return 1; return 0; }"
                    % (f, unsigned, shift, unsigned, b, shift, name))
                checks.append(
                    "  { int wrong = 0; for (x = 0; x < 0x%Xu; x++) { volatile int p = (%s)x, q = (%s)%s;"
                    " wrong += %s(x, y) != (p %s q); }\n"
                    "    if (wrong) { printf(\"FAIL %s, %d bits, %s: %%d values\\n\", wrong); bad++; } }"
                    % (1 << bits, signed, signed, b, f, op, name, bits,
                       "a variable" if right is None else "against %d" % right))
    for bits, unsigned, signed in WIDTHS:
        f = "cdq%d" % bits
        functions.append("NOINLINE uint32_t %s(uint32_t x) { uint32_t eax = (uint32_t)((%s)x) << %d, edx;\n%s\n"
                         "return edx; }" % (f, unsigned, 32 - bits, cdq))
        checks.append("  { int wrong = 0; for (x = 0; x < 0x%Xu; x++) { volatile int p = (%s)x;"
                      " wrong += %s(x) != (p < 0 ? 0xFFFFFFFFu : 0u); }\n"
                      "    if (wrong) { printf(\"FAIL cdq, %d bits: %%d values\\n\", wrong); bad++; } }"
                      % (1 << bits, signed, f, bits))
    return ("#include \"recomp_types.h\"\n#ifdef _MSC_VER\n#define NOINLINE __declspec(noinline)\n#else\n"
            "#define NOINLINE __attribute__((noinline))\n#endif\n" + GLOBALS + "%s\n"
            "int main(int argc, char **argv) { int bad = 0; uint32_t x, y = (uint32_t)(argc - 4); (void)argv;\n"
            "%s\n  return bad ? 1 : 0; }\n" % ("\n".join(functions), "\n".join(checks)))


def main():
    bad = 0
    cdq = emit(b"\x99")
    if "(int32_t)eax" in cdq:
        print("FAIL cdq reads the sign through an int32_t cast:\n%s" % cdq)
        bad += 1
    names = [os.environ.get("RECOMP_CC"), "cl", "clang-cl", "clang", "gcc", "cc"]
    cc = next((p for p in (shutil.which(n) for n in names if n) if p), None)
    if not cc:
        print("note: no C compiler, cdq's shape checked only")
    else:
        msvc = os.path.splitext(os.path.basename(cc))[0].lower() in ("cl", "clang-cl")
        with tempfile.TemporaryDirectory() as d:
            cfile, exe = os.path.join(d, "t.c"), os.path.join(d, "t.exe")
            with open(cfile, "w") as f:
                f.write(program(cdq))
            for opt in ("/Od", "/O1", "/O2") if msvc else ("-O0", "-O1", "-O2"):
                if msvc:
                    cmd = [cc, "/nologo", "/w", opt, "/I" + HEADERS, cfile, "/Fe" + exe, "/Fo" + d + "\\"]
                else:
                    cmd = [cc, "-w", opt, "-I" + HEADERS, cfile, "-o", exe, "-lm"]
                r = subprocess.run(cmd, capture_output=True, text=True)
                if r.returncode:
                    print("FAIL the check does not compile (%s):\n%s" % (opt, (r.stdout + r.stderr).strip()[:600]))
                    bad += 1
                    break
                r = subprocess.run([exe], capture_output=True, text=True)
                if r.returncode:
                    print("%s %s\n%s" % (os.path.basename(cc), opt, r.stdout.strip()))
                    bad += 1
    print("%s: %d failed" % ("FAIL" if bad else "ok", bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
