#!/bin/sh
# The guest as an x86-32 PE (clang + lld), lifted twice: gen/ and gen-flags/ (flags_plan.py).
#   build-guest.sh OUT
set -e
HERE=$(cd "$(dirname "$0")" && pwd); OUT=$1; mkdir -p "$OUT"
CC="${GUEST_CC:-clang} --target=i686-pc-windows-msvc -DGUEST_X86 -O2 -ffreestanding -fno-builtin -fomit-frame-pointer -fno-vectorize -fno-slp-vectorize -fno-unroll-loops -w"
$CC -march=pentium -mno-sse -c "$HERE/guest.c" -o "$OUT/guest.obj"
$CC -march=pentium4 -msse2 -mfpmath=sse -c "$HERE/guest_sse.c" -o "$OUT/guest_sse.obj"
${GUEST_LINK:-lld-link} /nologo /subsystem:console /entry:start /nodefaultlib /base:0x400000 /fixed /safeseh:no "/out:$OUT/guest.exe" "$OUT/guest.obj" "$OUT/guest_sse.obj"
${PYTHON:-python3} "$HERE/lift.py" "$OUT/guest.exe" "$OUT/gen"
mkdir -p "$OUT/gen-flags"; cp "$OUT"/gen/* "$OUT/gen-flags/"
${PYTHON:-python3} "$HERE/../../tools/lift/flags_plan.py" --trust-abi "$OUT/gen-flags" --pe "$OUT/guest.exe"
