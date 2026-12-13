#!/bin/sh
# Build and run every win32hle selftest, each linked with the whole layer.
#
# On Linux x86 the default is gcc -m32: guest addresses are host addresses
# (flat). HLE_BASED=1, or any macOS host, builds 64-bit instead, with the
# guest's 4 GB as one block in the host (based; guest_mem.c), and
# HLE_MEM_BASE=0x100000000000ull puts that block at a fixed address (the lift's
# RECOMP_MEM_BASE). Needs SDL2 and
# SDL2_ttf for the target (README; on a Mac, Homebrew's sdl2 and sdl2_ttf).
set -u
cd "$(dirname "$0")"
CORE=$(ls *.c | grep -v _selftest.c)
TMP=${TMPDIR:-/tmp}
if [ "$(uname -s)" = Darwin ] || [ "${HLE_BASED:-0}" = 1 ]; then
  CC=${CC:-cc}
  ARCH=${HLE_MEM_BASE:+-DRECOMP_MEM_BASE=$HLE_MEM_BASE}
  LIBS=$(pkg-config --cflags --libs sdl2 SDL2_ttf)
  TMP=$TMP/hle-based
  mkdir -p "$TMP"
else
  CC=${CC:-gcc}
  ARCH=-m32
  # pkg-config reads the .pc files beside the 32-bit libSDL2.so and
  # libSDL2_ttf.so the compiler itself would link (Debian
  # /usr/lib/i386-linux-gnu, Fedora /usr/lib, Arch /usr/lib32), never the
  # host's 64-bit ones. -print-file-name answers on gcc and clang alike, with
  # the bare name when the library is not there. HLE_PKG_CONFIG_LIBDIR
  # replaces that search.
  if [ -z "${HLE_PKG_CONFIG_LIBDIR:-}" ]; then
    HLE_PKG_CONFIG_LIBDIR=
    for l in libSDL2.so libSDL2_ttf.so; do
      f=$($CC $ARCH -print-file-name=$l 2>/dev/null)
      case $f in /*) ;; *) continue ;; esac
      d=${f%/*}/pkgconfig
      [ -d "$d" ] || continue
      d=$(cd "$d" && pwd -P)
      case ":$HLE_PKG_CONFIG_LIBDIR" in *":$d:"*) ;; *) HLE_PKG_CONFIG_LIBDIR=$HLE_PKG_CONFIG_LIBDIR$d: ;; esac
    done
    HLE_PKG_CONFIG_LIBDIR=${HLE_PKG_CONFIG_LIBDIR}/usr/share/pkgconfig
  fi
  # SDL_ttf.h includes only SDL.h, so the flags of SDL2_ttf's private
  # requirements (freetype2, harfbuzz and theirs) are not needed: pkgconf stops
  # at depth 1 and does not ask for their 32-bit development files. The
  # older pkg-config, without the option, does the whole walk.
  export PKG_CONFIG_LIBDIR=$HLE_PKG_CONFIG_LIBDIR
  if ! LIBS=$(pkg-config --maximum-traverse-depth=1 --cflags --libs sdl2 SDL2_ttf 2>/dev/null ||
              pkg-config --cflags --libs sdl2 SDL2_ttf); then
    echo "No 32-bit SDL2 and SDL2_ttf in $HLE_PKG_CONFIG_LIBDIR: install their 32-bit development packages, with those they require, or set HLE_PKG_CONFIG_LIBDIR" >&2
    exit 1
  fi
fi
fail=0
for t in *_selftest.c; do
  exe=$TMP/${t%.c}
  # shellcheck disable=SC2086  # CORE, ARCH and LIBS are lists
  if $CC $ARCH -O1 -Wall -Wno-unused-function -Wno-unused-but-set-variable -I../recomp32 -I. $CORE "$t" $LIBS -lpthread -lm -o "$exe"; then
    if SDL_VIDEODRIVER=dummy SDL_AUDIODRIVER=dummy "$exe" > "$exe.out" 2>&1; then echo "ok    $t"; else echo "FAIL  $t"; tail -5 "$exe.out"; fail=1; fi
  else
    echo "BUILD FAIL  $t"; fail=1
  fi
done
exit $fail
