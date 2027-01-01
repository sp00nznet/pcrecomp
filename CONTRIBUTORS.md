# Contributors

Thank you to everyone who has contributed code, fixes, testing, or a hard-won
debugging insight. This file is the canonical record of who did what; the
CHANGELOG tells the story change by change, but credit lives here. The tools
and published work pcrecomp builds on are credited in the README's
[Credits](README.md#credits).

If you've contributed and aren't listed (or a line is wrong), open a PR against
this file. We want every name right.

---

## Maintainer

### Ned Heller ([@sp00nznet](https://github.com/sp00nznet))
Project creator and maintainer. The disassemblers and lifters (x86-16, -32 and
-64), the PE, NE and Mach-O tooling, the native32 and win32hle runtimes, the DRM
unwrappers, and the game projects that built them.

---

## Contributors

### Chris Pressland ([@cpressland](https://github.com/cpressland))
**native32 under Wine** (#55): found why lifted programs could not take a
callback under Wine. Wine leaves DEP off unless a process asks for it, so the
first fetch from the guest's code made the page executable and ran the original
machine code, silently; and under Rosetta (CrossOver on an Apple Silicon Mac)
Wine reports an instruction fetch as a read. `native32_init` now turns DEP on,
and the fault handler takes a read of the faulting instruction's own address as
a fetch. This is what lets native32 games run on macOS and Linux under Wine; it
was found and proved with Red Alert 2 on a Mac (sp00nznet/redalert2-recomp#1).

**win32hle on a 64-bit host** (#100): win32hle runs on macOS and 64-bit Linux,
with the guest's 4 GB as one block of host memory (`guest_mem.c`): pointer
conversions throughout, COM objects and their data kept in guest memory, guest
varargs read from guest memory, macOS's 16 KB pages, and selftests that build
64-bit.

**DirectX 6** (#154, #158): DirectDraw 4 and Direct3D 3 in software
(IDirectDraw4 and its surfaces, IDirect3D3 and Device3, a multithreaded
perspective-correct, z-buffered, bilinear, alpha-blending rasteriser) and a
focused first window; then the review follow-ups: the texture cache resized
with its surface, the z-buffer released, a uniqueness value per surface, and
`ddraw_selftest.c`.

**Theme Park World's input, text and sound** (#159, #160, #161, #164):
DirectInput 3 and 5 on the system mouse and keyboard; `lfWidth` stretching and
squeezing text (the park's sign-fitting loop hung without it); the mouse held
in the picture, with a HiDPI fix to the cursor warp; and DirectSound's play
cursor moving between mixes (the movie audio ran a lap ahead). All found and
proved with Theme Park World on a Mac (cpressland/tpw-recomp).

**Direct3D on the GPU through Metal** (#163): `d3d_metal.m` behind a new
`d3d_gpu.h` seam, shading as the software rasterizer does, with the flip handed
to the presenter without the game waiting, and the frame pacing split out of it
into its own change. Theme Park World on an M1 Pro went from 7 to 80 frames a
second.

**Jurassic Park's input and movies, and Theme Park World's frame rate** (#194,
#198, #199, #201): DirectInput's `DIPROP_AXISMODE` the right way about (relative
axes had reported the cursor's place, and the pointer ran away), `Acquire` and
`Unacquire` answering `DI_NOEFFECT` when nothing changes (the game flushed its
input every frame), and `BinkGoto` seeking with the Bink demuxer, so a looped
movie finds its frames again. The frame pacer lets a frame run 60% of a refresh
over before holding every frame longer, and the texture cache converts through
a table: Theme Park World no longer drops to 30 fps while it streams textures
(measured on a Steam Deck). Found and proved with Jurassic Park: Operation
Genesis and Theme Park World.

**Direct3D on the GPU through Vulkan, DirectInput 8, and VC6's exception frames**
(#187, #268, #270): `d3d_vulkan.c`, the Linux renderer behind `d3d_gpu.h`, made
part for part like the Metal one, with the same shading as the software
rasterizer, surfaces packed and unpacked by compute shaders, and frames read
back into a ring so the game never waits for the GPU; its SPIR-V is pinned to
one glslang and regenerates byte for byte. DirectInput 8's devices report its
own types and are `IDirectInputDevice8A`, so Jurassic Park: Operation Genesis's
pointer moves again. And lift/eh32 knows MSVC 6's `_EH_prolog` frames, found in
C&C Renegade's `Game.exe`, where a catching frame had no landing pad.

**What Star Trek: Legacy and C&C Renegade need of win32hle** (#275-#282): static
TLS in every thread's TIB; guest C++ exceptions (`eh32.c`, native32's scheme on
guest memory), caught by type through the guest's own frames and landed in the
catching function; `hle_screen_flip`, so a host's own Direct3D renderer is paced
as a flip instead of drawing 400 frames a second; `d3d8`, `d3d9` and `dinput8`
as system modules for a game that loads them by name; `SetThreadName`'s
exception let through; 24-bit DCs that draw and take text; `hle_audio_tap`,
to hear what a headless run played; and a saves folder only the mod overlay
has, listed. Found and proved with stl-recomp and
[cncr-recomp](https://github.com/cpressland/cncr-recomp) on macOS and Linux.

**A game controller, imported exception frames, and a faster disassembler**
(#329-#333, #338): win32hle's DirectInput shows a game the host's controller as
Windows shows an Xbox 360 one, in whatever data format the game declares, and can
give a non-exclusive mouse its relative movement; `SetCursorPos` places the
pointer by the picture shown, which a Direct3D game needs; XInput loads by name;
lift/eh32 finds the frames installed through another DLL's `_EH_prolog` (209
functions with a catch in MFC42.dll had no landing pad); and disasm32 decodes each
address once, which takes D3DX 9 from 23 minutes to 3 (their measurement) and a
fifth to a half off the time of our larger titles, with the same catalog byte for
byte. Found and proved with Star Trek: Legacy.

### Haukur Rósinkranz ([@hauxir](https://github.com/hauxir))
**win32hle in the browser** (#148): an Emscripten/WebAssembly host for the
win32hle layer, so a lifted game runs in a web page. The guest image sits in
linear memory, DirectSound plays through a shared-memory ring drained by an
AudioWorklet, frames go to the page's WebGL presenter, and Bink movies are
played by the page. Fixes the web port turned up apply to every host: a Bink
stub that reads the real `.bik` header instead of failing (Yuri's Revenge
crashed without it), INI, `_lcreat` and docfile writes routed to the mod
overlay, and kept directory listings for the case-insensitive path match
(on the browser's storage, listing on every miss took minutes). Built and proved
with Red Alert 2 (sp00nznet/redalert2-recomp).

### Daniel Nylander ([@yeager](https://github.com/yeager))
**Malformed input, and free disk space** (#145, #146, #147): `unlzexe.py`
bounds-checks the header, the relocation tables and every back-reference
(before, a bad stream could read bytes from the end of the output through
Python's negative indexing); the 16-bit MZ analyzer validates the header
against the file before using it; and win32hle gained
`GetDiskFreeSpaceExA`, with lexical `..` now stopping at a mapped drive's
root, as it does on Windows. Each came with tests.

### neurocontrarian ([@neurocontrarian](https://github.com/neurocontrarian))
**Operation Flashpoint on win32hle** (#168, #169, #170, #171, #172, #173,
#174, #175): a run of fixes and speed-ups found by bringing Operation
Flashpoint: Cold War Assault up as a native Linux build,
[ofp-recomp](https://github.com/neurocontrarian/ofp-recomp). `VirtualFree
(MEM_RELEASE)` fails as on Windows for an address inside a reservation (it
was freeing the game's whole memory pool), and a handle closed during a wait
counts as signalled. A based host can give the guest the 4 GB a
large-address-aware program gets (`hle_vm_any_hi`), draw the game with its own
OpenGL or Vulkan renderer (`hle_screen_gl`), and time each import on the main
thread for a profiler. Winsock gained `select` and a hook after a UDP
broadcast, which is how OFP's server list fills from Internet servers. In the
lifter's runtime: opt-in caches for indirect calls (loading stalls 3.8 s to
3.0 s) and the x87 stack as a moving pointer with a function's own pushes in
locals (+47 % frames in x87-heavy code).

**DirectSound 3D and DirectSound 8** (#176): 3D buffers and the listener
(distance attenuation and panning, normal and head-relative), `DirectSoundCreate8`
and the `IDirectSoundBuffer8` methods, with a selftest. Operation Flashpoint
places its sounds with it.

### Peter Jorgensen ([@pete-jorgensen](https://github.com/pete-jorgensen))
**loop and jecxz leaving the function** (#166): `loop`, `loope`, `loopne`,
`jecxz` and `jcxz` whose target was not a block of the function being lifted
became a `goto` to a label that did not exist, and the generated C failed to
compile. They now dispatch with `RECOMP_ITAIL` and return, as `jmp` and `jcc`
do, through one helper (`_branch_to`), with a test
(`tools/lift/test_loop_exits.py`). Found on Operation Neptune's `ONWIN32.EXE`.
A follow-up test covers `jcxz` with the address-size prefix (#191).

### GatoHusmeador ([@GatoHusmeador](https://github.com/GatoHusmeador))
**Red Alert 2 on a Mac, native** (#245, #246, #247, #248, #249, #250, #251):
the Windows behaviour Red Alert 2's and Yuri's Revenge's menus count on, found on
an M1 Mac's native host. A dialog under a moving mouse hears `WM_NCHITTEST` first
(the campaign screens light their side emblems from it); the most overdue timer
gets its `WM_TIMER` first (the menu radar's movie stood still while shorter timers
won every turn); an owner-drawn button tells its parent when it is pushed
(`WM_DRAWITEM`, `ODA_SELECT`), so the menu buttons show their pressed frame; and
a Bink movie loops past its last frame, its clock starting at the first frame
taken (an in-battle animation had frozen the game). For the macOS window: full
screen without a Space of its own, so the menu bar and Dock stay out of the
map's scrolling edges; `hle_screen_confine(2)`, the mouse held only in a battle;
and `hle_screen_crop_hook`, so an 800x600 menu fills a large screen. Each
user32 fix came with a selftest.

**Red Alert 2 saves, input, and the window on Linux and macOS** (#257, #258,
#259, #263, #264, #265): `StgOpenStorage` reads a compound file that ends in a
part sector, as Windows writes saves (69 of 84 of one player's original saves
had crashed on load); the input pump runs between timers, not only on an empty
queue, so the Load screen's clicks come in when its paint outruns its timer; no
mouse rectangle under gamescope, whose Xwayland refused it and ended the game as
a battle began; on macOS, the mouse held by the window's own confinement
rectangle, so it reaches the bottom row after leaving full screen and back; the
game's own icon for the window and the Dock; and `hle_proc_filter`, so a host's
text in a control the game keeps emptying doesn't flicker.

**The desktop's own pointer** (#400): `hle_screen_host_cursor`, for a host that shows
its own pointer in place of a cursor from the game's resources, as Red Alert 2's
menu arrow is.

### Erik Ozzetti Martins ([@erikomis](https://github.com/erikomis))
**GTA and GTA2, and DirectX 7** (#200): what GTA1's and GTA2's native hosts
(sp00nznet/gta#1) needed, each learned from a fault or a capture. `Flip` honours
its target, as SciTech MGL's page flipping expects; Direct3D lists RGB Emulation
before the HAL, as Windows does; `IDirectDraw7`, `DirectInput8Create`,
`DirectDrawCreateClipper` and DirectMusic's module; Bink movies into a
DirectDraw primary; a host presenting on its game's frame boundary
(`hle_screen_hold`); and lift32's `pushaw`/`popaw`, whose absence put GTA2's
timestamp read onto its caller's saved registers.

### wheatleyinspace ([@wheatleyinspace](https://github.com/wheatleyinspace))
**Packed SSE compares in lift64** (#222): `cmpXXps` and `cmpXXpd` were caught by
the scalar pattern and wrote lane 0 only; the masks are now written in every
lane. Found as a tilted camera and broken geometry in a 64-bit game's 8,772-function
lift.

### Jonathon Padfield ([@trammel](https://github.com/trammel))
**Selftests on any Linux, and self-patching jumps in lift16** (#256, #260, #261,
#262): `build_selftests.sh` asks the compiler where the 32-bit SDL2 lives, so
the win32hle selftests build on Fedora and Arch as well as Debian, and compiles
the layer once for all of them (315 seconds to 14); `difftest.py` links with
libm on Linux, so its default run works again. In `lift16`, a `jmp short` whose
displacement the program rewrites before it runs (an unrolled sprite blitter's
per-width entry) now goes where the patch says, through a switch over every
instruction in reach; before, every sprite was drawn four words wide.

### olivergrosche ([@olivergrosche](https://github.com/olivergrosche))
**KISS Psycho Circus at 1080p, and CivNet 1.0.2** (#269, #271): gpu3d uploads
only the rows of a 16-bit 2D layer that changed, or were not all key last time;
under a HUD that took KISS's first level at 1920x1080 from 41 to 58 frames a
second. And for the later, four-language CivNet: Win16's `GetTextFace` (without
it the game said it could not load its fonts and quit), `GetScrollRange`,
`CopyRect`, `lstrcmp`, `IsCharAlphaNumeric`, and the purge of `WNetGetCaps`.

### CJ ([@rages4calm](https://github.com/rages4calm))
**G-Nome's network play** (#272): DirectPlay's lobby answers `EnumAddressTypes`
with `DPAID_INet`, the one address type its TCP/IP provider takes. 7th Level's
G-Nome asks for it before it builds the address it connects with, and without
an answer hosting and joining never got past the provider list; with it, copies
of the game host, join and play a match, weapon fire and all. Found and proved
with [g-nome-recomp](https://github.com/rages4calm/g-nome-recomp).

**Shipping G-Nome** (#287): `PCRECOMP_MUTE` sets the session's mute flag and no
longer the player's volume level, which Windows keeps per program (a muted test
run left the game at 0%, and `=0` at 100%); `PRESENT_KEY_F10` leaves F10 to a
game that uses it in play, with Ctrl+Shift+F10 the settings menu; and
`PCRECOMP_DPLOG` off at `0`, logging to stderr, with who searched and connected
for a "my friend can't find my game" report.

### CodaLilitari ([@CodaLilitari](https://github.com/CodaLilitari))
**Hellbender off Windows** (#283, #284, #285): win32hle's waveOut plays, on
dsound.c's host streams, each buffer given back as it has been played, so a
game that mixes its own sound (Hellbender, Fury3) is heard and paced off
Windows, with `waveout_selftest.c`; MFC's MDI child gets its
`MDICREATESTRUCT` and so its view, the desktop window has the screen's
rectangle, and Enter presses a dialog's default button, with the calls
Hellbender's start makes; and `build_selftests.sh` on Ubuntu 24.04's pkgconf,
which answers depth 1 with nothing. Found and proved with Hellbender on Linux,
from the title through 22 missions; their
[OpenHellbender](https://github.com/CodaLilitari/OpenHellbender) grew out of ours.

**Signed compares on MSVC 19.51** (#291): with Visual Studio 2026's 19.51 at
`/O1` and `/O2`, a byte or word shifted up to bit 31 and cast to `int32_t` is
taken for non-negative, so a lifted `cmp ax, 0; jl` never jumped. #127 had taken
that cast out of the sign-flag tests; `CMP_L`, `CMP_LE`, `CMP_G` and `CMP_GE`
still had it, and so did `cdq`. From 19.51 on the four compares flip both sign
bits and compare unsigned, with no change for any other compiler, and `cdq` goes
through `TEST_S`. `test_signed_cmp.py` checks every byte and word at three
optimization levels. Traced from Star Wars: Galactic Battlegrounds, where a unit
id of -1 got past the check for negative ids and the game crashed as a map
loaded. Their port of it is
[OpenGalacticBattlegrounds](https://github.com/CodaLilitari/OpenGalacticBattlegrounds).

**Win16 lifting and host** (#428, #429, #430, #431, #432, #433, #434, #435, #436,
#438, #440, #441): in the lifter, `__AHINCR` and `__AHSHIFT` chained through
arithmetic (Jazz Jackrabbit, SimAnt and Outpost had wrong constants), segment
fixups in a `cmp`, 32-bit near calls and returns, call tables in DGROUP, and
imports by name between modules lifted together, where a missing export now stops
the lift. In the host, a global block keeps its handle as it grows, the command
line has a PSP of its own and no longer overwrites the program's data,
`OF_PARSE` opens nothing, a destroyed window's timers are let go, `GetMessage`
fills `MSG` for `WM_QUIT`, `KERNEL.DOS3Call` reaches the `INT 21h` handler, and
far procedure pointers stored in data segments are bound. Each came with a test
that fails without it. Then multiple-document windows (#439) and the stack sizes of
20 imports (#437), both done a second time from Microsoft's SDK alone, to keep
Wine's source out of an MIT toolkit.

**DOS interrupts** (#449, #450): keys and timer ticks that arrive while a program
has interrupts off are kept for its handlers, as Warcraft II needs.

**The 32-bit lifter, disassembler and difftest** (#402, #403, #405, #406, #407,
#409, #421, #422, #423, #424, #426): the x87 stack's TOP in `FNSTSW` and an
`FNINIT` that empties it; tail calls that take an exception frame down under
clang; exception scope tables lying side by side; branches past the reach cap;
callbacks whose first push reads as a name, which led to the end of a fault that
had cost Flash MX 2004 eleven functions; DirectInput's key table in a code section; and
switches through byte offsets. difftest builds with Clang on Windows, says what it
did not compare, and can compare all of memory.

**win32hle closer to Windows** (#401, #404, #408, #410, #411, #412, #413, #414,
#415, #416, #417, #418, #419, #420, #425, #427): private profiles edited in
place, where each write had added a section no read reached (Yoda Stories forgot its
sound settings at every start); a registry file replaced whole or not at all; movable
local memory with lock counts; the first window's activation, minimized windows,
low-word handles and the extended keys' scan codes; and large `mmio` files streamed.
For hosts that ask: a 256-colour display, a resource language and strict bitmap
files. On Windows hosts: overlay paths and fonts. Nearly all with a self-test.

### Nicholas Gower ([@nicholasgower](https://github.com/nicholasgower))
**Computed near `ret` in lift16** (#292): hand-written 16-bit asm jumps by
pushing an offset and running `ret`; every near `ret` was lifted as a plain
return, so the pushed continuation was lost and the C function returned early.
`Lifter(computed_ret=True)`, off by default, pops the IP and, unless it is the
lifted call's sentinel, dispatches to it in the function's code segment; `ret
imm16` drops its argument bytes first. It is the 16-bit half of lift32's option
of the same name, with a test that compiles and runs each case. Found in
SimEarth (1990), where one routine pushes `0x9D` and returns to it later, while
building [Lovelock](https://github.com/nicholasgower/Lovelock).

### Soar Qin ([@soarqin](https://github.com/soarqin))
**DOS programs one basic block at a time** (#365): the block discovery and lifting for COM, MZ and
LE programs that manage their own return addresses, with the DOS interrupt hooks, the VGA latches and
the Sound Blaster's 4-bit ADPCM beside them, out of the 52 DOS games of their
[DOS Ports](https://github.com/soarqin/dos-recomp). On the way they corrected the flags
that lift32 gave CMPS, SCAS, narrow shifts, full rotations and `fprem` in every title.

### ostoich ([@ostoich](https://github.com/ostoich))
**CPUID on gcc and clang** (#397): it did nothing unless built with MSVC, so a
library asking for MMX got its answer by chance, and Caesar IV's Bink movies came
out too dark. It asks the host on x86 now, and elsewhere answers as a Pentium M with
what lift32 translates, with a self-test. Their testing is credited below too.

---

## Issue reports and testing

### didslima ([@didslima](https://github.com/didslima))
**Bink decoder errors in Yuri's Revenge** (#289): reported, from Linux, that a
persistent decoder error left the game's movie loop spinning and the menu deaf,
with an injected error at three points of the menu movie and millions of
`BinkWait` calls counted. Then ran it all again on `main`, 11 runs over three
builds: the loop is paced there, and the one-line change we had suggested would
have cost half the remaining frames after a single passing error, so it was left
out. Also worked out that on FFmpeg 7.1 a corrupt file's errors come back from
`avcodec_send_packet`, and that such a file still ends as it should.

### ostoich ([@ostoich](https://github.com/ostoich))
**Caesar IV on Apple silicon** (#290): took pcrecomp, unmodified, to a native Mac
port of Caesar IV (2006), [caesar4-mac](https://github.com/ostoich/caesar4-mac),
with its first mission played through and saving and loading working, and told us
about it. A second port followed, Pharaoh and Cleopatra (1999),
[pharaoh-mac](https://github.com/ostoich/pharaoh-mac).
Then turned what the port had cost into 18 findings, each with the file and
the effect. Fixed from those descriptions so far: a `try` inside a catch block, thrown
objects never destroyed, SSE state lost on a thread switch, `fistp` of values that do
not fit, exception frames the lifter missed, throws from a C runtime in the exe, jump
tables past 256 entries, the ring options in difftest, and missing SSE/MMX packs and
min/max.

### Firestorm808 ([@Firestorm808](https://github.com/Firestorm808))
**native32's unchecked allocations** (kotor-recomp#6): read the runtime and
reported the allocations whose failure would fault at a low address, far from
its cause. native32 now ends the run naming what it could not get.
