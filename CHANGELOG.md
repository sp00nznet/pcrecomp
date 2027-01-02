# Changelog

All notable changes to pcrecomp. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [SemVer](https://semver.org/).

## [Unreleased]

### lift32: `pshufw`
- The SSE shuffle on the MMX registers, which was left out as unimplemented. A 2001 game's palette matcher uses it without asking
  for SSE.

### native32: the host's input for DirectInput 8
- `native32_input_*` reaches a game's DirectInput 8 mouse and keyboard; only those made through DirectInput 1-7 were wrapped.

### native32: less work at every native call
- `RECOMP_RESOLVE_CACHE` and `RECOMP_ICALL_SITE_CACHE` can be used with native32: call `native32_cached_lookup()` after
  `native32_init()`. Without it the cache would also keep imports, and run the wrong one.
- A thread that lets go of the machine for a native call leaves its registers in the globals; they are put away only when
  another thread takes the machine. `native32_name`, asked at every call, remembers where each name was. KotOR, which
  draws some things one GL call a vertex, is the title measured.

### dos32: keys and timer ticks that come with interrupts off, by @CodaLilitari
- A key pressed between `CLI` and `STI` waits for the program's own `INT 9` instead of going to the BIOS's buffer (#449).
- A timer tick due there is delivered at the `STI`, up to four as before when more are due; it used to be lost (#450). Warcraft II's
  wait loop missed them, and Wacky Wheels lost 271 in a race, where its timer now runs at 127 a second for 125.

### win16: MDI windows, by @CodaLilitari
- `MDICLIENT` is a window of Windows' own, and a program can make, activate, arrange and close its documents in it;
  `DefMDIChildProc` is there too (#439). `DefFrameProc` and `TranslateMDISysAccel` are still stubs.
- `win16.py`: the stack sizes of 20 more imports, and `WIN87EM.1` under the name the host has (#437). Both from Microsoft's
  Windows 3.1 SDK.

### present: a pad on a PC that has been on for 25 days
- No controller was ever found when Windows had been up between 24.9 and 49.7 days: the time of the next look started
  at 0, which is "later" once the tick count passes 2^31. Seen on a test VM 27 days up, with ESPN Extreme Games.

### present: the keypad's 5 on a pad
- `KP5` is a key name in `controller.ini`. The rest of the keypad already had names (`HOME`, `UPARROW`, `PGUP`...); ESPN
  Extreme Games brakes with this one.

### disasm32: a jump into equal-sized code slots
- `and reg, mask; add reg, arms; jmp reg` has arms of one size laid side by side and no table, so they were never found
  and the jump stopped the program. Smacker's picture decoder for DOS does it for every 4x4 block: ESPN Extreme Games'
  films played nothing. In `--selftest`.

### rtlink: .RTLink/Plus overlays made resident
- `tools/drm/rtlink.py` reads the section table of a DOS program linked with .RTLink/Plus (Pocket Soft), whose sections
  share one address, and lays each out at a fixed place of its own: every one can be lifted, and the manager's vectors
  become plain far jumps. It also gives the program's real entry point, which is not the EXE's. Used by SimFarm (30
  sections, 137 vectors). Self-check: `python tools/drm/rtlink.py`.

### native32: the private registry is saved whole or not at all
- `reg_save` wrote over the file in place, at every value: a program stopped in the middle left an empty one, and the
  next start had no keys. It writes `<file>.part` and renames it.

### present: a window with a menu bar gets the size it asked for
- `present_resize` left the menu bar out of its sum, so the picture was 20 lines short.

### native32: a host's clock for DirectInput's time stamps
- `native32_input_clock`, a function pointer: buffered events carry its time. GetTickCount moves in steps of 16 ms,
  and a game that takes the mouse's speed from the stamps (Virtual Pool's stroke) got it wrong by a step; a host
  that runs the game on a clock of its own could not stamp them with it.

### lift32: code that rewrites which register a mov reads
- `Lifter(patch_regs=...)`, and `drive32.lift_image(patch_regs=, computed_ret=)`: ModRM bytes the program writes over are
  read at run time, and `ret` as a computed jump can be asked for an address range only. Interplay's movie decoder draws each
  block by patching the sources of up to 64 `mov`s, and chains its handlers through the stack (Virtual Pool). Off by
  default. `tools/lift/test_patch_regs.py`.

### native32: `native32_direct_calls` leaves other instructions alone
- It also redirected `call rel32` found by its bytes. A DLL Windows can move never calls a fixed address that way, so
  every match was the middle of another instruction, on a function by the luck of where the DLL was loaded. X-Wing
  Alliance's Upgrade crashed at launch in runs where `hook_exterior.dll` landed on one. Only constant function pointers
  are redirected now, which is every real one of XWAU's (678 in 47 DLLs). In `native32_selftest`.

### present: attaching a window does not activate it
- `present_attach` gave the game's window its place with a `SetWindowPos` that also activated it, so the game was told
  it had the focus before it had finished starting: Knights of the Old Republic stopped there. The place and the style are
  set without activating; showing the window activates it as before.

### win32hle: the guest's clock starts with the program
- `GetTickCount`, `timeGetTime`, message and DirectInput times and `QueryPerformanceCounter` counted from the host's
  boot, and a millisecond count is negative as an int after 24.8 days. Theme Park World compares it with the time of a
  last click it never had, so on a computer left on that long every click was half of a double click, and its menus did
  nothing. They are one clock now, and it starts at 10 to 80 minutes with the program (not the same each time: games
  seed their random numbers with it). Nothing to set.

### native32: running out of memory says so
- A guest thread's TIB, TLS, stack or state, or the import shim table, that cannot be allocated ends the run with what
  was wanted and the error, where it was used unchecked. `native32_selftest --oom` covers it. Reported by
  @Firestorm808 (kotor-recomp#6), #446.

### win32hle screen: `hle_screen_host_cursor`, the host's pointer for a guest's cursors
- 1: a cursor from the guest's own resources is shown as the host's pointer, as a system cursor already is: Red Alert
  2's menu arrow, a copy of Windows 95's, becomes the desktop's arrow. 0 (the default): nothing changes. By @GatoHusmeador (#400).

### recomp32: CPUID answers on every host
- `CPUID` did nothing unless built with MSVC: the registers kept what they held, and a library's test for MMX got its
  answer by chance. Caesar IV's Bink 1.6 took its path for processors without MMX, and its movies came out darker,
  with full white from Y 235 up.
- Built with gcc or clang on x86 it asks the host, as with MSVC. On a host that is no x86 (arm64) the guest sees one
  processor, a Pentium M with what lift32 translates: the x87, RDTSC, CMPXCHG8B, CMOV, MMX, SSE and SSE2; no SSE3 and
  no 3DNow!.
- The `g_cpuid_*` masks and `g_cpuid_signature` apply to all three. A port built with gcc or clang whose library now
  takes a path that is not lifted clears the bits, as an MSVC host does. New `cpuid_selftest.c`. By @ostoich (#397).

### win32hle: closer to Windows, by @CodaLilitari
- Private profiles (`.ini`) are edited in place, comments and line endings kept, and read as Windows reads them (#404).
  Each write used to add a section that no read reached: Yoda Stories forgot its sound settings at every start.
- The registry file is replaced whole, and a save that fails is reported and undone (#412). Long values load whole, and
  malformed ones are refused (#410). Both files are written through a link.
- Movable `LocalAlloc` blocks have handles and lock counts (#419); Global and Local calls still take each other's blocks.
- The first visible window is activated when it is made or shown (#413); `IsIconic`, with minimized windows tracked
  (#420); window calls take a handle's low 16 bits (#411); the keypad, right Ctrl and Alt and Pause carry their scan
  codes (#408); a flip reaches the screen after an unused primary surface hid its chain (#417).
- `mmio` streams large files that are only read (#427).
- Off unless a host asks: a 256-colour display (`hle_set_palette_device`, #416), the language of a program's resources
  (`hle_set_resource_language`, #418), and `LoadImageA` failing on a bad bitmap file (`hle_set_strict_bitmap_files`, #414).
- On Windows hosts: overlay paths with a drive letter (#401) and the system's fonts (#425). The self-tests build with
  64-bit file offsets (#415).

### disasm32: code that reads as text is code
- A function named only by data (a vtable slot, the C runtime's initializer table) was refused when its first bytes read
  as a string, as `push 0x42424242; push 0` does ("hBBBBj"). Flash MX 2004 lost eleven entries by it and drew half its
  window. The NUL decides now: in code it belongs to an instruction. In since November; relift a title built with a
  toolkit from then on. Begun by @CodaLilitari in #407.
- The same for a NUL that reads as a ModRM byte or an empty jump, and UTF-16 text or a run of `push 0` in a code section
  is no longer taken for a table of code pointers. Sim Theme Park lost some 5,200 static constructors by the two and
  stopped at startup; Earth Siege 2, House of the Dead 2, Civilization III and KotOR lost a few entries each.

### The 32-bit lifter and its tests, by @CodaLilitari
Relift a title together with the new `recomp_types.h`.
- lift32: `FNSTSW` reports the x87 stack's TOP, and `FNINIT` clears the status and the stack (#405).
- disasm32, eh32: exception scope tables that lie side by side stay with their own frames (#424), and a vtable after one
  is not taken for a nested `__try`.
- disasm32: DirectInput's keyboard object table in a code section is data (#421). Switches through a byte offset in `cs:`
  are followed, and `lift32_cpu` keeps their arms in the function (#426).
- drive32: branches and fallthroughs past the reach cap are dispatched (#423).
- recomp32: a tail call from a body with an exception frame returns first, so clang takes the frame down (#402).
- difftest: links with Clang and Microsoft's runtime (#403); counts only comparisons the CPU completed and checks
  secondary entries (#406); lists inputs it skipped, and `--strict` fails on them (#409); `--exact-memory` (#422).

### Win16: lifting and host fixes, all by @CodaLilitari
Relift a Win16 title to get the lifter's part.
- ne_lift: `__AHINCR`/`__AHSHIFT` immediates chained through arithmetic get their values; Jazz Jackrabbit, SimAnt and
  Outpost had wrong constants (#435). `cmp` with a segment fixup compares with the selector (#428). A near call and `ret`
  with a 32-bit operand size push and pop 4 bytes (#434).
- ne_link: imports by name between modules lifted together resolve to their ordinals, and a missing export stops the lift
  (#433). Far procedure pointers stored in data segments are bound to the host's functions at start (#440).
- ne_codemap: near call tables in DGROUP are followed (#441).
- win16: `GlobalReAlloc` keeps the handle of a block that grows up to 64 KB (#429). `OpenFile` with `OF_PARSE` fills the
  OFSTRUCT and opens nothing (#430). `InitTask` gives the command line a PSP of its own; it was written over DGROUP:0080
  (#431). A destroyed window's timer callbacks are let go (#432). `GetMessage` fills `MSG` for `WM_QUIT` and passes -1
  on (#436). `KERNEL.DOS3Call` is the host's; relift a title that has a generated stub for it (#438).

### gpu3d: twice the size, scaled down (`g_gpu3d.ss`)
- 2: the 3D is drawn twice as large each way and averaged, on top of the samples: cut-out edges, thin lines and
  textures in the distance stop crawling. 0 (the default) or 1: nothing changes. The self-test has its cases.

### gpu3d: `g_d3d6.stretch`, Hor+ for a game that squeezes a wider view into its screen
- A title asked for each draw with where it lies across: its x's about the view's middle times the answer. A game whose
  projection is made wider keeps culling and clipping by it, and its 3D goes out to the sides while its panel stays as it
  was. NULL (the default): nothing changes. Extreme-G 2's wider view uses it.

### gpu3d: Direct3D 7
- `d3d7_attach` (`d3d6.h`, `d3d7.c`): Direct3D 7 for a game on Windows' own DirectDraw, as `d3d6_attach` is Direct3D 6:
  one hardware device, `DrawPrimitive` in every form, vertex buffers, and transform, lighting, fog and generated texture
  coordinates on the CPU, cut at the near plane. Test Drive 6. What it leaves out (state blocks, vertex blending, user
  clip planes, stencil) is logged once each.
- Vertices already on the screen are cut at a viewport smaller than the target too, as Direct3D does unless told not
  to. Test Drive 6 draws its map through one, and the road ran on over the whole picture.

### native32: DirectInput 7
- `DirectInputCreateEx`'s `IDirectInput7` is wrapped as the older ones are (`EnumDevices`, `CreateDevice` and its own
  `CreateDeviceEx`), so the pad and a harness's keys reach a game that asks for it. Test Drive 6.

### native32: the private registry's keys, listed and deleted
- `native32_registry` answers `RegEnumKeyExA` and `RegDeleteKeyA` for its private subtrees. Test Drive 6 deletes its own
  settings from the leaves up, which went to Windows with a private handle and never ended. `reg32_selftest.c`.
- A private subtree the game deleted whole is still named in the file, so it is private in the next run too.

### gpu3d: the texture addressing states that set both ways
- `D3DRENDERSTATE_TEXTUREADDRESS` and `D3DTSS_ADDRESS` set across and down at once in Direct3D. `d3d6` kept them and read
  only the ones for each way, so a game that uses them always repeated its textures. They set both now.

### gpu3d: one-level mip chains of any size
- On a desktop with a display driver, DirectDraw refuses a mip chain (`DDSCAPS_MIPMAP`) whose size is no power of two.
  `d3d6` asks again without the chain when it has one level. In a window, most of Extreme-G 2 came out white, its texts
  too; under `--headless` there is no driver and nothing was refused, so no headless run showed it.

### gpu3d: a texture's addressing across and down are apart
- `D3DRENDERSTATE_TEXTUREADDRESSV` and `D3DTSS_ADDRESSV` were not read: down was addressed as across. `gpu3d_state`'s new
  `clampv` and `clampv2` hold it (0, as before: the same as across). Extreme-G 2 clamps one way and repeats the other.

### gpu3d: `g_d3d6.texture_caps`
- Bits a title adds to the texture caps `GetCaps` reports. The RGB device's caps, which stand in for a hardware device's,
  are without `D3DPTEXTURECAPS_ALPHA`: Extreme-G 2 took clamping for missing as well and asked for 264-wide textures.

### native32: SuspendThread and ResumeThread between guest threads
- A guest thread suspended by another is stopped at the machine lock, where it holds nothing, instead of wherever it is:
  inside a native call it could hold the process heap's lock, and the caller's next allocation waited for it forever.
  Miles 4 suspends the game's thread around each mix; Extreme-G 2 hung as it loaded its sounds.

### isextract: no false MD5 warnings on InstallShield 5.0
- A cabinet of version `0x01000004` keeps no MD5s; the start of the next file's record was read as one, and every file
  of Extreme-G 2's disc "mismatched".

### native32: GetDeviceState comes back too
- `native32_input_reacquire` covers `GetDeviceState` as it did `GetDeviceData`: S.C.A.R.S. acquires its keyboard once,
  and had none for good when its window was not in front at that moment.

### gpu3d: an indexed draw takes only the vertices it uses
- S.C.A.R.S. names its whole buffer, 1024 or 4096 vertices, at each of a frame's 700 polygons: all were copied and
  sent, and nothing was batched. Now the range its indices span.

### gpu3d: FindDevice finds the hardware device
- Windows' own `FindDevice` finds no hardware (there is no HAL any more). A search by `bHardware` or by the HAL's
  GUID now finds the device `EnumDevices` already lists, with descriptions of the caller's size. S.C.A.R.S. asks
  Direct3D 5 for its device this way and closed without one. A DirectX 3 caller's result is no longer written past its end.

### Lifter: a register in an address may be 0
- A register added to a table's address, or to a register that may hold one, is lifted as `RECOMP_INDEX(reg)`:
  `[eax + 0x1001E910]`, or `[eax + esi]` after `mov esi, 0x1001E910`. In a flat-memory build MSVC (19.44, `/O1` and
  `/O2`) took such a register for a pointer, so not 0, and dropped the code behind a later `test reg, reg; jz`. Found on
  Test Drive 6's Bink films, which ran off their buffers when built with cl and played when built with clang-cl. It
  costs nothing, and clang-cl and gcc builds do not change. A title built with cl needs a new lift. `test_table_index.py`.
- A title with a `recomp_types.h` of its own needs `#define RECOMP_INDEX(r) (r)` in it.

### runtime/dos32/mss.c: a title's own dos32_on_poll stays
- Installing the Miles driver replaced the host's `dos32_on_poll`; it is now called after the library's, as `sb.c` does.
  A title that runs its script from there (a virtual clock) works with Miles too. Once only, however often the
  program installs its driver.

### runtime/dos32/mss.c: a sample started at rate 0 waits
- It was refused a voice and reported done at once, so the program let it go. It now stands still until the program sets
  a rate, as with Miles. A game can start its engine loops this way, a step before the craft has a speed. New `mss_selftest.c`.

### tools/le/watcom_sym.py: a Watcom program's own symbols
- Reads the debug section a Watcom linker leaves at the end of an MZ, LE, NE or PE file: every function and variable by
  name, with its object file. Some retail games shipped with it. Function starts for a lift, addresses by name for a host.

### dplay32: the server's player
- `CreatePlayer`'s `DPPLAYER_SERVERPLAYER` is kept, told to the other machines, and given back by `EnumPlayers`
  and `GetPlayerFlags`. Test Drive 5 finds the host by it: without, the host waited for a host to start the race.
- It goes in a byte that older builds neither set nor read, so old and new builds still join each other.
  `dplay32_selftest.c` reads the table off the wire as an older build does.

### gpu3d: draws in a row with one state are one draw
- `gpu3d_triangles` calls with an equal `gpu3d_state` wait and go to Direct3D 11 together, in their order; anything
  else asked of gpu3d sends them first. Overboard!'s menu, 1,630 draws a picture, went from 20 pictures a second to 42
  on WARP.

### gpu3d: the windowed flip chain says video memory
- With `windowed`, the flip chain, and a depth buffer the game asked for in video memory, are made in system memory and
  now say video memory in `GetSurfaceDesc`: Test Drive 5 checks both, and made no hardware device.

### gpu3d: IDirectDraw4's EnumDisplayModes
- With `force16`, `IDirectDraw4` lists each mode as 16-bit too, as `IDirectDraw`'s and `2`'s do: Test Drive 5 asks there
  for 640x480 in 16 bits.

### dplay32: a game that takes only IPX
- `dplay32_ipx = 1`: `EnumConnections` offers the LAN by IPX's name. Test Drive 5 passes over every
  other connection, and its Net Play had none to choose.

### present: the pad's keys, held back
- `present_pad_filter`: a host says which of `controller.ini`'s keys the pad may press now. Test Drive 5
  gives player 2 the pad as a joystick, and its keys drove player 1.

### native32: the CD's volume
- `native32_cdaudio` also answers `auxGetNumDevs`, `auxGetDevCapsA`, `auxSetVolume` and `auxGetVolume` with one
  auxiliary device, the CD, whose volume scales the music: a game's music slider, and its fades, work again (Windows has
  listed no such device since Vista). Each play's end logs its peak and volume. `mcicd32`'s self-test.
- A title that uses the `aux*` calls now plays its CD music at the volume the game sets, where it was always full:
  Driver's Education '98 asks for a quarter.

### gpu3d: GetAvailableVidMem
- `d3d6`, windowed, answers 64 MB where the driver says none, as its `GetCaps` already did: a game that fits its textures
  to it (Overboard!, Recoil) had room for few, or none.
- `g_d3d6.vidmem_max`, off by default: never more than that. Test Drive 5 reads it as a signed number, and a card of
  today is below 0.

### recomp16, dos32: DOS programs one basic block at a time
- Contributed by @soarqin (#365), from the 52 DOS games of their [DOS Ports](https://github.com/soarqin/dos-recomp).
  For programs that switch stacks, chain vectors or patch their own code: `blocks16.py` and
  `blocks32.py` follow the blocks from the entry points, `step16.py` and `step32.py` lift one
  block per dispatch with the guest's own return addresses. `analyze.py` loads COM and MZ images,
  LINK overlays and relocated far pointers; `le_parse.py` finds a DOS/4G image in a bound file.
  How to use it: PIPELINE.md and DOS32.md.
- dos32: hooks for the program's interrupts and the PIT (`cfg.interrupt`, `cfg.pit_read`), mode 12h
  through the VGA's latches (`cfg.planar_vga`), the first free conventional segment
  (`cfg.conv_segment`), VBE scan line lengths, int 33h `31h`. `sb.c` plays Creative's 4-bit ADPCM.
  The CRTC registers past the standard ones read 0xFF, so a probe for an SVGA chip finds none.
- For every title: lift32 gives CMPS and SCAS flags at the element's width, PF of narrow shifts from the
  low byte, CF after a full rotation, the quotient bits of `fprem`, and for DOS programs the x87's TOP
  in the status word. lift16 reads the far pointer of `les` and `lds` as one operand, which no longer
  wraps at the end of a segment.

### dos32: waiting for a key takes time on the virtual clock
- Under `dos32_virtual_clock`, int 21h 07h/08h and int 16h 00h/10h stood still at their moment, so a key a test run
  was to press later never came (H.U.R.L.'s title screen). `dos32_selftest.c`.

### native32: a game that acquires its keyboard once
- New `native32_input_reacquire(1)`, off by default: DirectInput's `Acquire` answers yes when the game's window is not in
  front, and a buffered read of a device not acquired tries again. Overboard! dropped its keyboard for the whole run
  when another window was in front at its start.

### native32: input that a game sometimes never saw
- The synthetic DirectInput devices were known by address, and a released one stayed on the list: when Windows gave its
  address to the next device, a keyboard read as the mouse and heard no key for the whole run (Overboard!, 2 runs in 16).

### gpu3d: IDirectDraw2's EnumDisplayModes
- With `force16`, `IDirectDraw2` lists each mode as 16-bit too, as `IDirectDraw` did: Overboard! asks there, needs
  640x480 in 16 bits and stopped at a display with none.

### gpu3d: DirectX 3 games (d3d6)
- `d3d6` answers `IDirect3D`, a device asked of the back buffer, execute buffers and `IDirect3DTexture`s by handle, for
  a DirectX 3 game on the real DirectDraw (Overboard!, 1997). Its textures are made in system memory, and a full-screen
  primary with no back buffer, a film player's, is shown at each `Unlock`, in the mode it set. New `d3d6_selftest.c`:
  all of it with no game. docs/GPU3D.md.

### present: RCTRL in controller.ini
- The pad can press the right Ctrl key, which some games tell from the left (Overboard!'s boost). A window message has
  `VK_CONTROL` with the extended bit, as Windows sends it.

### native32: the private registry lists its values
- `RegEnumValueA` on a key of `native32_registry`: a game that finds its settings by listing them
  (Overboard!, Psygnosis) was told there were none. `reg32_selftest.c`.

### templates: a new project keeps its lifted C out of git
- `.gitignore.template` names `src/recomp/gen/`, where the CMake template and the docs lift to.
- `CMakeLists.txt.template`: the `codegen` target works, and the first configure no longer needs the lifted C it makes.
- `lift/generate.py` finds its functions from the command line again (`struct` was never imported).

### docs: a shorter README, every port on one page, and the community up front
- The README is about a third of its length: a few of our ports, the ports other people have built, a quick start,
  and where everything else is.
- New `docs/GAMES.md`: every public port, ours and other people's, with where it stands from its own README.
- New `docs/TOOLS.md`: every tool, the how-tos, the 64-bit path, running off Windows, the requirements and starting a
  new project, moved from the README. The part about running off Windows is brought up to date.
- `CONTRIBUTORS.md`: links to people's own ports.

### docs: the rest of the folder checked against the code
- Every other page in `docs/`, and the READMEs in `tools/` and `runtime/`, read against the tree: tools and hosts that
  were missing, limits that have since been lifted, self-test counts, statuses and links.
- `docs/PUBLISHING.md` states the rule for our repos: they never include the software, fetch it or link to a copy of it.
- `docs/CONSOLIDATION.md` says first that its queue is finished. `docs/PIPELINE.md` starts 64-bit from `disasm64` and
  Win16 from `ne_link`, and its tool list is now the one in `docs/TOOLS.md`.

### dos32: the palette for a host that draws more
- `dos32_palette`: the colours `dos32_frame` draws with now. For a host that shows more of a program's own picture
  than the program does (Extreme Pinball composes a whole table and shows a third of it).

### dos32: the Sound Blaster on the virtual clock
- Under `dos32_virtual_clock`, `sb.c` plays the card on the program's thread as guest time passes, so
  a block's interrupt comes at the same point of every run: Extreme Pinball's games are the same to the last
  ball's position, at some twenty times their speed. New `dos32_time`. `sb_selftest.c`.

### native32: RECOMP_X87_RING and RECOMP_X87_LOCAL
- A native32 title can build with them (`native32.c` had no ring, so it did not link).
  `X87_ST`, `X87_PUSH`, `X87_POP` and `x87_depth` in `native32.h` are the lifted
  stack in either form. The depth stays true when the ring moves back to its middle, so a callback
  that returns a float is still seen to. `native32_selftest.c` passes both ways.

### recomp32: the x87 ring and locals build with cl
- `RECOMP_X87_LOCAL` used a statement expression and the ring `__builtin_expect`, so
  only clang took them. A title built with MSVC can have both now.

### dos32: a repeated FM note sounds again
- A key-off and key-on that reach the OPL3 between two of its frames, as a driver
  repeating a note writes them, were one held note to the chip and died away; a key-on
  and key-off were nothing. The two now get a frame between them (`opl3.cpp`, for `sb.c` and `mss_xmidi.c`).
  `opl3_selftest.cpp`. (#367)

### dos32: a Sound Blaster 16
- `sb16_init` puts one on the bus: DSP 4.05, 16-bit DMA through the second 8237
  (channels 5-7), the `Bxh` commands, rates in frames (`41h`), the mixer's
  interrupt and DMA registers (80h-82h) and the 16-bit acknowledge (base+0Fh).
  `sb_init` is still a Pro. New `sb_selftest.c`. For The Need for Speed's `SB16`.

### recomp32: a tail jump to an import calls that import
- `RECOMP_ITAIL` resolved its target, then let another guest thread run, then
  jumped. All imports resolve to one bridge, which calls the last one looked
  up, so an import thunk (`jmp [timeGetTime]`) could call the other thread's
  import instead and pop its arguments. X-Wing vs. TIE Fighter's film decoder
  lost its stack that way and the intro crashed. Since #305, for any title with
  threads. `flags_selftest.c`.

### dos32: mode X's split screen
- `dos32_frame` honours the CRTC's Line Compare: past that scan line the picture goes on from
  address 0, without the pel panning if the program asks for that (attribute register 10h, bit 5).
  Extreme Pinball scrolls its table above a still dot display that way (#363).

### dos32: real-mode code beside the program
- `dos32_on_real_int` gets the interrupts a program simulates in real mode (DPMI
  `0300h`) and the device interrupts it has no handler for; `dos32_real_int` is
  DOS and the BIOS for that code. Extreme Pinball's sound system is a 16-bit
  resident program, lifted with lift16 and run beside the game this way (#362).

### gpu3d, d3d6: MODULATE2X and 4X on the first texture stage
- They were drawn as `MODULATE`, at half or a quarter of the brightness:
  Dino Crisis lights its rooms with 2X. `gpu3d_state.gain`; `gpu3d_selftest`
  has two more checks (#364).

### dos32: conventional memory starts at 32 KB
- DPMI `0100h` gave blocks from 4 KB up, where DOS itself is. The Need for
  Speed takes such a block for a broken one and stops ("INVALID DOS SEGMENT") (#353).

### dos32: a CD's files, read by sector
- MSCDEX's directory entry (int 2Fh `150Fh`) and the CD device's read (request
  `80h`), with read ahead and seek: The Need for Speed streams its tracks and
  films that way. No disc image is needed: each file asked for gets sectors of
  its own, a read runs on from one into the next, and one that guest memory
  cannot hold is refused. Covered by `dos32_selftest.c` (#352).

### Win16 host: CivNet plays
- Window handles, WinG DCs and surfaces, and memory selectors are recycled;
  long sessions ran out of each.
- `real_windows`: Windows' own Edit, Static and ScrollBar for games that build
  on them, focus, pop-up activation and stacking, a frame disabled behind a
  dialog, `MapWindowPoints` through the guest's screen.
- `_hwrite` writes; `LoadResource` counts; lines on a WinG DC keep their start.
- New: file dialogs, `TrackPopupMenu`, `ScrollWindowEx`, carets, `__FPMATH`,
  `RectInRegionOld` (SimAnt's screen came up half drawn with Wine's names).
- `ne_codemap`: MSC's sparse switch on 32-bit values.

### Added
- lift32: `tools/lift/flags_plan.py`, an optional pass over generated C: a call or a return stops writing
  the flags out where nobody can read them. A lifted Borland compiler runs 7-8% faster; other programs may
  gain nothing. `--trust-abi`, which most of that needs, is an assumption about the program: check it with a
  run built with `RECOMP_FLAGS_CHECK`. Without the pass nothing changes. (idea by @ostoich, #290)
- dos32 mss: `mss_set_sample_file`, AIL_set_sample_file: a WAV or VOC image on a handle the program already
  has. (Destruction Derby, #354)
- dos32: `dos32_cd_volume`, the CD volume a program sets (MSCDEX IOCTL output 3), for the host to play at.
  (Earthworm Jim fades its music, and has a key that turns it off, #360)
- dos32: a program that writes the pel panning after the retrace has begun gets its picture taken after that write,
  not before: scrolling by the pixel no longer jumps back and forth by up to 4. (Earthworm Jim, #359)
- dos32: `dos32_code_at`, the host's function for a call to an address with no lifted code, for a program that
  compiles its sprites at run time. (Earthworm Jim, #358)
- dos32: `cfg.cd_label`, the CD's volume label, found by a search for one on D: (`int 21h` 4Eh, CX=8). Without it
  such a search finds the first file, as before. (Earthworm Jim checks its disc's, #357)
- lift16: `DIV0_RETRY_FN`, for a game whose INT 0 handler counts on the divide running again, as on a 286
  and later (Red Baron's halves the dividend until the quotient fits). Off by default, and the output is
  then byte for byte the same. (#348)
- present: `present_pad_ms`, how often the pad is read (8 ms, as before; 1 to 100). Full Tilt! reads it
  every 2, so a trigger reaches the flipper sooner. The pointer's step goes by the time a read really
  took, so its speed is the same at every setting. (#346)
- present: up to four pads: `present_pad_read_n`, and `present_pad_joysticks`, every pad with its own JOYn
  buttons by one controller.ini. Every pad reads as let go while the settings menu is open, on Windows and
  SDL, as the keys do. (Micro Machines 2) (#350)
- dos32: `dos32_joystick`, two analog sticks on the game port (201h), timed by the program itself, in a
  loop or on its timer's ticks. (Micro Machines 2) (#349)
- win32hle dinput: a game controller. The host reports one with `hle_input_pad`, and the game sees it as
  Windows shows an Xbox 360 controller to DirectInput: sticks, triggers sharing Z, the hat and ten
  buttons, in the game's own data format, with ranges, dead zones and buffered data. Without a call to
  it there is none, as before. `dinput_pad_selftest.c`. (by @cpressland) (#333)
- win32hle dinput: `hle_dinput_relative_shared(1)`, for a game that takes the mouse non-exclusively but
  draws its own cursor: it gets the host's relative movement too. Off by default. (Star Trek: Legacy;
  by @cpressland) (#330)
- win32hle: `xinput1_3` and `xinput9_1_0` load as system modules. (by @cpressland) (#332)
- disasm32: `enable_decode_cache()`: each address is decoded once, however many bodies cross it. The JSON
  CLI turns it on; the catalogs are byte for byte the same. KotOR 319 to 181 s, Outcast 668 to 330 s,
  Retail Plus Lite 307 to 241 s, with lower peak memory. `test_decode_cache.py`. (by @cpressland) (#338)
- present: `controller.ini`'s pointer and mouse buttons (`pointer = left_stick`, `a = MOUSE1`) work in the game's own
  window (`present_show`) too: its procedure gets them as mouse messages. That window's mouse now behaves as the
  presenter's own: a held button keeps the mouse, so a drag that leaves the window ends; a press on the bars is not
  the game's; losing the focus lets the buttons go. `present_selftest` checks every pixel's mapping at five sizes and
  the five scalings. (SimTunes) (#324)
- native32: `native32_session_mute(on)`: this process's sound session muted or not, its level left alone, for
  a title's own Mute (the presenter's `mute` hook). (SimTunes) (#322)
- dos32: reading the timer's counter 0 gives the low byte first, honours a latch, and counts from when
  the program set it. (Micro Machines 2 times the retrace with it) (#321)
- dos32: mode X: the picture's size and the retrace rate follow the CRTC and the dot clock, and pel
  panning works. Chained mode 13h is as before. (Micro Machines 2) (#320)
- dos32 `sb.c`: auto-init blocks shorter than the mixer's pull are played on the guest's clock, each
  refilled before it is read again; they buzzed. (Micro Machines 2's 14 ms blocks) (#316)
- dos32: `cfg.env`, one more environment string for the program (`BLASTER=...`). (#317)
- dos32: with `cfg.cd`, `int 21h` 36h reports no free space on D:, as a CD does, and MSCDEX's door lock
  is accepted. (Micro Machines 2) (#318)
- present: `PAUSE` is a key a pad's input can press, in `controller.ini`. (#315)
- present: `present_title.cursor`, the pointer to show over the picture in `present_run`'s window, for a
  game that uses Windows' own and draws none (Road Rash's menus). Without it there is none, as before. (#313)
- lift32: `fnstenv`, `fstenv` and `fldenv`, as far as they are modelled: the control word and the
  condition bits C0-C3. MSVC's fprem helpers (its FDIV-bug workaround) store the environment, edit those
  bits and load it back; the instructions were left out. Found in Road Rash. `difftest.py`. (#312)
- present: the pad for games that read DirectInput. `controller.ini` takes `JOY1` to `JOY16`, handed to the
  title with the sticks and triggers by `present_pad_joystick`; `present_pad_sendinput` sends the mapped
  keys with SendInput, as DirectInput never sees a posted one. (#311)
- gpu3d: `gpu3d_depth`, the 3D's depth read back a frame or two late so nothing waits for the card, and
  d3d6 puts it in a depth buffer the game locks. Episode I Racer tests its suns against its own, and they
  shone through the rock. (#310)
- native32: `native32_input_joystick` and `native32_input_joy`, a DirectInput joystick (versions 1 to 7)
  whose state the host sets, so a pad's analog stick reaches a game through the joystick code it already
  has. Listed last by EnumDevices; the XInput pads it stands for are left out. Made for Episode I Racer. (#309)
- native32: `native32_input_cursor(x, y)` puts the virtual cursor (`GetCursorPos` under synthetic input)
  at a place on the screen, so a scripted click lands where it points. (#303)
- drive32, native32: setjmp/longjmp of a CRT linked into the image. drive32 knows MSVC's `_setjmp3` and
  `longjmp` by their code: each setjmp call gets a landing pad and notes its address in the jmp_buf, and
  longjmp's body is the runtime's `recomp_eh_longjmp` (native32's `eh32.c`, and `ntposix.c` off Windows).
  Run literally, longjmp restored the guest's registers but left the host in the wrong body (LucasArts'
  Smush movie player in Star Wars Episode I: Racer, whose timer leaves its callbacks that way: its thread
  jumped into data). `test_setjmp.py`, `native32_selftest`. (#300)
- dos32: `cfg.mouse_confine`: `int 33h` 7/8 confine the absolute pointer, as a real driver, instead of
  mapping the screen onto the range. Jagged Alliance keeps the pointer in the map view that way. (#299)
- dos32: `dos32_module_at`, for code loaded at run time that no single read brings in: an override of
  the program's loader says which module is where. (Jagged Alliance's compiled tile blitters) (#298)
- dos32: `mss_sequence_position` (`AIL_sequence_position`): the beat and the measure of an XMIDI
  sequence, by its tempo and time signature. Jagged Alliance waits for a measure to end its music on. (#297)
- dos32: `cfg.cd`, a host folder that is the CD drive (D:), read-only and beside the game's own folder,
  for a game that reads its data from the disc and its saves from the hard disk. Without it every drive
  is the game's folder, as before. (Jagged Alliance) (#296)
- `lift16`: `Lifter(computed_ret=True)`: a near `ret` whose popped IP is not the
  lifted call's `0xFFFF` sentinel (or the `0` some hand-written call sites push)
  is a computed jump (`push continuation; ...; ret`), dispatched in the
  function's code segment (`SEG_xxxx` when `_CODE_SEG` is set, else `cpu->cs`);
  `ret imm16` pops its argument bytes too. Opt-in, default off (output
  unchanged). `tools/lift/test_lift16_computed_ret.py`. Found in SimEarth's
  hand-written asm, which had a project-side post-pass for it.
  (#292, by [@nicholasgower](https://github.com/nicholasgower))
- win32hle dsound: `hle_audio_tap`, the mix as it goes out (16-bit stereo at the device's rate),
  whatever the driver: a test can hear what a headless run played. (#281, by [@cpressland](https://github.com/cpressland))
- win32hle gdi: 24-bit DCs (a 24bpp DIB section) take `SetPixel`, `GetPixel` and `TextOutA`, three
  bytes a pixel, blue first: W3D renders its fonts a glyph at a time that way. (#280, by [@cpressland](https://github.com/cpressland))
- win32hle: `d3d8`, `d3d9` and `dinput8` are system modules, so a game that loads them by name
  (C&C Renegade's WW3D: `LoadLibraryA` and `GetProcAddress`) gets the host's shims. (#278, by [@cpressland](https://github.com/cpressland))
- win32hle: `hle_screen_flip`, for a host whose own renderer draws the game's frames into the window
  surface (`hle_gdi_window_changed`, then flip): shown and paced as a DirectDraw flip, near the
  display's refresh, where `hle_gdi_window_touched` let Star Trek: Legacy draw 380-490 frames a second.
  (#277, by [@cpressland](https://github.com/cpressland))
- win32hle: guest C++ exceptions (`eh32.c`, `win32hle_eh32`). `_CxxThrowException` (`hle_eh_throw`)
  is dispatched from the guest's own `fs:[0]` chain and FuncInfo as `__CxxFrameHandler` would: catches
  matched by decorated type name, unwind funclets run, the catch object bound, the catch funclet run
  with the frame's `ebp`, then into the catching function's landing pad (`tools/lift/eh32.py`).
  native32's scheme on guest memory (`hle_vm_readable`). Star Trek: Legacy and C&C Renegade throw.
  `eh32_selftest.c`. (#276, by [@cpressland](https://github.com/cpressland))
- win32hle: static TLS. `hle_set_static_tls` takes the executable's `IMAGE_TLS_DIRECTORY`, and every
  thread's TIB gets `fs:[0x2C]` pointing at its own copy of the template, in slot 0, as Windows' loader
  builds it; a thread made before TLS was set gets its copy when it next enters. `tls_selftest.c`.
  (#275, by [@cpressland](https://github.com/cpressland))
- win32hle, what Hellbender (MFC 4, MDI) asks on its way to a mission off Windows:
  `SystemParametersInfoA` (`SPI_GETWORKAREA`: MFC's `CenterWindow` asks before every dialog),
  `TranslateMDISysAccel` (nothing taken), `CharNextA`, `CharPrevA`, `CharToOemA`, `OemToCharA`,
  `GetDIBColorTable` (the colours `SetDIBColorTable` keeps) and `mciSendCommandA` (no device, as
  `mciSendStringA`). (#284, by [@CodaLilitari](https://github.com/CodaLilitari))
- win32hle winmm: waveOut plays. `waveOutWrite`'s buffers go to one of dsound.c's host streams
  (`hle_audio_stream_*`: mixed with DirectSound's, at the master level), and each header comes back
  (`WHDR_DONE`, and the `WOM_DONE` the open asked for: a function, a window's message or an event) when
  the stream has played it, from a thread per device; with no audio at all, by the clock. Before, a
  silent device gave every buffer back at once: a game that mixes its own sound and streams it this
  way (Fury3, Hellbender: 11 kHz, 8-bit) made no sound off Windows and ran its mixer thread as fast as
  it could. `waveOutGetDevCapsA` fills its structure, `waveOutGetPosition` answers, an unprepared
  header is `WAVERR_UNPREPARED` and `waveOutClose` on a queue not yet played `WAVERR_STILLPLAYING`
  (`waveOutReset` first), as on Windows. `waveout_selftest.c`.
  (#285, by [@CodaLilitari](https://github.com/CodaLilitari))
- present: `PRESENT_KEY_F10` in `game_keys` leaves F10 to the game; Ctrl+Shift+F10 (and a right-click
  on the bars) still opens the settings menu, on Windows and SDL. `menu_key` covers a game whose F10
  is its menu, but not one that presses F10 in play: G-Nome's F1-F10 are in-combat orders (F10:
  self-destruct / sabotage target, from its reference card). `present_selftest` checks it.
  (#287, by [@rages4calm](https://github.com/rages4calm))
- native32 dplay32: with `PCRECOMP_DPLOG`, three more lines for a "my friend can't find my game"
  report: a search reaching the host (once per address, and whether it was answered), a connection
  reaching it, and each address a joiner looks at (or cannot resolve).
  (#287, by [@rages4calm](https://github.com/rages4calm))
- native32: MCI `cdaudio` from the player's BIN/CUE (`native32_cdaudio`, `runtime/native32/mcicd32.c`
  with `runtime/cdda`). `mciSendCommandA` to the cdaudio device is answered from the CUE's track table
  (TMSF, MSF and milliseconds; status, play, stop, pause, resume) and the play is mixed into a waveOut
  stream of its own, with `MM_MCINOTIFY` when a track ends so a game's loop restarts it; every other
  device goes to the real winmm. For Quake II's `cd_win.c` and the games built on it: Kingpin's music
  plays from the US CD image.
- native32: `mciSendStringA` to `cdaudio` (or its alias) in `mcicd32.c`: open/set/status/play/stop/
  pause/resume/close parsed into the same MCI calls, answers written back as MCI does. Driver's
  Education '98 drives its music that way. Selftest: `-DMCICD32_SELFTEST`.
- lift32: `Lifter(patch_sites8=...)`: an imm8 the game rewrites at run time (shift counts included) is
  read from memory, as `patch_sites` does for imm32/disp32 (Driver's Ed's rmDGFX span routines).
  `tools/lift/test_patch_imm8.py`.
- present: `present_release()` gives the game's window back as it was (style, place, procedure, no
  swap chain on it) after `present_show` took it: for a game that shows a DirectDraw mode in a window
  it otherwise draws with GDI (Driver's Ed's sim in its shell's window). The next `present_show`
  takes it again.
- native32: a virtual cursor under synthetic input. `GetCursorPos` answers it plus the host's
  synthetic mouse motion and `SetCursorPos` only moves it, so a game that reads the mouse the Win32 way
  (Quake 3 engines: the cursor against the window's centre, then put back) turns as asked on a headless
  desktop instead of spinning, and never moves the user's own cursor. Found with Enemy Territory. (#274)
- lift32, for code a mod rewrites at run time (the X-Wing Alliance Upgrade build, sp00nznet/xwa):
  a patch site may be any imm32 or disp32 in an instruction, not only the last dword, and a rel32
  `call` or `jmp` whose displacement is one becomes a computed call or jump on the live target.
  native32: `native32_direct_calls` points a native DLL's calls into lifted functions at thunks
  instead of faulting on each (XWA's per-vertex hooks spent most of a frame in exception dispatch),
  `native32_veh_first` puts the callback handler back in front, and `NATIVE32_CB_RETADDR` gives a
  callback the native caller's return address. (#192)
- native32, from Rise of Nations: Extended Edition: a by-value argument that points into itself (an
  MSVC `std::function`) runs in place on the guest stack; eh32 has a `std::rethrow_exception` shim,
  so a pplx task's rethrow reaches the guest's catch; the callback trace prints the return value and
  purge. lift32_sse: `cvtpd2dq`, `cvttpd2dq` and the saturating `paddus`/`psubus` b and w, with
  difftest cases; an unimplemented `cvttpd2dq` left the game's sine table garbage and crashed map
  generation. (#193)
- win32hle builds and runs on Windows with mingw-w64 (`win/posix.h`: the POSIX pieces it uses),
  for Theme Park World's US release (Sim Theme Park) on Windows (cpressland/tpw-recomp#25).
  Winsock answers that the network is not ready there. (#273)
- win32hle: Direct3D on the GPU through Vulkan (Linux), `d3d_vulkan.c`, the
  renderer `d3d_gpu.h` describes, made as `d3d_metal.m` is: the same shading
  (`vulkan/d3d.frag` is `d3d_raster.c`'s `shade()`), surfaces packed and
  unpacked in their own formats by compute shaders, blits on the GPU, and a
  flip's frame read back for the presenter without the game waiting. Vulkan
  1.3 (dynamic rendering), headless, the loader opened at run time;
  `hle_d3d_vulkan_enable` returns -1 (software rendering) without it, or when
  built without Vulkan's headers. SPIR-V from `vulkan/spv.sh`. Theme Park
  World's menu on a Steam Deck: 60 frames a second, from 10-15 in software. (#187, by [@cpressland](https://github.com/cpressland))
- gpu3d/d3d6, for a DirectX 5 game (Recoil) (#267): `IDirectDraw2` takes the `IDirectDraw4` hooks
  (CreateSurface with a `DDSURFACEDESC`, full screen kept in the window at 640x480x16),
  `IDirect3D2` is d3d6's and its device an `IDirect3DDevice2` over d3d6's device (textures by
  `GetHandle` and `D3DRENDERSTATE_TEXTUREHANDLE`, `D3DVERTEXTYPE` draws), and the surface hooks
  follow the game's `IDirectDrawSurface3`. A DirectX 6 game takes the same paths as before.
- gpu3d/d3d6, for the Zipper GameZ games (Crimson Skies, MechWarrior 3, Recoil) (#266):
  `g_d3d6.windowed` (on by default) keeps a full-screen game in its window: the exclusive
  level is the normal one, `SetDisplayMode` is remembered and `GetDisplayMode` answers it, the
  primary and its back buffer are mode-sized system-memory surfaces, `GetAttachedSurface` hands out
  the back and `Flip` presents it, a `Lock`/`Unlock` or blit of the primary presents the primary
  (`gpu3d_present_again` keeps the last flip's 3D under it), `TestCooperativeLevel` says yes. A
  z-buffer asked for in video memory is made in system memory; a `DDBLT_DEPTHFILL` blit clears
  gpu3d's depth too (GameZ's only depth clear); a "Direct3D HAL" device with the RGB device's
  caps is listed when Windows has none with HAL caps; lines and points are drawn (one-pixel
  quads); `D3D6_TRACE=N` prints every call of frames N to N+2. native32 DirectInput: a mouse
  `SetCooperativeLevel(EXCLUSIVE|BACKGROUND)` that fails is retried as NONEXCLUSIVE|FOREGROUND.
- win32hle: the game's own icon for its window, read from the main EXE's first icon group when the
  window opens. On macOS it is the Dock's (the largest PNG image, through NSImage: Red Alert 2 and
  Yuri's Revenge ship 256x256 ones); elsewhere the largest DIB image (4, 8, 24 or 32 bits, with its
  AND mask) goes to `SDL_SetWindowIcon`. New: `hle_first_resource` (the first resource of a type,
  whatever its name), `hle_main_icon_png`, `hle_main_icon_rgba`. Without it the Dock showed a
  blank program icon. (#264, by [@GatoHusmeador](https://github.com/GatoHusmeador))
- win32hle user32: `hle_proc_filter`, beside `hle_proc_hook`: a host may hand a window procedure
  another lParam for a message, the one the filter returns (the hook sees that one too). For a
  host's own text in a control the game keeps emptying: Red Alert 2's main menu strip is set to ""
  on every mouse move off a button, and a text put back after it flickered. `procfilter_selftest`
  has 8 checks. (#265, by [@GatoHusmeador](https://github.com/GatoHusmeador))
- win32hle, for a DirectX 7 game (GTA1's and GTA2's native hosts, sp00nznet/gta#1): `IDirectDraw7`
  is its own object (the 4's slots, then `StartModeTests` and `EvaluateMode`; slot 27 read past the
  4's vtable), `DirectDrawCreateClipper`, `DirectInput8Create`, `dmusic` and `dsound3d` as
  pseudo-modules, `BinkBufferSetDDPrimary` (a movie blitted into the DirectDraw primary,
  `hle_dd_touch`) and `BinkBufferCheckWinPos`. `hle_screen_hold(ms)` and `hle_screen_present()`
  let a host present on its game's frame boundary. `hle_com_vtable_ext` builds a vtable from two
  shim tables. lift32 lifts `pushaw`/`popaw` (they were dropped: GTA2's TSC read stored onto its
  caller's saved registers). `HLE_DDTRACE` prints flip and vblank counts once a second
  (#200, by [@erikomis](https://github.com/erikomis)).
- native32: in `native32_headless`'s child, `InvalidateRect`/`InvalidateRgn` post `WM_PAINT` and
  `RedrawWindow(RDW_INVALIDATE)` posts it, or sends it with `RDW_UPDATENOW` (#254). Windows
  makes no paint on that never-shown desktop, so a game that draws only in `WM_PAINT` drew
  nothing headless (Hellbender's mission frames). A host's own redirect still wins.
- win32hle: `LoadAcceleratorsA` answers the `RT_ACCELERATOR` resource and `TranslateAcceleratorA`
  matches key downs (virtual key, Shift/Ctrl/Alt) and characters against it, sending `WM_COMMAND`
  as Windows does (#253). It answered 0 before, so menu keys a game defines only in its
  accelerator table did nothing (Fury3's F2 New Game on Linux).
- `native32_guest_stack(below, size)`: the first guest thread's stack goes as high as it fits
  under `below` instead of 4 MB wherever `VirtualAlloc` puts it (#252). `native32_hold_image`
  reserves it in the suspended child before WOW64 and the heaps fill the low 4 MB. Opt-in. For a
  program that depends on its stack lying below its image: Nocturne's WinMain probes its stack
  down until a word it reads is above the probe address, and with the stack above the image it
  never found one.
- win32hle screen: `hle_screen_confine(2)` holds the mouse in the picture only while the game
  draws its own cursor, as in a battle, and lets it go while `hle_screen_cursor_hook` says a menu's
  Windows cursor is up. The default (1, always while focused) is unchanged. For a host that wants
  the desktop's pointer free in the menus: on a Mac the menus' mouse was held too, and there is no
  other way out than Ctrl+Cmd (#250, by [@GatoHusmeador](https://github.com/GatoHusmeador)).
- win32hle screen: `hle_screen_crop_hook`, for a host to have one part of the picture fill the
  window (a game's 800x600 menu centred on a larger screen). The whole picture is drawn, larger,
  its rest past the window's edges, so the mouse maps through the same rectangle as ever and clicks
  land where they did; the held mouse's rectangle is clipped to the window (#251, by [@GatoHusmeador](https://github.com/GatoHusmeador)).
- `lift16`: a `jmp short` whose displacement the program patches (its byte is in `smc_imm`) reads
  that byte at run time and goes to whichever instruction start in its reach (-128 to +127) it
  names. Unrolled blitters patch the jump with the width of the next span to land part-way into
  the run, and the lift froze it at the placeholder. Found in a DOS game whose
  sprite drawer stores a per-width byte into `cs:` before each row: every sprite was drawn 4 words
  wide over its neighbours. Opt-in like the rest of `smc_imm`. (#261, by [@trammel](https://github.com/trammel))
- `lift64_cpu`: `sqrtpd`, `roundss`/`roundsd` (SSE4.1: the imm8 mode, or MXCSR.RC with bit 2) and
  `tzcnt` (BMI1: the operand width for a zero source, CF/ZF as defined) are lifted instead of
  left as `RECOMP_TODO` (#243). Found in Project Zomboid's server DLLs (PZBullet64 has 181
  `sqrtpd`), whose host emulated them in its TODO handler. `tools/lift/test_lift64_round_tzcnt.py`
  compiles 93 cases and compares them with the instructions' definitions.
- `runtime/gpu3d`: a second texture stage (#240). `gpu3d_state` gains `op2` .. `uv2` (Direct3D 6's
  stage 1 color and alpha ops and arguments, its texture, filter and addressing, its own coordinate
  set); zeroed, as every caller's memset leaves it, it is off. d3d6 passes stage 1 and a vertex
  format's second coordinate set, so a game that lightmaps in one pass (KISS Psycho Circus, LithTech
  2: `D3DFVF_TEX2`, the lightmap `MODULATE`/`MODULATE2X` on stage 1) draws lit. `gpu3d_selftest`
  has 27 checks (a lightmap over a base texture, and the stage off). The 2D and the textures convert
  16-bit pixels through a 64K table made once per set of masks: a 1920x1080 back buffer went from
  about 30 ms a frame to 4 (KISS's menus: 26 to 85 frames a second on the RX 6700).
- recomp16 `ems.h`: EMS 4.0 (INT 67h 40h-4Ch, a frame at E000 over 4 MB) for real-mode guests,
  header-only, from the copies in the DOS16 game repos (#238). Every call writes back the bytes the
  guest changed in each window and reloads every window, so a page mapped into two windows reads
  the same through both; the copies wrote a window back only when it was remapped, and Space
  Quest I's interpreter read a swapped-out script back stale (SCI error 1). Coherent at each call,
  not between calls. `-DEMS_SELFTEST`.
- `runtime/cdda/`: a CD's Red Book audio from the user's BIN/CUE (one BIN, or one per track), for
  any host whose game plays CD tracks (#237). `cdda_mix` adds the play to the host's output at its
  own rate, so the play position is the audio mixed (deterministic under an emulated clock);
  `cdda_mscdex` answers an MSCDEX device request in real-mode memory (track table, play, stop,
  resume, Q channel, busy, volume), and `cdda_device_header` makes the driver header for games that
  call its entries themselves. C library only, so a DOS16 machine links it as is. First user:
  Corridor 7, whose score now plays from the disc image. `-DCDDA_SELFTEST` is its self-test.
- eh32 outside native32: `EH32_STANDALONE` builds `runtime/native32/eh32.c` into any recomp32 host
  (C++ frames only), and `eh32.frame` knows MSVC 2005+'s inline prologue and `__EH_prolog3`
  (#236). Sven Co-op's host is the first: its client catches Crypto++ throws in game.
- `runtime/gpu3d/d3d6.c`: Direct3D 6 on gpu3d for a game on the real DirectDraw (a native32
  title), with nothing for the title to write but `d3d6_attach(ddraw)` after its
  `DirectDrawCreate`. `IDirect3D3` wraps Windows' (its devices, caps and the RGB device's texture
  formats, so the game takes its software paths); the device draws pre-transformed
  `DrawPrimitive`/`DrawIndexedPrimitive` with stage 0 and table fog as vertex fog; textures stay
  the game's surfaces, uploaded when a lock, blit or palette changes them; surfaces made without a
  pixel format are 5-6-5 and every display mode is listed as 16-bit too (plus a size the title
  names), which replaces Windows' `16BITCOLOR` relaunch; the 2D blitted between scenes lands in
  order; the present is `gpu3d_present`. Its DirectDraw hooks go in again when Windows'
  compatibility shims hook a slot over them, guarded against calling themselves. `g_d3d6.gpu = 0`
  keeps the real device and presents through gpu3d. And `gpu3d_overlay()`: 2D between two parts of
  a frame's 3D (3 more self-test checks, 24, on the RX 6700 and WARP). Opt-in. Pilot: Shogo
  (LithTech), in its first mission on the RX 6700, offscreen: 5.2-5.7 frames a second on the RGB
  device at 640x480, 30-34 on the GPU with the engine at 640x480 and the picture at 1920x1080,
  26-28 with the engine at 1920x1080, 16-17 at 3840x2160 (#235).
- lift32: the bt family sets the carry it tests, for a following `sbb`/`adc` (#233). The CRT's
  `_ftol2` takes a float's sign with `btr ecx, 15; sbb edx, edx`; every negative float converted to
  its absolute value (Sven Co-op's surface extents, "AllocBlock: full").
- lift32: `push reg; ret` of the dummy return address is a plain return, not a jump through it
  (#231). MSVC's `__EH_epilog3` ends that way, and the missed jump zeroed eax, so every
  `__EH_prolog3` function returned 0 (Sven Co-op's `std::locale::_Init`).
- disasm32: an entry 16-aligned right after `int3` padding is kept like a call target, so a weak
  decode straddling it goes instead (#230). Sven Co-op's console command handlers, named only by
  `push offset`, were dropped and never lifted.
- `tools/drm/popcapdrm.py`: the game out of a PopCap DRM wrapper (`DRMProtectRun2`, PopCap's
  2006-2008 games), statically: the inner PE32 after the `!popcapdrmprotect!` marker, unchanged, to
  the end of its sections or its signature. `--selftest`. Checked on the Steam Peggle Deluxe, Nights
  and Extreme: each game written out carries PopCap's valid Authenticode signature (#227).
- native32: `native32_palette_device()`, the display as a 256-color palette device for a Win9x
  GDI game made for one. The display's `GetDeviceCaps` say 8 bits with a palette (20 reserved),
  and `GetSystemPaletteEntries`, `RealizePalette`, `AnimatePalette` and `GetSystemPaletteUse`
  keep a system palette of the 20 static colors and the guest's realized palette, animated in
  place. `native32_system_palette()` hands it to a host that converts at present time, so palette
  cycling moves on screen without a redraw. Opt-in (5 redirects); off by default. Pilot:
  Afterlife (#228).
- `runtime/gpu3d`: a DirectX 3-6 game's 3D on Direct3D 11. A title's Direct3D shim hands it
  `D3DTLVERTEX` triangles with the fixed-function state in Direct3D's own values, and it draws
  them at the window's size (or offscreen), with the game's 2D under and over them, the
  presenter's scalers, anisotropic filtering, MSAA and Hor+ (a 3D wider than the 4:3 picture).
  Textures are freed with their surfaces. `gpu3d_selftest` has 21 offscreen checks. Opt-in:
  `pcrecomp_gpu3d(<target>)`. Pilot: MechWarrior 2, 3-4 fps in software to about 50 at
  1920x1080, Hor+ (#223).
- `tools/le/ail32.py`: a Miles AIL/32 sound driver (a one-object LX "DLL") laid out at a base
  as the API's `DLL_load` lays it out, with its entries (the API's function table and the
  interrupt handlers it installs), for a game that lifts its drivers and has `DLL_load` put
  them there. dos32 gives selector 0040h on the BIOS data area, as DOS/4GW does, and answers a
  read of the PICs' in-service register (`OCW3 0Bh`), both of which the drivers use. Pilot:
  Syndicate (#224).
- lift32_sse: `pshuflw`/`pshufhw`, the `punpck{l,h}{bw,wd,dq}` unpacks, `pmuludq`, and byte/word
  `padd`/`psub` on xmm (#225). The MSVC 14 CRT's SSE2 `strrchr` broadcasts with `pshuflw`; lifted as
  a no-op it found the wrong character. 18 new `difftest.py` sse cases.
- dos32: a Sound Blaster Pro on the bus, `runtime/dos32/sb.c`, for a program that drives the
  card itself or through drivers lifted with it: the DSP's 8-bit DMA playback through the
  8237 and the card's IRQ, and its FM chip on ymfm's OPL3 at 388h, base+0..3 and base+8..9.
  `dos32_port_in`/`dos32_port_out` let a device take ports dos32 does not answer, and
  `dos32_irq` raises a device's interrupt from host code; `audio_pump` pulls the mix with no
  sound device (and writes it as a WAV). Opt-in: a host links `sb.c` and calls `sb_init`.
  Pilots: X-COM (its own sound code), Gabriel Knight (Sierra's ADL.DRV and DACBLAST.DRV) (#220).
- `runtime/present`: the pad mapper can be the mouse. `pointer = left_stick` (or `right_stick`)
  in `controller.ini` moves the pointer, faster the further the stick is pushed
  (`pointer_speed`), and `MOUSE1`-`MOUSE3` are its buttons, for games played with the mouse
  (Gabriel Knight, X-COM, Syndicate). Off unless a title's defaults or the player set it. A
  mouse move where nothing moved (Windows sends them when a window above changes) no longer
  takes the pointer back (#219).
- `runtime/present`: `present_attach(hwnd)`, for a game that draws its own
  window through its own Direct3D 8 or 9 device (Crazy Taxi). The window is
  taken over for the presenter's F10 menu, F11 and Alt+Enter, its place,
  fullscreen and the pad, and nothing is drawn: F9 and F12 stay the game's,
  the menu has no Scaling or Vivid color, the mouse reaches the game
  unmapped, and a hidden window stays hidden. Opt-in: a title calls it.
  Leaving fullscreen after a game made its window a popup itself (the
  DirectX SDK's framework does) gives back a window at its last place, not
  one of no size (#216).
- recomp32: `g_cpuid_ebx7`, a mask ANDed into CPUID leaf 7 (subleaf 0) ebx
  beside the leaf 1 and 0x80000001 ones, so a host can hide AVX2, BMI and SHA
  from MSVC 14 CRTs and crypto code that dispatch on them (all ones by
  default: nothing changes). Found on Sven Co-op, whose modules carry
  `sha256rnds2` and `vpxor` paths (#217).
- dos32: the Miles Sound System's music (AIL 3.x MDI and XMIDI sequence API) answered by
  the host, `runtime/dos32/mss_xmidi.c`: XMIDI played on an emulated OPL3 (ymfm,
  `third_party/ymfm`, BSD-3-Clause) with the game's own Global Timbre Library, as one mixer
  voice made as it is mixed (`audio_play_gen`); `dos32_host_path` for host code that reads a
  program's files. Opt-in through run_lift.py OVERRIDES; `MSS_XMIDI_SILENT` builds it without
  the synth. Pilot: Warcraft: Orcs & Humans (#202).
- `runtime/present/`: one window for every title, in place of the presenter
  copied into about fifteen game repos. Direct3D 11 with five scalings
  (sharp-bilinear, smooth, CRT, nearest, integer), GDI without it, SDL2 on
  Linux, macOS and the browser; a resizable, per-monitor DPI aware window
  letterboxed to the picture's shape; F11/Alt+Enter borderless fullscreen,
  F12 scaling, F9 vivid color, an F10 menu the title extends; the mouse
  mapped back to the picture (absolute, or captured for games that read
  motion); the XInput pad and a `controller.ini` key mapper; settings in an
  ini beside the exe, the command line winning. A dos32 title calls
  `present_run()` with hooks; a native32 title's DirectDraw shim calls
  `present_show()` at each flip. `present_test` draws every scaling offscreen
  to BMPs. `cmake/pcrecomp_present.cmake` links it; `docs/PRESENT.md` lists
  the fixes collected from the copies. Opt-in: a title links it. Theme Park
  (present-test BMPs byte-identical to its own presenter's, conformance 6/6)
  and GTA are on it (#213).
- lift32: fcmovcc (fcmovb/nb/e/ne/be/nbe/u/nu), st(i) to st(0) on the
  condition of the matching jcc, almost always straight after `fucomip`; they
  lifted as `UNIMPLEMENTED`. Serious Sam HD's float min/max/clamp is nothing
  else: 6,088 sites in SamHD.exe and 6,215 in SamHD_TSE.exe.
  `test_fcmov.py` (#215).
- `tools/drm/emu_unpack.py`: Shrinker (Blink Inc) stubs, which map their own
  file (`GetModuleFileNameA`, `CreateFileA`, `CreateFileMappingA`,
  `MapViewOfFile`, `GlobalAlloc`...) and decompress over their own section:
  `--stop-at ADDR` takes the first instruction run at or above the stub as the
  OEP. A fenced fetch of a lone `ret` (TAC's "can I call the image" probe) is
  stepped over instead of taken for the OEP. MechWarrior 2's three launchers
  and GTA2 unpack bit-identically to their branches; The Movies unchanged
  (#212).
- lift16: `Lifter.vectored_ints`, INT numbers lowered to `int_handler()`
  through the vector table instead of the runtime's direct BIOS/DOS call, so a
  program that hooks INT 16h reaches its own handler (opt-in, empty by
  default). recomp16: `bda_kbd.h`, the BIOS keyboard buffer where the BIOS
  keeps it (0040:17 shift flags, 1A/1C head and tail, the ring and its AT
  bounds), for programs that read or empty it themselves; header-only, with a
  selftest. Found on MechWarrior (1989) (#210).
- native32: `dplay32.c`, a DirectPlay for lifted games over TCP on the LAN,
  in place of Windows' `dplayx.dll` (an optional feature now, whose session
  enumeration between machines never answers). IDirectPlay and
  IDirectPlay2/3/4 (A and W), the lobby's addresses and connection settings,
  `DirectPlayEnumerateA` and `EnumConnections` (one service provider,
  TCP/IP), `EnumSessions` (asked on UDP: the LAN broadcast, 127.0.0.1, the
  game's own address and `PCRECOMP_DPLAY_HOST`) and `Open`, players and
  groups with their names and data, the session description, `Send`/`SendEx`
  and `Receive` with DirectPlay's system messages. A host binds the game's
  DirectPlay imports to it (`dplay32.h`). Taken from X-Wing vs. TIE
  Fighter's (xvt-recomp, the lobby path); enumeration and `Open`, player data,
  wide names and the IDirectPlay interface came with Star Wars: Galactic
  Battlegrounds, whose LAN skirmish it carries between two machines (#208).
- `tools/drm/steamstub.py`: SteamStub 3.x's 0xD0-byte header (signature
  0xC0DEC0DE, 32-bit fields), its layout read from the stub's code and the
  steamdrm.dll it carries, and the unoptimized stub's header copy (a byte loop
  from `mov ecx, [ebp+8]; sub ecx, size`). `.bind` also goes when only the
  certificate table follows it, and the security directory entry is cleared.
  Found on the Steam builds of X-Wing, TIE Fighter, X-Wing vs TIE Fighter
  (and Balance of Power) and X-Wing Alliance (#207).
- dos32: int 21h 4Bh runs a child through the host (`dos32_on_exec`) and
  4Dh returns its exit code; `COMSPEC` is in the environment, so a Watcom
  `system()` reaches it. Mode 12h (640x480x16) keeps four planes as mode X
  does and `dos32_frame` draws it; the absolute mouse scales it as 640x480;
  `dos32_vga_dump` for a host's debug command. Found on Syndicate, whose
  MAIN.EXE runs the intro with `system()` and whose missions are mode 12h
  (#206).
- dos32: `DOS32_EPOCH=<unix seconds>` pins the time the DOS clock starts
  from, so a program that seeds from the clock makes the same choices every
  run; `dos32_kbhit_idle` gives each int 21h AH=0Bh keyboard poll the time it
  took on a period machine (default 0: none); int 1Ah AH=02h/04h read the
  guest clock as the CMOS time and date, and int 21h 2Bh/2Dh are accepted.
  Found on X-COM: UFO Defense (#205).
- dos32: MSCDEX (one drive, D:) with Red Book audio played by the host
  (`dos32_cd_tracks`, `dos32_cd_play`); `dos32_call`, a cdecl call into the
  program from host code, and `dos32_on_poll`, host work where interrupts are
  delivered; `audio.c`, Theme Park's mixer with queued stream buffers and
  pause; and `mss.c`, the Miles Sound System's digital API (AIL 3.x) answered
  on that mixer. `audio.c` and `mss.c` are opt-in and need a `compat.h` on
  the include path. Found on Warcraft and Warcraft II, which play their Miles
  sound on it (#204).
- lift32: `LIFT32_ABI`, the callee-saved register plan (after XRC's `x_abi_plan`).
  Opt-in, and the output is identical to before when unset. One lift records
  which registers each function keeps (`generate.py`), and the next skips
  reloading those after calls to it. A run-time checker catches a wrongly trusted
  callee (`test_abi_keep.py`). Red Alert 2: clean build 18% faster, exe 3% smaller,
  36/36 playtests. Notes and the XRC comparison are in `docs/notes/xrc-comparison.md`
  (#197).
- `runtime/replay/`: input record and replay keyed to the game's own frames
  or timer ticks, not wall time (`--record`, `--replay`, `--keys f<frame>:...`),
  with screenshot/hash checkpoints; Win16 hosts take the flags in `main.c`.
  After Exhume's runtime/replay (MIT). Pilots: Jazz Jackrabbit, KISS.
- native32: a Windows 2000 userland on a modern host, with only the kernel
  boundary shimmed. `syscall32.c` (the NT system call gate, booting a lifted
  ntdll through its own LdrInitializeThunk, guest threads and waits that give
  up the machine), `csr32.c`, `w32kgdi.c` and `w32kuser.c` (win32k's GDI and
  USER halves for a lifted gdi32/user32: windows, dialogs, menus, icons,
  cursors, regions, fonts, DC_ATTR, the `W2K_SCREEN` virtual screen with
  explorer's taskbar and Start menu), `regbox32.c` (a guest registry sandbox;
  writes never reach the real registry), the `PCRECOMP_FILEBOX` drive sandbox
  (`PCRECOMP_GUEST_PATH/ENV/CWD`), host settings refused at the system call,
  `PCRECOMP_MUTE` covering a lifted winmm, and cmdline32's CRT globals.
  winmine, sol, freecell, calc, notepad, wordpad and mspaint run on it, the
  first and the last two pixel-identical. Lifter: the NT system call gate,
  forwarder exports, SEH filter and `__finally` seeds, `__except` resume
  points, delay-load seeds, `RECOMP_FLAGS_IN`; disasm32 vtable, IAT and MFC
  message-map fixes; `tools/pe/rebase.py` drops bound import directories.
- Win16 identity (Win98): VWIN32 01 sets CurTDB (DGROUP:122C) to the next task;
  dispatch_far follows a retf that popped another frame (a task switch-in);
  int 31h 0300 for 2F/160B; the SHELL VxD's PM API (19h/1Bh/1Ch); kernel32
  int 21h 60h. ne_parse resolves moveable internal references (segment FFh)
  through the entry table.
- ne_lift, Win16 identity mode: jumps into another lifted function are
  trampolined (each function is a wrapper loop around its body, NAME__b;
  RECOMP_TAIL leaves the next body in cpu->tail), so a 16-bit loop that spans
  function blocks no longer grows the C stack. Normal mode output unchanged.
- native32 (Windows 2000 user32/gdi32 layer): window extra bytes kept in the
  WND (+0x98), GWL_STYLE/GWL_EXSTYLE forwarded (WS_VISIBLE stays the host's),
  caret, ShowScrollBar, GetKeyState, ScrollWindowEx, TranslateAccelerator,
  clipboard queries, CallTwoParam 0x5E, CallOneParam 0x1E, GetDoubleClickTime,
  GetKeyboardLayoutList, GetThreadDesktop; GDI: StretchDIBits, GetCharSet,
  GetCharWidthW, outline metrics, GetDCDword / GetAndSetDCDword (map mode),
  font enumeration in Windows 2000's ENUMFONTDATAW, batched TextOut, the
  viewport origin and map mode from DC_ATTR, the display DEVCAPS gdi32
  caches, stock objects never forgotten, guest GDI handles in wParam mapped
  back for a guest procedure. cmdline32: `__p___argv/argc/wargv`, `_acmdln`,
  `_wcmdln`. Windows 2000's wordpad and mspaint pixel-identical on it.
- disasm32: a vtable in code names a function even inside a body decoded
  from data (riched20 0x2070B6E0); a loaded address right after another
  body's instruction is not this body's data (0x207108C0); nothing starts
  inside the IAT (wordpad.exe 11,250 -> 8 unimplemented); the MFC
  message-map rule checks the AFX_MSGMAP_ENTRY fields (mspaint 584 -> 22).

- lift32: a test that `jcxz` (67 E3) leaves the function as `jecxz` does
  (`tools/lift/test_loop_exits.py`; #191, by [@pete-jorgensen](https://github.com/pete-jorgensen)).
- `tools/pe/vb6.py`: a Visual Basic 5/6 exe's VB header (`VB5!`): native code
  or P-code, the native code range (the rest of a VB `.text` is data, which a
  sweep takes for hundreds of functions), the event handlers and the event,
  vtable and Declare stubs the runtime calls (seeds), each procedure's cleanup
  blocks, and its `On Error` resume points (`error_resumes`: the handler
  labels and the Resume Next point of every statement, from the procedure's
  descriptor). Periodic Table 2002, the first VB6 program.
- native32: `native32_vb6_runtime()` (`vb6rt.c`): a VB5/6 guest on the real
  MSVBVM60/50. The runtime is a guest-ABI range (its helpers take ecx/edx,
  `__vbaChkstk` moves esp and zeroes locals), calls into it run with the
  guest's SEH chain on the real fs:[0] (VB finds its procedure there), and a
  VB runtime error (`RaiseException(0xC000008F)` inside the runtime) is offered
  to the native frames above the guest's and then to the guest's chain; the
  runtime's resume helper is patched (by pattern) to longjmp into the lifted
  procedure's landing pad. Opt-in: a host calls it after binding.
- native32: x87 built-ins for MSVBVM60's Pentium-FDIV-safe helpers
  (`_adj_fdiv_m16i/m32/m32i/m64`, the `fdivr` forms, `_adj_fprem/fprem1/
  fptan/fpatan`): they work on st(0), which is the lifted stack.
- native32: `native32_fs_mirror_lo/hi`, the range whose calls get the guest's
  SEH chain on the real fs:[0] (vb6rt sets it); gen_bridge keeps what it will
  put back on a thread-local stack, so a guest error handler that longjmps
  past it restores the TEB (`gen_unwind`).
- eh32: `recomp_eh_find(va, ebp)`, the landing pad that continues at `va`
  (what `recomp_eh_jump` did inline).
- win32hle: Direct3D on the GPU through Metal (macOS), `d3d_metal.m`, behind
  the `d3d_gpu.h` seam (`hle_d3d_metal_enable`; NULL keeps `d3d_raster.c`):
  the same triangles and state, shaded as `d3d_raster.c` shades, surfaces
  brought back to memory before DirectDraw touches them, blits with an end on
  the GPU done there, and a flip's frame given to the presenter
  (`hle_dd_frame_hook`) without the game waiting. Theme Park World on an M1
  Pro: 7 to 80 frames a second (#163, by [@cpressland](https://github.com/cpressland)).
- win32hle: the mouse wheel. SDL's wheel becomes `WM_MOUSEWHEEL` (120 a
  notch) and DirectInput's z axis, buffered and in `GetDeviceState`
  (`hle_input_wheel`). Theme Park World asks for a mouse with a z axis and
  zooms with it, which it could not do before.
- win32hle screen: `hle_screen_poll_hook`, called on the window's thread at
  each pump, for a host to poll what SDL sends no events for (a game
  controller it turns into the mouse and keys), and `hle_screen_relative`.
- native32: `native32_headless()` runs the host again on a private desktop
  that is never shown: windows, DirectDraw and Direct3D work there, nothing
  reaches the user's screens, over RDP or not (REPO_RULES section 10).
- native32: `native32_allow_heap_code()`, the opt-in for Windows' own code
  run from heap memory (Direct3D's RGB rasterizer), which Shogo and the
  Unreal Tournament recomp each had in their host.
- formats: `lithrez/lithrez.py`, LithTech's REZ archives ("RezMgr Version 1",
  LithTech 1.0 through 2.x): list and extract, `--selftest`. From the Shogo
  recomp; KISS Psycho Circus reads the same format.
- win32hle: DirectInput 3 and 5 (`dinput.c`): the system mouse (relative or
  absolute axes, three buttons) and keyboard (DIK codes), immediate and
  buffered, read from the same input state as the window messages; arriving
  input sets each device's notification event. Theme Park World's menus use
  it. (#159, by [@cpressland](https://github.com/cpressland))
- win32hle: `screen.c` holds the mouse in the picture while the window has
  focus (SDL 2.0.18+), letting go on focus loss, while the popup menu is
  open, or on Ctrl+Cmd/Ctrl+Win, with a click to take it back;
  `hle_screen_confine` turns it off. `SetCursorPos`'s warp is right on HiDPI
  displays. (#161, by [@cpressland](https://github.com/cpressland))
- win32hle: `hle_ws_broadcast_hook(fd, buf, len, port)`, called after a
  guest's UDP `sendto` to 255.255.255.255 (not IPX), so a host can send the
  same datagram elsewhere. Operation Flashpoint's LAN search is sent this way
  to the community's Internet servers too, whose answers fill the game's own
  server list. Only the list (names, ping, players) has been tried; joining a
  game this way has not (#168, by [@neurocontrarian](https://github.com/neurocontrarian)).
- win32hle: `hle_vm_any_hi`, where "anywhere" guest reservations stop
  (0x7F000000 by default, as before). A based host can raise it to
  0xFFF00000 to give the guest the 4 GB a large-address-aware program gets on
  a 64-bit Windows. Operation Flashpoint at long view distances runs out of
  2 GB; with 4 GB it does not. `hle_on_alloc_fail(what, n)` is called when
  the guest heap or a page reservation fails, for a host's log (#170, by [@neurocontrarian](https://github.com/neurocontrarian)).
- win32hle: GL mode for a host that draws the game itself. With
  `hle_screen_gl` set before `hle_screen_open` (1 OpenGL, 2 Vulkan), the
  window is made for that API with no SDL renderer, the host draws into it
  (`hle_screen_sdl_window`) and tells where its picture lies
  (`hle_screen_gl_picture`), so the mouse maps onto the game's coordinates,
  including on high-DPI screens. Operation Flashpoint's Direct3D 8 layer (on
  OpenGL and on Vulkan) draws through it (#171, by [@neurocontrarian](https://github.com/neurocontrarian)).
- win32hle: Winsock `select` (wsock32 ordinal 18). Winsock's `fd_set` is a
  count and an array of up to 64 sockets, not a bitmap; the shim polls them
  with `poll()`, rewrites each set to hold only the ready sockets and returns
  the total. A NULL timeout waits for ever, and a wait gives the machine to
  the other guest threads. Operation Flashpoint's multiplayer screen calls it
  and crashed on the missing import (#172, by [@neurocontrarian](https://github.com/neurocontrarian)).
- recomp32: `RECOMP_RESOLVE_CACHE` (opt-in, a power of two): a direct-mapped
  cache of indirect-call targets in front of `recomp_lookup_manual` and the
  dispatch table's binary search, for hosts where one thread at a time runs
  lifted code. Both `RECOMP_ICALL` forms now go through `recomp_resolve`;
  without the define the lookups are the same as before. Operation
  Flashpoint makes about two million indirect calls a second; with a
  16384-entry cache its start-up loading stalls went from 3.8 s to 3.0 s.
  `recomp_is_import` (set by win32hle) sends import VAs straight to
  `recomp_lookup_import`, before the binary search: in OFP's Direct3D-heavy
  scenes `recomp_resolve` fell from 4.1 % of the main thread to 0.5 %.
  `RECOMP_ICALL_SITE_CACHE` (opt-in, GCC/Clang) keeps each call site's last
  lifted target, and `RECOMP_NO_ICALL_TRACE` leaves out the indirect-call
  trace ring; together they took 4.2 % off OFP's game code cycles per frame (#174, by [@neurocontrarian](https://github.com/neurocontrarian)).
- recomp32: two opt-in ways to make x87-heavy lifted code faster.
  `RECOMP_X87_RING`: the x87 stack is a pointer into a long buffer, as the
  FPU's TOP is, so a push or pop moves a pointer instead of shuffling eight
  globals (sixteen moves). `RECOMP_X87_LOCAL` (with the ring,
  `RECOMP_LOCAL_REGS` and generated code): the values a function pushes live
  in locals the compiler keeps in registers, written to the ring at every
  call, tail call and return. generate.py emits `_ST(i)`/`_STI(i)` for the
  slots; without the defines they are `_st[i]`/`g_st_i64[i]` as before. In
  Operation Flashpoint the ring alone gave +47 % frames and 28 % shorter
  loading stalls; both run in its native Linux build (#175, by [@neurocontrarian](https://github.com/neurocontrarian); C generated by this generate.py needs the matching `recomp_types.h`, and `RECOMP_X87_RING` is for win32hle hosts only).
- win32hle: per-import timing for a host's profiler. With `hle_shim_timing`
  set, each import's inclusive time on the thread that called
  `hle_mark_main_thread` adds up in `hle_shim_ns_main[]` (names from
  `hle_shim_name_at`), and `hle_in_shim_main` tells a sampling thread which
  import that thread is in (-1: lifted code). Off by default (the clock is
  read twice a call). The clock is `hle_ticks`: the CPU's time-stamp counter
  where it runs at a constant rate (scaled to ns by `hle_tsc_calibrate`, which
  a host calls at start), CLOCK_MONOTONIC otherwise. Operation Flashpoint's
  performance log is built on it (#173, by [@neurocontrarian](https://github.com/neurocontrarian)).
- native32: `native32_set_codepage(cp)` runs the guest in its own ANSI code
  page, whatever the system's: `CP_ACP` in `MultiByteToWideChar` /
  `WideCharToMultiByte`, `GetACP`, `IsDBCSLeadByte`, and the A functions that
  take text (files, window text, fonts, `TextOutA`, `ExtTextOutA`,
  `GetTextExtentPoint32A`, `GetGlyphOutlineA`, `EnumFonts*A`, ...) read the
  guest's strings in it and call the W functions (`codepage.c`). A Japanese
  title's Shift-JIS (932) on a Western-locale Windows, with no locale change.
  Off by default; the selftest checks it.
- native32: `native32_redirect(name, fn)` binds an import, and every
  `GetProcAddress` for it, to a host function: for DLLs the guest loads
  itself (a host that wants to see each `DrawDibDraw` the guest presents).
  With a code page set, `DefWindowProcA` keeps an A window's text in the
  guest's code page too (`WM_NCCREATE`, `WM_SETTEXT`, `WM_GETTEXT`), so a
  Shift-JIS caption shows in the title bar.
- native32: static TLS for guest modules. A module with a TLS directory gets
  its index, and every guest thread's TIB a copy of the template at
  `fs:[2Ch]`: Borland's RTL reads its threadvars there from its first
  instruction.
- native32: guest SEH (`seh32.c`, opt-in with `native32_guest_seh`).
  `RaiseException` walks the guest's own `fs:[0]` chain and calls its
  handlers as guest code; `RtlUnwind` unwinds it; `native32_seh_continue(va)`
  resumes in the function whose frame took the exception (through its
  RECOMP_EH_ENTER landing pad), for a host to patch into the runtime's jump
  to the except block. Borland's runtimes raise every exception this way.
- lift32: with `computed_ret`, `jmp reg` holding the dummy return address is
  a return: the `pop edx; ...; jmp edx` hand-made return of Delphi's
  `_DoneExcept`.
- win32hle: DirectSound 3D and DirectSound 8. A `DSBCAPS_CTRL3D` buffer
  answers `IDirectSound3DBuffer` and the primary buffer
  `IDirectSound3DListener`; the mix applies inverse-distance attenuation
  (minimum and maximum distance, listener roll-off) and pans by the side of
  the listener the sound is on, in normal and head-relative modes. Cones,
  velocity and Doppler are accepted and ignored; a 3D buffer has no pan
  (as on Windows), and its 3D interface keeps the buffer alive.
  `DirectSoundCreate8`, `CLSID_DirectSound8` and the `IDirectSoundBuffer8`
  methods answer, without effects (`SetFX` returns `DSERR_CONTROLUNAVAIL`).
  Operation Flashpoint places its sounds with it (#176, by [@neurocontrarian](https://github.com/neurocontrarian)).
- pe: `pdb2_ref.py` reads a Visual C++ 5/6 PDB (MSF 2.00, `_ST` symbol
  records), which llvm-pdbutil and `pdb_ref.py` cannot, into the same
  reference JSON, plus a `--seed-functions` list for disasm32. No external
  tool; `--selftest`. MechCommander 2 ships its release PDB on the disc:
  9,776 functions, 5,525 with sizes. Scored against it, unseeded disasm32 is
  89.7% precise and 85.4% complete; seeded, complete to 99.99%.
- `ports/`: the console, Android and browser build kit from SkiFree and Link's
  Awakening DX portable: the Docker driver with the game taken out
  (`setup-consoles.sh`), `sdl2lite` for toolchains with no SDL2, and each
  target's build recipe. docs/PORTS.md has the targets and what a lift needs.
- dos32: `DOS32_SMALL_HOST` puts guest memory in one block (`DOS32_MEM`,
  default 64 MB) instead of a 4 GB reservation, with the frame buffer and the
  default handlers at its top, for 32-bit hosts. Theme Park passes its
  conformance script (6/6) this way on Linux.
- dos32 on a console: in small-host mode the heap starts just past the
  program (not at 16 MB), a second program reuses the block instead of
  unmapping 4 GB it never mapped, and a host without signals (the 3DS)
  builds. Theme Park needs 16 MB in all and runs on a 3DS with 24.
- recomp32: `RECOMP_ITAIL` is a `musttail` call under clang, and its
  unresolved-target report moved out of line. Without that, wasm turned each
  jump between the pieces of a split loop into a nested call, and Theme Park's
  intro overflowed the browser's stack in seconds.
- win32hle: a browser host (Emscripten/WebAssembly): the guest image in linear
  memory, DirectSound through a shared-memory ring an AudioWorklet drains,
  frames to the page's WebGL presenter, Bink movies played by the page. For
  every host: the Bink stub reads the real `.bik` header instead of failing
  (Yuri's Revenge crashed), INI, `_lcreat` and docfile writes go to the mod
  overlay, and directory listings are kept for the case-insensitive path match
  until something is written (`hle_path_changed`). (#148, by [@hauxir](https://github.com/hauxir))
- generate: `lift_function_linear(alias_entries=...)` and `alias_stub`: an
  alias enters the body that owns its code through `g_alias_entry` and the
  local dispatch, instead of being lifted as a copy of the rest of it. Opt-in.
  Rise of Legends: 33.4M lines of C -> 8.0M (#151).
- native32: code the guest generates at run time runs natively, entered with the guest's
  whole register file (eax..edi, ebp, MMX) on its own stack instead of the C ABI.
  Executable memory the guest allocates outside its modules (`VirtualAlloc` or
  `VirtualProtect` with an execute protection) is tracked by built-in shims;
  `native32_add_generated` adds a range by hand. SimCity 4's software renderer compiles
  its span loops this way, and through the C-ABI bridge they read 0 for every input.
- eh32: `NATIVE32_TRACE_EH=1` prints each guest throw and the frame that catches it.
- win32hle: `GetDiskFreeSpaceExA` reports free and total bytes for mapped
  guest directories through host `statvfs`, including optional 64-bit outputs.
  UNC paths and Windows quota semantics remain unsupported. Lexical `..` in a
  mapped-drive path stops at the drive's root. (#146, by
  [@yeager](https://github.com/yeager))
- 16-bit DOS, for Wing Commander (sp00nznet/wingcommander-recomp): code a
  real-mode program unpacks into its heap at run time, lifted ahead of time.
  `runtime/recomp16/codeblob.h` has the host capture 64 KB at the segment of
  any call or jump into bytes that are not the load image's
  (`work/<game>/blobs/SSSS.bin`) and, once lifted, maps a live segment to its
  lifted copy by the entry's first 24 bytes; `tools/lift/codeblob16.py` gives
  each capture a virtual code segment above 1 MB, turns the misses in it into
  its entries, and emits the tables, with `SEG_<virt>` bound to the live
  segment so `cs:` operands follow the copy. Wing Commander's Origin `.DRV`
  drivers (LZW-packed, far-called through a word table) are the first users.
- `tools/drm/vroomm.py`: Borland VROOMM overlays (the `FBOV` block) made
  resident for a static lift: each overlay gets a fixed home in upper memory,
  its fixups become relocations and its `INT 3Fh` entries far jumps. From the
  Mario Is Missing recomp's lifter, where it lived per game; Wing Commander
  (40 overlays, 867 entries) is the second user. Self-check:
  `python tools/drm/vroomm.py`.
- Win16 menus are real. `LoadMenu` builds the NE `RT_MENU` template into a
  Win32 menu, and `SetMenu`, `GetMenu`, `GetSubMenu`, `Append`/`Insert`/
  `ModifyMenu`, `EnableMenuItem`, `CheckMenuItem` and `DrawMenuBar` work on
  it. `WM_INITMENU`, `WM_INITMENUPOPUP` and `WM_MENUSELECT` reach the guest
  with its own handle. A handle the runtime never made keeps the old
  bookkeeping answers, which Dogz relies on. SimAnt gets its menu bar.
- `RecompGame.real_windows`: GetClientRect, GetWindowRect, ClientToScreen
  report each window's real geometry, on a virtual screen whose origin is the
  main window's client area. Without it, the PF Magic model is unchanged.
- `WindowFromPoint`, in guest screen coordinates, answering only our windows.
- Win16 shims SimAnt reaches: `GetFreeSpace` and `GlobalCompact` (16 MB),
  `LockSegment`, `TextOut`, `UnrealizeObject`, `SetProp`/`GetProp`/
  `RemoveProp`, and `wvsprintf`, which shares `wsprintf`'s formatter.
- `win16.py`: purges for 36 imports SimAnt makes (GDI, KERNEL, KEYBOARD,
  USER, and the Windows 1-3 `SOUND.DRV` voice API), from their signatures.
- `tools/ne/mapsym.py`: read a MAPSYM `.SYM` file, the symbol table some
  Win16 programs shipped beside the EXE for the debugger. Each NE segment's
  symbols come back as `(seg, offset, name)`, which a project can use as
  `ne_link --seeds` and as names. SimAnt's `SIMANTW.SYM` has 2,191 of them,
  covering every function in its 7 code segments. Run `--selftest` to check it.
- `tools/ne/ne_link.py`: lift a Win16 program made of several NE modules
  into one segment numbering, image and glue, with cross-module imports as
  direct calls (Catz 2 modules, Dogz 4, Oddballz 8). With it:
  `gen_dispatch.py`, `seed_misses.py`, `bpguard.py`, `patch_borland_eh.py`
  (from catz), and multi-module `gen_image.py` / `gen_win16_stubs.py`.
- `runtime/win16/host/`: the Win16-on-Win32 host runtime, upstreamed from
  catz and generalised (per-game `RecompGame`, module table, host thunks,
  GetProcAddress/LoadLibrary by path, RT_NAMETABLE, FindFirst/FindNext,
  AccessResource/_hread, template-font dialog units, and the USER/GDI/KERNEL
  surface Dogz and Oddballz reach).
- `gen_win16_stubs.py --dll-dir`: an unknown purge is read from the
  exporting DLL's own `retf N`.
- `assets/is3extract.py`: InstallShield 3 archives (`.Z`, `.LIB`, spanned
  `NAME.1`/`NAME.2`), with its own PKWARE DCL decoder. i3comp extracts nothing
  for a file split across volumes, and on Oddballz that file is the game
  (`ODDBALLZ.WAD`); it also skips subdirectories that do not exist yet.
  Verified byte-identical against i3comp on every file i3comp does extract
  (Dogz, Oddballz). `--selftest` pins the DCL decoder and the volume join.
  The decoder is a port of zlib's contrib/blast (zlib license, NOTICE). (#108)
- native32: an import by ordinal can be shimmed, as `"<dll>#<ordinal>"`
  (`"DPLAY.dll#2"`, DLL name in any case). Before, ordinal imports always
  went to LoadLibrary, so one from a DLL modern Windows no longer has
  (DirectX 3's `DPLAY.dll`) left the image unbound. The unresolved-import
  message now prints the ordinal. Found on Twisted Metal. (#105)
- `tools/drm/steamstub.py`: SteamStub 3.x (x86). The code key sits in the stub's
  own 0xF0-byte header, not in `steamdrm.dll`, so it unwraps without loading the
  DLL. Layout read from the stub's code on Star Wars: Shadows of the Empire
  (app 560170) and checked on Rogue Squadron 3D (app 455910): both decrypt to
  an MSVC CRT start at the OEP. Selftest covers the header copy and the AES layout.
- disasm64: x86-64 function recovery for PE32+, so the 64-bit path no longer
  needs an IDA catalog. Seeds from `.pdata` primary entries (chained entries
  are cold chunks, not functions), the Guard CF table, exports, DIR64
  relocations (string literals rejected), C++ and `__C_specific_handler`
  funclets, then recursive descent with MSVC x64 switch tables. Writes
  generate64's `funcs.txt`. Scored against Microsoft's PDBs on Windows 11
  26100.4349: 96.7-99.6% precision, 98.4-99.99% recall, 96.5-98.7% exact
  ends across ntdll, kernel32, kernelbase, ntoskrnl and win32k
  (docs/DISASM64.md).
- pdb_ref: a scoring reference from the vendor's PDB, fetched from the
  symbol server by CodeView id. Stripped public PDBs are read from publics
  plus `/Gy` COMDAT ranges, minus PGO chunks and string-literal COMDATs.
- disasm64 / generate64 eh_tables: `__CxxFrameHandler4` tables, and
  functions that carry only `UNW_FLAG_UHANDLER`. FH4 unwind maps call
  destructors by RVA, so leaf destructors were reachable from nowhere else:
  diagtrack.dll recall 79.57% to 85.78%, the rest being funclets nothing
  references.
- lift16: `Lifter.push_calls`, calls made by hand: `push cs / push label /
  [push 0] / jmp far seg:routine` (the routine's near ret pops the 0 into a
  lone `retf` at seg:0000), the near `push label / jmp`, and the `retf` form
  for a pushed target. The driver names each jump; lift16 lifts it as a C call
  that pops what the trampoline would, then continues at the label. Found on
  Microsoft Space Simulator, 481 call sites. Opt-in. (#85)
- drm: `unexepack.py`, Microsoft EXEPACK (LINK /EXEPACK) undone statically:
  both header layouts, the backwards fill/copy stream, and the relocation
  table after the unpacker's message. `test_unexepack.py` packs its own
  files. Found on Microsoft Space Simulator's 19 install-time data
  generators. (#86)
- decode16/lift16: `bsf` and `bsr` (they decoded as `db 0xF`, stopping the
  walk). difftest16 compares only ZF and the destination after them, as the
  manual defines. 42 pairs agree with Unicorn on Microsoft Space Simulator.
  (#87)
- lift16: `Lifter.unwind_sp`, return from every lifted function whose frame
  the guest unwound past (`mov sp, [saved] / ret` from deep inside), checked
  after each call. Microsoft Space Simulator's SMDL interpreter aborts this
  way. Opt-in. (#90)
- iso_peek: reads a disc's Joliet tree when it has one, so files come out
  under their real names (long, mixed case) rather than the 8.3 ISO9660 ones,
  and names 8.3 cannot spell are found at all. Discs without Joliet read as
  before. (#92)
- dos32: builds and runs on Linux with gcc or clang, from the same source. The
  Win32 it used (the 4 GB reservation, locks, the clock, the fault handler, the
  CRT's file calls) has POSIX stand-ins, and guest paths match names on disk
  whatever their case. Theme Park's guest memory after a 58-second scripted
  run is identical on both systems (docs/DOS32.md). (#84)
- disasm32: every slot of an incremental-link thunk table is a function. Runs
  of 16+ back-to-back `jmp rel32` slots into the code are found up front; each
  slot is a seed and an entry off the slot grid is dropped. A thunk reached
  only through a runtime pointer was otherwise hidden by a decode straddling
  it (Monster Truck Madness 2: 4,623 slots, 914 missing). (#81)
- win32hle user32: a menu model and MDI, driven by SimCity 2000's MFC MDI
  frame. Menus (`CreateMenu`/`CreatePopupMenu`/`AppendMenuA`/`InsertMenuA`/
  `ModifyMenuA`/`DeleteMenu`/`GetMenuItemCount`/`GetSubMenu`/`CheckMenuItem`/
  `EnableMenuItem`/`GetMenuState`/`CheckMenuRadioItem`/…) over a real item tree,
  and `LoadMenuA` parses the classic MENU resource (UTF-16 item text) into it —
  not drawn yet, but a program queries and edits them constantly. The MDI client
  (a built-in `mdiclient` class whose `WM_MDICREATE` opens a child view) and the
  frame/child default procs `DefFrameProcA`/`DefMDIChildProcA`. `DeferWindowPos`
  (`Begin`/`Defer`/`End`, applied at once) for a frame's bar/client layout, and
  `EqualRect`. With these SimCity 2000 runs its whole MFC startup on Linux — its
  MDI main frame, the document child view, and the window layout — into building
  its toolbar (next: COMCTL32 `ImageList_*`, then the 8-bit DIB blit + a window
  surface for visible pixels).
- win32hle gdidc: the GDI palette cluster — `CreatePalette`/`GetPaletteEntries`/
  `SetPaletteEntries`/`AnimatePalette`/`GetNearestPaletteIndex`/`SelectPalette`/
  `RealizePalette`/`ResizePalette`/`GetSystemPaletteEntries`/`SetSystemPaletteUse`
  (a palette is up to 256 COLORREFs; a DC carries a selected palette, so an 8bpp
  DIB can blit through it). user32: the MDI default procs `DefFrameProcA` /
  `DefMDIChildProcA`. With these SimCity 2000 runs its whole MFC startup on
  Linux — registration, the palette setup, its MDI main frame — into building
  its menu bar.
- win32hle: more of the MFC/GDI surface, driven by SimCity 2000 on Linux
  (its CRT, MFC startup, registration check, 256-color video warning, and data
  loading now run). user32: the WH_CBT hook (`SetWindowsHookExA`/`CallNextHookEx`/
  `UnhookWindowsHookEx`), fired with `HCBT_CREATEWND` before `WM_NCCREATE`, so
  MFC subclasses each window as it is created — how `CWnd` attaches to an `HWND`;
  plus `RegisterWindowMessageA` and `SetMessageQueue`. module: an EXE's own
  resources are now found — the main image is registered before it is mapped, so
  its resource directory (`DataDirectory[2]`) is read lazily on first lookup;
  without this MFC's strings/dialogs were empty and it aborted. kernel32:
  `GetFullPathNameA` (lexical) and the Win16 `_lopen`/`_lcreat`/`_lread`/
  `_lwrite`/`_lclose`/`_llseek` file family on the host descriptor table.
  advapi32: `HLE_REGTRACE` logs registry access during bring-up.
- win32hle gdidc: a GDI object model and drawing, for the MFC/GDI titles the
  DirectDraw path never exercised. Brushes (`CreateSolidBrush`/`CreateHatchBrush`/
  `CreateBrushIndirect`), pens (`CreatePen`/`CreatePenIndirect`), bitmaps
  (`CreateCompatibleBitmap`/`CreateBitmap`, selectable into a memory DC), and the
  stock objects (`GetStockObject` now returns real brush/pen objects); plus
  `FillRect`/`FrameRect`/`Rectangle`/`PatBlt`/`SetPixel`/`GetPixel`/`MoveToEx`/
  `LineTo` and DC→DC `BitBlt`/`StretchBlt` (like-for-like bpp — a game's own
  back-buffer-to-window blit). `CreateCompatibleDC`/`DeleteDC` now return real
  DCs (moved from gdi32.c) so a bitmap selected into a memory DC can be blitted.
  Surfaced bringing SimCity 2000 up on Linux: it runs its CRT, MFC `AfxWinInit`,
  window-class registration and GDI object setup, into MFC window creation.
- win32hle user32: `RegisterWindowMessageA` (name→id interning, 0xC000..; MFC
  leans on it) and `SetMessageQueue` (obsolete since Win32 → succeeds).
- win32hle kernel32: global atoms (`GlobalAddAtomA`/`GlobalFindAtomA`/
  `GlobalDeleteAtom`/`GlobalGetAtomNameA`) — MFC registers its window classes by
  atom at startup; general to any MFC title.
- dos32: save states. `dos32_state_save` / `dos32_state_load` write the whole
  machine to a file and back: registers, the host's tables, the chips, and
  memory with all-zero pages left out (about 8 MB for Theme Park). A state
  loads only at the hook and host-stack depth where it was saved, since lifted
  code is the host's own call stack; anywhere else the load refuses and changes
  nothing (docs/DOS32.md). (#77)
- dos32: `dos32_mouse_move`, the mouse as relative motion. The absolute
  pointer overrides every `int 33h AX=04h`: Theme Park reads how far the
  driver's position moved from where it last put its own cursor, so each
  host move dragged the cursor back toward the window position (drift while
  laying paths), and nothing moved past the window's edge (no edge
  scrolling). (#76)
- lift16: `jmp reg` whose arms the project found (`mov bx, [bx+table] / jmp bx`)
  lifts as a switch of gotos, like `jmp word [bx+table]` already did, instead of
  a dispatch by address. (#75)
- decode16/lift16: 32-bit addressing (the 67h prefix) in 16-bit code -- ModR/M
  with SIB (`[ebx*4+7A4h]`, `[eax+ecx*8+100h]`), disp32 and `moffs32` operands,
  `lea` into a 32-bit register as plain 32-bit arithmetic, and ECX as the counter
  of `loop`/`loopz`/`loopnz`/`jcxz`. String ops with 67h are flagged `UNHANDLED`
  rather than lifted as their 16-bit twins. Found on Epic Pinball's MASI Sound
  Blaster driver; Blake Stone's two lifts are byte-identical before and after.
  `tools/lift/test_addr32_16.py`. (#74)
- dos32: `dos32_config.overlay`, a folder laid over drive C: for files opened
  read-only, so a host can offer mods without touching the game's files.
  (#73)
- dos32: `dos32_heap_alloc` / `dos32_heap_free`, the DPMI heap for the host,
  so a host can hold memory back from a program that grabs everything it can.
  Theme Park's memory manager takes every block down to 16 bytes and leaves its
  C library nothing for `fopen`. (#70)
- `runtime/dos32/` and `Lifter(dos=True)`: lifted DOS-extender programs run.
  The lifter turns `int`, port I/O, cli/sti/hlt, `iretd` and segment loads into
  host calls, gives `es:` a real base, and dispatches a `ret` to an address the
  caller never pushed (`push x; ret`); `call_pop=` makes a call into a function
  that pops its own return address a jump. dos32 provides what DOS/4GW, DOS and
  the BIOS did: a 4 GB guest address space (64-bit hosts work), DPMI, DOS files,
  VGA and VESA video, int 16h and IRQ 1 keyboard, int 33h mouse with event
  handlers, the PIT and IRQ 0, a virtual clock for reproducible headless runs,
  crash reports and a hardware write watchpoint (`DOS32_BREAK`). Theme Park
  boots, plays its menus and runs a park. See docs/DOS32.md. (#69)
- `tools/le/le_parse.py`: the LE front end, for 32-bit DOS-extender programs
  (DOS/4GW, PMODE/W, DOS/32A: most Watcom-built DOS games of 1993-97). It lays
  the objects out at a chosen base with every fixup applied, as the extender
  would have, and re-wraps the result as a PE32 (`--pe`, one section per
  object, the fixups as `.reloc`) so disasm32 and lift32 run on it unchanged.
  `--seeds` lists the code addresses the fixup tables name, minus data kept in
  code. Theme Park's MAIN.EXE: 3 objects, 19,728 fixups. (#68)
- native32 eh32: guest C++ exceptions for lifted x86-32 code. `_CxxThrowException` is a
  built-in that dispatches over the guest's own `fs:[0]` chain and FuncInfo tables, runs the
  unwind and catch funclets as guest code, and longjmps into a landing pad the lifter gives
  every function with catch blocks (`tools/lift/eh32.py`, `generate.lift_function_linear`
  `eh_resume=`). Found on Unreal Tournament, whose `StaticLoadObject` catches its own throws.
- `tools/lift/name_lift.py`: readable names for a finished lift, and a header on
  every function saying what it is, from what the binary itself says. Virtual
  methods are named by their class and slot from RTTI (COM's own slots by name:
  `UnitClass__QueryInterface`, `OverlayClass__Load`); MSVC's scalar deleting
  destructors and `operator delete` by their shape; constructors and destructors
  by the vtables they store; functions that print `Class::Method` in a debug
  message by it. The header lists the strings a function uses, the Windows calls
  it makes, its source file where a message names one, its `this` class and how
  many places call it; a constant that is a string's or a vtable's address gets
  a comment. Nothing comes from outside the binary. 7,167 of Red Alert 2: Yuri's
  Revenge's 24,954 functions are named and 5,602 of Tiberian Sun's 18,559; both
  build and play as before. `--demo` checks it on a synthetic lift.
- `runtime/win32hle/`: enough of Win32 for a DirectDraw game to run on Linux,
  driven by Tiberian Sun (tiberiansun-recomp `src/linux`), which now boots,
  plays its movies and music, runs its menus and dialogs, and plays a
  skirmish with no Windows and no Wine:
  - `ddraw.c`: DirectDraw in software (`IDirectDraw`/`2`, surfaces 1–3,
    palettes, clippers; blits with color fill, color key and stretch, flips),
    with a 64 KB tail behind every surface for blitters that run past the end;
    `screen.c` shows the primary in an SDL2 window and turns SDL input into
    window messages.
  - `dsound.c`: DirectSound on SDL2 audio, a software mixer with real-time
    play cursors.
  - `user32.c`: a window manager — windows, classes, the queue with `WM_PAINT`
    and `WM_TIMER` generated, focus/capture/activation, dialogs from their
    templates, and the standard controls with owner-draw (combo boxes sized
    from `WM_MEASUREITEM` as Windows does, which the game's layout depends on).
  - `gdidc.c`: device contexts on surfaces, fonts on SDL2_ttf, `TextOutA`.
  - `module.c`, `hle_path.c`: `LoadLibraryA` and resources (`LoadStringA`,
    dialog templates in a resource DLL), Windows paths on a case-sensitive
    disk.
  - `kernel32*.c`: files on descriptors and the directory search, sized heap
    blocks, virtual memory, critical sections, events, mutexes, waits, TLS,
    codepage 1252 and an English locale for the CRT.
  - `ole32.c` (COM class factories, the host's and the guest's own),
    `advapi32.c` (an in-memory registry, COMCTL32, VERSION, SHELL32),
    `wsock32.c` (Winsock 1.1 on BSD sockets, and IPX as IPXEmu puts it on
    UDP, so a native player and a Windows one share a LAN), `winmm.c` timers
    on threads.
  - `storage.c`: structured storage (`StgCreateDocfile`, `IStorage`,
    `IStream`, `OleSaveToStream`/`OleLoadFromStream`) on compound files in
    Windows' own format (MS-CFB v3), so saves move between the two; a
    selftest round-trips one.
  - `screen.c` scales as a Windows presenter does: sharp-bilinear, smooth,
    CRT, nearest, integer (F12), blurred bars, fullscreen (F11); an optional
    2x picture from the host (an HD layer).
  - The machine lock is handed over with the registers saved, at every import
    and loop back-edge when another thread waits; ordinal imports bind as
    `dll#N`; `build_selftests.sh` runs the selftests.
  - `bink.c`: `binkw32.dll` on ffmpeg, built with `HLE_WITH_FFMPEG`: a movie
    opened by name or from the game's own file handle at its offset
    (`BINKFILEHANDLE`), frames converted to 565, 555 or 32-bit into the
    game's buffer, the audio played through a host stream that `dsound.c`
    mixes. Red Alert 2 and Yuri's Revenge (redalert2-recomp `src/linux`) run
    on the layer with it, with the calls they added (`MulDiv`,
    `FormatMessageA`, `OpenEventA`, `GetLogicalDriveStringsA`,
    `GetTempFileNameA`, `ChildWindowFromPointEx`, `GetSysColor`, IMM32's
    no-ops, `EnumProtocolsA`); invalidating a window without
    `WS_CLIPCHILDREN` repaints its children as Windows does.
- `tools/drm/steamstub.py`: removes SteamStub 2.x (x86) without running anything and
  without Steam. The stub's header and payload are running-XOR decoded. The embedded
  `steamdrm.dll` is XTEA-CBC decrypted, and the payload offsets it uses (AES key, first
  block, OEP, code range) are read from its own code. The code section is then
  AES-256-CBC decrypted, with the IV taken from an ECB-decrypted first block. The
  dead `.bind` section is dropped. Needs `cryptography`. Found on KotOR (Steam, app 32370).
- `tools/drm/steamstub.py`: the older SteamStub 2.0 layout too. It has no `steamdrm.dll`:
  the stub copies a header whose first dword seeds the running XOR over the rest, and the
  code section is the same running XOR keyed by a header field. Found on Unreal
  Tournament (Steam, app 13240).
- `runtime/win32hle/` WinMain bring-up, driven by running a lifted Fury³ under
  the permissive host and implementing each import it reached:
  - `user32.c`: the window-setup and RECT surface a GUI WinMain needs —
    `FindWindowA` (single-instance), `LoadIcon/Cursor/Image/Bitmap/Accelerators/
    Menu` (non-NULL handles; a NULL accelerator table is fatal to some games),
    `TranslateAcceleratorA`, `GetSystemMetrics` (a 1600×960 desktop),
    `GetClientRect`/`GetWindowRect`/`Adjust*`, `BeginPaint`/`EndPaint`,
    `MessageBoxA` (to stderr), the focus/z-order setters, and the `*Rect`
    helpers (`CopyRect`/`OffsetRect`/`SetRect*`/`InflateRect`).
  - `winmm.c` (new): WINMM — multimedia timers, no-joystick, and a silent
    waveOut device that retires every buffer immediately (so a mixer thread
    keeps cycling without a sound card), MCI stubbed.
  - `kernel32_crt.c`: `CreateThread` runs the lifted start routine on a pthread
    via `hle_call_guest` (each guest thread already gets its own stack+TIB);
    guest threads interleave cooperatively, yielding the machine lock in the
    blocking shims (`Sleep` now yields, `WaitForSingleObject`).
  - `kernel32_ext.c` `CreateFileA` translates Windows `\\` to `/`, and
    `GetModuleFileNameA`/`GetCurrentDirectoryA` return the real image location
    (`hle_set_module_path`) so a title finds its data relative to the exe.
  With these a lifted Fury³ runs its whole CRT **and WinMain** on Linux —
  through window creation, its worker thread, and timing — into its own asset
  loader (it then wants its `.POD` data manifest, which is game packaging, not a
  runtime gap). `HLE_FILETRACE=1` logs the data files a title opens. (#45)
- `runtime/win32hle/`: a permissive bind for bringing up a new title. `host.c`
  gains `recomp_host_boot_permissive`, and `hle_resolve_or_stub` binds an
  unresolved import to a self-naming stub instead of failing the boot. A stdcall
  import can't be a silent no-op (it wouldn't pop its args and the stack would
  drift), so the stub names itself from the last-dispatched VA and stops when
  first *called* — giving the exact import the running program reached and its
  caller. The bring-up loop: run, see the import, implement it, rerun. (#34)
- `runtime/win32hle/kernel32_crt.c`: the KERNEL32 imports an MSVC C runtime
  calls between the PE entry and WinMain — `GetStdHandle`/`GetFileType`, the ANSI
  codepage/locale queries (`GetACP`/`GetCPInfo`/`GetStringType*`), the
  environment block, `GetModuleFileNameA`/`GetCurrentDirectoryA`,
  `MultiByteToWideChar`/`WideCharToMultiByte`, `GlobalMemoryStatus`, and the
  SEH/error hooks (`SetUnhandledExceptionFilter`, `RtlUnwind` as a no-op). With
  these plus `kernel32_ext`, a lifted Fury³ runs its whole CRT startup on Linux
  and reaches its own WinMain (first unmet call there: `FindWindowA`). (#34)
- lift16: self-modifying code. `Lifter.smc_imm` is the set of linear addresses
  the program writes into its own code; an immediate overlapping one is read
  from guest memory at run time instead of becoming a C constant, and a
  conditional jump whose opcode byte is in it takes its condition from the byte
  in memory (`cc_dyn` in `recomp16/cpu.h`). Blake Stone's wall scaler patches
  its step into `add edx, 12345678h`, and its raycaster flips `jge`/`jle` per
  view quadrant; lifted as constants the walls were noise and actors were
  corrupted by a raycaster running off its tables. Opt-in: nothing changes for
  a project that does not set `smc_imm`. (#39)
- `runtime/win32hle/` SDL2 present + input (`present.c`): shows the gdi32
  framebuffer in a window (via the window surface, so the same path works under
  the SDL "dummy" driver and over RDP) and turns SDL input into `WM_*` messages
  posted to the user32 queue. It wires itself as user32's pump hook
  (`hle_present_enable`), so a guest's own `GetMessage`/`PeekMessage` loop shows
  frames and receives input with no change to the guest; user32 stays SDL-free
  (the hook is a function pointer, NULL when headless). `pump_selftest.c` proves
  the hook drives a guest message loop (SDL-free); `present_selftest.c` drives
  the SDL layer headless under the dummy driver, checking a key, a mouse move
  and a quit translate to the right `WM_*`. With this the host maps, binds,
  runs, draws and takes input for a lifted 32-bit Windows GUI program on Linux.
  Needs 32-bit SDL2 (`libsdl2-dev:i386`); the rest of win32hle stays
  display-free. (#31)
- `runtime/win32hle/` full host + user32 message core: `host.c`
  (`recomp_host_init`/`_boot`/`_run`/`_main`) registers the shim modules, maps a
  PE and binds its IAT, then calls the lifted entry point, so a lifted 32-bit
  Windows GUI program boots and runs its own message loop off Windows. `user32.c`
  is that loop, SDL-free: class/window registries, a message queue, and
  `RegisterClass`/`CreateWindowEx`/`GetMessage`/`PeekMessage`/`TranslateMessage`/
  `DispatchMessage`/`PostMessage`/`PostQuitMessage` — `DispatchMessage` calls the
  window's `WndProc` back as lifted code through `hle_call_guest` (the explicit
  native→guest path, no exec-fault trampoline). `host_selftest.c` drives a
  synthetic lifted GUI app — entry → register class → create window → message
  loop → `WndProc` paints a DIB through gdi32 → quit — all headless under gcc
  `-m32 -no-pie`, no game binary and no display. Presenting the framebuffer in a
  real window (SDL2) is the one piece left for a real windowed title. (#30)
- `runtime/win32hle/` PE loader: `recomp_pe_map` maps a 32-bit PE at its
  ImageBase with `mmap` (sections to their VAs, `.bss` zero-filled),
  `recomp_pe_bind` walks the import directory and writes each IAT slot's shim VA
  (resolved by name through `hle_resolve`), and `recomp_pe_relocate` applies
  HIGHLOW base relocations. The portable counterpart of what native32 did
  through the Windows loader and windows.h — `pe_format.h` defines the PE
  structures so no windows.h is needed, which is what kept native32 on Windows.
  `pe_loader_selftest.c` builds a minimal PE (two KERNEL32 imports and a reloc)
  and maps/binds/relocates it, checked headless under gcc `-m32 -no-pie`. (#29)
- `runtime/win32hle/`: an *implemented* Win32-subset host for recomp32
  (global-register) lifted code, on libc/POSIX/SDL2, so a lifted 32-bit Windows
  program can run off Windows (Linux first). Where `native32` forwards a guest's
  imports to the real Win32 API — and so is Windows-only — win32hle answers them
  itself. It reuses native32's shim ABI (an import is a `recomp_func_t` that
  reads its stdcall args from `g_esp` and pops them), so there is no inline asm;
  native→guest calls go through an explicit `hle_call_guest`, so there is no
  exec-fault trampoline either. The spine (`host_lite.c`) owns the register
  file, a pthread machine lock, each thread's simulated TIB (`g_fs_base`), and
  the shim registry. `kernel32.c` covers process/module/heap/VirtualAlloc/time/
  error/`lstr*`; `gdi32.c` the software-renderer seam (`CreateDIBSection` +
  `StretchDIBits` into a host framebuffer, 32bpp). `win32hle_selftest.c` drives
  a synthetic lifted guest through all of it headless under gcc `-m32` (guest→
  shim, pointer args, the TIB, a native→guest callback, and a DIB blit).
  user32+SDL2 present and a PE loader are the next pieces (see README). The
  counterpart of `runtime/nextstep/`, which already hosts recomp32 off Windows. (#28)
- `runtime/native32/`: a 32-bit host for lifted recomp32 code, extracted from
  gunman. The native bridge copies the guest's argument slots to the real
  stack and measures the callee's purge from esp, so every import,
  GetProcAddress result and COM method is called with no argc table and no
  shim; x87 results cross in st(0) both ways. Windows -> guest callbacks enter
  through an exec-fault trampoline on the non-executable guest code, and one
  machine lock gives each guest thread its own stack and TIB.
  `native32_selftest.c` checks stdcall/cdecl/thiscall purges and a double
  return. Guest threads get at least 16 MB of stack (a lifted frame is several
  times the original's) and a 64 KB guarantee, so an overflow can still be
  reported. The Movies runs on it. (#7)
- `recomp_types.h`: `g_cpuid_edx1` / `g_cpuid_ecx1` / `g_cpuid_edx_ext`, the
  CPUID feature bits the guest sees (all ones by default), so a host can hide
  SSE/3DNow! and CPU-dispatching libraries take their x87 paths. `CPUID` also
  honours the sub-leaf in ecx now (`__cpuidex`). (#15)
- `generate.py`: `true_extent()` and `closure()`, the lift-driver helpers that
  forcecommander, prey and The Movies each carried a copy of. `true_extent`
  walks a body's branches for its real end, capped by reach instead of the
  catalog's clamp: MSVC calls a function's own __finally block mid-body, so
  the clamp cut CRT calloc off before its epilogue. On The Movies' startup
  closure, undefined-label ITAIL fallbacks 76 -> 44 and bodies with no
  terminator 7 -> 0. Selftest models the calloc shape.
- `true_extent` follows `jmp [reg*4 + table]` switches through their tables
  and can hand back the exact instruction set it reached;
  `linear_disassemble_function(reached=...)` then lifts only those, so the
  table bytes between a switch and its arms are never lifted as `pushal`
  (The Movies: CRT memcpy's tail copies were unresolved ITAILs). The sweep
  also decodes through `disasm32.decode`.
- `find_splits()`: entries that are really the middle of the entry before
  them (a walk from them branches backward into it). Dropping them from
  `true_extent`'s `entries` stops the parent being cut at a loop head. 366 on
  The Movies. (#11)
- `drm/emu_unpack.py`: unpack a compressed PE32 by running its stub under
  Unicorn to the OEP, then rebuild the import directory around the IAT the code
  calls through. Handles PECompact 2.x and Valve's Steam2 wrapper on top of it
  (`SteamStartup`/`SteamIsAppSubscribed` answered). Headless, deterministic,
  `--selftest` for the IAT picker. Found on The Movies (2005), whose Steam
  build packs all three executables this way. (#5)

From #6. Found running SimCity 2000
(Windows 95, MSVC 2.x) recompiled: its simulation faulted after `div cl`.
- `Lifter(precise_carry=True)`: `adc`/`sbb` take CF from the `add`/`sub`/`cmp`
  before them instead of the `_cf` variable. Opt-in: Fury3 depends on the old
  behavior.
- `Lifter(reloc=fn)`: rewrite every absolute displacement and immediate that
  points into a moved block of static data (growing fixed-size tables).
- `RECOMP_LOCAL_REGS` (opt-in): lifted bodies keep the eight registers in
  locals, written back around calls and returns, so the optimizer can hold
  them in host registers. `RECOMP_FLAT_MEMORY` (opt-in): no base added per
  guest access. Together about 2x on Gunman's renderer.
- `lift_function_linear(indirect_targets=...)`: when the caller knows every
  local target of a body's indirect jumps, only those get labels and switch
  cases, so a function with a `switch` optimizes (default unchanged).

- Win16, for CivNet 1.0.2 (a later, four-language build): `GetTextFace`, whose missing answer made it say "unable to
  load its fonts" and quit, and `lstrcmp`, `CopyRect`, `IsCharAlphaNumeric` and `GetScrollRange`, which
  it also imports; the purge of `WNetGetCaps`, without which `ne_link` refuses its lift. (#271, by [@olivergrosche](https://github.com/olivergrosche))

### Changed

- disasm32: the decode cache (#338) and `release_operands` keep the same `_LightOp`, in place of two
  classes alike. Catalogs are the same. (#343)
- win32hle: room for 8192 shims and import stubs, from 2048. Reported by @ostoich in #290. (#341)
- `runtime/win32hle/build_selftests.sh` compiles the layer once, in parallel, and links each
  selftest against it, instead of compiling all of it again for each of the 18 tests. A full run
  went from 315 to 14 seconds (gcc, 8 cores). The objects go in a folder of the run's own, so two
  runs at once do not share them. (#262, by [@trammel](https://github.com/trammel))
- `runtime/gpu3d` (#269): of a 16-bit 2D over a 3D, only the rows that are not all key, or were not last
  time, are converted and uploaded. Under a HUD the back buffer is the key nearly everywhere, and all
  of it went up every frame. KISS Psycho Circus's first level at 1920x1080: 12.4 to 3.2 ms a frame in
  d3d6, 41 to 58 frames a second (the game's own cap is 60). Other 2D takes the same path as before.
  `gpu3d_selftest` has 36 checks. (by [@olivergrosche](https://github.com/olivergrosche))
- win32hle: a thread handing the machine over (`hle_yield`, `hle_block_end`)
  sleeps on a condition variable the taker signals, for at most 2 ms, instead
  of spinning on `sched_yield` (the browser keeps its spin). Theme Park World
  hands over at every import while its other threads want a turn: 6% of its
  main thread was the spin, 1% now.
- win32hle screen: every flip is shown, held for the same number of the
  display's refreshes (the fewest the game's own frame time fits, never under
  20 a second), instead of at most one frame each 15 ms, which showed some
  frames twice and some never; the wait sleeps to 0.2 ms short and spins
  the rest. From the fourth `Sleep(0)` in a row, each under 2 ms after the
  last, it sleeps a millisecond (`HLE_SLEEP0=yield` keeps it a yield).
  `HLE_PRESENTTRACE=1` prints frames shown a second and the longest gap.
  (Split from #163.)
- eh32's catch dispatch matches a landing pad by the frame's own ebp offset
  (`recomp_ehframe_t.off`), not by assuming `push ebp; mov ebp, esp`.
  `RECOMP_EH_ENTER()` is `RECOMP_EH_FRAME(4, NULL)`, so existing lifts (and
  setjmp landing pads) behave as before.
- lift32_cpu: `fs:` operands emit `FS_RD*`/`FS_WR*` macros (cpu.h) instead of
  the MSVC `__readfsdword`/`__writefsdword` intrinsics directly. The macros
  resolve at compile time: MSVC still reads the real segment (unchanged), while
  gcc/clang (or any build with `RECOMP_FS_SIMULATED`) reads a host-provided
  simulated TIB at `c->fs_base`, a new `CPU` field. This lets SEH prologues lift
  once and build for either host, which the CPU-struct (reentrant) model needs
  for a non-Windows host; it mirrors the global-register model's existing
  `FS_BASE`/`g_fs_base` simulated-TIB design (`recomp_types.h`), extended to the
  per-thread CPU struct. `cpu_selftest.c` round-trips fs:[0]/[4]/[6]/[0x18] on
  the simulated path. (#27)
- `tools/drm/unlzexe.py`: LZEXE 0.90/0.91 unpacking for DOS MZ executables, by
  decoding the format rather than running the stub. `test_unlzexe.py` builds a
  packed file with a small encoder (literals, short and long matches, an
  extended length, a delta-coded relocation table) and checks the round trip.
  Blake Stone's two executables both ship packed. (#35)
- decode16/lift16: Borland's 8087-emulator `INT 3Eh` shortcuts. `CD 3E xx 90`
  is the emulator's own transcendental call -- a function byte and a pad -- not
  an interrupt followed by `repnz nop`; decoded as `emu3e` and lifted to
  `x87_emu3e(cpu, fn)`, the runtime owning the table (Blake Stone uses EC sin,
  F0 tan, F2 atan, each beside the 387 path it replaces). lift16 also lifts
  the 387 `fsin`, `fcos` and `fsincos` that Borland's math library takes when
  a 387 is present; they were `x87_unhandled`. (#36)
- `disasm32.py` is 7-18x faster with byte-identical output. capstone's Python
  `disasm()` is a generator over one `cs_disasm(count=0)` call, so it decodes
  its whole buffer, with detail, before yielding the first instruction; every
  early-exit caller paid for a full window. `decode()` decodes in doubling
  batches instead. Fury3 3:35 -> 0:18, Hellbender 5:19 -> 0:42; The Movies'
  whole catalog went from 143 minutes to 8. (#10)

From #9. Found bringing Nocturne (Terminal Reality, Watcom C/C++32) in game.

### Fixed
- present: opening the settings menu lets go the keys and mouse buttons the game holds, in its own window
  too and on SDL. The menu takes their releases, so Ctrl and Shift of Ctrl+Shift+F10 (Red Baron) or a held
  flipper (Full Tilt!) stayed down. (#347)
- win32hle: `SetCursorPos` places the host's pointer by the size of the picture shown, the way the mouse
  maps back, not by the DirectDraw mode, which a Direct3D game never sets: at 1024x768 the middle came
  back as 819,614. (Star Trek: Legacy; by @cpressland) (#329)
- lift/eh32: a frame installed through an `_EH_prolog` in another DLL (`call [iat]`, or a `jmp [iat]`
  thunk) gets its landing pads, told by the handler it is handed. (msvcp71.dll in Star Trek: Legacy; by
  @cpressland. VC6's MSVCP60.dll has 389 such frames, 88 with a catch, and MFC42.dll 1,266 and 209;
  none were found before.) (#331)

- recomp_types.h: on mingw-w64 the data the header defines (the exact 64 bits behind `fild`, the flags
  a function hands on) is one copy for the program. `weak` data there is one per object file, so files and guest
  threads did not share it; win32hle's `host_selftest` failed 37 times in 40. MSVC and Linux builds are
  unchanged. (#342)
- win32hle: a C++ exception handler that checks the frame's `/GS` cookies first (VC8 and later) is
  recognised, as native32 and `eh32.py` do; a throw past such a frame was fatal. Reported by @ostoich
  in #290. `eh32_selftest` has the case, and passes in the 32-bit build again. (#340)
- win32hle: a cursor the game sets between `SetDisplayMode` and the new mode's first frame lands where
  it was set (after #329 it was placed by the old picture: 400,300 came back as 500,375), with
  `screen_selftest.c`, which covers #329 too; and an object a DirectInput data format puts past the
  end of the state is never written (its offset + 4 wrapped). (#339)
- lift32: `fist`/`fistp` of NaN or of a value the integer cannot hold store the integer indefinite (0x8000,
  0x80000000, 0x8000000000000000), as the CPU does. A 16-bit store kept the value's low bits on every host, and arm64
  hosts saturated all three sizes. Reported by @ostoich in #290. (#337)
- win32hle: a C++ throw from a C runtime inside the exe (`RaiseException(0xE06D7363)`) goes to the guest's catch
  blocks, as `_CxxThrowException` does, where it ended the run. Reported by @ostoich in #290. (#336)
- drive32, eh32: more functions continue after their catch block. The frame was looked for in the first 12
  instructions, too few behind a `/GS` cookie (21 of Rise of Nations' 31 such functions were missed); now also found:
  `push ebp; lea ebp, [esp-N]; sub esp, N`, a stack realigned for 16-byte locals (arguments on `ebx`), and a catch
  block with a store between its `mov eax, <continuation>` and `ret`. Reported by @ostoich in #290. (#336)
- eh32 (native32 and win32hle): a `try` inside a catch block no longer breaks the function around it. The inner `try`
  writes its own esp over the frame's at `[ebp-10h]`, which is now put back when the catch ends, as the C runtime does.
  A thrown object is destroyed when the last catch holding it ends; it never was. A throw caught inside a catch block
  goes on in that block (drive32, `eh32.frame`'s `inner`), where it returned from the function. win32hle finds a
  frame by the offset it was lifted with, not always ebp + 4. The first two and the last reported by @ostoich in
  #290. (#335)
- native32, eh32: `__try`/`__except` in a program with a VC8 or later static C runtime. The `VirtualQuery` shim that
  shows such a runtime its scope tables in an image had dropped out of the shim table in a merge, so every `__except`
  was passed over; and a scope table's padding could be read as one more level, whose "`__except` block" was another
  function's filter. Found by `tools/lift/msvceh_probe`, 5/5 again. (#334)
- win32hle, native32: a guest thread keeps its own SSE state when the machine changes hands. win32hle did not save
  `xmm0`-`xmm7` and MXCSR, so with a turn taken inside a loop another thread's values took their place; neither saved
  the exact 64 bits `fild` leaves for `fistp`. Reported by @ostoich in #290. (#328)
- lift32: `packssdw`, `packsswb`, `packuswb`, `pmaxub` and `pminub` on xmm registers, and `pmaxsw`, `pminsw`, `pmaxub`
  and `pminub` on mm registers; they lifted to nothing. `packssdw` and `pmaxsw` reported by @ostoich in #290. (#327)
- disasm32, drive32: a jump table of more than 256 entries is read whole when the `cmp`/`ja` before its `jmp` gives
  its size; the cases past 256 were lost (KotOR has a switch of 728, The Movies' D3DX one of 297). Without a bound
  the limit stays 256. Reported by @ostoich in #290. (#326)
- difftest: `--pe` tests functions of a gen built with `RECOMP_X87_RING` and `RECOMP_X87_LOCAL` (`-D`): the harness
  had no storage for the ring, so every case failed. `--self-check` covers both. Reported by @ostoich in #290. (#325)
- present: the mouse is on the frame pixel drawn under it, the one at the middle of the window's pixel. At a scale
  that is not whole it could be the one before, off by one along every texel's near edge. (SimTunes, whose
  painting is dots) (#323)
- present: the thread that turns the pad into keys runs on its caller's desktop. A presenter on another
  desktop than its process's own had no pad (Road Rash). (#314)
- native32: in the private registry a REG_SZ whose size stops one or two bytes short of its end is stored
  whole, as on Windows 95. Full Tilt! passes `lstrlen(s + 1)`, and its launcher's path lost two letters.
  `reg32_selftest.c`. (#308)
- dos32: bit 0 of port 64h is set with each key byte and cleared when port 60h is read, by the program's
  int 9 or the BIOS's. It followed the host's own queue, empty by the time int 9 runs, so a handler that
  checks it first took no key (Jagged Alliance). FFh to port 60h, a keyboard reset, is answered FAh AAh.
  `dos32_selftest.c`. (#307)
- native32: the machine lock takes turns. A thread that makes native calls in a row used to keep it from
  every other guest thread for seconds (Episode I Racer's movie player polls its clock, and the timer
  and sound threads it was waiting for never ran); after 0.2 ms it stands back for a waiting one. (#306)
- recomp32: `RECOMP_ITAIL` counts as a back-edge, so a loop the catalog cut into several entries, which
  goes round by tail calls alone, still lets the host in. Jagged Alliance's main menu is one: it got no
  timer, keyboard or mouse. `flags_selftest.c`. `dos32_vga_dump` (a host's `vga` command) also says
  what holds interrupts back: IF, the PIC's masks, the hooked IRQs and the mouse handler. (#305)
- native32: with a private registry (`native32_registry`), `RegFlushKey` succeeds without flushing the
  real hives. Road Rash flushes HKLM, HKCU and the rest at the start of every race. (#304)
- native32: a host's `native32_redirect` goes ahead of a built-in shim of the same name
  (`DirectDrawCreate`, `GetCursorPos`), at bind and in `GetProcAddress`. It was ignored. (#302)
- gpu3d d3d6: `IDirectDraw::GetCaps` reports 3D and video memory where the display driver has none (a
  `native32_headless` desktop), since gpu3d draws: Episode I Racer lists only cards with `DDCAPS_3D`. (#301)
- dos32: a run-time module loaded over another replaces it; the first in the list kept winning. (#298)
- dos32: the default interrupt vectors' offsets are below 64K, as DOS/4GW's are. Jagged Alliance's exit
  puts int 9 back and keeps only DX; the high half of EDX then ran its atexit list for ever. (#295)
- disasm32: nothing starts inside the jump table of a switch that recursive descent followed. In
  Star Wars Episode I: Racer the end of the float 2.3 read as a pointer into the table before
  0x00401340; it decoded over that callback's first bytes, and the callback, named only by a `push`,
  was dropped as mid-instruction and unresolved at run time. `disasm32.py --selftest` covers it. (#294)
- lift32: signed compares of a byte or word are right with MSVC 19.51 (Visual Studio 2026 18.6) at
  `/O1` and `/O2`. Cast to `int32_t`, a narrow value shifted up to bit 31 is taken for non-negative
  there, so `CMP_L`, `CMP_LE`, `CMP_G` and `CMP_GE` against a constant from 0 up were wrong for every
  negative value: `cmp ax, 0; jl` never jumped. From 19.51 on they flip both sign bits and compare
  unsigned; other compilers keep the casts. `cdq` takes the sign through `TEST_S`, which already
  avoided this. Star Wars: Galactic Battlegrounds read entry -1 of a list and crashed as a map loaded.
  `test_signed_cmp.py`. (#291, by [@CodaLilitari](https://github.com/CodaLilitari))
- disasm32: the data scan skips the PE's own tables (the resource directory, the base relocations, the
  imports' descriptors, lookup and address tables and names), which hold RVAs that read as code
  addresses in a large image; and where the image keeps relocations, and they name at least 80% of
  what the scan found, it keeps only the targets a relocated dword names, dropping floats and fragments
  that read as pointers. Hellbender's retail exe: 9,368 -> 9,042 functions, none of those gone named by
  a relocated dword outside dead code, and the live `0x00403EF0` whole (1,159 bytes, not cut at 383 by a
  fake start at `0x0040406F`). `test_loader_tables.py`.
  (#286, reported by [@CodaLilitari](https://github.com/CodaLilitari))
- native32: the in-place call (a `std::function` passed by value) is taken only for a word pointing
  exactly 0x24 back at a non-pointer, as a `std::function` does (`inplace32.c`, with a selftest), and
  never past the guest stack's end. Any word in the 24 slots pointing into them used to count, and a
  short call's spare slots are its caller's frame: nearly every call from a lifted window procedure
  moved the guest stack 1 MB down, and four nested in a dialog's callbacks ran off it (Hellbender on
  Windows 11: a fault, or silent writes below the stack). The in-place call also puts the host's x87
  control word back, as the copied call does. (#288, reported by [@CodaLilitari](https://github.com/CodaLilitari))
- win32hle kernel32: `FindFirstFileA` lists a folder only the overlay has (a saves folder the mod
  wrote), and a name in both folders once. (#282, by [@cpressland](https://github.com/cpressland))
- win32hle kernel32: `RaiseException(0x406D1388)`, MSVC's SetThreadName for a debugger, returns
  instead of ending the run. (#279, by [@cpressland](https://github.com/cpressland))
- win32hle: `build_selftests.sh` on Ubuntu 24.04. Its pkgconf 1.8.1 answers
  `--maximum-traverse-depth=1` with nothing and no error, so the tests were linked without SDL2; an
  answer without `-lSDL2` now falls back to the whole walk.
  (#283, by [@CodaLilitari](https://github.com/CodaLilitari))
- win32hle user32: the MDI client hands the child it makes for `WM_MDICREATE` the `MDICREATESTRUCT`
  itself as `lpCreateParams`, as Windows does, not that structure's `lParam`. MFC's
  `CMDIChildWnd::OnCreate` reads its `CCreateContext` from the structure: Hellbender came up with a
  frame and an MDI child and no view, and drew nothing.
  (#284, by [@CodaLilitari](https://github.com/CodaLilitari))
- win32hle user32: the desktop window (`GetDesktopWindow`) has a rectangle, the screen's, for
  `GetWindowRect` and `GetClientRect`. They failed without writing one, and Hellbender, which centres
  its frame in it, moved the frame to wherever the stack's old contents said.
  (#284, by [@CodaLilitari](https://github.com/CodaLilitari))
- win32hle user32: Enter in a dialog presses its default push button (`BS_DEFPUSHBUTTON`) when the
  focus is not on a push button, and IDOK only when it has none. Hellbender's New Game has the focus on
  a combo box and "Begin Mission" as the default, with an id of its own: Enter did nothing.
  (#284, by [@CodaLilitari](https://github.com/CodaLilitari))
- native32: `PCRECOMP_MUTE` no longer changes the player's volume. `=1` set the program's session
  level to 0 and `=0` set it to 100%, and Windows keeps that level per program (its slider in the
  volume mixer), so a slider at 40% read 0% after a muted run and 100% after `=0`. Now `=1` sets only
  the session's mute flag (the level as well only when the flag cannot be set) and `=0` clears it,
  leaving the level as it is; a level of exactly 0 left by an older muted run goes back to 100%.
  (#287, by [@rages4calm](https://github.com/rages4calm))
- native32 dplay32: `PCRECOMP_DPLOG=0` turned the log on (any value did); now unset, empty or `0` is
  off. The log goes to stderr, with the rest of native32's, instead of stdout: a host that collects
  stderr into its log file got none of it, and stdout to a file is fully buffered, so a crash lost
  the last lines. (#287, by [@rages4calm](https://github.com/rages4calm))
- disasm32: a function's span for finding holes starts at its entry, not at a block below it that a
  tail jump reaches. Enemy Territory's `0x00405280` jumps back to `0x00403720`, and a handler it stores
  (`mov ecx, 0x403C00`) was dropped as a table inside the "body", leaving an unresolved indirect call. (#274)
- lift/eh32: VC6's `_EH_prolog` frames (`mov eax, handler; call _EH_prolog`) are recognised by
  the helper's first bytes and get their landing pads, as VC8's `__EH_prolog3` ones did. C&C
  Renegade's `Game.exe` had a catching frame with none. (#268, by [@cpressland](https://github.com/cpressland))
- win32hle dinput: devices made through `DirectInput8Create` describe themselves with DirectInput
  8's types (`DI8DEVTYPE_MOUSE`, `_KEYBOARD`) and are `IDirectInputDevice8A`; a DirectX 8 game that
  keeps only those types made no device, and Jurassic Park: Operation Genesis's pointer stood still.
  `EnumDevicesBySemantics` and `ConfigureDevices` pop 6 and 5 words. (#270, by [@cpressland](https://github.com/cpressland))
- win32hle storage: `StgOpenStorage` reads a compound file that ends in a part sector. Windows
  writes a file only up to the end of its data; the reader was handed the bytes on disk only, and
  the last sector of the biggest stream came back short. Red Alert 2 and Yuri's Revenge saves made
  by the original game on Windows crashed on load (69 of 84 in one player's folder). The file is
  read into whole sectors, the rest zeros, as Windows reads it. `storage_selftest.c` covers it. (#257, by [@GatoHusmeador](https://github.com/GatoHusmeador))
- win32hle user32: `GetMessageA` and `PeekMessageA` run the pump (the host's input) once 4 ms have
  gone by, not only when the queue is empty. A window whose timer is due again by the time its
  WM_TIMER is handled never empties the queue, and clicks and keys never came in (Red Alert 2's Load
  screen: Load and Back did nothing for minutes). New `pump_timers_selftest.c`. (#258, by [@GatoHusmeador](https://github.com/GatoHusmeador))
- win32hle screen: no `SDL_SetWindowMouseRect` under gamescope. SDL's XFixes pointer barriers
  are refused there (BadValue), and Xlib's default error handler ended the game when the mouse was
  first held (Red Alert 2, as a battle started). The window grab still holds the mouse. (#259, by [@GatoHusmeador](https://github.com/GatoHusmeador))
- win32hle screen (macOS): the held mouse reaches the picture's bottom row after a switch from a
  window back to full screen. SDL's rectangle (3.4's Cocoa, under sdl2-compat) sat 15 points up,
  turned over with a content layout height taller than the window; the window server also kept a
  rectangle set while the switch was settling. The host now sets the window's
  `mouseConfinementRect` itself, from the content view's height, clears it and sets it a moment
  later (as letting go with Ctrl+Cmd did), sets it again when the window moves, resizes or has
  settled, and checks twice a second that it still stands. In full screen the mouse is held one
  point inside the screen's edges, so a hot corner (Quick Note, Mission Control) does not open
  in the middle of a battle, the outermost point counting as the edge; and the Dock and the menu
  bar are hidden (presentation options) rather than only covered. Red Alert 2 never scrolled down
  after a trip to a window and back. (#263, by [@GatoHusmeador](https://github.com/GatoHusmeador))
- native32 dplay32: the lobby's `EnumAddressTypes` (slot 6) names the one address type
  TCP/IP takes, `DPAID_INet`, where it returned "unsupported". 7th Level's NETGN (G-Nome, 1997)
  asks for the address types before it builds the address it connects with, and gave up on
  TCP/IP when the call failed, so neither hosting nor joining got past the provider list.
- win32hle ddraw: `Flip(target)` swaps the front with that target, and does nothing when the
  target is the front itself. SciTech MGL (GTA1) flips by page, the second `Flip` naming the
  primary; swapping there put the frame from two before back on screen every other frame.
  `IDirect3D3::EnumDevices` lists RGB Emulation before the HAL, as Windows does: GTA2 takes the
  second device its callback accepts (#200, by [@erikomis](https://github.com/erikomis)).
- win32hle dinput: `Acquire` and `Unacquire` return `DI_NOEFFECT` when the device is already in
  that state. Jurassic Park: Operation Genesis acquires every frame and flushes its input whenever
  `Acquire` says `DI_OK`, so every frame's mouse and keys were lost. `dinput_selftest.c` covers
  both (#201, by [@cpressland](https://github.com/cpressland)).
- win32hle: the frame pacer steps up to holding each frame an extra refresh only once frames run
  60% of a refresh over, not 10%: Theme Park World, streaming textures at 17-20 ms a frame, sat
  at an even 30 fps for seconds; its lowest second while streaming went from 29.7 to 47.3 fps on
  a Steam Deck. The texture cache converts a 16-bit format through a 65,536-entry table made once
  per format, and an 8-bit texture through its palette's, bit for bit as before and 10-20x faster
  (#194, by [@cpressland](https://github.com/cpressland)).
- `lift64_cpu`: `cmpXXps`/`cmpXXpd` write their mask in every lane. The scalar pattern matched
  the packed forms first and wrote lane 0 only; a mask then ANDed across the register zeroed
  vector components (a camera's view matrix tilted). `tools/lift/test_lift64_packed_cmp.py`
  (#222, by [@wheatleyinspace](https://github.com/wheatleyinspace)).
- win32hle bink: a movie blitted into a 32-bit DirectDraw primary keeps its colours (the blit
  from #200 swapped red into green and blue; GTA2's primary is 16-bit).
- x87: a `fild qword` value's exact 64 bits now survive `fld st(i)`, `fcmovcc` and a host built
  for the x87, where `fp_st0_to_i64` compared st0 with a 64-bit `(double)shadow` and never matched
  past 2^53 (#255). Watcom's 8-byte copies through `fild`/`fistp` rounded: Nocturne lost a vertex's
  "reproject" flag and its span filler faulted in about one HQ run in three.
- win32hle bink (ffmpeg): past the last frame `BinkNextFrame` goes back to frame 1, the timeline
  going on, as Bink loops; it held on the last frame, which then stayed overdue, so a game's
  "do frame; copy; next; while (!BinkWait)" loop never ended (Red Alert 2: an in-battle animation
  froze the game). And a movie's clock starts at its first `BinkDoFrame`, not at `BinkOpen`: a
  game that opens a movie and takes the first frame later (the battle's radar, once its panel has
  opened) found the opening second already overdue and ran through it at once.
  Both the loop and `BinkGoto` go back to the start by time, not by byte: a byte seek to 0 put the
  Bink demuxer on the file header, and no frame came after it (a looping menu movie stopped; #248, by [@GatoHusmeador](https://github.com/GatoHusmeador)).
- win32hle user32: a mouse moving over a dialog sends it WM_NCHITTEST (the screen point) before
  WM_MOUSEMOVE, as Windows asks the window under the pointer what is there. Red Alert 2's and Yuri's
  Revenge's campaign screens light the side emblem under the pointer from it (the emblems are
  statics, transparent to the mouse), and stayed dark. Only for a dialog, and not while a window
  has the mouse captured. `nchittest_selftest.c` checks the order, the coordinates and both
  exceptions (#245, by [@GatoHusmeador](https://github.com/GatoHusmeador)).
- win32hle user32: of several timers due at once, the most overdue gets its WM_TIMER first. The
  first due one in the table did: a short timer that was due again by the time its message was
  handled won every time and the rest starved. Red Alert 2's main menu runs an animation on each
  control's own timer; in a window its loop was slower than the shortest, and the radar's timer
  went seconds without a message (its movie stood still, then raced to catch up).
  `timer_selftest.c`: a 10 ms and a 30 ms timer under a 20 ms loop; the 30 ms one had 0 of 30
  passes before, 13 now (#246, by [@GatoHusmeador](https://github.com/GatoHusmeador)).
- win32hle user32: an owner-drawn button sends its parent WM_DRAWITEM with ODA_SELECT when it is
  pushed and let go (by the mouse or BM_SETSTATE), ODS_SELECTED while it is down, as Windows draws
  it then. It was drawn only from its own WM_PAINT, and a game that paints its buttons itself never
  heard of a press: Red Alert 2's and Yuri's Revenge's menu buttons showed no pushed frame (the
  dialog's WM_DRAWITEM sets it). `ownerdraw_selftest.c` checks the click, BM_SETSTATE and a plain
  push button (none) (#247, by [@GatoHusmeador](https://github.com/GatoHusmeador)).
- win32hle screen (macOS): full screen is a borderless window over the whole display, not a Space
  of its own. In a Space macOS slides the menu bar in at the top edge and the Dock at the bottom
  whenever the pointer reaches them, which is where a strategy game scrolls its map (Red Alert 2; #249, by [@GatoHusmeador](https://github.com/GatoHusmeador)).
- `runtime/win32hle/build_selftests.sh` finds the 32-bit SDL2 and SDL2_ttf on any Linux: it
  read pkg-config files from Debian's `/usr/lib/i386-linux-gnu/pkgconfig` only, so on Fedora
  every selftest failed to link, and where 32-bit files were missing pkg-config quietly gave the
  64-bit ones. It now reads the `.pc` files beside the 32-bit `libSDL2.so` and `libSDL2_ttf.so`
  the compiler would link (`-print-file-name`, on gcc and clang), searches only there, and stops
  with one message naming what is missing. `HLE_PKG_CONFIG_LIBDIR` replaces the search. With
  pkgconf it reads SDL2_ttf's own flags only, so the 32-bit freetype, harfbuzz and their
  dependencies need no development packages. (#256, by [@trammel](https://github.com/trammel))
- `tools/lift/difftest.py` links its generated C with `-lm`, as its `--pe` build already did.
  glibc keeps `sqrt`, `floor`, `nearbyint` and the rest in libm, so on Linux the default run
  stopped at the link with undefined references and tested nothing. (#260, by [@trammel](https://github.com/trammel))
- native32: guest setjmp/longjmp imported from msvcrt. drive32 gives each call to
  `_setjmp3`/`_setjmp` (direct or through a `jmp [IAT]` thunk) a landing pad after it, and
  native32's shims save and restore the guest's registers and resume the body that owns the saved
  esp; the real ones saved the host's state and a guest longjmp faulted (UT2004's Karma: qhull's
  error exit) (#242).
- generate: a computed `jmp reg` into a run of one-byte copies (`and r, M; neg r; add r, imm;
  jmp r`, AMD's memcpy_amd, inlined as appMemcpy into every Unreal Engine 2 module) takes
  imm-0..imm-M as roots of the body; the run was never reached and every tail copy was an
  unresolved ITAIL (UT2004 Core.dll 0x101011CE) (#241).
- native32: the native bridge puts the host's x87 control word back after every native call.
  Direct3D 7, 8 and 9 set the calling thread to 24-bit precision at `CreateDevice` (unless the
  device has `FPU_PRESERVE`) and leave it there; the lifted FPU is the host's C doubles, so every
  lifted x87 result after that was rounded to a float, and `fistp`'s rounding stopped rounding.
  Red Faction's software-transformed levels drew as streaks. The guest's own control word
  (`g_fpu_cw`) is untouched. On for every title; `native32_selftest` checks it (#239).
- `gpu3d/d3d6`: `GetCaps` gave empty caps to a game that never enumerated the devices through d3d6
  (KISS enumerated before asking for `IDirect3D3`): it now enumerates the real ones itself. KISS saw
  no blend modes and drew no lightmaps (#240). `D3D6_LOG` prints the devices, the caps asked for and
  each new combination of draw state.
- native32: a primary surface made through `IDirectDraw2::CreateSurface` is primed as the
  version 1 surface it is, so the `IDirectDrawSurface2` queried from it is hooked and its blits
  reach `native32_on_present` and `native32_on_present_take`. Primed under the Surface2 slot, its
  vtable (k=0's already, from Allegro 4's DirectX probe) kept the probe's surface as the primary,
  and a game on Allegro's windowed DirectDraw (Adventure Game Studio 3.x: Dustbowl) never
  showed a frame through the presenter (#232).
- lift32: `imul` (two and three operands) is lifted as an unsigned multiply, `neg` as `0u - x`, and
  `idiv`'s 64-bit dividend is built unsigned; `mmx_pmaddwd` and lift32_cpu's SSE `pmaddwd` sum
  their products unsigned. The low half of a product is the same either way, but a signed one that
  overflows is undefined in C, and MSVC's `cl` has no `-fwrapv` to make it wrap. Default for every
  title at its next lift; `tools/lift/test_wrap_arith.py` checks it (#234).
- cmake: the generated C is compiled with `-fwrapv` under clang (`/clang:-fwrapv` for clang-cl)
  and gcc, so signed arithmetic wraps as the CPU's does; optimized (`PCRECOMP_GEN_OPT`), clang
  had folded overflowing adds away and Peggle's alpha blends came out posterized (#229).
- native32: DirectDraw reached as PopCap's SexyApp reaches it. `GetProcAddress` answers with the
  shim an import of that name gets (`native32_shim_va`), so a game that loads ddraw.dll itself gets
  native32's DirectDraw; a surface interface queried from the primary is the primary too (SexyApp
  blits through the `IDirectDrawSurface` it queries from its `IDirectDrawSurface7`); and
  `native32_on_present_take` lets a host show a windowed game's frame itself, with the blit's source
  rectangle, instead of the blit to the primary (opt-in). Pilot: Peggle Deluxe (#226).
- dos32: an interrupt or mouse handler, and a `dos32_call`, can be code in a module the
  program loads at run time (`dos32_config.modules`). They were looked up in the lifted
  program's own functions only, where an indirect call also tries the modules, so a lifted
  driver's IRQ handler was "not lifted": Gabriel Knight's Sound Blaster driver
  (`DACBLAST.DRV`) never got its card's interrupt and fell silent (#221).

- dos32: a mouse event handler (int 33h 0Ch, 14h) is called only for what happens after it
  is set, as a driver's interrupt would: dos32 kept every event from before, and handed
  them all to a handler the moment it was installed, which crashed Gabriel Knight at
  start-up whenever the mouse moved over its window (6 of 6 runs; 0 of 6 with this).
  A reset (int 33h 0) clears them too (#218).

- isextract: a file split across two volumes of an InstallShield set is
  joined from both parts, which the volume headers locate; it was read whole
  from one volume and took the next file's bytes as its own (GTA1's
  Track8.wav came out headerless, with Track9's RIFF header inside) (#214).
- lift16: `repnz` on movs/stos/ins/outs repeats like `rep` (the CPU ignores
  ZF for them); MSC 5.1's `strcpy` is `repnz movsw`, and lifted as one move it
  cut Stunts' driver name short. The recomp16 CPU has `ret_ip`, which lift16
  writes for an iret with `iret_frame`: every DOS16 title's fresh lift failed
  to build without it (Wing Commander, Corridor 7, Mario Is Missing, Stunts)
  (#209).
- lift32 (`dos=True`): a function that loads ds (`mov ds`, `pop ds`, `lds`)
  takes its default-ds operands and string sources through `DS_BASE`, and its
  ds loads set ds's base (`recomp_set_seg(3)`); dos32 keeps `g_ds_base`.
  Watcom's `movedata` and `peek`/`poke` copy through a selector in ds, and
  lifted they read and wrote the flat address. Every other function lifts as
  before. Found on Warcraft and Warcraft II; Theme Park conformance 6/6 before
  and after (#203).
- win32hle dinput: `DIPROP_AXISMODE` had its values the wrong way about
  (`DIPROPAXISMODE_ABS` is 0, `_REL` 1), setting and getting: a game that asked
  for relative axes got the cursor's place, every read. Jurassic Park:
  Operation Genesis's pointer ran away. `dinput_selftest.c` covers both modes (#198, by [@cpressland](https://github.com/cpressland)).
- win32hle screen: the mouse reaches the picture's right and bottom edges.
  It is held to the points wholly inside the picture, and unless the picture
  is a whole number of pixels a point (a full-screen window below a MacBook's
  notch, any window), the last of them mapped a game pixel or two short of
  the edge: Red Alert 2, which scrolls at its screen's last pixel, scrolled up
  and left but never right or down. That point is now the last pixel.
- win32hle bink: `BinkGoto` found no frames after a whole movie. It sought by
  bytes, round the Bink demuxer's own seek, whose frame count stayed at the
  end. It now seeks with the demuxer, flushes the sound's decoder too, and
  drops the sound queued from before the seek or of the frames passed over (#199, by [@cpressland](https://github.com/cpressland)).
- native32 regbox32: the guest OS's own keys are never read from the host,
  whether or not the box has them: HKCU `...\CurrentVersion\Explorer` and
  `Policies`, `Environment`, `Volatile Environment`; HKLM `Explorer\Shell
  Folders`, `User Shell Folders`, `Policies`, `ProfileList` and Session
  Manager\Environment (`os_owned_key`). A host shell32 in a stage 1 process
  had read the host's User Shell Folders and written C:\Users\<user>\OneDrive
  paths into the box. `RegGetValueA/W` are boxed too (kernelbase opened the
  host key itself).
- win32hle: `WM_KEYDOWN`/`WM_KEYUP` set lParam's extended-key bit (24) for
  the keys Windows marks extended: the arrows, Insert, Delete, Home, End,
  Page Up and Down, and the right-hand Ctrl and Alt. A game reading the scan
  code took Delete for the keypad's `.` and the arrows for its 8 4 6 2:
  Theme Park World's Delete (clear land), arrows (turn the park) and Home
  (back to the gates) did nothing.
- win32hle: `CreateFontA`'s width stretches or squeezes its text as
  `CreateFontIndirectA`'s `lfWidth` does; `gdi_selftest.c` measures both,
  where a TrueType font is installed. (#160 follow-up)
- win32hle: DirectInput hears of mouse input with no window to message it
  to (`hle_input_mouse` ran the input hook only after finding one), and
  `GetDeviceData` reading without a count to read up to is
  `DIERR_INVALIDPARAM` rather than a write through a null pointer.
  `dinput_selftest.c` covers buffered events, peeks, counts and flushes.
  (#159 follow-ups)
- win32hle: an exclusive relative DirectInput mouse gets the mouse's
  movement, not the desktop pointer's place, so a game moving its own cursor
  no longer finds it stuck where the pointer met the picture's edge:
  `hle_input_raw` counts movement past the edges, and screen.c gives SDL's
  relative mode while the mouse is held (`hle_input_relative_hook`,
  `hle_input_motion`). The keys that let the mouse go are named for each
  platform (Ctrl+Cmd, Ctrl+Win, Ctrl+Super).
- generate `_jump_table`: the scan below a table's base reaches 128 entries
  (a signed char index), not 16. A table indexed by `movsx eax, byte [...]`
  with more than 16 arms below its base lost the rest, and each lost arm ran
  as an unresolved ITAIL, forever. Borland C++ 5.5's preprocessor lexer
  (`jmp cs:[eax*4 + table]`, 35 arms below), the first Borland-built program.
- seh32's trace (`NATIVE32_TRACE_EH`) read a Delphi exception object from any
  raise with two parameters, and faulted on VB's.
- native32: `native32_add_guest_abi(lo, size)`: a compiled language runtime
  that is not the C ABI (CA-Visual Objects' `CAVORT20` and friends: helpers
  read the caller's frame through ebp, `__chkstk` moves esp, results come in
  eax:edx and in the flags) is entered on the guest stack with the guest's
  registers, like generated code, but with the x87 left alone (an st(0) result
  goes onto the lifted FPU stack), EFLAGS returned to the lifted caller, the
  TEB's stack bounds covering the guest stack (so Windows' own `__try` frames
  there are valid), and callbacks from it given the caller's registers.
  Retail Plus Lite, the first VO program.
- `tools/assets/extract_clickteam.py`: Clickteam Install Maker installers,
  unpacked without running them.
- disasm32 `--tail-jumps`: a jmp to another candidate is a tail call. VO's
  chained class-init stubs made the catalog quadratic (hours, 16+ GB).
- generate `true_extent(far=...)`: forward branch targets past the extent,
  for a driver to make dispatchable (VO's `je <shared failure tail>`).
- dos32: code a program loads from files at run time (Sierra's SCI drivers),
  lifted ahead of time at a base of its own and listed in `cfg.modules`. A
  DOS read that fills a buffer with one module's bytes records where it lives,
  and calls into it go to the lifted copy (docs/DOS32.md, "Code loaded at run
  time"). Lifter, `dos=True`: a far call goes to the selector's base plus the
  offset, and `cs:` overrides read through `CS_BASE`. For Gabriel Knight.
- lift32: `pushf`/`popf` (16-bit); under `dos=True` both widths carry IF from
  the host, so `push ax; popf` turns interrupts back on.
- native32: `native32_registry(file)` (`reg32.c`): the registry subtrees a
  regedit 4 file names are served from that file, so a Win9x game finds what
  its installer wrote under `HKLM\Software\<publisher>` without an installer,
  administrator rights or the VirtualStore. Writes are saved back to the file.
  Keys above a subtree are followed, for games that open the path a step at a
  time. Opt-in; everything else goes to the real registry (Sim Theme Park).
- native32: synthetic DirectInput (`dinput32.c`, `native32_input_mouse`,
  `_button`, `_key`, `_synthetic`). Every system mouse and keyboard the guest
  creates reads its state from the host instead of the hardware, and devices
  waiting on `SetEventNotification` are signalled. On by default under
  `native32_headless`, where real devices can never be acquired (the private
  desktop is never in the foreground), so a harness can now drive games that
  poll DirectInput (KISS Psycho Circus's roadmap item).
- native32: `native32_on_present(cb)`: the surface a game blits to its
  primary (or the primary after a Flip), for screenshots and recordings under
  `native32_headless`, where a GDI copy of the window is black.
- native32: `PCRECOMP_MUTE=1` sets the process's audio session to volume 0
  in `native32_init` (DirectSound, waveOut and mixer DLLs share it), for
  silent test runs; `PCRECOMP_MUTE=0` restores it, since Windows remembers
  a program's session volume.
- disasm32: aligned runs of code pointers inside code sections that no
  decoded instruction covers are function seeds too. Sim Theme Park's
  hand-written software renderer (`cseg`) keeps its span routines in such a
  table and reaches them by `jmp [table + eax*4]`; 8 of 9 were missing, the
  first frame ended in an unresolved ITAIL.
- native32: a callback's edx never reached its native caller (cb_tramp used
  edx for the purge), so a 64-bit result came back with its high half lost.
- disasm32: `drop_mid_instruction_entries` walks each body once instead of
  two or three times a round; a catalog-only run keeps small operand copies.
- native32 DirectDraw (built-in `DirectDrawCreate`/`Ex` shims, patched in
  ddraw's vtables and re-applied on every `QueryInterface`, because Windows'
  own DirectDraw compatibility shims hook `CreateSurface` again there):
  `GetDeviceIdentifier(DDGDI_GETHOSTIDENTIFIER)` answers `DDERR_NOTFOUND` on
  Windows 10/11 and fails outright on a private desktop; a failed host query
  is asked again without the flag, then answered with a vendorless identifier.
  A surface asked for in video memory where there is no HAL (`DDERR_NOHAL`,
  the headless desktop) is made again in system memory.
- native32: `GetForegroundWindow` under `native32_headless` answers the
  process's own top-level window instead of NULL. DirectSound's
  `SetCooperativeLevel(NULL)` failed with `E_INVALIDARG`, and Sim Theme Park
  then used the DirectSound object it had released.
- drive32: `lift_image` lifts every code section. It read only `.text`'s raw
  bytes, so functions in a second code section (Sim Theme Park's `cseg`)
  decoded as zeros.
- native32: `native32_net_loopback_only()` (`net32.c`) keeps a lifted network
  program on this machine: `connect` and `sendto` only to 127/8, `bind` of
  `INADDR_ANY` becomes 127.0.0.1, `gethostbyname` answers only localhost
  names; each refusal is a `[net] refused` line. For old clients and servers
  run against a local test server (Napster 2.0).
- native32: `native32_registry_sandbox(name)` (`reg32.c`) gives the guest its
  own HKLM and HKCU under `HKCU\Software\pcrecomp\sandbox\<name>`: its Reg*A
  imports write there and read there first, then the real registry
  read-only. Two instances of one program run side by side as two users,
  and HKLM is never written. Windows' own code in the process is unaffected.
- native32: ATL 3/7 window thunks (`mov [esp+4], this; jmp` or `mov ecx,
  this; jmp`, built on the heap) are emulated in the VEH. DEP is on and a
  `/NXCOMPAT` host gets no ATL thunk emulation from Windows, so any ATL
  window (`AtlAxWin`, an embedded browser) faulted on its first message.
- `tools/assets/extract_vise.py`: MindVision Installer VISE (Windows), read
  without running it: raw deflate through 16-bit big-endian words, the stub's
  records and the install file table; a record is written only when its
  stream inflates to its stated size. `--selftest`.
- native32: `modules32.c`, the loader's part for a program made of several
  lifted modules. It maps each rebased module at its base, binds them all with
  one shim array, runs each DLL's `DllMain` after the guest modules it imports,
  and answers `LoadLibrary{A,W,ExA}`, `FreeLibrary`, `GetProcAddress`,
  `GetModuleHandle{A,W}` and `GetModuleFileName{A,W}` for guest modules from the
  table. Every multi-module host carried its own copy (gunman, ut99, kf, tw,
  shogo...). Opt-in: a host that does not call `native32_modules_map` is
  unchanged. First user: Sambar Server (plug-in DLLs loaded from its config).
- `tools/pe/rebase.py`: give every module its own base before disassembly
  (applies the HIGHLOW relocations to a copy), keeping a module's linked base
  when it is free and otherwise the lowest free 1 MB slot above it; writes the
  layout as JSON for the host. Extracted from gunman's and ut99's copies.
- `tools/lift/drive32.py`: `lift_image()`, the per-module lift loop the
  project drivers each carried: find_splits, C++ catch resume points, targets
  outside the catalog in rounds, and alias stubs. An entry whose code another
  body already lifts is a stub into that body's local dispatch
  (`generate.alias_stub`) instead of a copy of the rest of the body, and only
  when the host body really has the case. On Sambar Server it took the C from
  ~220 MB to 105 MB; one 20 KB function with ~50 aliases had been an 84 MB
  file that MSVC could not finish in an hour. A body whose indirect jumps are
  all jump tables labels only the tables' arms (`indirect_targets`), not every
  instruction: that function's local switch went from 8,018 cases to 155, and
  the whole Sambar build from over an hour at `/O2` to 3 minutes.
- `tools/assets/extract_nsis.py`: extract the NSIS 2.0 betas (2002-2006,
  24-byte script entries) that 7-Zip lists as `NSIS-2 BadCmd=` with 0 files,
  without running the installer.
- modules32: a DLL that is not a guest module is looked for in the guest's
  own folder first (the one `GetModuleFileName` reports), as Windows would
  for the guest, then by the normal search. Windows' "application folder" is
  the host's build folder. Napster loads its file-type plug-ins by bare name
  (`LoadLibrary("VMP3.NVM")`) and found them only through the current
  directory. A native load that fails is now one `[load] ... not found` line.
- native32: a host redirect by name (`native32_redirect`) now also covers an
  import by ordinal of that name, looked up in the DLL's export table.
  Napster imports all of WSOCK32 by ordinal (`#4` is `connect`).
- native32: `native32_call_guest` enters a module set native
  (`native32_set_native`) through the bridge, so its `DllMain` and the EXE's
  entry point run. It exited with "no lifted function" before, which made a
  whole program impossible to run on its original code under its host.
- win32hle: DirectDraw 4's texture cache is rebuilt when `SetSurfaceDesc`
  changes a surface's size, a render target lets go of its attached z-buffer
  when it is freed, and each surface has its own uniqueness value;
  `SetColorKey` and `SetSurfaceDesc` flush queued Direct3D drawing first.
  `ddraw_selftest.c` covers them. (#158, by [@cpressland](https://github.com/cpressland))
- win32hle: a font's `lfWidth` stretches or squeezes its text:
  `GetTextExtentPoint32A`, `GetTextMetricsA` and `TextOutA` scale it to the
  requested average character width. Theme Park World's ride signs no longer
  loop forever while being fitted. (#160, by [@cpressland](https://github.com/cpressland))
- win32hle: DirectSound's play cursor moves on between mixes by the time
  since the last one, as a sound card's does, so a game streaming by the
  cursor no longer writes a lap ahead (Theme Park World's movie audio).
  (#164, by [@cpressland](https://github.com/cpressland))
- lift32: `loop`, `loope`, `loopne`, `jecxz` and `jcxz` leave the function the
  way `jmp` and `jcc` do. A taken branch to an address that is not a block of
  the function being lifted was a `goto` to a label that does not exist, and the
  generated file did not compile; it now dispatches with `RECOMP_ITAIL` and
  returns. `tools/lift/test_loop_exits.py` (#166, by [@pete-jorgensen](https://github.com/pete-jorgensen)).
- win32hle: `VirtualFree(MEM_RELEASE)` fails with `ERROR_INVALID_PARAMETER`,
  as on Windows, unless it names a whole reservation by its base with size 0.
  It released the whole reservation instead: Operation Flashpoint calls it on
  blocks inside its own memory pool and lost the pool (#169, by [@neurocontrarian](https://github.com/neurocontrarian)).
- win32hle: a handle closed by another thread while a wait is on it wakes the
  wait as signalled (Windows keeps the object alive for the wait) instead of
  failing it. Operation Flashpoint closes an event its watchdog thread waits
  on when it exits. A handle already invalid on the first poll still fails (#169, by [@neurocontrarian](https://github.com/neurocontrarian)).
- native32 code page: the A functions that hand back paths answer in the
  guest code page too (`GetModuleFileNameA`, `GetCurrentDirectoryA`,
  `SetCurrentDirectoryA`, `GetWindowsDirectoryA`, `GetSystemDirectoryA`,
  `GetTempPathA`, `GetFullPathNameA`). Before, a 932 guest read its paths in
  932 but was given them in the system code page, so a folder with a
  non-ASCII name could not be opened; one the guest code page cannot spell
  comes back as its 8.3 short name. `native32_selftest` checks a folder with
  a Japanese name.
- native32 / lift: MSVC exception frames, generically. `tools/lift/eh32.py`
  `frame()` finds every prologue that installs an MSVC frame and says where
  its handlers continue and which ebp they use: C++ frames with
  `push ebp; mov ebp, esp` (ebp = entry esp - 4) and frame-pointer-omitted
  ones (ebp = entry esp; VC6 /O2 builds most C++ frames that way, 488 of 489
  in Galactic Battlegrounds, and eh32 used to skip them all), and
  `__try/__except` frames (`_except_handler3`, scope table, ebp = record +
  16). `generate.lift_function_linear(eh_off=)` gives such a body a
  `RECOMP_EH_FRAME(off, list)` landing pad; `true_extent(seeds=)` keeps an
  `__except` block, which only the scope table reaches, inside its body.
  An indirect call or jump that misses the dispatch table now asks
  `recomp_eh_jump_hook` (native32 sets it) before reporting an unresolved
  target: `_except_handler3` calling an `__except` block, or a guest
  `__CxxFrameHandler`'s jump to a catch's continuation, longjmps back into
  the lifted body that owns that ebp and address. With `native32_guest_seh`
  set, `__try/__except` therefore runs end to end as guest code (seh32.c's
  note that MSVC frames were not followed no longer applies).
- native32: a guest with the CRT linked in statically has no
  `_CxxThrowException` import; its `RaiseException(0xE06D7363)` now goes to
  eh32's catch dispatch first (`native32_cxx_raise`), on by default: before,
  that throw went to the host's SEH and ended the process.
- native32: VirtualQuery on a lifted module reports MEM_IMAGE at the module's
  base. VC8+ CRTs (`_ValidateEH3RN`) skip a `__try` whose scope table is not
  in an image, so every `__except` was passed over.
- `tools/lift/msvceh_probe/run.cmd`: MSVC exception handling end to end. It
  compiles a probe (C++ catch, nested, rethrow, `__except`, `__finally`) with
  MSVC, catalogs, lifts and builds it on native32, and runs it: 5/5.
- native32_selftest: the jump hook (taken for a listed address with the
  frame's ebp, refused otherwise). eh32.py selftest: FPO and `__try` frames.
- recomp32 loader: when the image's range is already reserved, it commits
  into the reservation only if that starts at the image base and covers the
  whole image, and otherwise says who holds it. It used to commit into any
  reservation, so an image based where the process had already put a heap
  segment "mapped", and lost its tail when the heap released that segment:
  KISS Psycho Circus (based at `0x01CA0000`) read its own IAT from freed
  memory a minute in.
- native32: the built-in `DirectInputCreateA`/`W` shims wrap
  `IDirectInput::EnumDevices`. Enumerating every device type walks the
  "other" HID devices too, and on Windows 11 with some vendor-defined HID
  collections that walk corrupts the process heap inside `dinput.dll` (a
  plain C program dies the same way). An all-types request now enumerates
  mice, keyboards and joysticks and leaves the "other" class out.
- native32: `DirectInputCreateA`/`W`/`Ex` and `DirectInput8Create` are built-in
  shims that swap a guest `HINSTANCE` for the host's: DirectInput refuses a
  module Windows did not load (`E_INVALIDARG`), and Shogo's engine quit on it
  before its first frame (KotOR and Messiah had each patched it in their host).
- native32: a callback from guest code that runs natively on the guest stack
  (gen_bridge: VCL's window procedure thunks jump to `StdWndProc`) ran its
  host frames and the lifted function's guest frames through the same memory.
  The trampoline now moves to the host stack below gen_bridge's anchor, and
  the guest stack below the native caller's arguments.
- lift32: `fninit` resets the x87 control word to 0x037F. It lifted to
  nothing, so the FPU probe (`fninit; fnstcw; and 0x103F; cmp 0x3F`) read the
  runtime's own control word (Borland's 0x1332) and reported no FPU.
- lift32: `fsincos` left the sine in ST(0) and the cosine in ST(1); it is
  the other way round. MechCommander 2's camera builds its view direction
  with it, and the swapped pair laid the 35-degree camera almost flat on the
  ground. A difftest case covers it. Removed a dead second copy of `fpatan`
  (with its operands swapped), `f2xm1` and `fscale` that the first copies
  shadowed.
- decode16: the Borland 8087 emulator's `CD 3C xx` segment override reads
  xx's top bits as 0 DS, 1 CS, 2 SS, 3 ES (it had CS, SS, ES, DS). The
  emulator's FJ?RQQ fixups step the ESC byte by 40h in that order; Mario Is
  Missing's 54 overrides are all 3 and all follow `pop es`/`les`.
- NE: a native code map, so no Win16 lift needs IDA. `tools/ne/ne_codemap.py`
  finds code by recursive descent from CS:IP and the entry table (branches,
  near/far calls, jump tables including MSC's sparse switch), then
  speculative seeds kept only if they decode cleanly: far-pointer, offset and
  selector+offset relocation targets, MSC/Borland prologues, and the bytes
  behind each return. It writes `ida_export.py`'s JSON and is now what
  `ne_decode`/`ne_link` use when no exported map is given (`--seeds` feed
  it). Instruction heads agree with IDA's to 98.5-100% both ways on Bermuda
  Syndrome, CivNet, Space Bucks and Jazz Jackrabbit, and all four run to the
  same point without IDA. `score_recovery.py --ne` scores two code maps
  (functions and heads); `tools/ne/test_ne_codemap.py` scores every IDA
  export on the machine, SKIP without one.
- `tools/ne/wine_spec_to_json.py`: the Win16 ordinal map from Wine's `.spec`
  files, in place of IDA's `.idt` files; identical on every ordinal the four
  Win16 recomps import.
- win32hle, for eJay 2's engine and its MFC graphics DLL (sp00nznet/ejay):
  winmm answers as a PC with no mixer and no recording device, and has
  `waveOutSetVolume`, `waveOutGetVolume`, `waveOutGetID` (#135); MFC's
  start-up calls `GetProcessVersion`, `GlobalFlags`, `DuplicateHandle`,
  `LockFile`, `UnlockFile`, `GetSysColorBrush` (#140); `LoadImageA` and
  `LoadBitmapA` make real DIB sections from `.bmp` files and `RT_BITMAP`
  resources (`hle_gdi_dib_section`), and `GetObjectA` (#141); `OpenFile`,
  `_hread`, `_hwrite`, and LZ32 with SZDD expansion in `lz32.c` (#142); Small
  Fonts, Terminal and Fixedsys are drawn unsmoothed, as Windows draws raster
  fonts (#143).
- native32: guest setjmp/longjmp on the C++ landing pads. A function that
  calls the guest's `setjmp` gets a landing pad after the call (pass the
  address to `lift_function_linear(eh_resume=...)`), and the host's shim for
  the guest's `longjmp` sets the registers from the jmp_buf, then calls
  `recomp_eh_owner(esp)` for the frame that called `setjmp` and
  `recomp_eh_resume(frame, resume)` to continue there. `recomp_ehframe_t`
  records its function (`func`). House of the Dead runs its task scheduler
  this way: every task ends with `longjmp` back to it.
- win32hle: a host's popup menu over the picture (`hle_screen_menu`), the kind
  a Windows presenter opens on F10: at the mouse, submenus beside their item,
  check marks and key hints, the mouse or the arrow keys, Enter and Esc. The
  game has no input while it is open. `hle_screen_fullscreen` and
  `hle_screen_settings` set and read what F11 and F12 do, and `hle_font_file`
  finds a TrueType file for a Windows face.
- win32hle: DirectDraw offers 1440p, 2560x1600, the 21:9 sizes and 4K, and
  the display's own size (its logical size on a Retina Mac), so a game's own
  resolution list has them; nothing past 3840x2160 (`hle_dd_modes`,
  `hle_screen_desktop`). It stopped at 1920x1200.
- Win16 accelerators: `LoadAccelerators` builds the `RT_ACCELERATOR` resource
  into a Win32 table and `TranslateAccelerator` runs it, so keyboard shortcuts
  work (SimAnt: 47, Shift+0 pauses). `TranslateMessage` is real, so typing
  produces `WM_CHAR`.
- MMSYSTEM for a Win16 game that loads it at run time (`host/mmsystem.c`).
  `LoadLibrary("MMSYSTEM.DLL")` returns a known handle, `GetProcAddress` on it
  gives host thunks, and a check that the DLL exists in the Windows system
  directory succeeds. MCI (`mciSendCommand`: open, play, seek, set, status,
  stop, close) goes to Win32 MCI, so MIDI music plays. `waveOutOpen` reports the
  device busy, which sends SimAnt to its own fallback: `sndPlaySound` with
  `SND_MEMORY`. The shim now plays that asynchronously from a host copy.
- Win16 `SetTimer` with a `TIMERPROC`: the guest proc is called for each
  tick, as Win16's `DispatchMessage` did, instead of a `WM_TIMER` the window
  ignored. SimAnt runs its whole simulation from one; before this the colony
  barely moved.
- Shims for 35 calls the stubs answered with 0: `GetProfileInt` and
  `WriteProfileString` (WIN.INI served from the data dir, never the host's),
  `lstrcpy`, `lstrcat`, `GetSystemDirectory`, `GlobalFlags`,
  `GlobalLRUNewest`, `Add`/`RemoveFontResource` (private to the process),
  `PtInRect`, `EqualRect`, `IntersectRect`, `InvertRect`, `SaveDC`,
  `RestoreDC`, `IntersectClipRect`, `CreateRectRgn`, `SelectClipRgn`,
  `RectInRegion`, `GetUpdateRgn`, `InvalidateRgn`, `ValidateRgn`,
  `SetMapperFlags`, `SetMapMode`, `SetTextAlign`, `GetMenuItemCount`,
  `RemoveMenu`, `GetTopWindow`, `GetWindow`, `GetNextWindow`, `GetCapture`,
  `GetKeyState`, `RegisterWindowMessage`, `GlobalAddAtom`, `GlobalDeleteAtom`.
  SimAnt reads its ribbon's user buttons from WIN.INI; with `GetProfileInt`
  at 0 all eight showed the same tool.
- generate: `find_splits` catches chains of false entries. Each false entry's
  walk stops at the next one, so only the last sees the loop's back edge, and it
  lands below the entry just before it. A back edge into code an earlier
  entry's own walk reaches now counts too (looks back 8 entries). Rise of
  Legends: 309 -> 428 splits; a per-unit loop ran as one nested C call per
  iteration and overflowed the host stack on starting a match.
- `tools/drm/unlzexe.py`: malformed LZEXE streams are rejected: header and
  loader sizes, both relocation-table formats, and back-references before the
  start of the output (which read from its end through negative indexing).
  (#145, by [@yeager](https://github.com/yeager))
- `tools/disasm/analyze.py`: the MZ header is checked against the file before
  use; bad input is an error and exit status 2, not a struct.error or a partial
  analysis. `e_cblp` 512 counts as a full last page. (#147, by [@yeager](https://github.com/yeager))
- Win16 host: INT 1Ah moved from a host `int_handler` to `win16_int_default`,
  which the generated `int_handler` calls when the game has none. The host's
  own `int_handler` collided with Jazz's and CivNet's, so neither linked
  against the Bermuda branch.
- `tools/drm/steamstub.py`: SteamStub 2.x builds that never encrypt the code.
  Their `steamdrm.dll` reads the unused code-range and AES fields as `[eax+0]`,
  which the field scan skipped, so it stopped at 5 of 7. Those reads count now,
  and when the payload says the code is plaintext the code section is the one
  holding the OEP. Found on SimCity 4 Deluxe (Steam, app 24780).
- lift32: `cmpxchg8b`, the 64-bit compare-and-swap. It lifted to a no-op whose
  following compare still passed, so a lock-free list believed every push and
  pop happened (Rockall's heap in Rise of Legends then spun on a share lock).
  Only ZF changes (#150).
- disasm32: a data pointer that lands on a label inside another body is kept
  as an entry (an alias) when it sits in a run of code pointers. The MSVC CRT's
  x87 dispatch jumps through such tables; dropped, the jump was an unresolved
  ITAIL (Rise of Legends: 678 kept) (#152).
- disasm32: zero fill is not a function. It decodes as `add [eax], al` for as
  long as it lasts, so a zeroed table in the code section passed the probe's
  clean-window test, and a stray `E8` byte (whose targets are never probed)
  named more of it. House of the Dead's Watcom build keeps about 250 KB of
  zeroed tables in `BEGTEXT`: 500 invented functions, each lifting to up to
  100,000 lines (one 844 MB C file, 14.9M lines in all; 1.7M after).
- native32: a guest's code stays non-executable, so Windows' calls into it
  always run the lift. Watcom sections (`VirtualSize` 0) are sized by
  `SizeOfRawData`, and a built-in `VirtualProtect` drops the execute bit when
  self-modifying code asks for `PAGE_EXECUTE_READWRITE` on its own code. POD
  Gold's intro thread and window procedure had been running the original
  machine code (#128).
- win32hle: `SetWindowPos` and `BringWindowToTop` move a window in its
  siblings' z-order, and `GetWindow`, `GetTopWindow` and `ChildWindowFromPoint`
  follow it; before, the order was only creation order. Red Alert 2's
  mode-change box, raised over the Options screen, asks for the windows above
  it and repaints them; the Options screen came back as above it and was
  painted over the box, so the game seemed to freeze
  (redalert2-recomp#24). `zorder_selftest.c` checks the order.
- native32: `TerminateThread` on a guest thread no longer breaks the machine
  lock. A thread killed while it waited for the lock left its wait block
  linked into the lock, and the next thread to wait faulted inside ntdll
  (Star Wars Rebellion kills its movie worker; the sound thread started next
  died). Each guest thread now says whether it is waiting, a doomed thread
  exits by itself at the lock, and only one in native code is killed for
  real. The killer gives up every nested claim while it waits.
  `NATIVE32_LOG_THREADS=1` logs guest threads coming and going.
- `WM_COMMAND` reached the guest in Win32 packing. Win16 has the control in
  the low word of lParam and the notification code in the high word; a
  control's handle used to arrive as a truncated host pointer.
- `extract_imports.py` reads a Watcom PE: its linker writes VirtualSize 0 in
  every section header, so no section held the import directory and the
  script read past the end of the file (`struct.error`). The raw size is the
  extent then, as in `pe_analyze.py`.
- `ShowWindow(SW_SHOWMAXIMIZED)` on a frame filled the host desktop. It now
  gives the frame a 640x480 client area, the screen `GetSystemMetrics` reports,
  and keeps it when `SetMenu` adds a menu bar.
- `ScreenToClient` took the guest's point as a host-desktop point, while
  `GetCursorPos` measures from the main window's client area, so a hit test on
  any window not at the desktop origin missed. It converts from the guest's
  screen now.
- Win16 `InitTask` returned CX=0xFFFE. It must be the NE header's stack size:
  MS C's crt0 adds 256 bytes of slop and exits 255 on a carry, so no MS C
  Win16 program could start. Borland's C0 ignores CX, which is why Catz and
  Dogz never showed it. Found on SimAnt.
- `ne_lift`: a `call/jmp far` whose segment comes from a SELECTOR fixup took
  its offset from the fixup record (0), not the instruction. MS C links far
  calls that way, so SimAnt's startup called seg1:0000 instead of WinMain at
  seg1:3FDA. `ne_decode` now also counts those targets as entries; one
  record chains many sites, so it walks the expanded map.
- `ne_decode`: a code-map function entry that lands inside a decoded
  instruction now wins over that instruction. IDA's own entries always sit on
  its heads, so such an entry is a seed (from a SYM file or a linker map), and
  the instruction under it is the desync. IDA read the byte before SimAnt's
  `__cinit` as `jcxz` and decoded straight over its far prologue.
- `ne_decode`: a gap the code map calls data, straight after an instruction
  that falls through, is decoded as code if it resyncs exactly onto the next
  decoded instruction within 16 bytes. IDA made SimAnt's `pop di; leave` a
  `dw`, so `_ch_CreateTable` returned with BP unrestored. A gap after a `db`
  (the decoder failing on a real instruction) is left alone. Dogz relifts
  identically apart from 2 lines inside data decoded as code.
- `ne_link --seeds` exits when it names a module that isn't being lifted.
  Before, seeds keyed by file stem (`SIMANTW`) rather than module name
  (`SIMANT`) were dropped without a word.
- `ne_decode`: catz's decoder fixes ported (catch handlers from OFFSET16
  relocations, jump tables in code, block after jmp/ret, recover at forced
  entries without doubling FWAIT x87 ops, a code map from another module
  ignored), plus: segment lookups survive renumbering, and recover() no
  longer decodes across another entry point.
- `ne_lift` imported disasm/lift from `../../tools/tools`, a path that only
  resolved from a checkout named `tools` beside catz.
- `lift16`: a tail jump's real-mode paragraph was masked to 16 bits, breaking
  NE modules past 1 MB (`0x-E8121` in the output).
- `win16`: `SOSLIB03.SOSDIGIDETECTINIT` purge is 6, not 4.
- `lift32`: `fst st(i)`, the register form, lifted to nothing, silently. It
  copies st(0) to st(i) without a pop; Shadows of the Empire keeps 1/z in st(1)
  that way, so every projected y was multiplied by the 0 left there and all 3D
  geometry drew on one screen row. New difftest case `fpu.fst-st1`.
- bin2iso: Mode 2 Form 1 (CD-ROM XA) data tracks convert correctly; the
  header size is read from each sector's mode byte instead of assumed to be
  Mode 1's 16 bytes. Found on Twisted Metal (Japan). (#104)
- native32: a function run lifted inside a native module (`native32_lift_in_native`)
  gets every register and the arithmetic flags from its native caller, and hands
  its own back. It went through the callback trampoline, which passes stack
  arguments and ecx and returns eax, the C ABI: a register-convention function
  (hand-written asm, Watcom) was reported wrong by a bisection whatever its lift
  did. Found bisecting Twisted Metal's lifted Indeo 4.1 codec. (#106)
- disasm32: a code address pushed or stored to memory into a hole inside the
  function that holds it is an entry. The code-immediate harvest took every such
  hole for a table the function jumps over (Theme Park's `mov edi, offset keys;
  repne scasw`); that is now only true of an address loaded into a register.
  Hand-written asm fills its own jump tables (`mov [tbl], offset case`) and
  pushes continuations before a setup call, then jumps through memory: Intel's
  Indeo 4.1 codec had 211 such targets, and every lifted jump to one found no
  entry. SimCity 2000 gains 49 entries, its C++ EH handler stubs (`push offset
  __ehhandler`), which IDA counts inside their functions: precision against IDA
  85.27% -> 85.24%, recall unchanged. (#107)
- lift16: `rcl`/`rcr` on a dword built the 33-bit value in 32 bits and lost
  the carry; `rcr eax, 1` was garbage. Microsoft Space Simulator's Kepler
  solver never converged. difftest16 no longer compares OF after
  `shld`/`shrd` with a count other than 1. (#88)
- lift16: a divide faults on quotient overflow too, not only on a zero
  divisor (and INT64_MIN / -1 no longer kills the host), and `cpu->cs:ip`
  is set to the divide before `DIV0_FN`, so a runtime can give a game's
  INT 0 handler the frame it reads. `test_lift16_div.py`. (#91)
- lift32: `loope`/`loopne` test ZF, not CF. A `loopne` after anything that
  left the carry set ended early (Streets of SimCity's texture spans). (#93)
- lift16: `bt`/`bts`/`btr`/`btc` with a register offset into memory address
  a bit string (the offset is signed and not reduced to the operand width);
  the word at the operand was tested instead. (#89)
- lift32: `repz ret` (F3 C3) lifts as a `ret`, and generate.py's extent walk
  ends a body at it. It was UNIMPLEMENTED, so MSVC 2005's
  `__security_check_cookie` fell through into `__report_gsfailure` and every
  `/GS`-checked function exited with 0xC0000409 (Tiberium Wars, in its CRT
  startup). `bnd ret` likewise. (#78)
- lift32: `sar` on a byte or word is arithmetic. The narrow read (`LO16`,
  `MEM16`, `LO8`) is unsigned, and casting it straight to `int32_t` made the
  shift logical for every negative value: `sar ax, 1` took -10 to 0x7FFB, not
  -5. Every title with 8- or 16-bit `sar` was affected (93 functions in
  SimCity 2000). Theme Park halves its sprite offsets that way in 640x480 and
  drew no sprites at all. (#72)
- lift32 `dos=True`: far calls and `retf`. `call m16:32` (FF /3) pushes CS
  under the return address, and `retf` pops both (plus its immediate); both
  were lifted as near, so each far call left 4 bytes on the stack. HMI SOS's
  timer calls its events this way. (#71)
- disasm32: data kept in a code section no longer becomes a function start.
  The body probe (`probes_as_function_body`) now fails a candidate whose decode
  meets an instruction no 32-bit compiler emits (`arpl`, `bound`, BCD, `sldt`,
  `lsl`, ...): a string or a byte table decodes that way, and used to pass as
  long as a `ret` turned up first. The code-immediate harvest runs that probe,
  and ignores an immediate that points into a hole inside the very function
  loading it (a table it jumps over). Watcom keeps both in its code object:
  Theme Park's startup `mov edx, offset "con"` straddled the real entry, and a
  `mov edi, offset keys; repne scasw` switch split its function in two. SimCity
  2000 against IDA: precision 87.40% -> 87.43%, recall unchanged. (#67)
- generate: `loop`, `loope` and `loopne` are block leaders. They were missing from
  `COND_JUMPS`, so a loop's target got no label, its `goto` fell to the
  missing-label fallback, and that tail-jumped to an address nothing lifted: the
  loop body ran once and the function carried on. Hand-written asm uses `loop`
  in every inner loop; Theme Park's sprite blitter drew its runs off the end of
  the screen. MSVC rarely emits it, which is why no Win32 title showed it. (#66)
- lift32: MMX's byte and unsigned-saturating ops (`paddusb`, `psubusb`, `paddusw`, `psubusw`,
  `paddb`, `psubb`, `paddsb`, `psubsb`, `pcmpeqb`, `pcmpgtb`, `pcmpeqd`, `pcmpgtd`,
  `packsswb`) are lifted. They were emitted as an `UNIMPLEMENTED` comment and the lift
  still counted 0 errors. Unreal Tournament's software renderer blends every translucent
  pixel with one `paddusb`, so its HUD panels were drawn opaque, solid black when faded
  out. `mmx_selftest.c` covers each one.
- native32 under Wine (macOS with CrossOver, Linux): `native32_init` turns DEP on,
  since Wine otherwise answers the first fetch from the guest's code by making it
  executable and running the original machine code; and the fault handler takes a
  read of the faulting instruction's own address as a fetch, as Wine under Rosetta
  reports one. Callbacks into lifted code now arrive under Wine. (#55, by
  [@cpressland](https://github.com/cpressland))
- lift32: a signed or unsigned ordering jcc/setcc after `or` or `xor` (`jge`, `jl`, `jg`,
  `jle`, `ja`, `jbe`, `jb`, `jae`) tests the result's sign and zero, as after `test`. It
  compared the result with itself (`xor eax, [b]; jge` was always taken). Unreal
  Tournament's clipper asks whether an edge crosses a plane that way; its renderer drew
  stretched, overlapping shards. Four difftest cases.
- disasm32: a data pointer to an instruction start inside another body is a function entry
  when it is 16-aligned right after `nop`/`int3` padding: that body ran past a call that
  never returns, through the padding, into the next function, and the data scan had skipped
  the pointer as already covered. Unreal Tournament's UWeb.dll lost a static constructor
  named only by its `_initterm` table that way, and loading the DLL faulted on it.
- `recomp_types.h`: gcc and clang get `__rdtsc` from `<x86intrin.h>`, as MSVC
  gets it from `<intrin.h>`, so generated code that reads the timestamp
  counter compiles off Windows.
- disasm32: straight-line code longer than one scan window (8 KB, 4 KB per block) is decoded
  to its end. The rest of the function used to be dropped. KotOR registers its script commands in
  ~7 KB of `mov [reg+disp], offset`, so 142 functions named only there were never catalogued;
  a script command's unresolved dispatch skipped its `ret 8` and corrupted the VM's esi. (#50)
- native32: the guest's last error survives the bridge in both directions. mach_enter and
  mach_leave's TlsGetValue reset it to 0, so `GetLastError()` after a native call saw 0.
  KotOR's resource scan looped forever waiting for ERROR_NO_MORE_FILES. (#49)
- native32: the bridge's inline asm no longer touches esi or ebp. clang-cl addresses this
  frame's locals off esi (its base pointer), and the bridge's `mov esi, src` sent the first
  native call to 0. Inputs go to registers before esp moves, and arguments are copied by a
  push loop. Found on KotOR built with clang-cl. (#48)
- `pe/analyze_sections.py` called a `.bind` section a SafeDisc wrapper. `.bind` is
  Steam's SteamStub.
- generate: a gap in the middle of a lifted body falls through to the right
  address. An instruction that can fall through, followed in the emitted list
  by one that is not at its end (the extent walk stops after a `call` that is
  followed by a catalog entry), ran on into the next emitted block. Now it gets
  a goto, or a tail transfer when the address is outside the body, the same as
  the end of a body. Yuri's Revenge lost an inline strcat after `call sprintf`
  and showed its insert-disc box; 73 such gaps in its lift, 1 in The Movies'
  3,000-function closure. (#41)
- `tools/lift/translator.py` (`python -m tools … --all`) now seeds the PE entry
  point and every export into function discovery. disasm32's `find_functions`
  already took a `seeds` list — "the PE entry point above all" — but the default
  pipeline never passed it, so when a CRT entry opened with `mov eax, fs:[0]`
  (the SEH prologue) the prologue scan seeded the inner `push ebp` six bytes in
  and the real entry VA was never lifted: a host calling the entry found no
  function there. Fury³'s entry `0x00452BE1` was recovered only as `0x00452BE7`
  until this; now the entry and exports are always in the catalog. (#34)
- lift32/recomp32: `jp`/`jnp` (and `setp`/`setnp`) evaluated at runtime read
  parity. A jcc at a join point (a branch target, or any instruction of a
  function with an unresolved indirect jump, which labels them all) reads the
  flag kind at runtime, and `recomp_cond` had no PF: the lifter emitted
  `/* no flag state for jp */ _cf`. MSVC's float compares are
  `fnstsw ax; test ah, N; jp`, so every one of them in such a function took
  one fixed branch. The Movies has 274; its cursor clamp read `x < 0.0` as
  true for every x, pinning the mouse to the top-left corner. A narrow flag
  setter now records its left-align shift in the kind
  (`FK_NARROW(kind, shift)`), which also gives `recomp_eflags` the right PF and
  AF for 8- and 16-bit results: difftest's `WIDTH` divergences (11 cases) and
  both x87 parity ones now match, 202/202 with two new join-point cases.
- disasm32: a catalog good enough to lift from without IDA. Scored against
  IDA on SimCity 2000 (Win95, MSVC 2.x + static MFC): precision 54.5% ->
  87.4% at the same recall (88.2%), exact ends 80% -> 84%. The game lifts
  from this catalog alone with no lift errors; see the PR for the city runs.
  - The interior walk of `drop_mid_instruction_entries` follows a switch's
    table: a scan hit on the last byte of an instruction in an arm survived,
    clamped CRT `__output` to 164 bytes and stalled the game before its first
    frame. `table_entries` is now shared with recursive descent.
  - `interior_starts`: a linear-scan candidate that another body falls into,
    branches to conditionally, or reaches through its own switch table is a
    label, and becomes an alias instead of cutting that body short. A target
    reached only by `jmp` (a tail call, a thunk) or after a `call` stays a start.
  - `eh_entries`: MSVC C++ handler stubs (`mov eax, FuncInfo; jmp`) and the
    unwind funclets and catch handlers their FuncInfo names are aliases of the
    function that installs them -- 1,933 of the 2,220 remaining splits.
  - Entries on int3 padding that only a pointer-shaped constant named are
    dropped (330).
  - The CLI now runs `close_dispatch_targets` after clamping, extended to
    switch arms and told which addresses are inside a known instruction, so
    every branch target in the catalog has a body.
  - `drop_mid_instruction_entries` counts only bodies that survive the round
    as evidence: a bogus entry inside one jump thunk decoded over the next,
    real thunk (named by `push offset` to the vector-constructor iterator),
    both went, and the game called a function nothing had lifted.
  - A branch out of the image no longer crashes the interior walk
    (`read_bytes` returns None there).
- lift/generate: a jump-table entry never points into its own table. The
  negative-index read below `jmp [reg*4 + table]` (#11, CRT memcpy) took the
  dword just under an inline table, which for MSVC 2's table-after-the-jmp
  layout is the jmp's own displacement: the table's address. The table was
  walked as code and the body lifted two interleaved decodes, so a `call`
  returned into the middle of its own bytes. Hover! faulted as level 1
  started; SimCity 2000's CRT memcpy lifted the same garbage. Bunghole in
  One, Civilization III and The Movies are unchanged, function for function.
  (#24)
- disasm32: a candidate in the `nop`/`int3` padding before a 16-byte boundary
  is moved to the function at the boundary. A raw-scan candidate (an `E8` byte
  inside another instruction, a pointer-shaped dword) landing in the padding
  decoded as a function that walked into the real one and owned its
  instructions, so the real start was `covered` and even a data table naming it
  exactly could not make it an entry. Yuri's Revenge: 516 entries started in
  padding and 66 real functions were missing, among them a static constructor
  `_initterm` calls and a method only a data table names; after, 2 and 0, and
  the catalog run is 15 min instead of 17. (#32)
- decode16: `mov sreg, r/m` and `mov r/m, sreg` with reg 4/5 are FS/GS. The
  field was masked with `& 3`, so `mov gs, ax` decoded as `mov cs, ax`; Blake
  Stone's wall scaler loads its texture segment into GS and every texel was
  read from the wrong segment. (#37)
- recomp16 `cpu.h`: SI, DI, BP and SP are unions with ESI, EDI, EBP and ESP. A
  386 running 16-bit code uses the 32-bit forms with an operand-size prefix
  (the Wolfenstein-family raycasters step EBP/EDX through their column loops);
  lift16 already emitted them and the struct had no such members. Writing the
  16-bit half leaves the top half alone, as on the hardware. (#38)
- `runtime/win32hle/kernel32_ext.c`: the KERNEL32 file-I/O (`CreateFileA`/
  `ReadFile`/`WriteFile`/`SetFilePointer`/`GetFileSize`/`SetEndOfFile`/
  `FlushFileBuffers`/`CloseHandle` over a HANDLE→`FILE*` table), `Global*`
  (fixed-memory: `HGLOBAL` is the pointer), and `.ini` profile
  (`GetPrivateProfileStringA`/`IntA`, `WritePrivateProfileStringA`) shims every
  Win32 title needs at startup and for load/save — on libc/POSIX. `gdi32.c`
  gains `GetDeviceCaps` (reports a plain 32bpp desktop the size of the
  framebuffer, so a software renderer takes the truecolor path) and
  `GetStockObject`. Chosen by the first real title's import census (Fury³: 157
  imports / 5 DLLs; this lifts win32hle's coverage of it from 31 to 46).
  `kernel32_ext_selftest.c` round-trips a file, a `Global` block and an `.ini`
  key from a synthetic lifted guest, headless under gcc `-m32`. (#32)
- recomp32_cpu `cpu.h`: `wrf80` (store x87 register as 80-bit `tbyte`) dropped
  the sign bit of negative zero. The branch chain fell through to the implicit
  zero case for `-0.0` (since `-0.0 == 0.0` in C) and wrote a sign+exponent
  word of 0, where the hardware writes `0x8000`. Now the sign is taken with
  `signbit()`, which distinguishes `-0.0`, in both the normal and zero paths.
  A real correctness bug, not compiler-specific; it survived because the
  CPU-struct `wrf80` tested `v < 0` while the global-register model's `wrf80`
  (`recomp_types.h`) already set the sign first and was right.
  `runtime/recomp32_cpu/cpu_selftest.c` covers it (the `-0.0` row). (#26)
- recomp32 `recomp_types.h`: include `<stddef.h>` for `ptrdiff_t` (`g_mem_base`).
  MSVC pulls `ptrdiff_t` in transitively through other headers, so the omission
  never showed; gcc and clang do not, so the header failed to compile outside
  MSVC. Found building the runtime under gcc `-m32` toward an OS-agnostic
  (Linux) host. (#26)
- disasm32: a call target is kept only while a body that calls it is still an
  entry, re-derived each round of the drop. #14 took its `keep` set from every
  decoded body, garbage included, before any were dropped: in Bunghole in
  One's game DLL a mid-instruction body's `call` kept a garbage entry inside a
  real function's `call [..]` and clamped that function short (it is a
  handler the engine calls; its lift ended mid-instruction). The Movies' 0x00C10170
  (#14's case) is still kept; POD unchanged, Hellbender one fewer split.  (#21)
- recomp32: flags cross calls and tail jumps between lifted functions, as they
  do on the CPU. A call or tail transfer exports the caller's flags and every
  function entry imports them (`ret` already exported the callee's). A function
  reached by a tail jump started from `FK_NONE`, so one whose first conditional
  tests flags its predecessor set took an arbitrary branch: the MSVC CRT's
  `cos` falls from its load helper into `_CIcos`, whose first `je` reads the
  helper's ZF, and Bunghole in One's golf ball never moved.
  `runtime/recomp32/flags_selftest.c` checks both transfers, both ways. (#20)
- disasm32: a pointer-shaped guess (the data scan, the code-immediate harvest)
  whose decode straddles a directly called entry is dropped. #14 keeps the
  called entry; this removes the false body it leaves beside it. Bunghole in
  One: a DIDATAFORMAT in `.text`, taken for code from its `push offset`, over
  the `jmp [DirectInputCreateA]` thunk. Against IDA on top of #14: POD invented
  starts 108 -> 62 (F1 62.76% -> 63.09%), Hellbender 66.62% -> 66.64%. (#19)
- disasm32 seeds the exports, as the README always said it did, not only the
  entry point. Bunghole in One's game DLL is entered only through
  `GetProcAddress`, and both its exports were missing; the engine EXE was
  missing 57 of its 244. (#18)
- native32: guest modules that import from each other.
  `native32_module(name)` finds a mapped guest image by file name and
  `native32_export(base, name_or_ordinal)` reads its export table, and
  `native32_bind` uses them: an import from a module that is itself mapped
  as a guest binds to that module's export VA, which is in the dispatch
  table, instead of going to `LoadLibrary`. A game DLL that calls back into
  its engine EXE (Bunghole in One: 93 imports from `Golf.exe`) now binds with
  no host code; the host uses the same two calls to shim `LoadLibraryA` and
  `GetProcAddress` for its guest DLLs. The selftest maps a system DLL as a
  guest and checks both lookups. Every shim gets its VA on every bind (the
  bind rebuilds the table with #7's built-ins, so a VA set for one module
  was lost to the next); the selftest binds two modules with one array. (#17)
- native32: a guest thread's stack starts `BRIDGE_SLOTS * 4 + 64` bytes below
  its top, not 64. The bridge copies 24 argument slots up from `esp` whatever
  the callee takes, so a native call from a nearly empty guest stack read past
  the end of the allocation and faulted whenever the next page was unmapped:
  `native32_selftest` crashed on 9 of 20 runs, and passes 20 of 20 now. (#16)
- `lift32`: `fucompp` was unimplemented, so the compare never ran and its two
  pops never happened, leaking two x87 slots per call. The Movies has 3,244;
  its audio code read every position/length ratio as 1.0 and asserted.
  difftest cases for equal, less and NaN (177/190 match, 0 failures). (#15)
- `disasm32.py` never drops the target of a decoded `call` as a
  mid-instruction entry. The only evidence against such an entry is that
  another body's decode straddles it, and that body can be the false one: a
  data-scan hit inside a jump table decoded over a directly called function
  in The Movies (0x00C10170) and the real function went. Against IDA:
  POD F1 62.01% -> 62.76%, Hellbender 66.57% -> 66.62%. (#14)
- `disasm32.py`'s callback harvest (`push offset` / `mov r, offset` into code)
  no longer skips a target that an earlier body already covers: that body fell
  into it after a call it did not know was noreturn, and the target becomes an
  alias entry, as a jump into a body already does. The Movies: CRT
  `__endthreadex` ends in `ExitThread` and runs on into `__threadstartex`,
  whose only reference is the `push offset` ahead of `CreateThread`; the
  game's first worker thread faulted. POD and Hellbender catalogs unchanged.
  (#13)
- `disasm32.py`'s prologue scan starts a hot-patchable function at its
  `mov edi, edi` (8B FF), not two bytes in at `push ebp`. MSVC /hotpatch code
  (D3DX, the CRT, most Microsoft libraries) was split two bytes into every
  such function. The Movies: 2,048 of 3,083 framed functions; split entries
  6,582 -> 4,536, exact function ends 87.7% -> 91.2%. (#12)
- `lift32`: `push`/`pop` of a segment register moves esp by 4 in 32-bit code
  (2 only with a 66h prefix); `add` publishes CF, so `add`/`adc` chains carry
  right; `fild`/`fistp qword` are exact, the x87 stack shadowing an int64 per
  slot (`g_st_i64`).
- `generate`: static flag state no longer crosses a branch target.
- `recomp_types.h`: an unresolved `RECOMP_ICALL` no longer pops a return
  address it never pushed (Nocturne's CRT init lost its saved registers and
  skipped ~90 static constructors).
  difftest: 186/197 match, 11 known divergences, 0 failures.
- `lift32`: one-operand `mul`, `imul`, `div` and `idiv` at 8 and 16 bits use AX
  and DX:AX. Every width was lifted as the 32-bit EDX:EAX form, so `div cl`
  overwrote EDX. One-operand `mul`/`imul` now set CF and OF; signed
  `INT_MIN / -1` takes the divide-by-zero path instead of C undefined behavior.
  (`lift32_cpu` already had this right.) Eight difftest cases: 183/195 match,
  12 known divergences, 0 failures.

From #8. Found running SimCity 2000
recompiled: its simulation hung in the CRT's `strstr`.
- `lift32`: a `rep`/`repe`/`repne` `cmps` or `scas` with ECX = 0 leaves the flags
  as they were. It set them to "equal", so `strstr` never saw the end of its
  haystack and looped forever. The jcc after a rep compare now reads the lazy
  flag state instead of assuming a compare wrote it. Two difftest cases:
  177/189 match, 12 known divergences, 0 failures.

From #4. Found running Gunman Chronicles (MSVC 6 CRT, Quake-lineage software renderer)
fully recompiled; each is generic x86 semantics or code generation. Each fix
has a difftest case against Unicorn: 175/187 match, 12 known divergences,
0 failures.
- `sahf` loads SF ZF AF PF CF from `ah` (it was a comment), and `fprem` reports
  C2 clear: the CRT `fmod` loop `fprem; fnstsw ax; sahf; jp` spun forever.
- `fxam` and `xlatb` lifted; the CRT math functions classify with them.
- `frndint` rounds by the control word (it truncated, so `floor`/`ceil` did).
- `fld`/`fstp` of 80-bit operands convert for real (they pushed 0.0 / dropped
  the value); `fsin`/`fcos`/`fsincos`/`fptan` clear C2.
- Flags survive `ret`: every `ret` publishes the lazy flag state and every call
  reloads it (`RECOMP_FLAGS_OUT/IN`), so a caller's `je` after a helper that
  returns ZF reads the helper's flags. Weak globals in `recomp_types.h`, so no
  project runtime needs a change.
- `inc`/`dec` keep CF; `bt; jae` no longer inverted; memory `bt*` address the
  bit string; `lock`-prefixed forms lift; `fist`/`fistp` round by the control
  word; patched immediates/displacements apply on every read.
- x87 compares report unordered (NaN) as C3=C2=C0; `repe cmps; sbb` reads the
  real CF; PF of narrow results is taken from the low byte.
- `generate.py`: a body can hold code below its entry (a `goto` to the entry
  comes first); `push label; jmp func` lifts as a call returning to `label`;
  a body that runs off its end falls through as a tail call.

