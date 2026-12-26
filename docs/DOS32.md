# dos32: running a lifted DOS-extender program

`runtime/dos32/` is the host for 32-bit DOS programs that ran under a DOS
extender (DOS/4GW and its kin). The front end is `tools/le/le_parse.py`; the
lifter runs with `Lifter(dos=True)`. Theme Park (Bullfrog, 1994) was the first
title through it; Syndicate, X-COM (UFO) and Gabriel Knight are others.

Read this if you are lifting such a program. The API itself is in
[`dos32.h`](../runtime/dos32/dos32.h), with a comment on every field and hook. What
it can't do is under [Ceilings](#ceilings).

## The pipeline

```
MAIN.EXE (MZ + LE)
  le_parse.py --base 0x400000 --pe out.exe --seeds seeds.json
  disasm32.py out.exe --full --seed-functions seeds.json
  lift32 Lifter(dos=True, call_pop=...)    # the game's run_lift.py drives this
  link with runtime/dos32/dos32.c + the image as a C array
```

The relocated image goes into the build as data (the game's `run_lift.py`
writes it next to the lifted C), and `dos32_run` copies it into guest memory.

## Flat basic blocks

For a single executable object, pass the relocated bytes, linear base, exclusive
code end and entry points to `tools/disasm/blocks32.discover`. Include indirect
targets from the loader, jump tables, interrupt vectors and callbacks. The result
maps each linear start to its instructions, including a separate continuation
after each returning call. The decoder follows direct branches and preserves
overlapping instruction streams. It raises on invalid targets or incomplete
decoding.

Pass `noreturn_calls={site, ...}` for verified linear addresses of CALL
instructions with no fall-through. For example, a callee can pop the address
of an inline data table. Discovery follows the callee and still accepts
independent roots after the call. The lifter pushes the original return
address. A missing or mistyped site fails discovery.

For unoptimized Watcom code, add candidates from
`blocks32.watcom_frames(image, base, end)` to the roots. Limit the search
to a known range of procedures with stack frames. Use
`blocks32.interrupt_stubs(image, base, start, stride=3)` for an int386
table with 256 INT/RET stubs. Set the stride to four for padded stubs.

After discovery, `blocks32.audit_switch_tables(image, base, end, blocks)`
checks a region where only zero fill and aligned switch tables should remain
between blocks. Each table entry must point to a block start. Pass
`table_starts={gap_address: first_pointer}` for tables with a known prefix
or `skip={gap_address}` for a known data gap. Use linear addresses throughout.

For a verified code span with isolated loop tails, pass the exclusive
upper bound as `loop_tails_until` to `blocks32.discover`. Between an
unconditional jump and the next known instruction, every byte in a gap
must belong to a short or near jump back to an already decoded instruction.
Discovery then splits at those targets. Keep this disabled for mixed code
and data unless the caller has audited the region.

`tools/lift/step32.Step32().lift(block)` yields the C statements for one step.
Place them in a function returning the next 32-bit EIP with a local
`uint32_t next`. Keep the register, direction, arithmetic and FPU flag bindings
from `recomp_types.h` live between steps. Calls push guest return addresses.
CS and SS stay flat, including on far returns and IRETD. The host chooses the
dispatcher, scheduling and return sentinel. Run `python tools/lift/test_step32.py`
for a synthetic example.

Set `dos32_config.interrupt` for custom DOS or device services. The hook sees
the vector and a writable `dos32_regs`, including `rm` for simulated real-mode
interrupts through DPMI. Return zero to fall through to the usual host or nonzero
to use the registers as the result. `dos32_selector_limit` reports whether a
descriptor exists and optionally copies its inclusive limit. For a flat
dispatcher chaining to a saved handler, `dos32_default_vector(pc)` returns
the host interrupt number or -1 for any other address. See
`runtime/dos32/test_interrupt.c` for a standalone guest.

## Windows, Linux and macOS

`dos32.c` builds with clang-cl or MSVC on Windows and with gcc or clang on
Linux and macOS, from the same source. The Win32 it uses sits behind a short block of
POSIX stand-ins at the top: the 4 GB reservation is `mmap` with `PROT_NONE`
and `mprotect` for what is used, the locks are recursive pthread mutexes,
guest faults are `sigaction` on an alternate stack, and the time comes from
`CLOCK_MONOTONIC`. Linux file names have case and DOS names do not, so each
part of a guest path is matched to the name on disk whatever its case; `int 21h
4Eh` searches with `fnmatch`, case-blind. Theme Park's guest memory after the
same 58-second scripted run is byte for byte the same on both.

Lifted code compiled by gcc needs `-foptimize-sibling-calls` (on at `-O2`,
off at `-O1`): a guest `jmp` to another function is a C tail call, and
without the optimization every one keeps a host stack frame. The host stack
then grows for as long as the program runs, and save states refuse to load
because the host's stack depth no longer matches where they were saved.

## What the lifter does in DOS mode

`Lifter(dos=True)` turns the instructions Win32 code never uses into host
calls (`recomp_types.h`, "DOS-extender hooks"):

| Instruction | Emitted | Why |
|---|---|---|
| `int n` | `recomp_int(n)` with registers and flags published | All of DOS, DPMI and the BIOS. The handler returns EFLAGS, because DOS reports failure in CF |
| `in`/`out`, `ins*`/`outs*` | `recomp_in8/16/32`, `recomp_out*`, `recomp_ins/outs` | VGA DAC and status, PIT, PIC, keyboard |
| `cli`/`sti`/`hlt` | `recomp_cli/sti/hlt` | When an IRQ may be delivered |
| `iretd` | pop 12 bytes and return | Interrupt handlers are lifted functions |
| `mov es/fs/gs`, `pop`, `les/lfs/lgs` | `recomp_set_seg` | The host keeps each selector's base |
| `es:` override | `ES_BASE + addr` | Under DOS/4GW es is a real selector (the PSP) |
| `ret` to an address the caller did not push | dispatch there | `push x; ret` is a jump; Watcom's `int386x` jumps into a table of `int n; ret` stubs that way |
| `pushf`/`popf`, both widths | the flags word, with IF from the host (`recomp_get_if`/`recomp_set_if`) | `pushf; pop ax; cli ... push ax; popf` saves and restores interrupts |
| `call m16:32` | push cs, then call the selector's base + offset, with `CS_BASE` set to that base for the call | a driver loaded at run time runs with cs on its buffer |
| `cs:` override | `CS_BASE + addr` | 0 for the program; the driver's base inside one |

`call_pop` (any mode): a call whose target starts with `pop r32` is a jump
that hands over its return address (get-EIP, or code that patches its caller),
so the real address is pushed and control tail-jumps.

ds and ss are flat (base 0), as a Watcom flat-model program keeps them, and the
lifter does not track them. That is the main limit; see "Ceilings".

## Code loaded at run time

Some programs read code from a file into memory and call it: Sierra's SCI
interpreter loads its sound and DAC drivers (`*.DRV`) that way. Such code is
lifted ahead of time, each file at a base of its own that no guest address
uses (Gabriel Knight's `run_lift.py` uses 0x60000000 up), and the host is
given the list in `cfg.modules` (`dos32_module`: the base, the file's size
and its bytes).

A DOS read (`int 21h 3Fh`) that fills a buffer with exactly one module's bytes
records where it was loaded. From then on, a call to an address in that
buffer goes to the lifted copy (`base + address - buffer`), and so does a call
to a small offset while `CS_BASE` is the buffer, which is how such a driver
calls through its own `cs:` dispatch table. If the program loads the module
again elsewhere, or another module over it, the newest load wins.

A file the program's C library reads in pieces, or whose loader strips a header, never makes that one
read: its module has no `bytes`, and an override of the loader calls `dos32_module_at(m, address)`
(one game has ten files of compiled tile blitters that way, loaded one over another).

A driver the program's own loader lays out, rather than reading it straight
into a buffer, is lifted at the address it will run at instead. Miles' AIL/32
drivers are one-object LX "DLLs" (`A32ADLIB.DLL`, `A32SBDG.DLL`; Syndicate's
`GAMEFM.DLL` and `GAMEDG.DLL`) that the API's `DLL_load` copies to the start of
a block it allocates and fixes up there. `tools/le/ail32.py` lays a driver out
at a base the same way and finds its entries (the API's function table, and the
interrupt handlers it installs); the game's `run_lift.py` lifts it there, and
its host has `DLL_load` load it at that base (its `dest` argument, with
`DLLMEM_ALLOC` cleared) rather than in a block of its own, so the game's calls
reach the lifted code with no mapping. Pick a base in committed memory no guest
address uses: above the heap, below 256 MB (Syndicate uses 0x08000000 up).
The drivers read the CRTC's port through selector 0040h, which is the BIOS data
area here as under DOS/4GW, and the Sound Blaster driver's IRQ handler checks
the PIC's in-service register for a spurious IRQ 7 (`OCW3 0Bh`), which dos32
answers.

## Code the program writes

A program may compile its pictures into machine code at run time and call that. Nothing can lift it
ahead of time. `dos32_code_at` asks the host for a function when a call or jump lands on an address with
no lifted code; such generators write few kinds of instruction, so the host's function can carry them out
one by one from the bytes.

## Guest memory

One 4 GB reservation; guest linear address = offset into it (`g_mem_base`).
The host may be 64-bit, and no host pointer ever appears in guest memory.

| Guest address | What |
|---|---|
| `0x00000000` | environment block (base-0 selector) |
| `0x00000080` | copy of the command tail |
| `0x00000100` | PSP (selector `0x24`) |
| `0x00000400` | BIOS data area: tick count at `0x46C`, shift flags at `0x417` |
| `0x00000E00` | default interrupt handlers (dispatch addresses only; below 64K, as DOS/4GW's) |
| `0x00008000`..`0x9F000` | conventional memory, DPMI `0100h` (604 KB; below it is where DOS and the extender are) |
| `0x000A0000` | VGA window |
| image base | the LE objects (Theme Park: `0x400000`) |
| `0x01000000`..`0x05000000` | DPMI `0501h` / int 21h `48h` heap, 64 MB |
| `0xE0000000` | VESA linear frame buffer |

To reproduce a different amount of free conventional memory, set
`cfg.conv_segment` to the first paragraph available to DPMI, from
`0x0100` through `0x9EFF`. Zero keeps the default segment `0x0800`.

Why the odd low-memory layout: Watcom's startup reads the command tail with
`repe scasb` and walks the environment through ds, both of which the lifter
treats as flat, while it reads the PSP's own fields through `es:` with a real
base. Putting the environment at 0 and a copy of the tail at 0x80 makes the
flat reads land on the right bytes, and the PSP proper sits at 0x100.

The heap is capped at 64 MB: Theme Park allocates every 16 MB block DPMI will
give it at start, and a DOS-era program has no use for more.

## Interrupts

The guest runs on one host thread. An IRQ is delivered only where lifted code
calls into the host: every loop back-edge (`RECOMP_BACKEDGE`, every 256th with
`RECOMP_YIELD_EVERY=256u`), every `int`, every port read, `sti`, `hlt`. The
host saves every register, flag, segment base and the x87 stack, pushes EFLAGS,
CS and a dummy return address as the CPU would, calls the handler, and restores.
That grain is coarser than hardware's and is what makes it safe.

- Timer: the PIT rate the program programs (port 43h/40h); IRQ 0 goes to
  vector 8 if hooked, else 1Ch. Falling behind drops ticks rather than
  delivering a storm.
- Keyboard: scancodes go to the program's IRQ 1 handler if it hooked vector 9,
  else into the BIOS buffer for int 16h and DOS input.
- Mouse: int 33h, including the `0Ch` event handler. `dos32_mouse` is an
  absolute pointer: the window position maps onto the range the program set
  with `07h`/`08h`, or, with `cfg.mouse_confine`, is kept inside it, for a game that holds
  the pointer in part of the screen that way. Function `31h` returns those bounds.
  `dos32_mouse_move` is relative, as a real driver moves:
  from wherever the cursor is, including where the program put it with `04h`,
  and on past the edge of the window. A game that reads motion and puts the
  cursor back itself (Theme Park) needs it; the host captures the pointer to
  feed it.
- Joysticks: `dos32_joystick` gives a stick's place and buttons, and the game port (201h) answers
  as two analog sticks do: a write starts the axes' one-shots (24 us to 1.12 ms), and the program
  times them. In its timer's handler they are timed by when the tick was due, so a program that
  samples on its ticks reads right on a busy host. The BIOS's joystick calls (int 15h `84h`) are
  not answered.

## The CD drive

D: is MSCDEX's one drive. Its files are the game folder's, like every drive's, unless the host
sets `cfg.cd`: then D: is that folder, read-only, and the rest stays the game's own.
`cfg.cd_label` is the disc's volume label, for a game that checks it (`int 21h` 4Eh with CX=8).
`dos32_cd_volume` hands the host the volume the program sets for the disc's music.

A program can also read the disc by sector: a file's directory entry (int 2Fh `150Fh`), then the
device's read (request `80h`). There is no disc image behind it, so each file asked for gets sectors
of its own, in the order asked; only those sectors read, and the volume descriptors do not.

## Sound

Two ways, by what the program does:

- **It calls a sound library** (the Miles Sound System, HMI SOS): the host answers the
  library's API, `mss.c` (Miles' digital API; `mss_selftest.c`) and `mss_xmidi.c` (its XMIDI music, on an
  emulated OPL3), mapped in `run_lift.py` OVERRIDES. The library's real-mode drivers never run.
- **It drives the card itself, or through drivers lifted with it** (X-COM's own sound code;
  Sierra's SCI drivers, `ADL.DRV` and `DACBLAST.DRV`; Miles' AIL/32 drivers, see "Code loaded
  at run time"): `sb.c` puts a Sound Blaster Pro or 16 on
  the bus. Its DSP plays 8-bit DMA (single-cycle, auto-init, high-speed and the SB16's 8-bit
  commands) through the 8237's channels 0-3 and, on the 16, 16-bit DMA through 5-7.
  It also decodes Creative 4-bit ADPCM. Command 75h starts with a reference byte,
  and 74h continues the previous predictor and scale. Each compressed byte plays
  high nibble first. The IRQ follows the last low nibble. Its FM chip, an OPL3
  on ymfm (OPL2 programs see an OPL2's registers), answers at 388h-38Bh, base+0..3 and
  base+8..9. A host links `sb.c`, `opl3.cpp` and ymfm, opens the mixer and calls
  `sb_init(port, irq, dma)` with what the program expects (its setup file, or a driver's
  defaults), or `sb16_init(port, irq, dma, dma16)` for a Sound Blaster 16 (DSP 4.05; `H5 T6` in
  `BLASTER`). `sb_selftest.c` checks both.
  Short auto-init blocks follow the guest clock. For other blocks the interrupt
  follows the last sample pulled by the mixer. FM writes are stamped and played at their place in
  the mix, a block late. `SB_LOG=1` traces the DSP's commands, the interrupts and the FM
  writes a second (`2`: every FM write).

With no sound device (`--headless`, a muted run), `audio_pump(wav)` pulls the mix at the
clock's pace, so a card's blocks still end and a program waiting on them goes on; given a
path, it writes the mix as a WAV.

## Video

Mode 13h reads the window at `0xA0000`. VESA 640x400 to 1024x768 at 8 bpp,
banked (the 64 KB window swaps with a host copy on a bank switch) or linear.
INT 10h AX=4F06h sets the logical scanline length in pixels (BL=0) or
bytes (BL=2). Both units coincide at 8 bpp. BL=1 queries the current pitch
and BL=3 queries the maximum that fits a visible frame in VRAM. A mode
change resets the pitch to the visible width. The window size and mouse
coordinates stay in visible pixels even when rows have padding.
`dos32_frame` renders the current screen through the DAC for the host.
`dos32_palette` gives the colors it used, for a host that shows more of the
program's own picture than the program does.

A mode 13h program that turns chain-4 off (mode X) gets the picture it sets in the
CRTC: its size (320x240, 256x224...), start address and pitch, its retrace rate from the
CRTC totals and the dot clock, the split screen (Line Compare), and pel panning (written
once the retrace has begun, as by programs that scroll by the pixel, it is waited for).
Take the picture from `dos32_on_retrace`, on the guest's thread: from another one it can
catch a frame with some planes drawn.

To render mode 12h through VGA latches, set `dos32_config.planar_vga = 1`,
define `RECOMP_DOS32_VGA` before including `recomp_types.h` and give
`Step32` a `vga_byte(instruction, memory_operand)` predicate. Select the
byte MOV, MOVZX and MOVSX sites that can access the video aperture. The
runtime handles ordinary RAM at those sites too. REP MOVS with either
endpoint in the aperture also goes through the latches. Unselected accesses,
wide stores and STOS still use flat memory. Audit the drawing routines
before enabling this option.

A read loads all four plane bytes and returns the selected plane or the
colour comparison mask. Writes combine the CPU data or set/reset value
with the latches under the bit and plane masks. The frame reader uses
the planes directly. Opted-in snapshots include the four latch bytes.

## Time

For a replay recorded with different counter timing, `cfg.pit_read` supplies
each port 40h byte given guest seconds, the divisor and whether this is the
second read in a pair. It leaves IRQ scheduling alone. With no callback,
counter 0 uses the normal low-byte-first latch.

Guest time drives the PIT, the BIOS tick, the 70 Hz frame clock and the DOS
clock (int 21h `2Ah`/`2Ch` return start time plus guest time).

- `dos32_speed` scales guest time against real time.
- `dos32_virtual_clock`: guest time moves only by `dos32_advance`, plus a fixed
  sliver per read so a program spinning on the tick count still sees it move.
  A headless run is then the same run every time, and runs as fast as the host
  can. `dos32_idle` waits real time (or advances virtual time) while still
  delivering interrupts: how a host paces a program that ran flat out.
  The Sound Blaster follows it: its blocks play, and end, on the program's
  thread as guest time passes (the host leaves out `audio_pump`). `dos32_time`
  is the time without moving it.

DOS-era programs often have no frame limiter at all. Theme Park counts every
timeout in frames and paces nothing, so natively its name prompt timed out in
a fraction of a second. The host has to choose where to pace; Theme Park does it
on its per-frame input poll.

- `DOS32_EPOCH=<unix seconds>` (environment) pins the start time the DOS
  clock counts from, so a program that seeds its random numbers from the clock
  makes the same choices every run (UFO's manual-check page).
- `dos32_kbhit_idle`: seconds each keyboard poll (int 21h `0Bh`) takes. UFO's
  Geoscape steps game time between polls and nothing else; without it a day
  went by in seconds.
- The CMOS clock (int 1Ah `02h`/`04h`, BCD) reads the same guest clock; DOS
  set date/time (int 21h `2Bh`/`2Dh`) is accepted and ignored. UFO waits for
  the CMOS second to turn over at exit.

## Save states

`dos32_state_save(path, where)` writes the whole machine to a file, and
`dos32_state_load` puts it back. That covers:

- the registers and FPU;
- the selector, vector, heap and conventional-memory tables;
- the PIC, PIT, VGA and DAC state;
- the mouse driver;
- memory up to the top of the heap, plus video memory, leaving out all-zero
  pages (about 8 MB for Theme Park, which grabs 64 MB).

Some host-side state is not restored. Guest time runs on, the input queues
start empty, and open files stay as they are now.

Lifted code runs on the host's own call stack, so a state can only load where
it was saved. A host calls both functions from one function of a hook the
program calls every frame. The load checks the hook (`where`), the host
stack's depth below `dos32_run`, and the guest stack pointer; if any differs,
it refuses with -2 and changes nothing. For Theme Park that means a state saved
in a park loads in a park, in this run or a later one, but not from the main
menu, and not into a different build.

## One program after another

DOS ran a game's programs one after the other from a batch file (Theme Park's
opening film, INTRO.EXE, then the game). A host can do the same in one
process: link both lifts (one of them with its symbols renamed, as Theme
Park's `run_lift.py --intro` does), pass the second program's dispatch table
in `cfg.dispatch` / `cfg.dispatch_count`, and call `dos32_run` again when the
first returns. The second run starts on a fresh machine: the save state's
variables back at their power-on values, guest memory released and reserved
again, files closed. Guest time runs on, so a host's frame clock never steps
back, and the window can stay up throughout.

The DOS device handles 3 and 4 (AUX, PRN) read nothing, swallow writes and
seek to 0: the host has no such files, and the MSVC CRT aborts the process on
an fd it never opened. A Watcom program's exit flushes every stream.

## Debugging

- `cfg.log`: every `int` (except the noisy mouse and keyboard ones), file opens,
  vector installs, DPMI allocations, and port read counts at exit.
- Anything unhandled is reported once, always: `dos32: unhandled int 21h 0x44 ...`.
- A guest fault prints the guest address, the lifted function, the registers,
  the last indirect calls and the top of the guest stack.
- `DOS32_BREAK=addr` (Windows): a hardware write watchpoint on a guest word.
  Each write logs the lifted function and the value. This found Theme Park's attract-mode
  timeout in one run:

  ```
  dos32: write 004C6652 = 0050 in sub_0040A836 (esp 004D2258, ret 00003D80)
  dos32: write 004C6652 = 0000 in sub_0044B55A (esp 004D2230, ret 004D2244)
  ```

## Ceilings

Deliberate shortcuts, each with what would lift it:

- ds is assumed flat. A program that loads ds with a non-zero-based selector
  and reads through it needs ds tracked in the lifter.
- The environment must fit in 128 bytes (the low-memory trick above).
- Save states keep the files that are open at load time, not the ones open at
  save time. That is fine for a game that keeps no files open between frames;
  otherwise record each handle's path and position and reopen them.
- Implicit es (`stos`, `movs` destination) is flat; only explicit `es:` has a base.
- No planar EGA.
- Mode X and default mode 12h use a flat plane window. Multi-plane writes
  of unchanged bytes are ambiguous in this representation. Mode 12h can
  opt into explicit accesses as described above.
- Sound hardware on the bus only with `sb.c` (a Sound Blaster Pro or 16 and its FM
  chip); otherwise the Sound Blaster, MPU-401 and AdLib ports read 0xFF. No
  MPU-401 or Gravis. A program that calls a sound library is
  better answered at the library's API (Sound, above).
- No real-mode code of its own: DPMI `0300h` runs the host's own int handlers in
  real-mode form. When a resident real-mode program is part of the game (a sound
  driver behind an interrupt), lift it with lift16, run it on a CPU over
  `dos32_mem(0)` and set `dos32_on_real_int`; it calls DOS with `dos32_real_int`.
  `0301h`/`0302h` far calls are reported, not run.
