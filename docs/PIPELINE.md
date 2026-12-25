# The Static Recompilation Pipeline

Detailed documentation of each phase, what tools to use, and what to expect.

---

## Phase 0: Reconnaissance

**Goal**: Understand what the binary is before you touch it.

**Tools**:
- `tools/pe/pe_analyze.py` -- PE header analysis, sections, imports, exports, hashes
- `tools/pe/extract_imports.py` -- Detailed import table extraction across modules
- `tools/pe/delay_imports.py` -- Delay-loaded import table (the easy-to-miss deps)
- `tools/pe/analyze_sections.py` -- Per-section entropy + SafeDisc/SecuROM/packer detection
- `tools/pe/catalog.py` -- Recursively catalog/categorize every PE in an install tree,
  and identify the ones that are not PE (NE, LE/LX, plain-MZ DOS) rather than
  reporting them as broken -- each is named and routed to the front end that reads it

**What you learn**:

| Question | Where to Look |
|----------|---------------|
| When was it compiled? | PE timestamp (`TimeDateStamp`) |
| What compiler? | Linker version, rich header, CRT imports |
| Image base? | `ImageBase` field (fixed = no ASLR) |
| Has relocations? | `.reloc` section presence, reloc data directory |
| DRM? | Section names (UPX0, .mackt, .sforce), unusual entry points |
| Dependencies? | Import table -- this is your shimming TODO list |
| What it exports? | Export table -- DLL interface contracts |

**Output**: `pe_analysis.json` -- machine-readable binary metadata used by all downstream tools.

**Time**: 10 minutes per binary. Do this first, always.

---

## Phase 1: Disassembly

**Goal**: Turn bytes into structured instruction data with function boundaries.

### 32-bit (PE32 / Win32)

**Tool**: `tools/disasm/disasm32.py`

Uses Capstone disassembly engine with recursive descent:
1. Seed from the entry point and every direct `rel32` branch target -- both
   `call` (`E8`) **and `jmp` (`E9`)**. The `jmp` half is not optional: an
   optimising compiler turns `call f; ret` into `jmp f`, and a method that is
   only ever tail-called is named by no CALL anywhere in the image. Measured
   against a linker map, seeding `E8` alone missed 7,331 real functions.
2. Detect function prologues (`push ebp; mov ebp, esp` = `55 8B EC`)
3. Recursive descent from each entry point, to a fixpoint -- newly decoded code
   yields new branch targets, which yield more code
4. Scan non-code sections for function pointers that exist only in data
   (vtables, callback tables, handler arrays). Unaligned on purpose; packed
   struct arrays put them at odd addresses
5. Build basic blocks with successor addresses, group blocks into functions

**Output**: JSON with all discovered functions, their addresses, instruction counts, and basic block structure.

**Then score it.** See Phase 1b -- a catalog nobody scored is a catalog nobody
knows the shape of.

### 16-bit (MZ / DOS)

**Tools**: `tools/disasm/decode16.py` + `tools/disasm/analyze.py`

Two-step process because 16-bit code has complications:
1. **decode16.py** -- Table-driven 8086/80186 decoder. Handles segment:offset addressing, overlay modules (INT 3Fh), and all MSC 5.x code generation patterns.
2. **analyze.py** -- Function boundary detection using MSC prologue/epilogue patterns, near/far call resolution, overlay segment mapping.
3. **largemodel16.py** (Borland/large model only, a library rather than a
   CLI) -- `detect_code_end()` finds where prologue-driven code stops and the
   DGROUP initialized-data segment begins, which `analyze.py` otherwise decodes
   as one bogus multi-KB function; `build_call_graph()` resolves the far calls
   (`9A seg:off`) that `analyze.py` records as unconnected tuples, turning a
   graph with hundreds of false roots into a usable one.

**Output**: Symbol table (TOML) + decoded instruction stream.

### 16-bit Windows / OS-2 (NE)

**Tools**: `tools/ne/ne_parse.py` -> `tools/ne/ne_decode.py` -> `tools/ne/ne_xref.py`

The "New Executable" format is segmented and relocatable, unlike flat DOS MZ
images, so it needs its own front end:
1. **ne_parse.py** -- segment table, per-segment relocations, entry table, import/name tables.
2. **ne_decode.py** -- NE-aware 16-bit disassembly; resolves relocations so far calls and imports are annotated inline (builds on `decode16.py` + `disasm/fpu_decode.py`).
3. **ne_xref.py** -- segment-level call graph, clustering, and per-segment import usage.

For data-in-code accuracy, export a code map from IDA (`tools/ida/ida_export.py`)
and pass it via `ne_decode.py --ida-json`. See `tools/ne/README.md`.

**Output**: Annotated per-segment disassembly + segment call graph.

### Helper: lightweight call graph

`tools/disasm/callgraph.py` scans a 32-bit PE for direct `E8`/`E9` edges with no
Ghidra/IDA needed -- answers "who calls X" / "what's hot", and (with a
`ghidra/DumpBounds.java` CSV) builds a function-level graph and finds leaf
functions for differential testing.

---

## Phase 1b: Score the recovery

**Goal**: find out how wrong the catalog is *before* lifting 400,000 lines from it.

**Tool**: `tools/disasm/score_recovery.py`

```bash
python tools/disasm/score_recovery.py --reference ida_funcs.json                                       --candidate functions.json
```

Recursive descent reports how many functions it found. It cannot report how
many of them are real. Scoring against a reference -- a linker map, a PDB
export, or IDA -- gives precision and recall on function *start addresses*, and
splits the false positives into the two defects that both read as "false
positive" but need opposite fixes:

| Kind | Means | Costs you |
|------|-------|-----------|
| **split** | The address lands *inside* a function the reference knows | One function entered twice; duplicated code in the lift |
| **invented** | The address lands outside every known function | Data decoded as code; lifts to garbage |

Telling them apart needs function *ranges*, so a reference that carries end
addresses (IDA, a PDB) gets the better breakdown. Get one from IDA headless in
about a minute with `tools/ida/ida_funcs.py`.

**A reference is only ground truth if it came from symbols.** Otherwise it is a
second opinion, and a disagreement means one of the two is wrong -- go look at
which before quoting the number.

This phase is new, and it exists because it was skipped for years. The first
time anyone ran it, it found the disassembler missing 7,331 functions.

---

## Phase 2: Classification

**Goal**: Separate code you need to reverse-engineer from code you can get from public sources.

**Tools**:
- `tools/classify/classify_functions.py` -- Basic name-based classification
- `tools/classify/combined_classify.py` -- Multi-signal 4-pass classifier (recommended)
- `tools/classify/deep_classify.py` -- String reference deep analysis
- `tools/classify/resolve_stubs.py` -- Symbol resolution for CRT/library functions

### The Four Passes (combined_classify.py)

1. **Name-based**: Match function names against known SDK/library names
2. **String references**: Match string constants used by each function against known SDK strings
3. **Call graph propagation**: Functions that only call SDK functions are likely SDK code
4. **Address clustering**: Functions from the same source file are compiled adjacent in the binary

### Typical Results

A snapshot from three projects, to show the *shape* rather than to be current.
Live counts are in the [README table](../README.md#the-projects-that-built-this).

| Project | Total Functions | SDK/Library | Custom | Unknown |
|---------|----------------|-------------|--------|---------|
| Gunman Chronicles | 3,990 | 3,131 (78%) | 499 (13%) | 360 (9%) |
| X-Wing Alliance | 2,701 | ~400 (15%) | ~2,300 (85%) | ~0 |
| Civilization 1991 | 482 | ~130 (27%) | ~352 (73%) | ~0 |

The ratio depends heavily on whether the game uses a public engine/SDK.

---

## Phase 3: Lifting (x86 -> C)

**Goal**: Generate compilable C code that is functionally equivalent to the original binary.

### 32-bit Lifter (`tools/lift/lift32.py`)

**Architecture**:
- Global register model: `g_eax`, `g_ecx`, `g_edx`, `g_ebx`, `g_esi`, `g_edi`, `g_esp`
- Memory access via VA translation: `MEM32(addr)` = `*(uint32_t*)(addr + g_mem_base)`
- Pattern-matched condition codes: flag-setter -> flag-consumer = semantic condition
- FPU stack simulation: `_st[8]` array with `fp_push`/`fp_pop`

**Instruction Coverage**: All common x86-32 instructions:
- Arithmetic: mov, add, sub, imul, idiv, xor, or, and, neg, not, shl, shr, sar, rol, ror
- Control: jmp, jcc (all conditions), call, ret, loop
- Stack: push, pop, pushad, popad, enter, leave
- FPU: fld, fst, fadd, fsub, fmul, fdiv, fcom, fsqrt, fsin, fcos, fpatan, fyl2x
- String: rep movsb/d, rep stosb/d, rep cmpsb/d, rep scasb/d
- System: cpuid, rdtsc, int3, in, out (stubbed)

### Every vtable slot is a function entry

Union the vtable slot addresses into the function list before lifting. The
disassembler's recovery will not find all of them, and the ones it misses are
the ones that break a C++ target.

MSVC's virtual-inheritance adjustor thunks are the case that matters:

```
00762820  sub ecx, dword ptr [ecx - 4]     ; apply the vtordisp
00762823  jmp 0x761880                     ; the real method
```

Eight bytes, nothing calls them, nothing falls through into them -- so no
recovery pass names one, "lift everything" does not lift one, and the runtime
answers the slot with `ICALL: unresolved VA` and sets `eax = 0`. That zero is
then an ordinary null return value, and the fault lands hundreds of
instructions later in whatever took it as an object. On Force Commander 130 of
5,682 vtable slots were uncatalogued, and the two the run actually reached were
both adjustor thunks.

Give injected entries a TIGHT bound -- the next known entry above, capped at a
few hundred bytes. Handing them the end of `.text` like a normal seed gives the
extent walk the whole section to descend through, and the lift hangs on its
first chunk.

**Pipeline Orchestrator** (`tools/lift/translator.py`):
1. Load PE analysis
2. Discover functions via disassembler
3. Lift each function to C
4. Split output into chunks (max 1000 functions per file)
5. Generate forward declarations header
6. Generate dispatch table (sorted by address for binary search)

**Fast Generator** (`tools/lift/generate.py`):
Alternative linear-sweep approach when recursive descent is too slow or gets confused. Trades accuracy for speed.

**Flags nobody reads** (`tools/lift/flags_plan.py`, optional):
Generated code writes the flags out at every call and return, because a function
may be read for them. This pass follows the whole program and drops the writes
nobody can read. Give it every module you lift: all the gen directories, and a
`--pe` for each image. It edits the gen in place, so run it on a fresh lift:

```bash
python tools/lift/flags_plan.py src/recomp/gen --pe game.exe                # what it can prove
python tools/lift/flags_plan.py src/recomp/gen --pe game.exe --trust-abi    # and what it assumes
```

`--trust-abi` assumes that no flags cross an indirect call. Compilers keep to
that; hand-written assembly may not, and then a branch goes the wrong way with
no error. So before shipping, build that gen once with `-DRECOMP_FLAGS_CHECK`,
run as much of the program as you can, and look for
`FLAGS: dropped flags read in sub_XXXXXXXX` on stderr. For each, lift afresh and
name the function whose flags were wanted with `--keep`. A clean run speaks only
for the code that ran. Do not define `RECOMP_FLAGS_CHECK` in the build you ship.

With `--trust-abi`, a lifted Borland C++ compiler ran 7-8% faster (x86), and nine
small loops 0-9% (x86-64 and arm64); a game drawing through a GPU may show
nothing. Without it the gain has not been measured. The idea is
[@ostoich](https://github.com/ostoich)'s (#290).

### 16-bit Lifter (`tools/lift/lift16.py`)

**Architecture**:
- CPU state struct: all registers including segment registers and flags
- Segment:offset memory model with proper translation
- Port I/O dispatch for timer/VGA/keyboard
- DOS INT handler integration

### DOS basic blocks with guest return addresses

For programs that switch stacks or return across function boundaries, a
dispatcher can run one compiled block at a time. Add `tools/disasm` and
`tools/lift` to the Python import path. Given MZ bytes and a load segment,
the driver can start with the DOS entry point.

```python
from analyze import load_mz
from blocks16 import discover
from step16 import lift_blocks

image, ss, sp, cs, ip = load_mz(exe, base)
code, heads = discover("resident", base, image, [(cs, ip)])
for segment, offset, body in lift_blocks(code, heads, interrupt="int_handler"):
    emit_case(segment, offset, body)
```

The MZ image already includes relocations and excludes appended overlays.
For a chain of page-aligned MZ overlays, `analyze.load_mz_overlays(raw, base)`
skips the resident image and yields each relocated image and its relocation
sites. Each header must follow the preceding module at the next 512-byte
boundary. The relocation factor can differ from the segment the port
assigns for static dispatch. For six-byte Microsoft LINK interrupt stubs,
`analyze.link_overlay_stubs(image, start, count, bias_table=..., number_table=...)`
reads the resident image and yields the stub offset, overlay number and IP.
Supply image-relative offsets for the stubs and the two word tables.
For consecutive one-based overlay numbers, use
`analyze.link_mz_overlays(raw, base, image, overlay_seg, start, count, bias_table=..., number_table=...)`.
It assigns paragraph-aligned segments, starting at `overlay_seg`, and
returns a separate analysis image with far jumps and a list of stub roots.
When the table refers to MZ header numbers instead of file order, add
`header_numbers=True`. This accepts gaps and out-of-order numbers and
rejects zero, duplicate or missing overlay IDs.
The original image stays intact for guest RAM. Pass `on_overlay(part, sites)`
to scan the relocated bytes and relocation sites of each overlay for callbacks.

For flat COM programs, `analyze.load_com(raw, base)` returns the same
five fields as `load_mz`.
It reserves a zeroed 256-byte PSP at the start of the image and assumes
a full segment of memory with SP at FFFEh. The host fills in the PSP.
When the entry point is known, `analyze.load_dos(raw, base, entry=(cs, ip))`
checks the relocated entry point and returns only the image, SS and SP.
Pass `com=True` for a flat COM.
For unpacked code, pass the relocated bytes directly to `discover`.

Add interrupt handlers and callbacks to the roots. For a known callback
region, `analyze.mz_far_pointers(exe, image, start, end)` yields CS:IP pairs
whose four bytes fit within `image[start:end]` and whose segment words
have MZ relocation entries. Choose the bounds carefully because ordinary
data pointers also have relocations. For callbacks passed as arguments,
`analyze.mz_pushed_far_pointers(exe, image, callees)` recognizes a relocated
PUSH segment followed by PUSH offset and a direct far CALL. Supply the
loaded (CS, IP) pairs of known callback consumers in `callees`.
`blocks16.near_table` reads near pointers from fixed-size records.
For tables at segment-relative addresses, use
`blocks16.near_tables(image, base, tables)`. Each description is
`(target_cs, table_seg, offset[, count[, stride]])`. A single callback
needs only the first three fields. The default stride is two bytes.
The reader checks the table against both the image and the 64 KiB
source segment. The resulting roots retain the supplied target CS.

When an unpacker supplies the relocation sites, pass image-relative
offsets of the relocated segment words to
`analyze.relocated_far_pointers(image, sites, start, end)`. It yields
`(pointer_offset, (cs, ip))` for each complete 16:16 pointer in the
half-open range. In a known 16-bit code region,
`analyze.relocated_far_calls(image, sites, start, end)` looks for a
preceding 9Ah within the range and yields the opcode offset and target.
Both offsets are relative to the image. Restrict the range to avoid
mistaking data for calls.

`analyze.relocated_far_tables(image, sites, start, end, min_count=n)`
groups adjacent pointers into runs of at least `n` entries. Each result
contains the first pointer's byte offset and all targets in table order.
`analyze.relocated_far_immediates(image, sites)` yields
`(segment_word_offset, form, (cs, ip))` for pairs of PUSH immediates
(`push`), MOV AX followed by MOV DX (`ax_dx`) and adjacent word stores
with matching disp8 addressing modes (`store`). Filter candidates using
the program's memory layout before adding code roots.

For a program that runs its own 8087 emulator, pass `emu87_ints=True`
to `discover`. This selects the decoder mode for this image. For INT
34h through 3Ch and the Borland INT 3Eh shortcut, `lift_blocks` calls
the supplied interrupt handler with IP immediately after the vector
byte. The guest emulator reads the inline operands there and advances
the saved IP. Discovery starts the next block after those operands.
INT 3Dh is treated as WAIT. Supply the emulator entry points as roots.
For code outside guest RAM, the replacement hook can return
`step16.staged_emu87(inst, seg, ret_ip, interrupt="trap")` on instructions
with `inst.emu87_operand_ip is not None`. Add a compiled RETF at
`(seg, ret_ip)` to the roots. Reserve enough writable bytes immediately
before it for the longest such instruction. The emulator reads the staged
operands and returns to the RETF, which resumes the original code.

For direct calls to immutable `CALL r16 / RET` or `CALL r16 / RETF` thunks,
pass `register_thunks=True` to `discover`. If the preceding instruction
loads that register with an immediate offset, discovery adds a near
callback in the thunk's code segment. Supply table and memory-loaded
callbacks separately.

Use the `indirect` callback for computed targets. For a compiler switch
that checks AX and jumps through CS:[BX+disp], call
`blocks16.ax_switch_count(image, base, inst)` inside the callback. It
returns an entry count for the recognized guard sequence or `None` for
an unknown pattern. For a doubled index, the comparison accepts both
the accumulator form of CMP AX,imm16 and the sign-extended CMP AX,imm8
form with a maximum from 0 to 127. The default branch can use short JA,
386 near JA (rel16) or JBE over a near JMP. The index may use SHL AX,1 or ADD AX,AX. ADD AX,DX
requires MOV AX,DX immediately before the comparison. For a shifted index,
the helper also recognizes TEST AL followed by JNZ, MOV CL,n, SHR AX,CL,
CMP AX,max, JA and XCHG AX,BX. The mask must test the low n+1 bits and
both branches must skip to the same default. The resulting AX is an even
byte offset, so an inclusive maximum of 6 covers four words. The caller
supplies the table location to `near_table`.

`blocks16.bx_switch_targets(image, base, cs, inst)` combines guard
recognition and a segment-bounded table read. Direct BX switches can use
an unsigned guard after `CMP BX,imm8` or `CMP BX,imm16`, or a dense low-bit
mask in `AND BX,imm8`. Each form doubles the word index with `SHL BX,1`
or either encoding of `ADD BX,BX` immediately before the jump.
For a comparison, the default branch can target code before the guard
or after the indexed jump. Its destination must stay in the segment
and outside the table.
For known unguarded tables pass `default_count`. Other indirect transfers
yield an empty tuple.
Enqueue each target with `add(*target)`. If the table is immutable and
absent from RAM, also call `step16.static_bx_jump(inst, targets, invalid="fail")`
in the indirect hook. This requires even BX offsets and a non-returning
`fail(CPU *)` for out-of-range indices.

For discovery alone, `blocks16.switch_targets(image, base, cs, inst)`
also follows a Borland loop over word keys followed by the same number
of near offsets. Pass a known segment with `ds=...` for DS-relative
BX tables and REPNE SCASW searches. The targets still use the caller's CS.
Keep the original indirect jump for a sparse switch. Its register points
into the keys and cannot index a zero-based array of targets directly.

If every indirect near JMP through CS must resolve to such a table, pass
`indirect=blocks16.bx_switch_hook(module, base, image)` to `discover`.
For exceptions, supply `unguarded=callback`. The callback takes the code
segment and the jump IP minus the table offset. Return the fallback entry
count for a known layout or `None`. Unresolved switches raise an error.

Pass known non-returning **call sites** as `noreturn_calls={(cs, ip), ...}`
to `discover` to avoid decoding data after a call. The call still pushes
its return address. Discovery recognizes INT 21h termination when a MOV
loads 31h or 4Ch into AH (including via AX), optionally followed by one
MOV into AL for the return code. Another path entering at MOV AL or at
the interrupt can still reach the following instruction.

When every direct call to a procedure is non-returning, pass its loaded
entry in `noreturn_targets={(cs, ip), ...}`. Discovery still visits the
callee and emits the call. This applies to direct near and far calls.
Use `noreturn_calls` for indirect calls and runtime-patched targets.

For QuickBASIC modules, pass the loaded code segments and relocated
far calls to `blocks16.quickbasic_calls`. Supply verified runtime entry
points for `ON ... GOTO` and termination. The helper collects direct
targets, reads each inline count and table in the caller's segment,
and adds the default continuation. It returns the call sites whose
return addresses must not be followed as instructions.

```python
calls = analyze.relocated_far_calls(image, sites, 0, code_end)
targets, stop = blocks16.quickbasic_calls(
    image, base, segments, calls, on_goto=[dispatcher], exits=[end_program])
code, heads = blocks16.discover(name, base, image, roots | targets, noreturn_calls=stop)
```

For known runtime-generated targets, use these helpers inside
`replace(cs, inst)`. They rewrite the decoded instruction in place.
Return `None` to keep normal discovery and lifting for that instruction.

- `blocks16.writable_far(inst)` treats a direct 16:16 CALL or JMP as an
  indirect transfer through its own pointer bytes. This handles interrupt
  chains where installation fills in a placeholder. Supply possible guest
  destinations as roots or through `indirect`, including the original
  destination if it can still be used.
- `blocks16.writable_disp16(inst)` reads a direct memory operand's trailing
  16-bit offset from CS at runtime. The operand keeps its own segment.
  Use this for instructions such as INC [disp16] or CALL CS:[disp16].
  An indexed address or a trailing immediate is unsupported.
- `blocks16.writable_interrupt(inst)` reads the vector byte of INT imm8
  from CS at runtime. The original immediate cannot terminate discovery
  because the guest can change it before invoking the interrupt.
- `blocks16.stack_interrupt(inst, vector_offset)` folds a far call through
  SS:[BP+disp] to a stack-built INT stub. The interrupt handler receives
  the byte at SS:[BP+vector_offset]. Only use this for stubs equivalent
  to invoking the interrupt and returning with the stack balanced.

For a processor probe that writes reserved FLAGS bits with POPF, return
`step16.pushf386(inst)` at the 16-bit PUSHF that reads the result.
This clears bits 3, 5 and 15 in the pushed word, leaving the internal
flags and other PUSHF sites alone.

To handle a known service called through a 16:16 memory pointer, return
`step16.host_far_call(inst, "service")` from the replacement hook.
The block sets IP to the following instruction, calls `service(cpu)`
and returns to the dispatcher. The handler implements the complete
call and return without a guest stack frame. The driver selects the
call sites and provides the handler.

For a mutable instruction, return
`step16.opcode_patch(inst, encodings, invalid="bad_opcode")` from the
replacement hook. Put the original instruction first so the helper can
check its bytes. Pass all allowed encodings as byte strings of
the same length, from one to four bytes. Include segment prefixes in every
encoding. Three-byte slots use a word and a byte read so the following
byte stays untouched. Use straight-line sequences with no branch into
the middle. With `short_branches=True` a two-byte slot may also contain a
single short JMP or Jcc. Discovery follows each taken target and the
fallthrough. For a slot spanning several original instructions, use
`step16.opcode_variants(inst.address, encodings, invalid="bad_opcode")`
and supply any taken targets as discovery roots yourself.
The lifter compiles each sequence and emits
a switch reading the current bytes from CS. Unknown values call the host's
`bad_opcode(CPU *)` with IP set to the slot.

For software floating point on a machine without an x87, a replacement
hook can return `step16.msem87_probe(image, base, inst)` at a known
MSEM87 FNINIT probe. It checks the control-word slot, delay loops and
failed comparison path, preserving the stack scratch word and CMP flags.
The slot must be ordinary RAM separate from the stack. Unrecognized
probes raise `ValueError`.

The driver supplies `emit_case`. Give each body its own C scope with a
`CPU *cpu` from `runtime/recomp16/cpu.h`, then dispatch again at the new
CS:IP. The named interrupt handler receives the CPU and vector. Calls
push real guest return addresses. Direct MOV stores through CS mark
writable immediates. Other self-modifying code needs explicit handling.

To deliver an interrupt to a guest handler, call
`cpu_interrupt16(cpu, vector, resume_ip)`. It pushes FLAGS with bit 1 set,
the current CS and the supplied IP, clears IF and TF, and loads the
target from the real-mode vector table. Use `cpu->ip` for the return IP
set by the lifter, including for inline 8087 operands. The host decides
which vectors to deliver and when to dispatch the handler.

### Differential test (`tools/lift/difftest.py`)

**Goal**: catch a wrong flag before a play session does.

Runs the same instruction bytes twice -- once through Unicorn, once through the
lifter's own output compiled as C -- and reports every architectural field the
two disagree on by name: the eight GPRs, each of the six arithmetic flags plus
DF, and every byte of guest memory either machine wrote. Cases the model
knowingly gets wrong carry a `known=` note explaining why, so a real regression
still stands out. The 16-bit model's hand-written flag logic has the same check
as a plain C file: `runtime/recomp16/cpu_selftest.c`.

---

## Phase 4: Shimming

**Goal**: Bridge the gap between the original APIs and modern equivalents.

### Win32 -> Modern (`runtime/compat/win32_compat.h`)

Categories every Win32 API call:
- **KEEP**: Still works on modern Windows (file I/O, memory, basic Win32)
- **SHIM**: Needs a thin wrapper (version queries, path redirection)
- **SDL2**: Replaced with cross-platform equivalent (windowing, input, audio)
- **STUB**: Dead functionality (CD checks, obsolete DRM, 16-bit compat)
- **CRT**: Handled by modern compiler runtime

### DOS -> Modern (`runtime/recomp16/`)

Complete DOS environment simulation:
- INT 21h: File I/O, memory management, console I/O, system info
- INT 10h: Video BIOS (mode setting, palette, character output)
- INT 16h: Keyboard BIOS
- INT 33h: Mouse driver
- Port I/O: VGA registers, PIT timer, keyboard controller

All backed by SDL2 for actual display/input.

### Anything that SENDS a message blocks on a thread that may never pump

A recompiled program's windows do not belong to the threads a native program's
would. The host makes one before the target runs; the target makes its own
from whatever host thread its worker landed on; and the host's main thread is
usually inside lifted code from the entry point until the program exits, so it
never pumps anything.

Every `SendMessage`-shaped call then becomes a deadlock waiting for a specific
thread: `UpdateWindow`, `ShowWindow`, `SetWindowPos` without
`SWP_NOSENDCHANGING`, `SetForegroundWindow`. One project hung on the very first
`Flip` the program issued because the present path called `UpdateWindow`, and
hung again later on a `ShowWindow` meant to hide a window.

`GetDC` / `BitBlt` / `ReleaseDC` on another thread's window is fine and does
not wait for anybody -- which is worth knowing, because "cross-thread GDI is
too slow" is an easy wrong conclusion to draw from a hang. Measured on the
same project: 4,400 presents in 130 s into another thread's window. If a
window needs to be visible, create it visible; if it needs to be hidden, do
not create it.

### A timer callback is a thread you already know how to run

`timeSetEvent`, `SetTimer` with a TIMERPROC, waitable-timer APC callbacks: the
callback is lifted code, and "lifted code cannot run on a host thread" is only
true until `CreateThread` is implemented. After that a timer is the same
machinery -- a host thread with its own target stack, its own simulated TIB and
its own saved machine state, claiming the global machine lock around each call
-- and returning a handle while never calling back is a silent stub in an area
where the program will not tell you it is broken. iMUSE, for one, runs its
whole music script on a 20 ms multimedia timer.

Watch the budget when you do it: a program that creates and kills its timer
four times during audio startup will leak four thread slots if each gets a
fresh stack. One stack per timer SLOT, not per timer.

### A no-op shim for a RECORDING API is not neutral

The usual rule for a shim is that doing nothing is the safe default: return
success, leave the out-parameters alone, add behaviour when something is
measured to want it. That rule breaks for any API whose contract is "from now
until I say stop, do not act on what I tell you".

Direct3D 7's state blocks are the case that taught this. Between
`BeginStateBlock` and `EndStateBlock` the runtime RECORDS state-setting calls
instead of applying them, and `ApplyStateBlock` applies the recorded set. With
all three stubbed, every state in every block was applied the instant it was
RECORDED -- and never applied again -- so the live device state at every draw
was whatever the last block to be BUILT had happened to want. The symptom was
a 3D scene drawn with a 2D overlay's blend mode and depth settings, which
looks like a renderer bug and is a shim bug.

The same shape turns up in transactions, batched updates, deferred contexts,
display lists and any "begin/end capture" pair. If a stub cannot both suppress
and replay, it is not a stub, it is a behaviour change. The fix is small --
record `(kind, args)` into an array and replay it -- and it is much smaller
than finding it later.

### Report every failed file operation, unconditionally

Failed opens are usually logged; failed directory ENUMERATIONS usually are
not, because they are noisy in the normal case of a loose-file lookup falling
back to an archive. Log them anyway, outside the verbose flag.

An empty directory and a missing one are indistinguishable to the caller, and
a program that enumerates a directory it needs, gets nothing and waits for
something that will never arrive says nothing at all about why. One
unconditional line -- `FindFirstFileA("...\Players") -> not found` -- is worth
more than the whole verbose trace it would otherwise be buried in.

### A retail install is not the disc

The installer copies and RENAMES. Assembling an install by hand from a mounted
image gets the 8.3 names out of the ISO-9660 tree (`1201-O~1.IMU`) while the
program asks for what the installer wrote (`1201 - OpeningScreen.imu`), so
read the **Joliet** tree instead: the supplementary volume descriptor at
sector 17, escape `%/@`, `%/C` or `%/E`, names in UCS-2.

And check what is missing before blaming the recompilation. One project ran
for a long time with `Resource\Music` and `Resource\Movies` simply absent --
260 MB the install step had never copied -- with the program silent about it.

### DRM Removal (`tools/drm/`)

- **SafeDisc v1**: `safedisc_dump.py` -- launch via Steam, dump decrypted .text section
- **SafeDisc v2+**: `inject_and_run.c` -- DLL injection for deeper analysis
- **General approach**: Let the DRM decrypt at runtime, capture the result
- **Compressors (PECompact 2.x, Steam2's wrapper)**: `emu_unpack.py` -- run the stub
  under Unicorn instead of Windows. Everything below the stub is mapped
  non-executable, so the first fetch from it faults at the OEP; the IAT is the
  run of GetProcAddress results the code calls through, and a new import
  directory is written pointing at it. No process, no window.

---

## Phase 5: Build & Debug

**Goal**: Get the lifted code compiling and running.

### Build Setup

Use `templates/CMakeLists.txt.template` as a starting point. Key settings:
- **No ASLR** (`/DYNAMICBASE:NO`) -- fixed addresses match original binary
- **Large stack** (8 MB) -- deep call chains in lifted code
- **Warning suppression** -- generated code is ugly but correct
- **32-bit target** (`-A Win32`) -- match original architecture

### A build that fails without saying anything

MinGW: if `cmake --build` reports `FAILED` for every object and prints **no
compiler diagnostics at all**, `<msys root>/mingw64/bin` is missing from `PATH`.
`gcc.exe` is found by absolute path and starts, but the real compiler,
`cc1.exe`, lives under `lib/gcc/...` and loads `libmpfr-6.dll` and friends from
`mingw64/bin` at run time. Without them the loader kills cc1 before it can
write to stderr, and gcc exits 1 with empty output. `-fsyntax-only` "passes"
because nothing is checked. Run `cc1.exe` directly and it says so:

```
cc1.exe: error while loading shared libraries: libmpfr-6.dll: cannot open ...
```

This is worth knowing because the failure mode is indistinguishable from a
build system problem, and because a shell that has its own unrelated
`/mingw64/bin` on `PATH` (Git Bash does) hides it completely.

### Runtime Infrastructure (`runtime/recomp32/`)

- **main.c**: Entry point, VirtualAlloc memory mapping, VEH crash handler
- **recomp_types.h**: Register globals, memory macros, condition macros, dispatch
- **recomp_trace.c/.h**: the bring-up diagnostics that hang off `RECOMP_ENTER`

### Debugging

The runtime includes:
- **VEH crash handler**: Catches access violations, dumps register state
- **ICALL trace buffer**: Ring buffer of last 32 indirect calls (invaluable for debugging dispatch failures)
- **Dispatch lookup logging**: Identifies unresolved function addresses

`recomp_trace.c` is the other half, and it is a library, not scaffolding --
every target needs the same handful of instruments and they are tedious to
rewrite. Build the generated code with `-DRECOMP_TRACE`, add the file, and
route unknown options through `recomp_trace_arg(argc, argv, i)`:

| option | what it answers |
|---|---|
| `--calltrace FILE` | what ran, in order, per thread (buffered: 9 M calls in 10 s) |
| `--firsthit LO HI` | did execution ever reach THIS subsystem, and in what order |
| `--argtrace VA` | the sequence of ids that went through one dispatcher |
| `--watch VA` | registers, stack arguments and the object under `ecx` |
| `--watchspan LO HI` | move that object window to a member at +0x234 |
| `--poison ADDR` | when did this dword change, and which shim was running |
| `--poke ADDR VAL VA` | force a flag the program cleared, once past the code that cleared it |

Two of those are worth spelling out. `--calltrace` is **buffered**: unbuffered,
so that a crash could not take the tail with it, it was slower than the code it
traced and so was never used -- the fault handler calls
`recomp_trace_flush()` instead. And `--poke` exists because a retail build can
still carry its original developers' assertion and logging machinery, gated on
a byte that startup clears from a setting nobody has; poking the byte back is
how you get the program to tell you what is wrong in its own words.

A target with a diagnostic of its own (a watch that knows a class layout) sets
`recomp_trace_extra` rather than forking the file.

### The Debug Loop

```
Build -> Run -> Crash -> Check ICALL trace -> Fix -> Repeat
```

This is where most time goes. Common issues:
1. **Missing import bridge**: Function called through IAT without a shim -> add to import table
2. **Bad memory layout**: Data at wrong address -> check section loading in main.c
3. **Unresolved indirect call**: Dispatch table miss -> add manual override or find missed function
4. **Condition code mismatch**: Lifter got a flag pattern wrong -> fix in lifter
5. **FPU stack imbalance**: Push/pop mismatch in FPU simulation -> trace through x87 instructions

---

## Phase 6: Ship

**Goal**: Native binary, modern OS, no emulation.

At this point you have:
- Compilable C code for all functions
- Working shim layer for all API calls
- Proper memory layout matching original binary
- Tested and debugged execution

The output is a standard native executable that runs on modern Windows (or Linux/macOS with the SDL2 backend). It can be extended with modern features: widescreen support, modern renderers, network play, whatever you want.

---

## Tool Reference Quick Card

| Task | Tool | Input | Output |
|------|------|-------|--------|
| PE analysis | `pe/pe_analyze.py` | `.exe`/`.dll` | JSON metadata |
| Import extraction | `pe/extract_imports.py` | `.exe`/`.dll`, or an install dir | Per-module imports + shared-API summary |
| Delay imports | `pe/delay_imports.py` | `.exe`/`.dll` | Delay-load import list |
| Section/DRM analysis | `pe/analyze_sections.py` | `.exe`/`.dll` | Entropy + protection report |
| Binary catalog | `pe/catalog.py` | Install dir | Per-binary catalog, PE + NE/LE/MZ (text/JSON) |
| stdcall stack purge | `pe/stdcall_argc.py` | Import names + SDK headers | Bytes each import pops (library) |
| NE parse | `ne/ne_parse.py` | NE binary | Segments/relocs/imports |
| NE disassembly | `ne/ne_decode.py` | NE binary | Annotated disasm |
| NE call graph | `ne/ne_xref.py` | NE binary | Segment graph / clusters |
| Win16 import shims | `ne/gen_win16_stubs.py` | NE binary + purge table | Prototypes + purging stubs |
| 32-bit disassembly | `disasm/disasm32.py` | PE binary | Function JSON |
| 16-bit decoding | `disasm/decode16.py` | MZ binary | Instruction stream |
| 16-bit analysis | `disasm/analyze.py` | MZ binary | Symbol table (TOML) |
| Large-model completion | `disasm/largemodel16.py` | An `analyze.py` analyzer | Far-call graph + code/data boundary (**library**) |
| Score a catalog | `disasm/score_recovery.py` | Reference + candidate JSON | Precision/recall, split vs invented |
| x87 FPU decode | `disasm/fpu_decode.py` | ESC opcode + ModR/M | FPU mnemonic (library) |
| Call-graph scan | `disasm/callgraph.py` | PE (+bounds CSV) | Callers/callees/leaves |
| 32-bit lifting | `lift/lift32.py` | Function JSON | C source (**library**: `from lift32 import Lifter`) |
| 32-bit lifting, CPU struct | `lift/lift32_cpu.py` | Function JSON | Reentrant C for hybrid builds (**library**) |
| 16-bit lifting | `lift/lift16.py` | Symbol table | C source (**library**: `from lift16 import Lifter`) |
| Full pipeline | `lift/translator.py` (`python -m tools`) | PE binary | Complete C project |
| Fast generation | `lift/generate.py` | PE binary | C source (linear sweep) |
| Missed entry points | `lift/recover.py` | Catalog + binary | Alternate entries, thunk chains |
| Differential test (32) | `lift/difftest.py` | -- | Lifted C vs Unicorn, field by field |
| Differential test (16) | `lift/difftest16.py` | Raw/NE bytes | Lifted C vs Unicorn, field by field |
| Basic classify | `classify/classify_functions.py` | Function list + SDK | Classification |
| Multi-signal classify | `classify/combined_classify.py` | Decompiled C + SDK | Classification |
| String analysis | `classify/deep_classify.py` | Decompiled C | String-based classification |
| Stub resolution | `classify/resolve_stubs.py` | Symbol table | Resolved symbols |
| Batch decompile | `ghidra/DecompileAll.java` | Any binary | C pseudocode |
| Function export | `ghidra/ExportFunctions.java` | Any binary | Function metadata |
| Binary stats | `ghidra/GhidraStats.java` | Any binary | Analysis statistics |
| Decompile by address | `ghidra/DecompAddrs.java` | Addresses / `@file` | C pseudocode |
| Find references | `ghidra/FindRefs.java` | Addresses | Caller/writer sites |
| Range disassembly | `ghidra/DisasmRange.java` | Start/end addr | Listing |
| Function bounds CSV | `ghidra/DumpBounds.java` | Any binary | `start,end` CSV |
| IDA code-map export | `ida/ida_export.py` | Any binary (in IDA) | Code map JSON |
| IDA segment probe | `ida/ida_probe_segs.py` | Any binary (in IDA) | Segment layout |
| IDA function ranges | `ida/ida_funcs.py` | Any binary (in IDA) | Reference catalog for scoring |
| IDA xrefs | `ida/ida_xrefs.py` | Addresses (in IDA) | Caller/writer sites |
| SafeDisc dump | `drm/safedisc_dump.py` | Protected PE | Clean PE |
| DLL injection | `drm/inject_and_run.c` | DRM'd process | Memory dump |
| Emulated unpack | `drm/emu_unpack.py` | Packed PE32 | PE at its OEP, imports rebuilt |
| Wise installer extract | `assets/extract_wise.py` | Wise setup `.exe` | Script + file list |
| InstallShield extract | `assets/isextract.py` | .hdr/.cab | Extracted files |
| PK3/ZIP inspect | `assets/pk3_inspect.py` | .pk3/.zip | Content listing |
| BIN->ISO convert | `assets/bin2iso.js` | .bin/.cue | .iso |
| CAB extraction | `assets/extract_cab.sh` | CAB archive | Extracted files |
| MSVC name mangle | `cpp/msvc_mangler.py` | C++ declarations | Mangled names |
| Cross-platform mangle | `cpp/cross_mangler.py` | Mac mangled names | MSVC mangled names |
| Mac demangling | `cpp/mac_unmangler.py` | Mangled names | Readable names |
| Vtable parsing | `cpp/parse_vtables.js` | Assembly vtables | Structured vtable data |
| FIF fractal images | `formats/fifdecode/` | `.fif` | Decoded bitmap |
| Fractal transform tables | `formats/ftcdecode/` | `.ftc` | Decoded tables |
| MM Viewer 2.0 containers | `formats/m20dump/` | `.m20`/`.mvb` | Extracted members |
| SPAM multimedia | `formats/spamdump/` | SPAM blobs | Extracted members |
| Encarta DAT | `formats/datdump/` | `.dat` | Records |
| String tables | `formats/strdump/` | Binary | Strings |
| 16-bit CPU self-test | `runtime/recomp16/cpu_selftest.c` | -- | Flag/BCD checks vs hardware values |
| MMX self-test | `runtime/recomp32/mmx_selftest.c` | -- | MMX model checks |
| 32-bit CPU-struct self-test | `runtime/recomp32_cpu/cpu_selftest.c` | -- | Reentrant model checks |
