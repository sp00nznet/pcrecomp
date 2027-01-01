# Tools and how-tos

Everything in the toolbox, one line each, and what to type for the job in front
of you. The [README](../README.md) is the short version;
[PIPELINE.md](PIPELINE.md) walks through each phase.

- [The tree](#the-tree)
- [The pipeline, by architecture](#the-pipeline-by-architecture)
- [Every tool, one line each](#every-tool-one-line-each)
- [What the 64-bit path does that the 32-bit one never needed](#what-the-64-bit-path-does-that-the-32-bit-one-never-needed)
- [Running off Windows](#running-off-windows)
- [How-tos](#how-tos)
  - [I have a mystery .exe and I want to know what's inside](#i-have-a-mystery-exe-and-i-want-to-know-whats-inside)
  - [I want to turn an old 32-bit exe into C code](#i-want-to-turn-an-old-32-bit-exe-into-c-code)
  - [It's a 16-bit DOS game from 1991](#its-a-16-bit-dos-game-from-1991)
  - [Did the lifter get the semantics right?](#did-the-lifter-get-the-semantics-right)
  - [My scripted test run is flaky](#my-scripted-test-run-is-flaky)
  - [The game needs a window](#the-game-needs-a-window)
  - [Did the disassembler find the real functions?](#did-the-disassembler-find-the-real-functions)
  - [It's a 16-bit Windows / OS-2 program (NE format)](#its-a-16-bit-windows--os-2-program-ne-format)
  - [It's a 64-bit exe](#its-a-64-bit-exe)
  - [Is this repo safe to make public?](#is-this-repo-safe-to-make-public)
  - [The exe has SafeDisc DRM](#the-exe-has-safedisc-drm)
  - [The exe is packed (one high-entropy section, a handful of imports)](#the-exe-is-packed-one-high-entropy-section-a-handful-of-imports)
  - [The Steam exe has a `.bind` section](#the-steam-exe-has-a-bind-section)
  - [The DOS exe says LZ91 at offset 1Ch](#the-dos-exe-says-lz91-at-offset-1ch)
  - [It's a Wise installer and I want the files out](#its-a-wise-installer-and-i-want-the-files-out)
  - [Who calls this function? What does it call?](#who-calls-this-function-what-does-it-call)
  - [I have IDA and want its analysis to drive the lifters](#i-have-ida-and-want-its-analysis-to-drive-the-lifters)
- [Requirements](#requirements)
- [Starting a new project](#starting-a-new-project)

## The tree

```
pcrecomp/
  tools/           Analysis & transformation tools (Python, a few C and Java)
    pe/            PE: headers, imports, resources, protection, symbol recovery
    ne/            NE (16-bit Windows / OS-2): parse, disassemble, Win16 imports,
                   and the generators that close lift -> compile -> link
    le/            LE (32-bit DOS extenders: DOS/4GW, PMODE/W, ...): lay the
                   objects out with fixups applied, re-wrap as PE for disasm32
    macho/         Mach-O (NeXTSTEP): UFS disk reader, fat slices, shlib
                   imports, ObjC survey; feeds disasm32/lift32 the i386 slice
    disasm/        Disassemblers, call graphs, and scoring a catalog
    lift/          Lifters for x86-16, x86-32 and x86-64, whole-image drivers,
                   and a differential tester for each
    cpp/           C++ recovery: RTTI, vtables, name (de)mangling
    classify/      Sorting functions: SDK vs custom, library vs game
    ghidra/ ida/   Headless scripts for both
    drm/           SafeDisc memory dumping, and unpacking by emulation
    assets/        Installers, archives and disc images
    formats/       Decoders for formats nobody else reads (C)
    audit_repo.py  Is this repo safe to make public?
  runtime/         What the lifted C compiles and links against
    recomp16/      16-bit DOS: CPU state, INT handlers, HAL, SDL2
    win16/         16-bit Windows NE: the CPU header, stubs that let a new lift link,
                   and a full Win16-on-Win32 host (host/; tools/ne/README.md)
    recomp32/      32-bit, global registers: memory, dispatch, loader, crash report
    recomp32_cpu/  32-bit, explicit CPU struct (reentrant)
    dos32/         a DOS/4GW host for lifted LE programs: DPMI, DOS, BIOS,
                   VGA/VESA, mouse, timer and keyboard IRQs (docs/DOS32.md)
    native32/      a 32-bit host for recomp32 code: imports, COM and callbacks
                   go to real Windows with no shims (MSVC x86)
    nextstep/      a NeXTSTEP 3.x host for recomp32 code: Mach-O + shlib
                   loader, name-bound libsys shims, ObjC runtime, AppKit on SDL2
    win32hle/      an *implemented* Win32 on libc/POSIX/SDL2 (where native32
                   forwards to real Windows, this answers the imports itself):
                   a PE loader, window manager, GDI, DirectDraw, DirectSound,
                   Bink, COM and the registry, so recomp32 code runs on Linux
                   with no Windows and no Wine (runtime/win32hle/README.md)
    recomp64_cpu/  64-bit, explicit CPU struct, plus guest C++ exception handling
    hybrid/        The lifted <-> real boundary, for keeping MFC or the CRT real
    present/       a game's window: Direct3D 11 scaling (sharp-bilinear, smooth,
                   CRT, nearest, integer), GDI, SDL2 elsewhere; fullscreen, the
                   F10 menu, the mouse, the Xbox pad, the ini (docs/PRESENT.md)
    gpu3d/         a DirectX 3-6 game's 3D (D3DTLVERTEX triangles) on Direct3D 11
                   at the window's size, Hor+ and the game's 2D over it (docs/GPU3D.md)
    replay/        input recorded and replayed by the game's own frames, for tests
    cdda/          a CD's Red Book audio from the player's own BIN/CUE
    compat/        Win32 -> SDL2 mapping (the original annotated import census;
                   win32hle is the implemented successor)
  templates/       Starter CMakeLists and .gitignore for a new project
  cmake/           pcrecomp_gen (adds the generated C to a target, unoptimized),
                   pcrecomp_present and pcrecomp_gpu3d (those modules)
  ports/           Docker recipes for consoles, Android and the browser (docs/PORTS.md)
  third_party/     ymfm, the FM synthesis dos32 plays music with (NOTICE)
  docs/            Pipeline, philosophy, the hybrid boundary, publishing
```

## The pipeline, by architecture

Every target goes **analyze -> find the functions -> lift -> generate the build
tree -> link against a runtime -> test the lift**. The tool at each step depends
on what the binary is:

| Stage | 16-bit DOS (MZ) | 16-bit Windows (NE) | 32-bit PE | 64-bit PE |
|-------|-----------------|---------------------|-----------|-----------|
| Analyze | `disasm/decode16` | `ne/ne_parse`, `ne/ne_xref` | `pe/pe_analyze`, `pe/catalog`, `pe/extract_imports` | same as 32-bit |
| Find functions | `disasm/analyze`, `disasm/largemodel16` | `ne/ne_codemap` (no IDA), `ne/mapsym` | `disasm/disasm32`, `cpp/rtti`, `cpp/vtable_scan`, `lift/recover`, `disasm/seed_from_log` | `disasm/disasm64` (no IDA), closed by `lift/generate64` |
| Lift | `lift/lift16` | `lift/ne_lift` | `lift/lift32` (global registers) or `lift/lift32_cpu` (CPU struct) | `lift/lift64_cpu` |
| Generate the build tree | the project's own driver | `ne/ne_link` | `python -m tools` (`lift/translator`), or `lift/drive32` from the project's own driver | `lift/generate64` |
| Runtime | `runtime/recomp16` | `runtime/win16` and its `host/` | `runtime/recomp32` or `recomp32_cpu`, plus `hybrid`; host it with `native32` (on Windows) or `win32hle` (off Windows, e.g. Linux) | `runtime/recomp64_cpu` |
| Test the lift | `lift/difftest16`, `recomp16/cpu_selftest.c` | `lift/difftest16 --ne` | `lift/difftest` (Unicorn), `recomp32_cpu/cpu_selftest.c` | `lift/difftest64` (the host CPU) |

A 32-bit DOS program (LE, for DOS/4GW and its kin) becomes a 32-bit PE first:
`le/le_parse --pe`, then the PE column with `Lifter(dos=True)` and `runtime/dos32`
([DOS32.md](DOS32.md)). A NeXTSTEP program goes through `tools/macho` to the same
lifter and `runtime/nextstep` ([tools/macho/README.md](../tools/macho/README.md)).

`disasm/score_recovery` scores any of the catalogs against a linker map, a PDB
or IDA, whatever the architecture.

## Every tool, one line each

**Reading the binary** (`tools/pe/`)

| Tool | What it does |
|------|--------------|
| `pe_analyze.py` | Headers, sections, imports, exports; `--json` feeds the rest of the pipeline |
| `extract_imports.py` | Imports of one module, or the shared API surface across a whole install folder |
| `delay_imports.py` | The delay-load table that the plain import table leaves out |
| `analyze_sections.py` | Packing and DRM detection (SafeDisc, SecuROM, UPX, ...) |
| `catalog.py` | Catalog every binary in a folder, naming NE/LE/MZ images rather than calling them broken |
| `stdcall_argc.py` | Each import's stdcall stack purge, from the SDK's `_Name@N` decorations instead of a hand-typed table |
| `rsrc.py` | List and extract `.rsrc` (bitmaps get their file header back, so they open) |
| `map_names.py` | Names from an MSVC linker MAP; `port` carries library names onto a binary that shipped without one |
| `pdb_ref.py` | A scoring reference from the vendor's PDB, fetched from the symbol server; handles stripped public PDBs (publics + `/Gy` COMDAT ranges) |
| `pdb2_ref.py` | The same from a VC5/6 PDB 2.00 shipped with the game (no llvm-pdbutil); also writes disasm32 seeds |
| `debug_symbols.py` | Which source file each function came from, from surviving `__FILE__` strings |
| `rebase.py` | Gives each module of a program a base of its own before the lift: DLLs often share one, and lifted C cannot be relocated at run time |
| `vb6.py` | A Visual Basic 5/6 exe's header: native code or p-code, where the code is, and the event handlers as seeds |
| `merge_names.py` | Every name source (MAP > RTTI > `__FILE__` > anything else) merged into one C-safe name per address |

**Finding the functions** (`tools/disasm/`, `tools/cpp/`, `tools/lift/recover.py`)

| Tool | What it does |
|------|--------------|
| `disasm/disasm32.py` | 32-bit recursive descent from the entry point, exports and `--seed-functions` |
| `disasm/disasm64.py` | 64-bit PE recovery: `.pdata` (chunks set apart), Guard CF, exports, relocations, SEH/C++ funclets, then recursive descent with MSVC x64 switch tables. Writes generate64's catalog; [docs/DISASM64.md](DISASM64.md) |
| `disasm/decode16.py` | Table-driven 16-bit decoder: resident image, one overlay, or a byte range |
| `disasm/analyze.py` | 16-bit function boundaries (MSC 5.x patterns) and a symbol table |
| `disasm/largemodel16.py` | Library: clips DGROUP off the code and resolves large-model far calls |
| `disasm/fpu_decode.py` | x87 decoding for the 16-bit side |
| `disasm/callgraph.py` | Direct callers/callees, hot functions and leaves, no Ghidra or IDA needed |
| `disasm/seed_from_log.py` | Feed the unresolved `ICALL`/`ITAIL` targets a run printed back into the next disassembly |
| `disasm/score_recovery.py` | Precision/recall of a catalog against a reference, false positives split into *split* and *invented* |
| `cpp/rtti.py` | Classes, vtables, virtual methods and inheritance from MSVC RTTI; every method is a proven entry point |
| `cpp/vtable_scan.py` | The same vtables without RTTI, found as runs of code pointers in data |
| `lift/recover.py` | Entries a catalog missed: jmp-thunk chains, stored function pointers, alternate entries inside merged functions |

**Lifting** (`tools/lift/`)

| Tool | What it does |
|------|--------------|
| `lift16.py` | x86-16 -> C for DOS MZ; a library (`from lift16 import Lifter`) |
| `ne_lift.py` | NE-aware x86-16 -> C: far calls through relocations, Win16 imports as `MODULE_API(cpu)`, x87, segment-aware memory |
| `lift32.py` | x86-32 -> C against global registers (`recomp32`); a library. `dos=True` turns `int`, port I/O, cli/sti and segment loads into calls to a DOS host (`runtime/dos32`, [docs/DOS32.md](DOS32.md)) |
| `lift32_cpu.py` | x86-32 -> C against an explicit CPU struct, reentrant, needed for hybrid builds. x87 (80-bit operands, `fprem`, `fcmov`), MMX, packed SSE/SSE2, `lock`, bit-string ops, `bswap` |
| `lift64_cpu.py` | x86-64 -> C: 32-bit writes zero-extend, RIP-relative operands rebuilt, 16 GPRs + 16 XMM, SSE2 packed integer, quadword string ops, `cpuid` forwarded. x87 and MMX deliberately emit `RECOMP_TODO` |
| `translator.py` | `python -m tools`: the default 32-bit pipeline, analyze -> disassemble -> lift -> split into files |
| `generate.py` | Fast 32-bit generation: one linear sweep, split on known boundaries. The per-project drivers use its functions |
| `drive32.py` | Library: `lift_image()` lifts one PE image from its catalog, with aliases, C++ catch blocks, setjmp and the dispatch table. What a project's `run_lift.py` calls |
| `eh32.py` | Library: where a function resumes after one of its C++ `catch` or `__except` blocks, for the runtime's `eh32.c` |
| `lift32_sse.py` | The SSE and SSE2 part of `lift32.py` |
| `name_lift.py` | A finished lift with readable names, from RTTI, vtables and debug messages, and a header on each function that says where its name came from |
| `codeblob16.py` | Real-mode code a program unpacks at run time, lifted from what a run captured (`runtime/recomp16/codeblob.h`) |
| `flags_plan.py` | Optional, over a finished 32-bit gen: no flags written out at calls and returns where nobody reads them ([docs/PIPELINE.md](PIPELINE.md)) |
| `generate64.py` | Whole-PE x86-64 driver: chunked TUs, declarations, dispatch table, import map. It also finishes the catalog (below) |
| `difftest.py` | Lifted C vs Unicorn for x86-32, every register, flag and byte compared; `--pe` does it a whole function at a time on a game's own code |
| `difftest16.py` | The same for x86-16, on raw bytes or a real NE segment (`--ne`) |
| `difftest64.py` | Lifted C vs the **host CPU** running the original bytes (`difftest64.asm`): registers, memory operands, `lock` atomics |

**DOS extenders: LE** (`tools/le/`)

| Tool | What it does |
|------|--------------|
| `le_parse.py` | An LE image (the MZ stub + LE that DOS/4GW, PMODE/W and DOS/32A load) laid out at a chosen base with every fixup applied. `--pe` re-wraps it as a PE32 so disasm32 and lift32 run unchanged; `--seeds` lists the code addresses its fixup tables name, for `disasm32 --seed-functions`. `test_le_parse.py` checks it on a hand-built image |
| `watcom_sym.py` | The symbols in the WATCOM debug section some programs still carry at their end (MZ, LE, NE or PE): name, segment and offset, object file, code or data. `test_watcom_sym.py` checks it on a made-up section |
| `ail32.py` | A Miles AIL/32 sound driver (a one-object LX "DLL") laid out at a fixed base, with its entry points, so it can be lifted with the game |

**Win16 NE** (`tools/ne/`, see [tools/ne/README.md](../tools/ne/README.md))

| Tool | What it does |
|------|--------------|
| `ne_parse.py` | Segments, relocations, imports, entry points; flags a VBRUN-only import list as p-code |
| `ne_codemap.py` | The code map (functions, instruction heads) by recursive descent from the entry table and relocations, jump tables and prologues; the default for `ne_decode`/`ne_link`, no IDA needed |
| `ne_decode.py` | NE-aware disassembly with cross-segment far calls and imports resolved; `--ida-json` follows an exported code map instead |
| `ne_xref.py` | Segment call graph, clusters, import usage, `--dot` |
| `win16.py` | Ordinal -> API name, and the PASCAL stack-purge table keyed by (MODULE, API) |
| `wine_spec_to_json.py` | The ordinal map, built from Wine's 16-bit `.spec` files |
| `idt_to_json.py` | The same map from the `.idt` files IDA ships, if you have IDA |
| `ne_link.py` | Lifts a whole program, the host and its DLLs, into one tree and writes all the glue below. Start here |
| `mapsym.py` | The symbol table some games shipped beside the exe (MAPSYM `.SYM`): real function names and addresses |
| `gen_win16_stubs.py` | Prototypes, plus a correctly purging stub for every import with no shim yet; refuses an import whose purge it does not know |
| `gen_segments_h.py` | `segments.h` generated from the lifted definitions, so prototypes cannot drift |
| `gen_unresolved_stubs.py` | Defines the call targets nothing lifted, as stubs that **abort** rather than return |
| `gen_image.py` | The flat memory image and `mem_layout.h`, internal relocations applied |
| `gen_dispatch.py` | The indirect-call table: a (selector, offset) pair to its lifted function |
| `seed_misses.py` | The calls a run could not dispatch, turned into `ne_link --seeds` entries |
| `patch_borland_eh.py`, `bpguard.py` | Borland C++'s exception cleanup guarded against re-entry; a check of BP, DS and SP around every call |

**Everything else**

| Tool | What it does |
|------|--------------|
| `classify/classify_functions.py`, `combined_classify.py`, `deep_classify.py` | SDK vs custom code in a GoldSrc game: SDK names, string references, call-graph and address clustering |
| `classify/resolve_stubs.py` | Maps `far_SSSS_XXXX` stubs to real functions and names the MSC 5.x C library |
| `cpp/msvc_mangler.py`, `cross_mangler.py`, `mac_unmangler.py`, `parse_vtables.js` | MSVC mangling, Metrowerks (Mac) demangling and Mac -> MSVC translation, vtable parsing |
| `ghidra/*.java` | Headless: decompile everything or by address, export functions, stats, xrefs, range disassembly, function bounds |
| `ida/ida_funcs.py`, `ida_export.py`, `ida_xrefs.py`, `ida_probe_segs.py` | Headless: function catalog with FLIRT flags, instruction-head code map, call graph + import use + FPU density, segment probe |
| `macho/ufs.py`, `macho.py`, `survey.py` | NeXTSTEP programs: files off a NeXT disk image, the i386 slice of a fat Mach-O, and what it imports ([tools/macho/README.md](../tools/macho/README.md)) |
| `drm/safedisc_dump.py`, `inject_and_run.c` | Dump SafeDisc-decrypted `.text` from a running process; a version.dll injector for SafeDiscLoader2 |
| `drm/steamstub.py` | Remove SteamStub 2.0, 2.x and 3.x (x86) statically: the header (and on 2.x the payload and the embedded `steamdrm.dll`) is decoded in Python, then `.text` is decrypted (AES, or 2.0's running XOR) and the OEP restored. 3.x comes in a 0xF0-byte header (signature 0xC0DEC0DF) and a 0xD0-byte one (0xC0DEC0DE). No Steam, nothing run |
| `drm/unlzexe.py` | Undo LZEXE 0.90/0.91 on a DOS MZ executable -- decoded directly, nothing is run; `test_unlzexe.py` packs a file to check it |
| `drm/unexepack.py` | Undo Microsoft's EXEPACK (LINK /EXEPACK) on a DOS MZ executable, statically; `test_unexepack.py` |
| `drm/vroomm.py` | A Borland program's VROOMM overlays made resident, so every one can be lifted |
| `drm/rtlink.py` | The same for a program linked with .RTLink/Plus (Microsoft C and others) |
| `drm/popcapdrm.py` | The game out of PopCap's 2006-2008 wrapper, unchanged and still signed |
| `drm/emu_unpack.py` | Unpack a compressed PE32 (PECompact 2.x, and Valve's Steam2 wrapper built on it) by running its stub under Unicorn to the OEP, then rebuild the import table. Headless: nothing is launched |
| `assets/extract_wise.py`, `extract_clickteam.py`, `extract_nsis.py`, `extract_vise.py`, `isextract.py`, `is3extract.py`, `extract_cab.sh`, `pk3_inspect.py`, `bin2iso.js` | Wise, Clickteam Install Maker, early NSIS 2 betas, Installer VISE and InstallShield (3, 5, 6+) installers, CABs, PK3/ZIP, BIN/CUE -> ISO |
| `assets/iso_peek.py` | List what is on a disc image and pull one file out, without unpacking the rest; over HTTP range requests when the image is on a server |
| `formats/` | FIF/FTC fractal image, M20/MVB, SPAM, DAT and string-table decoders (C); LithTech REZ archives (`lithrez`, Python) |
| `audit_repo.py` | Game material or lifted output tracked in a repo, in HEAD or in history; see [docs/PUBLISHING.md](PUBLISHING.md) |

## What the 64-bit path does that the 32-bit one never needed

The x86-64 lifter came in from [systemes3recomp](https://github.com/sp00nznet/systemes3recomp),
where it runs Star Wars Battle Pods: a shipping UE3 build, 3.6M instructions,
92,552 functions, 0 lift errors. That binary forced four things, and all of them
live in `generate64.py` and `runtime/recomp64_cpu/`:

- **The catalog is closed, not trusted.** That catalog came from IDA;
  `disasm64.py` writes one now, with no IDA ([DISASM64.md](DISASM64.md)). Either
  way generate64 finishes it (the counts here are Battle Pods'). It reads back every literal
  target the generated C dispatches to and adds the ones that are not entries,
  repeating until nothing new appears (6 rounds, +1,101). It sweeps the `DIR64`
  relocations for stored pointers into `.text`, which finds the functions only
  a vtable points at exactly, with no heuristic (+412). It takes entries from
  `lea r64, [rip+disp]` for callbacks whose address is only ever computed
  (+217). And it catalogs the int3-padded lone `jmp rel32` thunks that MSVC
  emits and vtable slots point at, which IDA names only most of the time.
- **Switch arms are reachable.** MSVC x64 computes a switch target in a
  register. So a function with an indirect jump labels every instruction and
  ends in a local dispatch switch. It falls back to the global dispatcher only
  for a real cross-function tail call.
- **Guest C++ exceptions work.** `eh64.c` walks the *guest* stack with the
  original `.pdata`/`.xdata` and reads `__CxxFrameHandler3`'s FuncInfo. It runs
  the catch funclet as guest code, then longjmps into the landing pad the lifter
  emits for every function that had a handler. The throw is intercepted at
  `_CxxThrowException`.
- **Imports are forwarded, not reimplemented.** A Win64 guest on a Win64 host
  shares the calling convention, so the loader puts the real function address
  in the IAT slot. The import map generate64 emits is for reading crash trails.

## Running off Windows

`native32` hosts a lifted 32-bit program by forwarding its imports to the real
Win32 API, so it needs Windows (or Wine). `runtime/win32hle/` **answers those
imports itself**, on libc, POSIX and SDL2: a PE loader, a manager for windows,
dialogs and menus, GDI (with SDL2_ttf text), DirectDraw, Direct3D up to DirectX 6,
DirectSound, DirectInput, Bink (ffmpeg), COM, structured storage, an in-memory
registry and Winsock. The same lifted C then runs on Linux and macOS with no
emulator and no Wine. It reuses native32's shim ABI, so it needs no inline asm;
it is the Win32 counterpart of `nextstep/`.

- **Hosts:** 32-bit Linux, 64-bit Linux and macOS (the guest's 4 GB is one
  mapping), and the browser through Emscripten.
- **Direct3D:** a software rasterizer everywhere, or the GPU through Metal on a
  Mac and Vulkan on Linux.
- **C++ exceptions** thrown and caught inside the lifted program work (`eh32.c`).
- **Not there yet:** structured exceptions (`__try` / `__except`), and Direct3D
  past DirectX 6. A game that uses a later one brings its own renderer.

Tiberian Sun, Red Alert 2 and Civilization III run on it, and so do several of
the [ports by other people](GAMES.md#by-other-people), whose authors wrote a good
part of it. [runtime/win32hle/README.md](../runtime/win32hle/README.md) has the
details, file by file, and how to build it and its self-tests.

Two other hosts leave Windows behind too: `dos32` builds on Windows, Linux and
macOS, and `recomp16` runs on SDL2. [PORTS.md](PORTS.md) covers consoles,
Android and the browser.

## How-tos

### "I have a mystery .exe and I want to know what's inside"

```bash
# What are we dealing with? (prints a summary; --json names the output file)
python tools/pe/pe_analyze.py mystery.exe --json analysis.json

# What DLLs does it import? (including delay-loaded ones). Point
# extract_imports at the whole install folder to get the shared-API view
# across every module at once -- those are the shims to write first.
python tools/pe/extract_imports.py mystery.exe
python tools/pe/extract_imports.py /path/to/install
python tools/pe/delay_imports.py mystery.exe

# Is it packed or copy-protected? (SafeDisc/SecuROM/UPX/...)
python tools/pe/analyze_sections.py mystery.exe

# Catalog every binary in the install folder at once
python tools/pe/catalog.py /path/to/install --json > catalog.json

# Got Ghidra? Decompile everything in one shot
# (run in Ghidra's headless analyzer)
analyzeHeadless /path/to/project MyProject -import mystery.exe \
  -postScript tools/ghidra/DecompileAll.java output.c
```

### "I want to turn an old 32-bit exe into C code"

```bash
# Full automated pipeline: analyze -> disassemble -> lift -> compile
# Run it from the pcrecomp folder.
python -m tools game.exe --all --output ../mygame/src/recomp/gen/

# Or step by step:
python tools/pe/pe_analyze.py game.exe --json config/pe_analysis.json
python tools/disasm/disasm32.py game.exe --output functions.json --pe-json config/pe_analysis.json

# `python -m tools` is tools/lift/translator.py, and that is the only lifter
# CLI. lift32.py itself is a library: `from lift32 import Lifter`, one
# `Lifter` per function. Every project past the default pipeline drives it
# from its own run_lift.py -- that is where per-project relocation handling,
# import bridging and file splitting belong, not in a flag. Most of that loop
# is shared: `from drive32 import lift_image` (tools/lift/drive32.py).
```

Several modules linked at the same base (most DLLs are)? Give each its own with
`tools/pe/rebase.py` first, and lift the rebased copies.

### "It's a 16-bit DOS game from 1991"

```bash
# Disassemble: the whole resident image, one overlay, or a byte range
python tools/disasm/decode16.py GAME.EXE --resident
python tools/disasm/decode16.py GAME.EXE --overlay 3
python tools/disasm/decode16.py GAME.EXE 0x1200 0x400

# Find function boundaries (MSC 5.x patterns) and write the symbol table
python tools/disasm/analyze.py GAME.EXE -symbols work/symbols.toml

# Large model (Borland/MSC): `largemodel16` is a library that extends the
# analyzer in place -- detect_code_end() clips the DGROUP data blob off the
# code, build_call_graph() resolves the far calls analyze.py leaves dangling.
#   from largemodel16 import detect_code_end, build_call_graph
#
# Lifting is a library too, same as the 32-bit side: `from lift16 import Lifter`.
# Copy a project's driver to start -- dinopark/tools/lift_full.py (DOS MZ,
# large model). For NE, tools/lift/ne_lift.py is in this repo; see below.
```

### "Did the lifter get the semantics right?"

```bash
# Run the lifted C and a real x86 (Unicorn) over the same bytes and compare
# every register, flag and byte of memory. Needs unicorn + a C compiler.
python tools/lift/difftest.py -v

# The same for a game's own functions: each one's original bytes in Unicorn
# against its lifted body, every callee and import stubbed (a call stops both
# sides and compares there), on seeded random and edge-case inputs. --old and
# --changed test every function whose body changed between two lifts.
python tools/lift/difftest.py --self-check
python tools/lift/test_difftest_functions.py  # synthetic entries and coverage reporting
python tools/lift/difftest.py --pe game.exe --gen src/recomp/gen 0x00486794
python tools/lift/difftest.py --pe game.exe --gen new/gen --old old/gen --changed \
    -D RECOMP_LOCAL_REGS --cases 200 --seed 1 --strict

# The 16-bit CPU model's hand-written flag logic (BCD, ADC/SBB carry-in),
# against values taken from hardware
cc -Iruntime/recomp16 runtime/recomp16/cpu_selftest.c -o selftest && ./selftest
```

In function mode, `--changed` includes secondary entries whose shared body
changed. Each entry runs through its generated wrapper when it has one.
The denominator includes all requested inputs. CPU faults and hangs count
as skips. `PART` means only some inputs completed, `SKIP` means none did and
`MISS` means no generated entry was found. `UNSUPPORTED` covers cases such
as an alias without an owner or with ambiguous return cleanup. With
`--strict`, any of these results for the new generation makes the command
exit 1. A new `DIFF` always fails. The old generation is informational.

### "My scripted test run is flaky"

Keys sent at wall-clock seconds land early or late as the machine's load
changes. `runtime/replay/` keys them to the game's own progress instead: the
host counts frames as it already does (presents, flips, timer ticks), logs
each input it delivers as `FRAME EVENT` under `--record FILE`, and under
`--replay FILE` delivers each at the same frame, with `shot FILE` checkpoints
(a screenshot and an FNV hash) and `end`. `--keys f120:enter,...` is the same
with frame times. A host whose game reads a wall clock also makes time
virtual under replay (Jazz Jackrabbit: the PIT advances by lifted work, not
by the clock), which makes replays bit-identical.

```bash
cc -DREPLAY_SELFTEST runtime/replay/replay.c -o replay_selftest && ./replay_selftest
```

Win16 hosts take `--record`/`--replay`/`--keys` before the image argument
(`runtime/win16/host/main.c` hands them over as `RECOMP_RECORD`,
`RECOMP_REPLAY`, `RECOMP_FKEYS`). Pilots: Jazz Jackrabbit and KISS Psycho
Circus, each with a recording in `tests/` and the recipe in `docs/testing.md`.

### "The game needs a window"

`runtime/present/` is the window every title shares, so a fix in it reaches all of them: the
picture scaled by Direct3D 11 (sharp-bilinear, smooth, CRT, nearest, integer; GDI without it, SDL2
off Windows), F11 borderless fullscreen, F12 scaling, F9 vivid color, the F10 settings menu, the
mouse mapped back to the game's pixels, the Xbox pad, and the settings in an ini beside the exe. A
dos32 title gives it pictures through hooks and calls `present_run()`; a native32 title's DirectDraw
shim calls `present_show()` at each flip. [docs/PRESENT.md](PRESENT.md) has the API and what
each title's copy had fixed.

```cmake
include(${PCRECOMP}/cmake/pcrecomp_present.cmake)
pcrecomp_present(mygame)   # and define present_title (present/present.h)
```

### "Did the disassembler find the real functions?"

```bash
# Score a recovered catalog against a reference -- a linker map, a PDB export,
# or another tool's analysis. Reports precision/recall on function starts.
python tools/disasm/score_recovery.py --reference ida_funcs.json \
                                      --candidate functions.json

# The reference can come from a PDB the game shipped, or one its vendor serves:
python tools/pe/pdb2_ref.py game.exe game.pdb -o ref.json   # Visual C++ 5/6
python tools/pe/pdb_ref.py some.dll -o ref.json             # later; fetched by the image's own id
# or from IDA, headless, in about a minute:
py -3.11 tools/ida/ida_funcs.py GAME.EXE ida_funcs.json
```

A false positive is two different defects wearing one name, so when the
reference carries function *ranges* (IDA, a PDB) the score separates them:
**split** means the address landed inside a known function, so one function
got entered twice -- it duplicates code in a lift. **invented** means it
landed outside every known function, so data was probably decoded as code --
that lifts to garbage. They need opposite fixes.

A reference is only ground truth if it came from symbols. Otherwise it is a
second opinion, and a disagreement means one of the two is wrong -- go look at
which before quoting the number.

### "It's a 16-bit Windows / OS-2 program (NE format)"

```bash
# Structure: segments, relocations, imports, entry points
python tools/ne/ne_parse.py GAME.EXE

# NE-aware disassembly (resolves cross-segment far calls + imports)
python tools/ne/ne_decode.py GAME.EXE --summary
python tools/ne/ne_decode.py GAME.EXE --seg 3

# Segment call graph / clusters / import usage
python tools/ne/ne_xref.py GAME.EXE --clusters
python tools/ne/ne_xref.py GAME.EXE --imports

# The names behind imports by ordinal, once for every Win16 project
python tools/ne/wine_spec_to_json.py -o tools/ne/win16_imports.json
```

Then lift the whole program, its DLLs first and the host last, and link it with
`runtime/win16/host/`:

```bash
python tools/ne/ne_link.py --work work --shims runtime/win16/host GAME.DLL GAME.EXE
```

`ne_link.py` lifts every segment of every module, resolves the calls between
them, and writes the memory image, the headers, the dispatch table and a stub
for every import nobody has written yet. [tools/ne/README.md](../tools/ne/README.md)
has the options, the seeds and what a game gives the host.

**By hand, one module at a time**, `ne_lift.py` is a library like the other
lifters (`ne_lift.PREFIX = 'mygame'`, then `ne_lift.lift_segment(ne, seg.index)`,
which prints C), and the glue comes from the `gen_*.py` tools. Each writes files
derived from the target or the lifted sources, so none of them is committed:

```bash
python tools/ne/gen_win16_stubs.py GAME.DLL --api runtime/runtime_api.h \
    --stubs runtime/win16/win16_stubs.c --shims runtime/win16 --guard MYGAME
python tools/ne/gen_segments_h.py --src work/src --out runtime/segments.h --ne GAME.DLL
python tools/ne/gen_unresolved_stubs.py --src work/src --out work/src/_unresolved_stubs.c
python tools/ne/gen_image.py GAME.DLL --image work/mem_image.bin --header work/runtime/mem_layout.h
```

`runtime/win16/recomp_stubs.c` gets such a target from "compiles" to "links" on
day one, and stops loudly at the first thing that is not implemented.

**Win16 is PASCAL, and that is the thing that bites.** The callee pops the
arguments, so a shim that pops the wrong number does not fail at the call - it
shifts the *caller's* frame, and the caller's epilogue then restores DS (or BP,
or a return address) from the wrong slot. The crash lands somewhere else
entirely, in code that is fine. `tools/ne/win16.py` carries the accumulated
purge table keyed by (MODULE, API); `gen_win16_stubs.py` fails rather than
generating a stub for an import that has no entry in it.

**The ordinal map is the same for every program.** `KERNEL.90` is `lstrlen` in all
of them. `wine_spec_to_json.py` builds it from Wine's 16-bit `.spec` files, which
it downloads; with IDA installed, `idt_to_json.py --ida <IDA's folder>` reads the
same names from the `.idt` files IDA ships. The two agree on every ordinal the
Win16 recomps import. `win16.py` looks for `work/win16_imports.json`, then
`analysis/win16_imports.json`, walking up from the project root, then
`tools/ne/win16_imports.json`. Without any of them, imports resolve to
`MODULE_OrdN` and the purge lookups all miss. The file is gitignored: it is Wine's
or IDA's data, not ours.

### "It's a 64-bit exe"

```bash
# 1. The function catalog. funcs.txt has one "0xADDR size name" per line.
python tools/disasm/disasm64.py game.exe -o funcs.json --funcs-txt funcs.txt
# 2. Lift the whole image into a build tree. The catalog is closed here:
#    dispatch targets, stored code pointers, lea-computed callbacks, jmp thunks.
python tools/lift/generate64.py game.exe funcs.txt build/gen --split 400

# One function, to read what the lifter makes of it
python tools/lift/lift64_cpu.py game.exe funcs.txt out.c 0x140001000

# Check the lifter against the host CPU, on instructions taken from THIS
# binary plus hand-picked edge cases. Needs MSVC x64 (ml64 + cl).
python tools/lift/difftest64.py game.exe funcs.txt --count 2000
```

The generated C compiles against `runtime/recomp64_cpu/cpu64.h`. Add `eh64.c`
when the guest uses C++ exceptions -- a UE3 build does, for every "failed to
find object".

### "Is this repo safe to make public?"

```bash
# Game files or lifted C tracked anywhere, including in history
python tools/audit_repo.py ../myproject
```

[docs/PUBLISHING.md](PUBLISHING.md) says what to do about what it finds,
including how to strip history with `git-filter-repo`.

### "The exe has SafeDisc DRM"

```bash
# Confirm it statically first (entry point inside a high-entropy section?)
python tools/pe/analyze_sections.py game.exe

# Dump decrypted code from a running process (Steam/CD version)
python tools/drm/safedisc_dump.py game.exe decrypted.exe
python tools/drm/safedisc_dump.py --pid 1234 game.exe decrypted.exe
```

### "The exe is packed" (one high-entropy section, a handful of imports)

```bash
# Run the unpacker stub under Unicorn to the original entry point, dump, and
# rebuild the imports. No process is started, so it works over RDP and in CI.
python tools/drm/emu_unpack.py packed.exe unpacked.exe
python tools/drm/emu_unpack.py --selftest
```

An unknown call from the stub stops the run and names the import; add it to
`APIS` in the script. Steam2-era titles (2004-2008) call `steam.dll`'s
`SteamStartup` / `SteamIsAppSubscribed` from the stub, and those are answered.

### "The Steam exe has a `.bind` section"

```bash
# SteamStub: Steam's DRM wrapper. Versions 2.0, 2.x and 3.x (32-bit) come
# off statically, in under a second, with no Steam running and no process started.
python tools/drm/steamstub.py game.exe unwrapped.exe
python tools/drm/steamstub.py --selftest
```

Each layer is checked: the stub's prologue, the payload checksum, `steamdrm.dll`'s
MZ, the app id, the OEP's section, and the AES padding. A layout it doesn't know
stops with the failed check instead of writing a broken file.

### "The DOS exe says LZ91 at offset 1Ch"

```bash
# LZEXE-packed (id, Apogee and JAM shipped through it). Writes a plain MZ
# with the original relocation table, ready for decode16/analyze.
python tools/drm/unlzexe.py PACKED.EXE unpacked.exe
python tools/drm/test_unlzexe.py
```

### "It's a Wise installer and I want the files out"

```bash
# Find the overlay, inflate the install script, list embedded files
python tools/assets/extract_wise.py setup.exe out_dir/
```

### "Who calls this function? What does it call?"

```bash
# Direct callers (no Ghidra/IDA needed) + most-referenced functions
python tools/disasm/callgraph.py game.exe --callers 0x401D10
python tools/disasm/callgraph.py game.exe --hot 25

# Function-level graph + leaf detection (pair with DumpBounds.java output)
analyzeHeadless proj P -process game.exe -postScript tools/ghidra/DumpBounds.java bounds.csv
python tools/disasm/callgraph.py game.exe --bounds bounds.csv --leaves
```

### "I have IDA and want its analysis to drive the lifters"

Not needed for NE: `ne_decode` and `ne_link` build their code map natively
(`tools/ne/ne_codemap.py`), and `tools/ne/test_ne_codemap.py` scores it
against IDA's exports where those exist. An IDA map, if given, still wins:

```bash
# Export IDA's verified code map (functions + instruction heads), then feed it in
py -3 tools/ida/ida_export.py GAME.EXE code_map.json --key ne
python tools/ne/ne_decode.py GAME.EXE --ida-json code_map.json
```

## Requirements

**Python 3.10+** with:
- `capstone` - disassembly engine. Required.
- `pefile` - PE parsing. Optional; there is a pure-struct fallback.
- `lief` - advanced binary analysis. Optional.
- `cryptography` - AES for `drm/steamstub.py`. Only needed for that.
- `unicorn` - `drm/emu_unpack.py` runs a packer's stub in it, and it is the reference x86 that `lift/difftest.py` and `difftest16.py`
  check the lifted C against. Only needed for those.
  Unicorn is GPL-2: it is a test-time dependency only, installed with pip,
  never vendored, linked or shipped in any runtime here.
  `difftest64.py` needs no emulator: the reference is the host CPU, built with
  MSVC x64 (`ml64` + `cl`).

**For Ghidra scripts:** Ghidra 11.0+

**For IDA scripts:** IDA 7.4+ with its bundled Python (`ida_funcs.py` and
`ida_export.py` run headless under `idat -A -S`).

**For format tools:** C compiler (MSVC or GCC)

**For the runtime on Windows:** CMake 3.20+, Visual Studio 2022 or compatible

**For the runtime off Windows (`win32hle`):** on a Mac, `brew install sdl2
sdl2_ttf`. On Linux, a toolchain and SDL2, 32-bit for a `-m32` host. On
Debian/Ubuntu: `dpkg --add-architecture i386; apt install
gcc-multilib libsdl2-dev:i386 libsdl2-ttf-dev:i386` (ffmpeg dev too for Bink).
`runtime/win32hle/build_selftests.sh` builds and runs the suite headless.

```bash
pip install capstone pefile lief unicorn cryptography
```

## Starting a new project

1. Copy `templates/CMakeLists.txt.template` and `templates/.gitignore.template`,
   and check that the `.gitignore` names the folder your lift writes to
   (it has `src/recomp/gen/`, the one this page uses)
2. Run `pe_analyze.py` on your target binary
3. Pick your pipeline:
   - **32-bit PE**: `python -m tools game.exe --all` (`disasm32` -> `lift32`,
     driven by `lift/translator.py`). Write your own `run_lift.py` when the
     defaults stop fitting.
   - **16-bit DOS**: `decode16` -> `analyze` -> `lift16` (with DOS compat runtime)
   - **32-bit DOS (LE)**: `le/le_parse` -> `disasm32` -> `lift32` -> `runtime/dos32`
     (see [DOS32.md](DOS32.md))
   - **16-bit Windows/OS-2 (NE)**: `ne/ne_link` -> `runtime/win16/host`
     (see `tools/ne/README.md`)
   - **64-bit PE**: `disasm/disasm64` -> `lift/generate64` -> `runtime/recomp64_cpu`,
     checked with `lift/difftest64`
   - **GoldSrc/SDK game**: `DecompileAll.java` -> `combined_classify.py` (SDK separation)
   - **C++ heavy**: `GhidraStats.java` + `msvc_mangler.py` + `parse_vtables.js`
4. **Score the recovery before you lift it.** `disasm/score_recovery.py`
   against a linker map, a PDB or IDA. Lifting a catalog you have not scored
   means finding its gaps at runtime, 30,000 calls deep, instead of now.
5. Drop in the appropriate `runtime/` files
6. Build with CMake, fix, repeat. Add the generated C with
   `include(${PCRECOMP}/cmake/pcrecomp_gen.cmake)` and
   `pcrecomp_gen_sources(<target>)`: it compiles `src/recomp/gen` at /Od (-O0),
   minutes instead of half an hour, while the runtime stays optimized.
   `-DPCRECOMP_GEN_OPT=ON` optimizes it too.
7. Before going public, run `audit_repo.py` and read
   [docs/PUBLISHING.md](PUBLISHING.md). Lifted output never goes in git.
