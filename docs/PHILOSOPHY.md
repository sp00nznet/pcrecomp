# The Philosophy of Static Recompilation

Why this toolbox works the way it does, and what the programs we took apart taught
us. Read it before your first port, or when a rule here looks odd. For the steps
and the commands, go to [PIPELINE.md](PIPELINE.md) and [TOOLS.md](TOOLS.md).

## The Core Thesis

**Any application that was ever compiled for a PC can be taken apart and rebuilt to run on modern hardware.**

Not "some applications." Not "simple ones." *Any.* DOS games from 1991. MFC desktop apps from 1996. Triple-A shooters from 2000. Multimedia encyclopedias with proprietary fractal codecs. It doesn't matter how old, how complex, or how proprietary -- if it ran on x86, we can make it run again.

This isn't a theoretical claim. We've done it. Across more than a hundred projects spanning 16-bit DOS, Win16 NE, Win32, MFC, Watcom, Borland, Quake-family engines, GoldSrc, id Tech 3 and completely custom engines -- from a 1991 DOS strategy game to a 13 MB MSVC 7.1 C++ RTS from 2006 -- the same fundamental approach works every time. [GAMES.md](GAMES.md) is the roll call, and it says how far each one has got.

---

## Why Static Recompilation?

There are a lot of ways to run old software:

| Approach | Pros | Cons |
|----------|------|------|
| **Emulation** (DOSBox, QEMU) | Easy, broad compatibility | Performance overhead, can't extend or fix |
| **Compatibility layers** (Wine, compat shims) | Drop-in, no modification | Fragile, breaks on edge cases, DRM issues |
| **Source ports** (ioquake3, OpenMW) | Full control, modern features | Requires source code somebody released |
| **Static recompilation** | Full control, works on *any* binary | Labor-intensive up front |

Static recompilation is the nuclear option. You don't need source code, and you don't need the original developers. You need your own copy of the program and the will to understand it.

The output is **native code** -- not emulated, not interpreted, not shimmed. It runs at full speed, can be debugged with modern tools, and can be extended with modern features (widescreen, modern input, networking, new renderers).

---

## The Universal Pipeline

Every project we've done follows the same pipeline. The specifics change, but the shape is always this ([PIPELINE.md](PIPELINE.md) has each phase in full):

```
 PHASE 0: RECONNAISSANCE
    What are we looking at? PE headers, sections, imports, exports.
    How was it compiled? What DLLs does it load? Is there DRM?

 PHASE 1: DISASSEMBLY
    Turn bytes into instructions. Find function boundaries.
    Build a call graph. Identify basic blocks.

 PHASE 2: CLASSIFICATION
    What's SDK code vs custom code? What's CRT vs game logic?
    What can we get from public sources (SDKs, released source)?
    What do we actually need to reverse-engineer?

 PHASE 3: LIFTING
    Turn assembly into C. Not pretty C -- correct C.
    Global register model. Memory address translation.
    Pattern-matched condition codes. FPU stack simulation.

 PHASE 4: SHIMMING
    Bridge the gap between then and now.
    Win32 API -> real Windows, or our own Win32 on SDL2.
    DirectDraw -> D3D11. DOS INTs -> C runtime. VGA -> a window.

 PHASE 5: BUILD & DEBUG
    Compile the lifted code. Fix the crashes.
    VEH crash handlers. ICALL trace buffers. Binary-search dispatch tables.
    This is where most of the time goes. And that's fine.

 PHASE 6: SHIP
    Native binary. Modern OS. No emulation required.
```

---

## Key Principles

### 1. Start With the Binary, Not the Problem

Don't guess what's inside. Don't assume. Run `pe_analyze.py` and read the output. The binary will tell you:

- **When it was compiled** (timestamp in PE header)
- **What compiler** (linker version, CRT imports, calling conventions)
- **What it depends on** (import table = your shim TODO list)
- **How it's structured** (sections, base address, relocations)
- **Whether it's protected** (SafeDisc, SecuROM, packed sections)

This takes ten minutes and saves weeks of wrong assumptions.

### 2. Classification Before Lifting

The single biggest time-saver in any recompilation project is figuring out **what you don't need to reverse-engineer**.

Gunman Chronicles has 3,990 functions. Sounds terrifying. But 3,131 of those (78%) are straight from the Half-Life SDK -- publicly available C++ source code. The actual custom work is 499 functions (12.5%). That's the difference between "impossible" and "a few weeks."

This applies to every project:
- **Quake-family games**: Huge chunks are public engine code
- **MFC applications**: Most UI code follows known patterns
- **DOS games**: MSC runtime is well-documented
- **Any game with a modding SDK**: Compare against SDK headers

Our classifiers (`combined_classify.py`) use four passes: name matching, string references, call graph propagation, and address clustering. They're not perfect, but they get you to 80%+ accuracy automatically.

### 3. Correctness Over Readability

Lifted C code is ugly. That's fine. The goal of the lifter is **functional equivalence**, not pretty code. A function that looks like this:

```c
void sub_00401000(void) {
    g_eax = MEM32(g_esp + 4);
    if (CMP_EQ(g_eax, 0)) goto label_1;
    g_ecx = MEM32(g_eax + 0x1C);
    RECOMP_ICALL(g_ecx);
    goto label_2;
label_1:
    g_eax = 0xFFFFFFFF;
label_2:
    return;
}
```

...is correct, compilable, and debuggable. That's all that matters for Phase 3. You can clean it up later once you know what it does. Or don't -- some functions will run for decades in their ugly lifted form and nobody will care.

### 4. The Global Register Model Works

Nearly every 32-bit project uses the same trick: x86 registers become C global variables.

```c
uint32_t g_eax, g_ecx, g_edx, g_ebx, g_esi, g_edi, g_esp;
```

This sounds cursed, and it kind of is, but it solves the hardest problem in static recompilation: **you don't need to recover calling conventions**. The original code passes parameters in registers and on the stack in whatever way the compiler felt like. By keeping registers global, every lifted function automatically preserves the original ABI.

For 16-bit and 64-bit code we use a CPU state struct instead, and for a 32-bit program that has to be re-entered from real code (Encarta's MFC was the first; see [HYBRID.md](HYBRID.md)). The idea is the same: don't fight the original code's assumptions.

### 5. Three-Tier Dispatch for Indirect Calls

The trickiest part of any recomp is indirect calls (`call [eax]`, vtable dispatches, function pointers). You can't statically resolve them. Our solution:

1. **Manual overrides** -- hand-written replacements for known hot paths
2. **Auto dispatch table** -- binary search over all lifted functions by address
3. **Import bridges** -- API wrappers for external DLL calls

The dispatch table is generated automatically. Manual overrides accumulate as you debug. Import bridges are your shim layer. Together, they handle every indirect call we've ever encountered.

### 6. The Shim Layer is the Product

For many projects, the most valuable output isn't the lifted code -- it's the **shim layer** that bridges old APIs to new ones.

`win32_compat.h`, from the first Soldier of Fortune project, was the start: a census of 275 Win32 calls, each marked as one that still works, needs a wrapper, needs replacing, or can be a stub. The hosts under `runtime/` are what grew out of that idea, and they are shared by every port: `native32` hands the calls to real Windows, `win32hle` answers them itself off Windows, `dos32` and `recomp16` are the DOS machine.

The same principle applies at every level:
- **DOS INT handlers** -> C runtime calls
- **VGA Mode 13h** -> SDL2 framebuffer
- **DirectDraw and Direct3D** -> D3D11, Metal or Vulkan
- **Winsock ordinal imports** -> modern socket API

### 7. DRM is a Speed Bump, Not a Wall

A wrapper like SafeDisc or SteamStub encrypts the code and decrypts it when the program starts. The lifter needs the code decrypted, so unwrapping your own copy is a step of the build, and usually a short one.

There are two ways. Where the scheme is understood, undo it directly, with nothing run: `steamstub.py` takes well under a second. Where it isn't, **let the wrapper do its job, then read the result**: `safedisc_dump.py` starts the game, waits for SafeDisc v1 to finish and reads the code back, and `emu_unpack.py` runs a packer's stub in an emulator. [PIPELINE.md](PIPELINE.md#copy-protection-and-packers-toolsdrm) lists them.

An unwrapped exe is still the publisher's program. It stays on your machine and never goes in a repo.

### 8. Format Reverse Engineering is Unavoidable (and Fun)

Every project hits proprietary file formats. Encarta 97 uses FIF (Fractal Image Format), M20 (Multimedia Viewer 2.0 containers), and SPAM (whatever that stands for). SoF uses GHOUL model bundles, MIP32 textures, and ROFF motion files. Civ 1 uses custom overlay loading via INT 3Fh.

You can't skip this work, but you can make it systematic:
1. Hex dump the file. Look for magic numbers and repeating structures.
2. Find the loader code in the binary (cross-reference file extension strings).
3. Write a standalone parser/dumper tool.
4. Validate by round-tripping: parse -> reconstruct -> compare.

Every format tool you write becomes reusable. The M20 parser works on any Microsoft Multimedia Viewer file, not just Encarta.

### 9. Automate the Boring Parts, Hand-Craft the Hard Parts

The pipeline has a clear automation boundary:

**Automate**: PE analysis, function discovery, basic block identification, instruction lifting, dispatch table generation, import stub templates, function classification.

**Hand-craft**: Complex control flow (computed gotos, longjmp), self-modifying code, inline assembly, hardware-specific behavior (timing, DMA), and the final 20% of functions where the lifter gets confused.

The automation handles 80% of the code. The remaining 20% is where the actual reverse engineering happens. But even there, the automated output gives you a starting point -- ugly C is easier to understand than raw assembly.

### 10. Every Project Makes the Next One Easier

This is the whole point of this repo. The tools compound:

- `pe_analyze.py` has been refined across every project in the table. It handles edge cases -- UPX packing, ordinal imports, non-standard image bases, and Watcom linkers that write `VirtualSize = 0` in every section header -- that we only discovered by hitting them.
- The 32-bit lifter started in XWA and has learned something from nearly every program since.
- The window every port opens started in Gunman Chronicles.
- The DOS layer from Civ is the start of every 16-bit DOS port.
- The SafeDisc dumper from XWA works on any SafeDisc v1 game.
- The Ghidra scripts from Gunman work on any binary.

**We're building a universal toolkit, one project at a time.**

### 11. A Tool You Have Not Scored Is a Tool You Do Not Know

The most expensive lesson in this repo. The 32-bit
disassembler ran on a dozen projects, reported its function count every time,
and nobody checked the count against anything. Then one project had a linker
map, we scored against it, and the disassembler was missing **7,331 real
functions** -- tail-called methods that no CALL anywhere in the image named.
Four lines of fix recovered 6,550 of them.

Every one of those dozen projects had been quietly lifting an incomplete
catalog and debugging the consequences at runtime, one unresolved indirect call
at a time, without ever suspecting the disassembler.

The lesson is not "write more tests". It is that a recovery tool reports how
much it *found*, never how much it *missed*, and the second number is the one
that matters. Get ground truth -- a linker map, a PDB, IDA -- and score against
it before you lift. `disasm/score_recovery.py` exists for exactly this, and
[CONSOLIDATION.md](CONSOLIDATION.md) is the whole story.

---

## When to Use Which Approach

Not every binary needs the full pipeline. Here's a decision tree:

```
Has its source code been released?
  YES -> Source port. Use classification tools to map SDK code.
  NO  -> Continue...

Is it a 16-bit DOS executable?
  YES -> decode16 -> analyze -> lift16 -> DOS compat runtime
  NO  -> Continue...

Is it a 16-bit NE (Win16 / OS-2)?
  YES -> ne_link, which lifts the program and its DLLs together, on the
         Win16 host. Get the PASCAL purge counts right or the crash
         lands in code that is fine.
  NO  -> Continue...

Is it a 32-bit DOS program (LE: DOS/4GW, PMODE/W)?
  YES -> le_parse -> disasm32 -> lift32 with dos=True -> dos32
  NO  -> Continue...

Is it a 32-bit PE (Win32)?
  YES -> Is it DRM protected?
         YES -> unwrap it first (tools/drm), then continue
         NO  -> pe_analyze -> disasm32 -> SCORE IT -> lift32
  NO  -> Continue...

Is it a 64-bit PE?
  YES -> disasm64 -> generate64 -> recomp64_cpu
  NO  -> A NeXTSTEP program? tools/macho. A console, or not x86 at all? One of
         the sibling toolboxes in the README.

Is it SDK/engine-based (Quake, GoldSrc, id Tech, Unreal)?
  YES -> Ghidra decompile -> classify against SDK -> reconstruct custom code only
  NO  -> Full lift pipeline

Is it C++ heavy (vtables, RTTI, templates)?
  YES -> GhidraStats + msvc_mangler + parse_vtables for structure recovery
  NO  -> Standard pipeline
```

---

## The Proof

More than a hundred projects. DOS to Win16 to Win32 to 64-bit Windows, with
NeXTSTEP on the side. Microsoft C 5.x, Borland, Watcom, MSVC 2 and up. Assembly
to C++ with virtual inheritance. Single executables to multi-DLL architectures.
Custom engines to licensed middleware. A strategy game, a flight sim, a
fractal-codec encyclopedia, a virtual pet, whole versions of Windows, and a 13 MB
RTS with 25,513 functions reachable only through vtables.

They are not all finished: some play from start to end, and some have only been
read. **But every one follows the same pipeline.** The tools are different at the edges, but the core approach -- analyze, disassemble, classify, lift, shim, build, debug -- is universal.

That's not a coincidence. It's a consequence of how compilers work. Every compiler turns structured source code into sequential machine instructions. Static recompilation reverses that process. The specifics vary, but the principle is as old as computing itself.

If it compiled once, it can compile again.

---

*"We're not reverse engineers. We're software archaeologists. And the dig site is every hard drive from the 90s."*
