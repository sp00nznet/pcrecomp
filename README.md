# pcrecomp

```
    ____  ______   ____  ________________  __  ___ ____
   / __ \/ ____/  / __ \/ ____/ ____/ __ \/  |/  // __ \
  / /_/ / /      / /_/ / __/ / /   / / / / /|_/ // /_/ /
 / ____/ /___   / _, _/ /___/ /___/ /_/ / /  / // ____/
/_/    \____/  /_/ |_/_____/\____/\____/_/  /_//_/

         "everything old is new again"
```

**The unified toolbox for tearing apart old PC software and putting it back together, better.**

pcrecomp turns old PC programs into C. It reads the original machine code from an
`.exe`, finds the functions, writes each one out as C, and links the result against a
runtime that answers the way DOS or Windows would. You get a native program: no
emulator, and no source code needed. It handles 16-bit DOS, 32-bit DOS extenders,
Windows from 3.1 to 64-bit, and what comes out runs on Windows 11, on Linux and macOS
without Wine, and here and there in a browser or on a console.

Every tool in here came out of a real port, so next time somebody wants to crack open
a dusty `.exe` from 1995 and make it run again, they start here.

---

## A few of our ports

| Port | Year | Where it stands |
|------|------|-----------------|
| [Red Alert 2 and Yuri's Revenge](https://github.com/sp00nznet/redalert2-recomp) | 2000 | Skirmishes and both campaigns, from 720p to 4K, on Windows, Linux and macOS. |
| [Theme Park](https://github.com/sp00nznet/themepark-recomp) | 1994 | From the title into a running park, on Windows, Linux and macOS. |
| [Tiberian Sun and Firestorm](https://github.com/sp00nznet/tiberiansun-recomp) | 1999 | Skirmishes up to 4K, and all four campaigns reach their first mission. |
| [Civilization III: Conquests](https://github.com/sp00nznet/civ3) | 2003 | Plays the same game as the original, turn after turn. Windows, and native Linux. |
| [Unreal Tournament](https://github.com/sp00nznet/ut99-recomp) | 1999 | Deathmatch, Capture the Flag and Assault in widescreen. The dedicated server runs too. |
| [SimCity 2000](https://github.com/sp00nznet/simcity2000) | 1996 | Build a city, save it, load it, watch it move. |
| [Wolfenstein 3-D](https://github.com/sp00nznet/wolf3d-recomp) | 1992 | Plays, saves and loads, with a high-resolution, widescreen 3D view. |
| [Knights of the Old Republic](https://github.com/sp00nznet/kotor-recomp) | 2003 | Not finished: a new game plays into the Endar Spire. |

There are over a hundred more, from Rogue and Encarta to Windows 95, and some are much
further along than others. **[docs/GAMES.md](docs/GAMES.md) lists them all.** You bring
your own copy of the original, and
[recomp-launcher](https://github.com/sp00nznet/recomp-launcher) builds most of the
playable ones for you.

## Built by the community

It isn't just us. These ports were made by other people, with pcrecomp doing some of
the work, and most of them sent something back.

| Port | Made by | What it is | What they gave back |
|------|---------|------------|---------------------|
| [cncr-recomp](https://github.com/cpressland/cncr-recomp) | [@cpressland](https://github.com/cpressland) | C&C Renegade on macOS, Linux and the Steam Deck, from your own Steam copy. | Much of what runs our ports off Windows: 64-bit hosts, and Direct3D on Metal and Vulkan. |
| [OpenGalacticBattlegrounds](https://github.com/CodaLilitari/OpenGalacticBattlegrounds) | [@CodaLilitari](https://github.com/CodaLilitari) | Star Wars: Galactic Battlegrounds, playable on Linux and Windows. The lifted code is being replaced with readable C under the game's own function names. | Sound and MFC windows off Windows, and a fix for signed compares under the newest MSVC. |
| [Lovelock](https://github.com/nicholasgower/Lovelock) | [@nicholasgower](https://github.com/nicholasgower) | SimEarth (1990), a DOS game, with all eight scenarios playing on Windows and Linux. | Computed `ret` in the 16-bit lifter. |
| [ofp-recomp](https://github.com/neurocontrarian/ofp-recomp) | [@neurocontrarian](https://github.com/neurocontrarian) | Operation Flashpoint as a 64-bit Linux program, with its Internet server list back. | 3D sound, `select` in Winsock, and faster x87 code and indirect calls. |
| [g-nome-recomp](https://github.com/rages4calm/g-nome-recomp) | [@rages4calm](https://github.com/rages4calm) | G-Nome (1997): all 22 campaign missions start and play, and so does multiplayer over the internet. | The DirectPlay fix that got its network games going, and better logs. |
| [pharaoh-mac](https://github.com/ostoich/pharaoh-mac) and [caesar4-mac](https://github.com/ostoich/caesar4-mac) | [@ostoich](https://github.com/ostoich) | Pharaoh and Caesar IV as apps for Macs with Apple silicon, made on your Mac from your own copy. | 18 findings, each with the file and the effect; many are fixed now. |
| [stonekeep-recomp](https://github.com/saulob/stonekeep-recomp) | [@saulob](https://github.com/saulob) | Stonekeep (1995) on Windows and Linux, with an enhanced renderer, waypoints and objective tracking. |  |
| [dos-recomp](https://github.com/soarqin/dos-recomp) | [@soarqin](https://github.com/soarqin) | Dozens of DOS games, most of them Chinese and Japanese, for the desktop, the web and phones. |  |

There are more, such as
[Need for Speed: Underground 2](https://github.com/codepdbh/nfsu2-recompiled) by
[@codepdbh](https://github.com/codepdbh) and
[Final Fantasy VII](https://github.com/bhuiyah/ff7-recomp-android) on Android by
[@bhuiyah](https://github.com/bhuiyah):
**[all 115 ports by 79 other people](docs/GAMES.md#by-other-people)**.

Others made *our* ports better. [@hauxir](https://github.com/hauxir) put Red Alert 2 in a web browser.
[@GatoHusmeador](https://github.com/GatoHusmeador) got its menus, saves and window right on the Mac.
[@erikomis](https://github.com/erikomis) worked out what GTA and GTA2 need off Windows.
[@olivergrosche](https://github.com/olivergrosche) sped up KISS Psycho Circus and got the later CivNet running.
[@yeager](https://github.com/yeager), [@pete-jorgensen](https://github.com/pete-jorgensen), [@trammel](https://github.com/trammel) and [@wheatleyinspace](https://github.com/wheatleyinspace)
fixed the tools themselves, and [@didslima](https://github.com/didslima) chased a movie bug through eleven
test runs. [CONTRIBUTORS.md](CONTRIBUTORS.md) tells each story properly. Thank you,
all of you.

**Made something with it?**
[Open an issue](https://github.com/sp00nznet/pcrecomp/issues/new) with a link and we'll
add it, however early it is. We only ask what we ask of our own ports: players bring
their own copy, so we can't list one that includes, downloads or links to a copy of the
game. The game should also be at least ten years old.

## Quick start

You need Python 3.10 or later, and a C compiler for what comes out.

```bash
git clone https://github.com/sp00nznet/pcrecomp
cd pcrecomp
pip install capstone pefile

# What is this .exe? Is it packed or copy-protected?
python tools/pe/pe_analyze.py mystery.exe
python tools/pe/analyze_sections.py mystery.exe

# 32-bit Windows: analyze, disassemble and lift to C in one go
python -m tools game.exe --all --output src/recomp/gen/

# 16-bit DOS
python tools/disasm/decode16.py GAME.EXE --resident

# 16-bit Windows
python tools/ne/ne_parse.py GAME.EXE
```

That is the easy half. The other half is giving the C a program to live in: imports, a
window, sound. [docs/TOOLS.md](docs/TOOLS.md) has a how-to for each kind of program,
for packed and protected ones, and for checking that the lift is right.
[Starting a new project](docs/TOOLS.md#starting-a-new-project) is the checklist.

## What's in the box

```
pcrecomp/
  tools/       Python, mostly: read the binary, find its functions, lift them to C,
               test the lift, unpack, and check a repo is safe to publish
  runtime/     What the lifted C links against: DOS, Win16, Win32 and Win64 hosts,
               and the shared game window, GPU 3D and input replay
  ports/       Docker recipes for consoles, Android and the browser
  templates/   A starter CMakeLists and .gitignore
  cmake/       Helpers for adding the generated C and the window to a build
  docs/        The rest of the story
```

| You have | Lift it with | Run it on |
|----------|--------------|-----------|
| 16-bit DOS (MZ) | `lift/lift16` | `runtime/recomp16` |
| 32-bit DOS extender (LE) | `lift/lift32`, through `tools/le` | `runtime/dos32` |
| 16-bit Windows (NE) | `lift/ne_lift` | `runtime/win16` |
| 32-bit Windows (PE) | `lift/lift32` or `lift/lift32_cpu` | `runtime/native32` on Windows, `runtime/win32hle` anywhere else |
| 64-bit Windows (PE) | `lift/lift64_cpu` | `runtime/recomp64_cpu` |

[Every tool, one line each](docs/TOOLS.md#every-tool-one-line-each) is the full list, and
[Running off Windows](docs/TOOLS.md#running-off-windows) says what works on Linux and macOS.

### Sibling toolboxes

Same idea, different machine: [xboxrecomp](https://github.com/sp00nznet/xboxrecomp)
(the original Xbox, our closest relative),
[macrecomp](https://github.com/sp00nznet/macrecomp) (68k Macintosh),
[netrecomp](https://github.com/sp00nznet/netrecomp) (.NET, for Unity games),
[gmrecomp](https://github.com/sp00nznet/gmrecomp) (GameMaker), and
[systemes3recomp](https://github.com/sp00nznet/systemes3recomp) and
[lindberghrecomp](https://github.com/sp00nznet/lindberghrecomp) (Sega arcade boards).

## Where the docs are

| Doc | What it covers |
|-----|----------------|
| [docs/GAMES.md](docs/GAMES.md) | Every public port, ours and other people's, and where each one stands |
| [docs/TOOLS.md](docs/TOOLS.md) | Every tool, the how-tos, the requirements, and starting a new project |
| [docs/PHILOSOPHY.md](docs/PHILOSOPHY.md) | Why static recompilation, and the approach end to end |
| [docs/PIPELINE.md](docs/PIPELINE.md) | Each phase, which tool, what it emits |
| [docs/DOS32.md](docs/DOS32.md) | The host for 32-bit DOS extender programs |
| [docs/DISASM64.md](docs/DISASM64.md) | Finding the functions of a 64-bit program |
| [docs/PRESENT.md](docs/PRESENT.md) | The shared game window: scaling, fullscreen, the F10 menu, the mouse and the pad |
| [docs/GPU3D.md](docs/GPU3D.md) | Drawing a DirectX 3-6 game's 3D on Direct3D 11, at the window's size |
| [docs/HYBRID.md](docs/HYBRID.md) | Running lifted code *inside* a real program, and how to debug it when it breaks |
| [docs/PORTS.md](docs/PORTS.md) | Consoles, Android and the browser |
| [docs/PROJECTS.md](docs/PROJECTS.md) | Which project gave us which tool, and why it exists |
| [docs/PUBLISHING.md](docs/PUBLISHING.md) | What must not be in a public repo, and how to get it out |
| [docs/CONSOLIDATION.md](docs/CONSOLIDATION.md) | What came from xboxrecomp, and what measuring function recovery found |
| [tools/ne/README.md](tools/ne/README.md) | The Win16 front end in detail |
| [tools/ida/README.md](tools/ida/README.md) | Running the IDA scripts headless |
| [runtime/win32hle/README.md](runtime/win32hle/README.md) | Our own Win32, for running off Windows |

## Philosophy (the short version)

> Any PC application ever compiled can be systematically deconstructed and rebuilt for modern hardware. It's not magic, it's just work -- and with the right tools, it's *less* work every time.

The pattern is always the same: **Analyze -> Disassemble -> Classify -> Lift -> Shim ->
Build -> Debug -> Ship.** The long version is [docs/PHILOSOPHY.md](docs/PHILOSOPHY.md).

## Contributing

Pull requests, bug reports and "it breaks on my game" are all welcome. The best ones say
which program, which instruction or call, and what the original does. A small test helps.
Before you push a port of your own, run `python tools/audit_repo.py` on it: game files and
lifted C never go in git.

pcrecomp is built by more than one person. **[CONTRIBUTORS.md](CONTRIBUTORS.md)** says who
did what.

## Credits

Built on other people's tools, and on published reverse-engineering work:

- **[capstone](https://www.capstone-engine.org/)** (BSD-3-Clause) — the
  disassembly engine under every lifter here.
- **[pefile](https://github.com/erocarrera/pefile)** (MIT) — PE parsing,
  including the `.reloc` walk the 32-bit lifters rely on.
- **[Ghidra](https://ghidra-sre.org/)** (Apache-2.0) and **IDA Pro** — hosts for
  the headless scripts in `tools/ghidra/` and `tools/ida/`; function boundaries
  and decompilation.
- **[Exhume](https://github.com/abedegno/exhume)** (MIT, abedegno) — the
  methods of `lift/difftest.py --pe` (a single routine's original bytes in
  Unicorn against its C, on seeded random and edge-case inputs; Exhume's
  `tools/fuzzasm.py`) and of `runtime/replay/` (input recorded at the
  program's own clock, replayed at the same point, compared at named
  checkpoints; its `docs/port.md`, "Verifying a port"). Reimplemented here,
  no code copied.
- **Kostya Shishkov** and **Alyssa Milburn** — their published work on the
  FVF/IFS fractal codec family underpins `tools/formats/ftcdecode/`.
- **[ymfm](https://github.com/aaronsgiles/ymfm)** (BSD-3-Clause, Aaron Giles) — the
  OPL3 chip `runtime/dos32` plays music on, in `third_party/ymfm/`.
- **[zlib](https://github.com/madler/zlib)'s blast** (zlib license, Mark Adler) —
  ported to Python in `tools/assets/is3extract.py`.

The last two are in this repository, and [NOTICE](NOTICE) has their terms. The rest are
used as libraries, hosts or published methods, under their own licenses.

## License

**MIT** — see [LICENSE](LICENSE). Use these tools to bring back whatever
software you love.

One thing the license cannot give you: rights to the software you point these
tools at. Lifting a binary produces a derivative work of that binary, so the
output carries whatever license the original does. Own what you take apart.

Everything here is original work except the third-party code listed in
[NOTICE](NOTICE), which keeps its own license.

---

*Built with stubbornness and too much coffee by
[sp00nznet](https://github.com/sp00nznet) and [everyone who has sent a fix](CONTRIBUTORS.md)*
