# Games, programs and systems

Every public port built with pcrecomp that we know of: [ours](#ours), and the ones
[made by other people](#by-other-people). Each one needs **your own copy** of the
original. No port listed here comes with the game.

This page is about where each port stands on a PC. Getting a port onto a console,
a phone or a web page is [PORTS.md](PORTS.md); which project gave us which tool is
[PROJECTS.md](PROJECTS.md).

## Ours

**Where to get one.** Where the last column says *launcher*, use
[recomp-launcher](https://github.com/sp00nznet/recomp-launcher): pick the title,
show it your copy, and it builds the port on your machine. Where it says *its repo*,
follow the setup steps in that repo's README.

A port's own README has the last word on how it stands; this page is a snapshot from
December 2026. The year is the year of the edition we work from.

### Playable

You can sit down and use these. Most still have something missing, and their READMEs
say what.

| Title | Year | What it was | Where it stands | Get it |
|---|---|---|---|---|
| [Seventh Edition Unix (V7/x86)](https://github.com/sp00nznet/v7x86-recomp) | 1979 | 32-bit Unix system | A working shell, editor and C compiler, under Linux or WSL. | launcher |
| [Zork I](https://github.com/sp00nznet/zork-recomp) | 1980 | Z-machine story, 16-bit DOS | Playable, with save and restore. The story file itself is turned into C, and Infocom's own DOS interpreter is lifted beside it; the two print the same transcript. | launcher |
| [Rogue](https://github.com/sp00nznet/rogue-recomp) | 1985 | 16-bit DOS | Playable from the title to saving and picking up again. | launcher |
| [Civilization](https://github.com/sp00nznet/civ) | 1991 | 16-bit DOS | New games, cities, research, saving and loading. The late game hasn't been played through. | its repo |
| [Johnny Castaway](https://github.com/sp00nznet/johnny-recomp) | 1992 | Win16 screen saver | Runs as a 64-bit Windows screen saver, settings and preview included. | launcher |
| [Wolfenstein 3-D](https://github.com/sp00nznet/wolf3d-recomp) | 1992 | 16-bit DOS | Plays, saves and loads, with a high-resolution, widescreen 3D view. | its repo |
| [Blake Stone: Aliens of Gold and Planet Strike](https://github.com/sp00nznet/blakestone) | 1993 | 16-bit DOS | Both games play, on Windows and Linux. Not played to the end yet. | launcher |
| [Bolo Adventures III](https://github.com/sp00nznet/bolo) | 1993 | DOS, QuickBASIC | Playable, PC speaker included. | its repo |
| [DinoPark Tycoon](https://github.com/sp00nznet/dinopark) | 1993 | 16-bit DOS | Playable, with music and saved parks. Most sound effects come out wrong. | its repo |
| [Epic Pinball](https://github.com/sp00nznet/epicpinball) | 1993 | 16-bit DOS | All 13 tables play, on Windows and Linux. | launcher |
| [Syndicate Plus](https://github.com/sp00nznet/syndicate-recomp) | 1993 | DOS/4GW | The intro, the menus and the first mission play, with sound. | launcher |
| [Theme Park](https://github.com/sp00nznet/themepark-recomp) | 1994 | DOS/4GW | From the title into a running park, on Windows, Linux and macOS. Browser and 3DS builds are experimental. | launcher |
| [CivNet](https://github.com/sp00nznet/civnet-recomp) | 1995 | Win16 | Cities, turns, saving and loading. No sound or multiplayer yet. | launcher |
| [Hover!](https://github.com/sp00nznet/hover) | 1995 | Win32 | Level 1 plays to its end. Split screen for two to four, and online play. | launcher |
| [Catz](https://github.com/sp00nznet/catz-recomp) | 1996 | Win16 | Playable: adoption, toys, saving and sound. Some option dialogs don't open. | its repo |
| [Encarta 97 Encyclopedia](https://github.com/sp00nznet/encarta) | 1996 | Win32, MFC | Articles, pictures, video and MindMaze work. | launcher |
| [SimCity 2000](https://github.com/sp00nznet/simcity2000) | 1996 | Win32, MFC | Build a city, save it, load it, watch it move. Windows, and Linux under Wine. | launcher |
| [Dance eJay and family](https://github.com/sp00nznet/ejay) | 1997 | Win32 | The three eJay 2 programs open and play, on Windows, Linux and macOS. Saved songs can't be opened yet. | launcher |
| [Grand Theft Auto](https://github.com/sp00nznet/gta) | 1997 | Win32 | Playable, with sharp 3D up to 4K, two-player network games and co-op. No saved games yet. | its repo |
| [POD Gold](https://github.com/sp00nznet/pod-recomp) | 1997 | Win32, MMX | From the start to a race of your own and back. No CD music. | launcher |
| [MechCommander Gold](https://github.com/sp00nznet/mcg-recomp) | 1998 | Win32 | The first campaign mission plays from start to finish. | launcher |
| [The House of the Dead](https://github.com/sp00nznet/hotd-recomp) | 1998 | Win32 | The first arcade chapter plays. Two players online. | launcher |
| [Command & Conquer: Tiberian Sun and Firestorm](https://github.com/sp00nznet/tiberiansun-recomp) | 1999 | Win32 | Skirmishes up to 4K, and all four campaigns reach their first mission. Windows, Linux and macOS. | launcher |
| [Grand Theft Auto 2](https://github.com/sp00nznet/gta2-recomp) | 1999 | Win32, DirectX 6 | A playable start in Anywhere City, with the 3D on the GPU and an Xbox pad. | launcher |
| [Unreal Tournament](https://github.com/sp00nznet/ut99-recomp) | 1999 | Win32 | Deathmatch, Capture the Flag and Assault, played by hand in widescreen. The dedicated server runs too. | launcher |
| [Borland C++ 5.5 compiler and linker](https://github.com/sp00nznet/bcc55-recomp) | 2000 | Win32 command line | Their output matches the original's, byte for byte, in all six test builds. | launcher |
| [Command & Conquer: Red Alert 2 and Yuri's Revenge](https://github.com/sp00nznet/redalert2-recomp) | 2000 | Win32 | Skirmishes and both campaigns, from 720p to 4K. Windows, Linux and macOS. | launcher |
| [Gunman Chronicles](https://github.com/sp00nznet/gunman) | 2000 | Win32, GoldSrc | Playable, with saves and widescreen. Every module is recompiled. | launcher |
| [Napster 2.0](https://github.com/sp00nznet/napster-recomp) | 2001 | Win32 | Logs in, searches and transfers files against a test server on your own PC. It talks to nothing else. | launcher |
| [Star Wars: Galactic Battlegrounds](https://github.com/sp00nznet/swgb-recomp) | 2001 | Win32 | Skirmishes up to 4K, and LAN games. Not played to a finish yet. | launcher |
| [Crazy Taxi](https://github.com/sp00nznet/crazytaxi-recomp) | 2002 | Win32, Direct3D 8 | Arcade runs and fares, at any window size and in widescreen. | launcher |
| [AmazingMIDI](https://github.com/sp00nznet/amazingmidi-recomp) | 2003 | Win32 | Turns a recording into a .mid file, the same bytes as the original. | launcher |
| [Civilization III: Conquests](https://github.com/sp00nznet/civ3) | 2003 | Win32 | Plays the same game as the original, turn after turn. Windows, and native Linux. | launcher |
| [Retail Plus Lite](https://github.com/sp00nznet/retailplus-recomp) | 2003 | Win32, CA-Visual Objects | The till works: items, sales and exports match the original. | launcher |
| [Rise of Nations: Extended Edition](https://github.com/sp00nznet/riseofnations-recomp) | 2003 | Win32 | Quick battles and custom games play. Campaigns and saves are untested. | launcher |
| [SimCity 4 Deluxe](https://github.com/sp00nznet/simcity4) | 2003 | Win32 | Runs a city and saves it, and the original game loads the save. | launcher |
| [The Matrix Online](https://github.com/sp00nznet/matrix) | 2005 | Win32, Direct3D 9 | With its companion server: log in, walk Mega City, and finish two scripted missions. | its repo |
| [Rise of Nations: Rise of Legends](https://github.com/sp00nznet/rol) | 2006 | Win32, Direct3D 9 | Quick battles play, and the Vinci campaign runs into its first mission. | launcher |
| [Sambar Server 6.4](https://github.com/sp00nznet/sambar-recomp) | 2006 | Win32 service | Serves pages on your own PC; its answers match the original's. | launcher |
| [Peggle Deluxe](https://github.com/sp00nznet/peggle-recomp) | 2007 | Win32 | Playable. Stage 1-1 has been played. | launcher |

### Runs, not finished

These start, and get as far as it says.

| Title | Year | What it was | Where it stands | Get it |
|---|---|---|---|---|
| [Stunts](https://github.com/sp00nznet/stunts-recomp) | 1990 | 16-bit DOS | The menus and a race, with a high-resolution mode. The track editor opens. | launcher |
| [Wing Commander](https://github.com/sp00nznet/wingcommander-recomp) | 1990 | 16-bit DOS | The first mission flies, up to the landing. | launcher |
| [SimAnt](https://github.com/sp00nznet/simant) | 1991 | Win16 | A Quick Game starts and the colony lives, with music. | its repo |
| [Space Quest I (VGA)](https://github.com/sp00nznet/sq1-recomp) | 1991 | 16-bit DOS, SCI | The intro and the Arcada, with AdLib music. | launcher |
| [El-Fish](https://github.com/sp00nznet/elfish) | 1993 | DOS extender | Runs to its main menu. | its repo |
| [Gabriel Knight: Sins of the Fathers](https://github.com/sp00nznet/gk1-recomp) | 1993 | DOS/4GW, SCI | Day 1 starts, and Gabriel walks around the bookshop, with music. | launcher |
| [Mario Is Missing! CD Deluxe](https://github.com/sp00nznet/marioismissing-dos) | 1993 | 16-bit DOS | The castle and the first city, with voices. No music. | launcher |
| [Windows 3.11](https://github.com/sp00nznet/win311-recomp) | 1993 | Operating system | Program Manager and the applications run, on Windows and Linux, and on a 3DS emulator. | launcher |
| [Corridor 7: Alien Invasion](https://github.com/sp00nznet/corridor7) | 1994 | 16-bit DOS | The first floor plays, with music and effects. | launcher |
| [Jazz Jackrabbit](https://github.com/sp00nznet/jazz-recomp) | 1994 | DOS, protected mode | The first level, Diamondus, plays. No sound. | launcher |
| [Microsoft Space Simulator](https://github.com/sp00nznet/msspacesim) | 1994 | 16-bit DOS | The simulator runs, with its stations, planets, dialogs and music. | its repo |
| [NeXTDoom](https://github.com/sp00nznet/nextdoom) | 1994 | NeXTSTEP, Mach-O | Starts and plays its demos. No sound. | its repo |
| [Wacky Wheels](https://github.com/sp00nznet/wackywheels-recomp) | 1994 | DOS/4G | A Bronze Wheels race plays. Sound is off. | launcher |
| [X-COM: UFO Defense](https://github.com/sp00nznet/xcom-recomp) | 1994 | DOS/4GW | The Geoscape, and a mission on the ground. No sound. | launcher |
| [Bermuda Syndrome](https://github.com/sp00nznet/bermuda-recomp) | 1995 | Win16 | The first scene of a new game, with music. | its repo |
| [Fury3](https://github.com/sp00nznet/fury3) | 1995 | Win32 | Into the first mission, on Windows and Linux. | launcher |
| [Windows 95 (OSR2)](https://github.com/sp00nznet/win95) | 1995 | Operating system | The Explorer desktop, the Start menu, Notepad, Solitaire and Minesweeper work. | launcher |
| [Afterlife](https://github.com/sp00nznet/afterlife-recomp) | 1996 | Win32 | A new planet, zoning, roads and the scenarios. | launcher |
| [EarthSiege 2](https://github.com/sp00nznet/earthsiege2-recomp) | 1996 | Win32 | In the first mission you walk, turn and fire, with the CD music. | launcher |
| [Hellbender](https://github.com/sp00nznet/hellbender) | 1996 | Win32, MFC | From the title into the first mission, on Windows. | launcher |
| [Kai's Power Goo](https://github.com/sp00nznet/goo-recomp) | 1996 | Win32 | The Map and the Goo Room work, and you can goo a picture. | its repo |
| [Space Bucks](https://github.com/sp00nznet/spacebucks-recomp) | 1996 | Win16 | A new game runs and the first months play. No sound. | launcher |
| [Super Solvers: Gizmos & Gadgets! and siblings](https://github.com/sp00nznet/gizmos) | 1996 | Win32s | Gizmos & Gadgets plays its opening up to sign-in; Treasure Mountain! draws. | its repo |
| [Windows NT 4.0](https://github.com/sp00nznet/winnt4) | 1996 | Operating system | The Explorer desktop, the taskbar and the Start menu, on Windows 11. | launcher |
| [Star Wars: Shadows of the Empire](https://github.com/sp00nznet/shadows-recomp) | 1997 | Win32 | The first level, Hoth, plays, with a pad and widescreen up to 4K. | launcher |
| [Star Wars: X-Wing vs. TIE Fighter and Balance of Power](https://github.com/sp00nznet/xvt-recomp) | 1997 | Win32 | Both fly, alone and between two machines. No release yet. | its repo |
| [Streets of SimCity](https://github.com/sp00nznet/streetsofsimcity) | 1997 | Win32 | The garage, and driving the first mission's city. | its repo |
| [The Simpsons: Virtual Springfield](https://github.com/sp00nznet/virtualspringfield) | 1997 | Win32 | The intro, Town Square and walking around. | launcher |
| [Beavis and Butt-Head: Bunghole in One](https://github.com/sp00nznet/bunghole) | 1998 | Win32 | The menus and the first hole's fly-through. The putt stalls. | its repo |
| [MechWarrior 2: The Titanium Trilogy](https://github.com/sp00nznet/mechwarrior2-recomp) | 1998 | Win32 | MechWarrior 2 plays an Instant Action mission at any resolution; the other two reach their menus. No sound. | launcher |
| [Monster Truck Madness 2](https://github.com/sp00nznet/mtm) | 1998 | Win32 | A race drives, though not to the finish. | its repo |
| [Operation Neptune](https://github.com/sp00nznet/operationneptune) | 1998 | Win32 | The opening plays and you're in the submarine. No mission has been finished. | its repo |
| [Shogo: Mobile Armor Division](https://github.com/sp00nznet/shogo-recomp) | 1998 | Win32, LithTech | Loads into the first mission. | launcher |
| [Star Wars: Rogue Squadron 3D](https://github.com/sp00nznet/rogue-squadron-recomp) | 1998 | Win32, Direct3D 6 | The intro, the menus and the first mission. | launcher |
| [Star Wars: TIE Fighter](https://github.com/sp00nznet/tiefighter-recomp) | 1998 | Win32 | The first mission flies, with sound. No release yet. | its repo |
| [Star Wars: X-Wing](https://github.com/sp00nznet/xwing-recomp) | 1998 | Win32 | The intro, the concourse and the first mission in the X-Wing cockpit, with the 3D at your screen's resolution. No release yet. | its repo |
| [MechWarrior 3](https://github.com/sp00nznet/mechwarrior3-recomp) | 1999 | Win32, DirectX 6 | Reaches an Instant Action mission under a test script. Nobody has played it by hand yet. | launcher |
| [Nocturne](https://github.com/sp00nznet/nocturne) | 1999 | Win32 | The opening of Volume 1, and walking around the Spookhouse. | launcher |
| [Recoil](https://github.com/sp00nznet/recoil-recomp) | 1999 | Win32, DirectX 5 | The tank drives in the first mission under a test script. | launcher |
| [Sim Theme Park](https://github.com/sp00nznet/simthemepark-recomp) | 1999 | Win32 | A park opens and runs. This one is no longer being worked on. | launcher |
| [Star Wars: X-Wing Alliance](https://github.com/sp00nznet/xwa) | 1999 | Win32 | The first campaign mission is won under a test script, and two machines fly together on a LAN. No release yet. | its repo |
| [Windows 98 Second Edition](https://github.com/sp00nznet/win98) | 1999 | Operating system | The Explorer desktop, the Start menu and the accessories work. | launcher |
| [Crimson Skies](https://github.com/sp00nznet/crimsonskies) | 2000 | Win32, Direct3D 6 | The menus, an Instant Action flight and the debrief. | its repo |
| [KISS Psycho Circus: The Nightmare Child](https://github.com/sp00nznet/kiss-recomp) | 2000 | Win32, LithTech | Into the first level, at any resolution. Firing and sound are untried. | launcher |
| [Soldier of Fortune](https://github.com/sp00nznet/sof-recomp) | 2000 | Win32, OpenGL | The first map plays, at any window size. | launcher |
| [Star Wars: Force Commander](https://github.com/sp00nznet/forcecommander) | 2000 | Win32 | Into the campaign's 3D briefing room. | its repo |
| [Windows 2000](https://github.com/sp00nznet/win2000) | 2000 | Operating system | The Explorer desktop, on Windows 11 and Linux. | launcher |
| [Fallout Tactics](https://github.com/sp00nznet/fallouttactics-recomp) | 2001 | Win32 | Into the first mission, with sound. | launcher |
| [MechCommander 2](https://github.com/sp00nznet/mechcommander2-recomp) | 2001 | Win32, DirectX 7 | The first mission loads and the battlefield draws. | launcher |
| [The House of the Dead 2](https://github.com/sp00nznet/hotd2-recomp) | 2001 | Win32 | Played by hand into the first stage, with two players. | its repo |
| [Tribes 2](https://github.com/sp00nznet/tribes2-recomp) | 2001 | Win32, OpenGL | The first training mission runs to its end. | launcher |
| [Windows XP (SP3)](https://github.com/sp00nznet/winxp) | 2001 | Operating system | The desktop, the taskbar and the Start menu, in the Luna theme. | launcher |
| [Periodic Table 2002](https://github.com/sp00nznet/periodictable-recomp) | 2002 | Visual Basic 6 | Starts, shows each element and searches. | launcher |
| [Star Wars: Knights of the Old Republic](https://github.com/sp00nznet/kotor-recomp) | 2003 | Win32, OpenGL | A new game plays into the Endar Spire. | launcher |
| [Macromedia Flash MX 2004](https://github.com/sp00nznet/flashmx-recomp) | 2004 | Win32, MFC | The authoring window opens, and a test document exports to the same .swf as the original's, byte for byte. | launcher |
| [The Movies](https://github.com/sp00nznet/themovies) | 2005 | Win32, Direct3D 9 | The intro, the main menu, and under a test script a new studio. | its repo |
| [Dustbowl](https://github.com/sp00nznet/dustbowl-recomp) | 2015 | Win32, AGS | From the title into the first room. | launcher |
| [TempleOS](https://github.com/sp00nznet/templeos) | 2017 | 64-bit operating system | Terry A. Davis's system starts up to its Adam desktop, where commands typed at the shell run, and so does his game Squirt. Windows and Linux. | launcher |

### Early

| Title | Year | What it was | Where it stands | Get it |
|---|---|---|---|---|
| [Missile Attack!](https://github.com/sp00nznet/missileattack) | 1992 | Win16 | A small test case for the 16-bit tools. | its repo |
| [Coaster](https://github.com/sp00nznet/coaster) | 1993 | 16-bit DOS | Starts, and gets into the game's own code. | its repo |
| [The Even More Incredible Machine](https://github.com/sp00nznet/tim) | 1993 | Win16 | Studied; nothing runs yet. | its repo |
| [The Magic School Bus Explores the Human Body](https://github.com/sp00nznet/msbus) | 1994 | Win16 | Studied; nothing runs yet. | its repo |
| [World Empire](https://github.com/sp00nznet/worldempire) | 1994 | Visual Basic 3 | The Visual Basic runtime lifts and links; the game doesn't start yet. | its repo |
| [Microsoft Bob](https://github.com/sp00nznet/bob) | 1995 | Win16 | Its startup code runs. No house on screen yet. | its repo |
| [Terminal Velocity](https://github.com/sp00nznet/tv) | 1995 | DOS, 32-bit | Studied; nothing runs yet. | its repo |
| [Jurassic Park: Trespasser](https://github.com/sp00nznet/trespasser) | 1998 | Win32 | Studied; nothing runs yet. [saulob's port](#by-other-people) plays. | its repo |
| [Star Wars: Rebellion](https://github.com/sp00nznet/rebellion-recomp) | 1998 | Win32 | Plays its intro movie. | its repo |
| [Heavy Metal: F.A.K.K.2](https://github.com/sp00nznet/heavymetal) | 2000 | Win32, id Tech 3 | The engine starts, and stops before a picture. | its repo |
| [One Must Fall: Battlegrounds](https://github.com/sp00nznet/omfbg) | 2003 | Win32 | Studied; nothing runs yet. | its repo |
| [Black & White 2](https://github.com/sp00nznet/bw2) | 2005 | Win32 | Studied; nothing runs yet. | its repo |
| [Command & Conquer 3: Tiberium Wars](https://github.com/sp00nznet/tiberiumwars-recomp) | 2007 | Win32, Direct3D 9 | Starts, and stops before the first picture. | its repo |

### On the sibling toolboxes

Some of our titles aren't x86 programs, or don't use pcrecomp's lifters. They live with
their own toolbox:

- [netrecomp](https://github.com/sp00nznet/netrecomp): .NET, for Unity games
- [gmrecomp](https://github.com/sp00nznet/gmrecomp): GameMaker Studio
- [macrecomp](https://github.com/sp00nznet/macrecomp): 68k Macintosh
- [xboxrecomp](https://github.com/sp00nznet/xboxrecomp): the original Xbox
- [systemes3recomp](https://github.com/sp00nznet/systemes3recomp) and
  [lindberghrecomp](https://github.com/sp00nznet/lindberghrecomp): Sega arcade boards.
  Both use pcrecomp for the lifting.

[SkiFree](https://github.com/sp00nznet/skifree) is one of ours too, but it is rebuilt
from decompiled C rather than lifted.

## By other people

These are not ours. The people named here made them, decide where they go, and answer
for them; being on this page doesn't mean we've tested or endorse them. What each
line says comes from the port's own README, which is also where to look for how to
build it and what it needs.

| Port | The game | Made by | What it does |
|---|---|---|---|
| [dos-recomp](https://github.com/soarqin/dos-recomp) | Dozens of DOS games, most of them Chinese and Japanese (Xuan-Yuan Sword II, Uncharted Waters II, Richman 3) | [@soarqin](https://github.com/soarqin) | Builds for the desktop, the web and phones, each from your own DOS installation. pcrecomp supplies the x86 lifter and parts of the runtime. |
| [Lovelock](https://github.com/nicholasgower/Lovelock) | SimEarth (DOS, 1990) | [@nicholasgower](https://github.com/nicholasgower) | Plays, with all eight scenarios, saving and loading, on Windows and Linux. |
| [stonekeep-recomp](https://github.com/saulob/stonekeep-recomp) | Stonekeep (1995) | [@saulob](https://github.com/saulob) | Windows and Linux, with an enhanced renderer, waypoints and objective tracking. |
| [OpenHellbender](https://github.com/CodaLilitari/OpenHellbender) | Hellbender (1996) | [@CodaLilitari](https://github.com/CodaLilitari) | Starts from our Hellbender recompilation and replaces its code piece by piece with readable C. 64-bit, on Linux and Windows. |
| [g-nome-recomp](https://github.com/rages4calm/g-nome-recomp) | G-Nome (1997) | [@rages4calm](https://github.com/rages4calm) | A Windows beta. All 22 campaign missions start and play, and so does multiplayer over the internet. |
| [mib-recomp](https://github.com/CodaLilitari/mib-recomp) | Men in Black: The Game (1997) | [@CodaLilitari](https://github.com/CodaLilitari) | Playable across all 8 levels, on Linux and Windows, with pcrecomp unmodified. |
| [ff7-recomp-android](https://github.com/bhuiyah/ff7-recomp-android) | Final Fantasy VII (PC) | [@bhuiyah](https://github.com/bhuiyah) | Android. The app builds the game on your phone from your own copy. |
| [jurassic-park-trespasser-recomp](https://github.com/saulob/jurassic-park-trespasser-recomp) | Jurassic Park: Trespasser (1998) | [@saulob](https://github.com/saulob) | Windows and Linux, 64-bit, on Direct3D 11 or Vulkan, with ultrawide and pad support. |
| [ff8-recomp-android](https://github.com/bhuiyah/ff8-recomp-android) | Final Fantasy VIII (2013 or Remastered) | [@bhuiyah](https://github.com/bhuiyah) | Android. Built on your device from your own copy. |
| [pharaoh-mac](https://github.com/ostoich/pharaoh-mac) | Pharaoh and Cleopatra (1999) | [@ostoich](https://github.com/ostoich) | An app for Macs with Apple silicon, made on your Mac from your own GOG copy. |
| [wdwracing-recomp](https://github.com/CodaLilitari/wdwracing-recomp) | Walt Disney World Quest: Magical Racing Tour (2000) | [@CodaLilitari](https://github.com/CodaLilitari) | Lifts and compiles. Paused before its first run. |
| [OpenGalacticBattlegrounds](https://github.com/CodaLilitari/OpenGalacticBattlegrounds) | Star Wars: Galactic Battlegrounds and Clone Campaigns (2001) | [@CodaLilitari](https://github.com/CodaLilitari) | Playable on Linux and Windows. The aim is to replace the lifted code with readable C under the game's own function names. |
| [ofp-recomp](https://github.com/neurocontrarian/ofp-recomp) | Arma: Cold War Assault / Operation Flashpoint (2001) | [@neurocontrarian](https://github.com/neurocontrarian) | A native 64-bit Linux program, with Vulkan or OpenGL, and the Internet server list back. |
| [cncr-recomp](https://github.com/cpressland/cncr-recomp) | Command & Conquer: Renegade (2002) | [@cpressland](https://github.com/cpressland) | macOS and Linux, Steam Deck included, from your own Steam copy. Every campaign mission loads. |
| [TheFamilia](https://github.com/rzrbld/TheFamilia) | Mafia: The City of Lost Heaven (2002) | [@rzrbld](https://github.com/rzrbld) | ARM64 Linux handhelds, on SDL2 and OpenGL ES. |
| [swbh-recomp](https://github.com/CodaLilitari/swbh-recomp) | Star Wars: Bounty Hunter (2002, the 2024 PC release) | [@CodaLilitari](https://github.com/CodaLilitari) | The whole program lifts to C. Not compiled or run yet. |
| [nfsu1-recompiled](https://github.com/codepdbh/nfsu1-recompiled) | Need for Speed: Underground (2003) | [@codepdbh](https://github.com/codepdbh) | Windows and Android. In progress: its menus are reached. |
| [nfsu1web](https://github.com/yurasmetanka/nfsu1web) | Need for Speed: Underground (2003) | [@yurasmetanka](https://github.com/yurasmetanka) | In the browser, with WebAssembly and WebGPU. Work in progress, built on codepdbh's port as well. |
| [nfsu2-recompiled](https://github.com/codepdbh/nfsu2-recompiled) | Need for Speed: Underground 2 (2004) | [@codepdbh](https://github.com/codepdbh) | Windows and Android, on an enhanced fork of pcrecomp. |
| [nfsmwpc-recompiled](https://github.com/codepdbh/nfsmwpc-recompiled) | Need for Speed: Most Wanted (2005) | [@codepdbh](https://github.com/codepdbh) | Windows and Android, with LAN and online play. |
| [caesar4-mac](https://github.com/ostoich/caesar4-mac) | Caesar IV (2006) | [@ostoich](https://github.com/ostoich) | An app for Macs with Apple silicon, made on your Mac from your own copy. |
| [flatout2-portmaster](https://github.com/badcats72/flatout2-portmaster) | FlatOut 2 (2006) | [@badcats72](https://github.com/badcats72) | ARM64 Linux handhelds, with online play through OpenSpy. |
| [ra3-ios-android-win-mac-recomp](https://github.com/HolyCaonima/ra3-ios-android-win-mac-recomp) | Command & Conquer: Red Alert 3 (2008) | [@HolyCaonima](https://github.com/HolyCaonima) | Tools and parts of a port to iPad, Android, Windows and macOS. Not a complete build; it thanks pcrecomp. |
| [Singularity-recompiled](https://github.com/cosmo-jar/Singularity-recompiled) | Singularity (2010) | [@cosmo-jar](https://github.com/cosmo-jar) | Android, with touch controls, on Vulkan. |

Some people put their work into our own ports instead:

- [@hauxir](https://github.com/hauxir) put
  [Red Alert 2](https://github.com/sp00nznet/redalert2-recomp) in a web browser, and
  [@GatoHusmeador](https://github.com/GatoHusmeador) worked through its menus, saves and
  window on the Mac.
- [@erikomis](https://github.com/erikomis) worked out what
  [GTA](https://github.com/sp00nznet/gta) and
  [GTA2](https://github.com/sp00nznet/gta2-recomp) need to run off Windows.
- [@olivergrosche](https://github.com/olivergrosche) made
  [KISS Psycho Circus](https://github.com/sp00nznet/kiss-recomp) faster at 1080p, and got
  the later, four-language [CivNet](https://github.com/sp00nznet/civnet-recomp) running.

[CONTRIBUTORS.md](../CONTRIBUTORS.md) has everyone, and what each of them did.

### Add yours

Made something with pcrecomp?
[Open an issue](https://github.com/sp00nznet/pcrecomp/issues/new) with a link and a
sentence about it, and we'll add it. Early is fine. One rule, the same one we keep for
our own: players bring their own copy, so we can't list a port that includes, downloads
or links to a copy of the game.
