# Wolf CE

<img src="packaging/icons/wolf-ce-128.png" alt="Wolf CE" width="96" align="right">

A memory scanner, debugger and trainer for Linux. It finds and changes
values in running games, native ones and Windows games under Wine and
Proton, and it opens the Cheat Engine tables you already have.

Wolf CE is an independent program for Linux. It is compatible with Cheat
Engine's table files and script functions, and it is not affiliated with
Cheat Engine and contains none of its code. It began from
cheat-engine-linux, a separate MIT-licensed project by Taceddin Sancak
(not Cheat Engine itself); see the [credits](CREDITS.md).

<img src="docs/screenshot.png" alt="Wolf CE with a game open" width="900">

> Wolf CE is for single-player games, reverse engineering and learning. It
> does not try to get past anti-cheat, and it will not.

## What it does

- **Finds a value without settings.** Type the number the game shows,
  change it in the game, type the new number. Integers, floats and doubles
  are searched together (Tools > Find a Value).
- **Scans, edits, freezes.** Every value type and comparison, pointer
  scans that survive restarts, hotkeys, groups.
- **Debugs.** Breakpoints, stepping, "find out what writes to this
  address", break and trace, a disassembler and an assembler.
- **Runs Cheat Engine tables.** `.CT` and `.CETRAINER` files with their
  Lua and Auto Assembler scripts. A check lists what in a table would not
  work before you run it. Scripts ask before they run. A public
  [list of shared tables](docs/SHARED_TABLES.md), new and still small, is
  searched and downloaded from inside the app.
- **Reads game engines by name.** Unity (Mono and IL2CPP), Unreal 4 and 5,
  Godot, .NET, Java, Ren'Py, RPG Maker, GameMaker, RE Engine, and C++
  games by the class names in their program.
- **Works in emulators** in the console's own addresses, with cheat codes
  for more than a dozen consoles.
- **Makes trainers**, keeps a table working across game updates, and
  updates itself when you ask it to.
- **Has an AI assistant** (your own key or a local model) and an MCP
  server; every change to a game waits for your Allow.

The long list is in [docs/FEATURES.md](docs/FEATURES.md).

## What has been checked, and how

Everything is covered by automated tests on test programs. Fewer things
have been checked on real games, and this table says which. "By tests
only" means exactly that: it may still fail on a game.

| Area | On real games | By tests only |
| --- | --- | --- |
| Scanning, editing, freezing, find what writes | among them Hollow Knight and Stardew Valley (native Linux), NieR:Automata, Remnant, Vampire Survivors and Blasphemous (Proton) | |
| Cheat Engine tables | 28 tables load and save unchanged; Bloodborne (bbport) and NieR:Automata tables used in play | most other tables: checked without running them |
| Unity | Hollow Knight, Blasphemous, RimWorld, Disco Elysium, Vampire Survivors | other Unity versions |
| Unreal | Remnant (4.22), Hogwarts Legacy (4.27), Black Myth: Wukong (5.0), Robocop (5.2), Expedition 33 (5.4), Greedland (5.5): classes and objects read | writing a property in Unreal 5.1 and later |
| Godot | Until Then (4.1) | other Godot versions |
| C++ class names | Skyrim Special Edition running; 12 more games from their files | "Find a value" in a class's objects |
| Cyberpunk 2077 | classes from its script file; the class records of the running game (the 149 fields of the player's class match) | live objects |
| RE Engine | Street Fighter 6's type database, from its file | live objects |
| Emulators | real emulators running small test programs (22 RetroArch cores, Dolphin) or at their start screen (DuckStation, PCSX2 and others) | commercial games |
| One table across game updates | two builds of a test program | a real game update |
| Updating Wolf CE | the check and the download against GitHub | the package install on a real update |

Per game and per feature: [engines and games](docs/ENGINE_GAMES.md),
[features by target](docs/COMPATIBILITY.md). The test suites, the
sanitizer runs, the fuzzers and the checks under Wine, Proton and in
emulators are described in [CONTRIBUTING.md](CONTRIBUTING.md).

## Install

Each [release](https://github.com/wolfyrion/Wolf-CE/releases) has four
downloads, each with its `.sha256` and the publisher's signature of it
([checking a download](docs/INSTALL.md)):

| File | For |
| --- | --- |
| `WolfCE-<version>-x86_64.AppImage` | most distributions with glibc 2.35 or newer (Ubuntu 22.04+): `chmod +x` and run |
| `WolfCE-<version>-x86_64-portable.tar.gz` | the same, as a folder: unpack and run `./wolf-ce` |
| `wolfce_<version>_amd64.deb` | Ubuntu 24.04+, Debian 13, Linux Mint 22+ |
| `wolf-ce-<version>-1-x86_64.pkg.tar.zst` | Arch Linux, CachyOS, EndeavourOS, Manjaro |

From source (GCC 13 or newer, Qt 6.4 or newer):

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
```

Reading a game needs permission. Start the game from Wolf CE, or give the
programs the capability; do not run Wolf CE as root. The details, and the
other ways to install, are in [docs/INSTALL.md](docs/INSTALL.md).

## First steps

Start Wolf CE, open the game with **Ctrl+O** (tick "Games only"), type a
value you can see and press **First Scan**. Change the value in the game,
type the new one, **Next Scan**, until a few addresses are left. To use a
Cheat Engine table, File > Load it and tick its first entry.

Two small games made to be changed come with the app (Help menu):
`wolfce-tutorial`, nine lessons from a first scan to code injection, and
`wolfce-gtutorial`, three levels.

From a terminal:

```bash
wolfce-cli scan game --type i32 --value 100     # find a value
wolfce-cli write game 0x7f3a1000 999            # change it
wolfce-cli table-check table.CT                 # what in a table would not work
wolfce-cli --help                               # everything else
```

## How it is made

Wolf CE is written by one person with heavy use of AI coding assistants.
That is said here because it should be. What stands behind the code is
the testing: a regression suite that runs clean under the address and
undefined-behaviour sanitizers, fuzzers for every reader of untrusted
input, live checks under Wine and Proton and in real emulators, and the
table above for what a person has seen work in a game. Bug reports and
game reports are welcome; the issue forms ask for what is needed.

## Documentation

- [User guide](docs/USER_GUIDE.md) and a [walkthrough: a table for a new game](docs/WALKTHROUGH.md)
- [What Wolf CE does, in detail](docs/FEATURES.md) and [installing](docs/INSTALL.md)
- Engines: [Unity](docs/UNITY.md), [Unreal](docs/UNREAL.md), [Godot](docs/GODOT.md), [Java](docs/JAVA.md), [RPG Maker](docs/RPGMAKER.md), [GameMaker](docs/GAMEMAKER.md), [Ren'Py](docs/RENPY.md), [RE Engine](docs/RE_ENGINE.md)
- [Console emulators](docs/EMULATORS.md)
- [Lua scripting](docs/SCRIPTING.md), [compatibility with Cheat Engine's Lua](docs/LUA_COMPAT.md), [examples](examples)
- [Trainers](docs/TRAINERS.md), the [.wce table format](docs/WCE_FORMAT.md), [shared tables](docs/SHARED_TABLES.md), [mod this game](docs/MODDING.md)
- [AI agents and the MCP server](docs/MCP.md)
- [Upgrading from 1.x](docs/UPGRADING.md), [interface language](docs/I18N.md), [benchmarks](BENCHMARK.md)
- [Changelog](CHANGELOG.md), [roadmap](docs/ROADMAP.md), [contributing](CONTRIBUTING.md), [security](SECURITY.md), [credits](CREDITS.md)

## Support

Wolf CE is free and stays free. If it is useful to you, you can support
its development on Ko-fi:

<a href="https://ko-fi.com/wolfyrion"><img src="https://storage.ko-fi.com/cdn/kofi6.png?v=6" alt="Support me on Ko-fi" height="54"></a>

## License

MIT, see [LICENSE](LICENSE). The software Wolf CE uses and its licences
are in [THIRD_PARTY.md](THIRD_PARTY.md).
