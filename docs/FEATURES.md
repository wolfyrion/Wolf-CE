# What Wolf CE does, in detail

The short list is in the [README](../README.md). This page keeps the long one.

## What's new in 2.2

- **Wolf CE updates itself.** Help > Check for Updates... (and a look once
  a day at start, which Settings > Network switches off) shows a newer
  version with its notes; Install downloads the file for the way Wolf CE
  was installed, checks its SHA-256 against the release's and puts it in
  place. Nothing is installed without your click. See
  [Updating Wolf CE](USER_GUIDE.md#updating-wolf-ce).
- **One table for several versions of a game.** A repaired copy can keep
  the scripts it replaced, and two tables of one game merge into one file;
  each cheat takes the script that finds its code in the game that is
  running. After an update the repair is offered at once.
- **Trainers that paint their own window** work: Cheat Engine's named
  numbers (`clRed`, `bsNone`, `mbLeft`...), mouse and window events on
  forms and controls. `examples/painted_trainer.lua` is one.
- **More engines without a class browser of their own:** C++ games by the
  class names in their program (FromSoftware, Creation Engine, id Tech,
  Decima...), with a search for a number inside a class's objects;
  Cyberpunk 2077's classes and fields from its script file; RE Engine
  classes and what their objects hold, from the game's program file.
- **Cheat codes for more consoles:** Nintendo DS, PSP, PlayStation 2,
  GameCube, Wii and Dreamcast, and the cheat files of PCSX2, PPSSPP and
  Dolphin.
- **More desktops and systems checked:** the cheat keys and the overlay on
  KDE Plasma and Hyprland besides GNOME, X11 and Sway; building from
  source on Fedora, Debian, Ubuntu, Arch and Alpine, with each system's
  packages in [Installing Wolf CE](INSTALL.md).
- **C++ classes in older native Linux games:** programs built without
  PIE (Legend of Grimrock, Undertale's runner) and with packed
  relocations show their classes too.

## What's new in 2.0

- **Console games in their emulators.** Wolf CE finds the emulated console's
  RAM and works in the console's own addresses, the ones cheat codes and
  guides use: RetroArch (asked through the loaded core, 30 cores), standalone
  Mupen64Plus, and the emulators that need a BIOS or firmware: DuckStation,
  PCSX2, RPCS3, Dolphin, Cemu, Azahar and the Switch emulators built on yuzu
  (Eden, Citron, Sudachi). Emulators > Find Console RAM... scans by console
  value and adds records as `CONSOLE_RAM+offset`, so they follow the RAM
  after a restart; Pro Action Replay, GameShark, CodeBreaker and RetroArch
  `.cht` cheats become records you switch on. Find What Writes and Break
  and Trace work on a console address too, down to the emulator's own
  instruction. See [console emulators](EMULATORS.md) (it starts with
  your first cheat in an emulator).
- **Mod a game's look.** Game Engines > Appearance Finder... lists the fields
  that hold hair, skin, eyes, face, body shape, outfit and colours in Unity,
  .NET, Unreal Engine, Godot (3 and 4 to 4.7, GDScript and C#), Ren'Py,
  Pygame, LÖVE and Defold games, editable in place; Spot What Changed
  finds them in any game while you change the look in the game. Game
  Profiles keep what is known per game (where to change the look, online
  anti-cheat, mod tools, the fields found) as files to share, with 17
  profiles to start from, all marked untested. The Modding Guide covers mod
  loaders, asset tools, emulator texture packs and IPS/BPS ROM patches,
  which it applies to a copy. See [Mod this game](MODDING.md).
- **Games on Ren'Py, Pygame, MonoGame, FNA, LÖVE and Defold.** Their
  variables by name: Ren'Py 8 and 7 stores and a Python game's globals,
  .NET classes and fields, and a new LuaJIT reader for LÖVE and Defold
  (Game Engines > LÖVE / Lua browser..., `wolfce-cli luajit`, Lua
  `luajitVariables`), each checked on a small test game in a container. See
  [LÖVE and Defold](LUAJIT.md).
- **More of Cheat Engine's Lua:** 487 of CE 7.7.1's 594 global functions and
  61% of its class members, ranked by what CE's own scripts and real tables
  call: the cheat table's popup menu, text measurement on any control's
  Canvas, list view columns, Enter and Escape buttons on forms, scroll bars,
  thread results, forms from streams and RemoteExecutor stubs.
- **Remote and virtual targets go further.** Over a ceserver (Wolf CE's
  own, `wolfce-cli server`, or Cheat Engine's), Find What Writes, Break
  and Trace and native calls work from Lua and the GUI, for 64-bit and
  32-bit programs. A GDB stub (QEMU) guest is scanned, read, written,
  assembled into and single-stepped. Memory Viewer > Tools > Call Function
  Here... runs a game's function and shows what it returned, locally, over
  a ceserver and in static programs.
- **Faster on big games:** on an 8 GiB process a rounded float scan takes
  232 ms instead of 1.3 s, and a pointer scan 590 ms instead of 3.3 s
  ([benchmarks](../BENCHMARK.md)).
- **Keyboard and screen readers:** every control has a name a screen reader
  says, Tab follows the page, Alt+1 to 7 switch pages, and the theme text
  meets 4.5:1 contrast; both are checked in CI.
- **Sturdier:** a malformed Auto Assembler line can no longer freeze or close
  Wolf CE (the assembler runs in a worker with a deadline), table Lua can use
  only the pipes and sockets it opened, and new fuzz tests cover the GDB
  protocol, the ceserver and the console parsers.
- **Checked more widely:** an unattended weekly check, ARM64 builds tested in
  an emulated ARM64 machine, a ThreadSanitizer check of the scanners and the
  debugger, and a screenshot review of every window in both themes, at large
  text and at 150% and 200% scaling.

## What Wolf CE adds

- **Cheat tables that work like in Cheat Engine 7.7.1:** one symbol table
  shared by Auto Assembler and Lua (`registersymbol`, `registerSymbol`, names
  inside instructions), `memrec` in scripts, `moHideChildren`, bound object
  methods (`obj.destroy()`), and CE's error behavior. The Bloodborne bbport
  1.09 table, 580 records and 501 Lua chunks, runs as it does in CE. A load
  and a save keep everything CE wrote (records with options on their tag,
  comments, the code list, hotkey sounds, which play), checked on 28 real
  tables.
- **Table compatibility check:** Table > Check Table Compatibility... (and on
  every load) or `wolfce-cli table-check FILE` lists what in a table would not
  work, without running any of it.
- **Unity games, also under Proton:** CE's `mono_*` functions and
  `Namespace.Class:Method` names for Mono games under Wine and Proton (a small
  agent runs in the game) and for IL2CPP games, Proton or native (read from
  the game's files). See [Unity games](UNITY.md).
- **.NET games such as Stardew Valley:** Game Engines > Unity and .NET browser...
  and CE's `getDotNetDataCollector` read their classes, fields, static
  values and live objects through the game's own .NET debugging library,
  run in a separate helper without Wolf CE's permissions. The same
  collector works on Mono and IL2CPP games, and `injectDotNetDLL` runs your
  own .NET code in a Mono game.
- **Other engines:** Unreal, Godot (GDScript and C#), Ren'Py and Pygame
  (Python), LÖVE and Defold (LuaJIT), MonoGame and FNA (.NET), RPG Maker MV/MZ
  (saves, and the running game's numbers as its JavaScript engine keeps
  them), GameMaker (data files, and a search over its own numbers), Java
  games (classes, objects and values, edited and frozen through a small
  helper in the game) and RE Engine (classes and fields). See the
  [documentation](../README.md#documentation).
- **More of CE's Lua API:** 487 of CE 7.7.1's 594 global functions (most of
  the rest belong to CE's own windows or its Windows driver), including
  menus, popup menus, list and combo boxes, file dialogs, Lazarus `.LFM` forms
  (`createFormFromFile`), the forms a table keeps (`UDF1`, a trainer's
  `CETrainer`), custom Auto Assembler commands and assemblers,
  symbol lookup callbacks, files embedded in tables (`findTableFile`),
  `executeCode*` (also in Windows games under Wine and Proton, 32-bit too),
  C code compiled into the game (`compile`), SQLite databases, pipes and TCP
  sockets, web requests (this computer only unless unsafe Lua is allowed),
  settings, symbol lists, the write log, clipboard, translations and process
  lists, and 61% of the members of CE's classes (memory records, the
  address list, forms and controls, Canvas drawing, report list views,
  streams, memory scans with saved scans and OnScanDone, record hotkeys)
  ([coverage](LUA_COMPAT.md)).
- **Auto Assembler as tables write it:** module names inside instructions
  (`call game.exe+1234`, names with dots and hyphens), `(int)` casts, and
  `{$luacode}`: Lua run each time the game reaches a place, with the
  registers as variables.
- **Saved pointer maps:** save each game session's pointers and keep only the
  pointer paths that survive restarts (Pointer Scanner, or `wolfce-cli pointermap`).
- **Steam and Proton aware:** the process list names Steam games and marks
  Proton and Wine processes; "Games only" hides the rest.
- **Responsive on big games:** scans skip GPU device memory and share their
  work across all threads; a long table script never freezes the window.
- **Interface:** a Crimson theme (and Light and Dark), a live value graph,
  dockable panels with saved workspaces, and a keyboard shortcut list.

## Find a value in three steps

The **Hunt a value** page (Tools > Find a Value, Ctrl+Shift+F) needs no
scan settings: type the number the game shows, change it in the game (take
a hit, spend gold), type the new number or press It went up / It went down,
and when one place is left press Add to table. Integers, floats and doubles are all searched at
once. The AI Assistant does the same with one tool, `hunt_value`.

## Features

- **Scanning:** every value type, every Cheat Engine comparison, float rounding
  modes, region filters, multi-threaded disk-backed scans, undo, a saved
  scan to compare against, and pointer scans with rescan and saved pointer
  maps.
- **Editing:** typed writes, freezing (including increase or decrease only),
  hotkeys, groups, and records with pointer expressions such as `[[game+0x10]+8]`.
- **Debugger:** hardware and software breakpoints, conditional breakpoints in
  Lua, watchpoints, stepping, break-and-trace, and "find out what writes to
  this address", in the GUI, in Lua and from the command line
  (`wolfce-cli watch`, `trace`, `break`).
- **Disassembler and Auto Assembler:** Capstone-backed disassembly with jump
  arrows, symbols and DWARF lines; Cheat Engine compatible scripts with
  injection templates.
- **Tables and Lua:** `.CT`, `.CETRAINER` and JSON tables, a broad Cheat Engine
  compatible Lua API, and generated standalone trainers. Unsafe Lua (shell,
  file writes, native code) stays off unless you allow it.
- **Targets:** native Linux, Wine and Proton games, Mono/Unity (with a class
  dissector), emulators, and remote targets over the Wolf CE server (the ceserver protocol, so Cheat
  Engine's ceserver works too) or GDB/QEMU.
- **Tested where it runs:** features are checked live on many kinds of
  target (native glibc, i386, static and musl programs, Go, Podman,
  bubblewrap, Wine, new WoW64, Proton and Proton in the Steam runtime, the
  JVM, Node, Mono and .NET; real games such as Hollow Knight, Stardew
  Valley, Remnant and Vampire Survivors) through the GUI, the command line
  and Lua, each
  with a failure case: 211 of 298 feature-by-target cells so far, every
  other cell with basic live checks or an explicit refusal
  ([compatibility](COMPATIBILITY.md)).
- **Fast:** on a 32-thread CPU a first scan of 1 GB takes 33 ms against 56 ms
  for Cheat Engine 7.7.1, measured on the same machine ([benchmark](../BENCHMARK.md)).

## Launch your game and forget

Import your tables once (Start page > Automation > Import a table...): they
are kept in Wolf CE's tables folder and listed under Start page > Your
tables, each with its compatibility check. Wolf CE finds the table for a
game by the program it names, and for a game under Proton it prefers a copy
whose name says so ("Blasphemous (Proton).CT"). Star the cheats you always
use: they turn on by themselves when the game starts.

Turn on Start page > Automation: Wolf CE stays in the system tray, notices
when one of your games starts, attaches, loads its table and, for tables you
trust, turns your cheats back on. Without any ptrace permission, let Wolf CE
start the game: for a Steam game set its Launch Options to

```
/path/to/wolf-ce --launch %command%
```

Wolf CE runs once: starting it again (or opening a table from the file
manager) brings the running window forward, and a game started with
`--launch` while Wolf CE already runs is started by that Wolf CE.

Table > Check for Table Updates... lists your tables with the page each came
from (its forum thread, a GitHub page or a direct link). Wolf CE suggests a
page from the links inside a table; once you confirm it, a check fetches that
page and compares the table files listed there with the last check, so a new
version shows up as a new file. Nothing is downloaded, only public `https://`
pages are fetched, and the check at start is off until you turn it on.

### In-game overlay

Settings > Display > In-game overlay (off by default): Vulkan games that Wolf
CE starts (also through Steam's launch option above, and DXVK or VKD3D
games under Proton) show a small box in the top left with the cheats that are
on. See [docs/OVERLAY.md](OVERLAY.md).

### Gamepad and Steam Deck

Settings > Gamepad (off until you turn it on): hold Back (Select, View) and
press A, B, X, Y, the D-pad or a bumper to toggle cheat 1 to 10 of the loaded
table (its favorites, else its first cheats), Back+Start to turn them all
off, Back+RT or Back+LT for the next or previous preset, and Back with the
right stick pressed in (R3) to show or hide the in-game overlay, which then
names that combination instead of a keyboard key. It works while the game has the focus, and the game still gets every
button. With the second option the controller also moves around Wolf CE
while its window is in front. Controllers are read from `/dev/input`, which
desktops let the logged-in user read; on a Steam Deck keep Steam Input on.

### Presets

Game page > Save as preset... keeps the cheats that are on, and the values
they hold, under a name such as "Boss fight". Clicking the preset later turns
exactly those cheats on; with a gamepad, Back+RT and Back+LT go through the
presets. A `.wce` table carries its presets.

### After a game update

When a table loads for a game, Wolf CE checks the table's code patterns
against that version of the game (in the background, once per version). The
Game page then says that every pattern was found, or which cheats no longer
find their code, so a game update that broke a table shows before you
switch anything on. For broken cheats, Repair a Copy... looks for the
closest code in the new version and shows what it would change: patterns
moved to that code, and switch-off bytes set to the game's own. After your
review it saves a copy of the table; a change inside the code a cheat
replaces is left for a fix by hand. The same copy repairs the pointer
records that no longer read: an update usually moves the game's static data
by one amount, so the records vote, and each takes the base shift the most
records fit with a plausible value at the end (a record no shared shift
fits is listed). `wolfce-cli table-game-check <pid> table.CT [--repair
copy.CT]` does the same in a terminal.

Before an update breaks it, Table > Make Update-Proof Copy... protects a
table whose records start at a fixed place in the game (`"game.exe"+1A2B3C`).
For each such base it finds an instruction of the game that reads it, makes
a byte pattern of that instruction, and adds a first record, "Find the bases
(update-proof)", that finds the instruction by its pattern and registers a
symbol at the place it reads. The records use the symbols, so after an
update that moves the base they find it again by themselves, as long as
that instruction stays the same. Enable the first record before the
others. `wolfce-cli table-update-proof <pid> in.CT out.CT` does the same.

To keep a plain table, Table > Remember Bases for Repair... saves a copy
that leaves the addresses as they are and also keeps, for each base, the
pattern of the game's code that reads it (Cheat Engine ignores that part).
After an update, Repair a Copy... finds that code again and moves every
record on the base with it. `wolfce-cli table-remember-bases <pid> in.CT
out.CT` does the same.

A repaired copy can also keep the scripts it replaced (a box in the
review, on by default): one table then works on the game before and after
the update, each cheat taking the script that finds its code.
`wolfce-cli table-versions` shows what a table keeps and merges two
tables of one game.

### Wolf CE tables (.wce)

Wolf CE opens and saves Cheat Engine tables (`.CT`, `.CETRAINER`) and opens
PINCE tables (`.pct`) as before. Its own format, `.wce`, is one readable
JSON file that also records which game program each cheat needs, the
table's favorites, its source page and presets. File > Convert to Wolf CE
Table (.wce)... explains the two formats and writes the `.wce` beside your
`.CT`, which stays as it is; File > Save As saves one too, and `wolfce-cli
table-convert game.CT game.wce` converts from a terminal (and back to `.CT`
without losing anything). See
[docs/WCE_FORMAT.md](WCE_FORMAT.md).

### Sharing a table and making a trainer

File > Share Table... makes a copy to give to other people. Every cheat
starts off, your favorites are left out, and your home folder becomes `~`
in the notes and names. Scripts are code, so where they name your home
folder or login it says so instead of changing them. The copy keeps the
game versions it was checked against, and a short summary to post with it
goes on the clipboard.

File > Browse Shared Tables... searches a public list of tables other
people shared, shows those for the game that is open, and downloads one
into your tables folder. Every table is reviewed before it is listed, a
download is checked against the list's checksum, and nothing is run by
downloading: see [SHARED_TABLES.md](SHARED_TABLES.md).

File > Export Trainer... makes a trainer, in one of two kinds:

- a Wolf CE trainer, one `.wce` file: a double-click opens it as a small
  trainer with only its cheats, which attaches to the game whenever it
  runs. Every cheat works (scripts, pointers, freezes), its scripts ask
  before they run, and its Lua reads only files in its own folder;
- a program, for people without Wolf CE: Wolf CE's official trainer runner
  with the cheats as data (values, pointer paths and byte patches). It is
  the same runner in every trainer, so it can be checked, and it asks before
  it changes the game.

Both can be signed with your own key, kept in your keyring. File > Check a
Trainer... (or `wolfce-cli trainer-verify`) reads a trainer without running
it: who signed it, whether it changed since, whether a program's runner is
Wolf CE's, and what each cheat does. See [docs/TRAINERS.md](TRAINERS.md).
