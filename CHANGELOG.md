# Changelog

What changed in each release of Wolf CE, newest first. Releases before
1.2.0 were made under the name cheat-engine-linux.

## v2.2.25: Memory on 32-bit ARM Linux (2026-12-20)

- 32-bit ARM Linux (armhf): Wolf CE can now allocate, protect and free
  memory in a program, so code caves and Auto Assembler `alloc` work
  there. The system call runs at an SVC instruction the program already
  has. A program under a seccomp filter is refused.
- A table file named like the game (also with a note such as "(Proton)"
  after the name) now loads when the game is attached, even when the
  table's text never names the game's program.

## v2.2.24: Godot 4.8 script variables (2026-12-17)

- Godot 4.8 games: script variables are read again (4.8 keeps them in a
  LocalVector); checked on ARISTOS under Proton.
- The AppImage was also started offline on plain Debian 12 and Fedora 36,
  and the AppImage catalog's own test passes on 2.2.23.

## v2.2.23: The AppImage runs on Ubuntu 22.04 (2026-12-17)

- The AppImage and the portable app now run on distributions with glibc
  2.35 or newer: Ubuntu 22.04 and Linux Mint 21, Debian 12, older Fedora,
  as well as everything newer. Before, they needed glibc 2.39 (Ubuntu 24.04).
  They are built on Ubuntu 22.04 with Qt 6.8 and carry gcc 13's C++
  library, which is used only where the system's is older; a newer system
  keeps its own, as its graphics drivers may need it. A game Wolf CE starts
  gets the system's library. Each release checks that nothing inside needs
  a newer glibc and starts the AppImage on a plain Ubuntu 22.04 with no
  network.

## v2.2.22: A Freeze switch on value cards (2026-12-16)

- The Game page: a value card has a Freeze switch, so a value can be kept
  without opening the table editor. "Pin" is now called "Watch" (it shows
  the value in the sidebar; it never froze anything).
- The search for a C++ class's live objects (`rtti_objects`, the C++ Classes
  window) also reads heaps of up to 16 GiB: Sekiro under Proton keeps its
  characters in one 4.4 GiB block, and its player object was not found.

## v2.2.21: Decima, id Tech 8 and Creation Engine data from the game files (2026-12-16)

- Decima (Horizon Zero Dawn): the engine's classes with their fields, each
  field's type and its offset in an object, read from the type records in
  the game's program without the game running: `wolfce-cli decima
  <HorizonZeroDawn.exe> [text] [--class Name] [--all]`, the agents'
  `decima_classes`, and in the C++ Classes window, where a class's fields
  are listed with the values of its first live object. Horizon Zero Dawn's
  program holds 6,185 classes, 5,985 of them with their tables, and 608
  enums. Only the fields the engine saves or shows in its editor are named.
- id Tech 8 (DOOM: The Dark Ages): the engine's type information from the
  game's program: 11,467 classes with their base class, size and variables,
  each with its type, offset and the engine's own comment (`idPlayer` has
  912; its health component `idPlayerHealth` names `components`,
  `isDead` and `damageAbsorptionPercent`). `wolfce-cli idtech <program>
  [text] [--class Name] [--all]`, the agents' `idtech_classes`, and the C++
  Classes window. Bit fields are listed without an offset (the engine sets
  them through functions). The Great Circle's program has no such tables.
- Creation Engine (Skyrim Special Edition, Fallout 4): the items, spells,
  perks, people, quests and global values of a plugin (`Skyrim.esm`, a
  DLC's `.esm`, a mod's `.esp` or `.esl`) with the form id the console takes
  (`player.additem 00012EB7 1`), the editor name and the name in the game,
  read from the plugin and, for a localized one, its strings file (loose
  or inside the game's BSA archives). `wolfce-cli esm <plugin> [text]
  [--type WEAP,ALCH] [--load-index N]` and the agents' `bethesda_forms`.
  Skyrim.esm: 19,901 forms of those kinds, 11,807 named, in a tenth of a
  second.

## v2.2.20: RPG Maker XP, VX and VX Ace saves, with the games' own names (2026-12-15)

- RPG Maker XP, VX and VX Ace saves (`Save1.rxdata`, `Save1.rvdata`,
  `Save01.rvdata2`): `wolfce-cli rpgmaker-save`, the save editor and Lua's
  `rpgmakerSave` read and change them with the same paths as MV and MZ
  (`party._gold`, `actors._data.1._hp`), and write the rest of the file back
  byte for byte. The games' own data files (`Actors.rvdata2`) read too.
- RPG Maker saves are shown with the game's own names for their variables,
  switches, items, weapons and armors ("Variable 2 (MiniMap Off)"), from
  the game's data beside the save or in `--game`'s folder. New
  `wolfce-cli rpgmaker-archive` lists an XP, VX or VX Ace archive
  (`Game.rgssad`, `.rgss2a`, `.rgss3a`) and takes a file out of it.
- Lua: `rpgmakerGameNames` (a game's names of variables, switches, items,
  weapons, armors and actors) and `rpgmakerArchive` (an archive's files).
- AI agents: the `rpgmaker_save` tool reads an RPG Maker save with the
  game's names and changes it (writes enabled, the user's Allow in the AI
  Assistant, the old save kept as `.bak`).

## v2.2.19: the Amiga, Stella and .NET games' classes from their files (2026-12-13)

- Emulators: the Amiga in FS-UAE (the 512 KiB of chip RAM of an Amiga 500,
  by console address, with its 68000 code in the code view) and the Atari
  2600 in standalone Stella. Both are placed by one value the game shows,
  as other standalone emulators, and pass every check of the emulator
  test.
- New: `wolfce-cli dotnet-classes <game folder> [text]` lists the classes
  of a Unity Mono, MonoGame or FNA game from its files, with their base
  classes and fields with their types, and the classes likely to hold the
  player's state, without the game running.
- Game profiles name Days Gone's engine (Unreal Engine 4.11) from the
  engine version string in its program.
- Table Lua: the disassembler's `OnExtraLineRender` draws a script's
  picture above or below an instruction, and `Osb` gives the view's
  picture. Every member of Cheat Engine 7.7.1's Lua classes that Wolf CE
  can create is now there.
- C++ classes: the classes likely to hold the player's state no longer
  list text iterators from the ICU library (Clair Obscur showed
  `icu_64::CharacterIterator` there).

## v2.2.18: Saturn, 32X, Commodore 64 and Atari ST (2026-12-07)

- What's New: on the first start of a new version, a window shows what
  changed since the version you had (from this changelog, built into the
  program). It comes once per version; "Do not show this after updates"
  stops it, and **Help > What's New...** shows it at any time.

- Emulators: the Sega Saturn. Its high work RAM by console address
  (`0x06000000`, 1 MiB, also through the cache-through mirror at
  `0x26000000`), its SH-2 code in the console code view, and Pro Action
  Replay codes (`1`, `3` and the condition `D`). Yabause gives no memory
  through RetroArch's interface, so the RAM is placed by one value found
  by a scan, and Wolf CE says so. Checked on Yabause with a test program
  on a CD image, booted without a BIOS: all 24 checks of the emulator
  check pass.

- Emulators: the Sega 32X, in RetroArch's PicoDrive core. A 32X game's
  SDRAM by console address (`0x06000000`, 256 KiB, also through the
  cache-through mirror at `0x26000000`), listed first, and the Mega
  Drive's 68K RAM after it; scans search both, and the SH-2 code shows in
  the console code view. Checked with a test program PicoDrive boots
  without a BIOS: all 24 checks of the emulator check pass.
- Emulators: the Commodore 64 and the Atari ST. In VICE (`x64sc`) and
  Hatari, as in any emulator with no interface to ask, the RAM is placed
  by one value (**Find Console RAM...**, Other emulators): the C64's 64 KiB
  and the first MiB of the ST's RAM, by console address, with their code
  in the console code view (6510, 68000). C64 cheats are BASIC POKEs
  (`POKE 53280,0`, or `$D020`), several joined with `:`. Checked with test
  programs in VICE and in Hatari without a TOS ROM: all 23 checks pass on
  each.
- Emulators: cheat codes for 32X games. They are the Mega Drive's (Pro
  Action Replay `FFXXXX:VVVV`), mostly for the 68K RAM; each write goes to
  the RAM that holds it, in the window, the CLI, Lua and the agents' tools.
  A table record in the 68K RAM is `CONSOLE_RAM_2+offset`, which a table
  finds again by itself after the emulator restarts.
- Emulators: when an emulator gives more than one RAM, the **Find Console
  RAM...** window named the last one as `CONSOLE_RAM` while its records
  were made in the first; it now names the first. The code view, find
  what writes and pointer search take the RAM that holds the address.
- AUR: `wolf-ce-bin` takes a release only when its checksum file carries
  the publisher's signature (the same Ed25519 key as Wolf CE's updater),
  checked with OpenSSL before the package is made. INSTALL.md shows how to
  check a download by hand, with `wolfce-cli release-verify` or OpenSSL.
- Crash tests: libFuzzer harnesses for a table's Auto Assembler scripts as
  the safety review reads them, a model's reply as the AI Assistant reads
  it, and MCP requests from a client.

## v2.2.17: choose when Wolf CE looks for updates (2026-12-06)

- Updates: **Settings > Network > Look for updates** chooses when Wolf CE
  looks for a newer version: only when you ask, at each start (the
  default, before only once a day), or at start and then every hour.
  Install is refused while Wolf CE is attached to a game. When an older
  copy (such as one installed from source into `~/.local`) starts although
  the AUR or `.deb` package holds a newer Wolf CE, or comes first in PATH
  before the package's, Wolf CE says so and how to remove it.

- Make Update-Proof and the pointer part of Repair a Copy no longer close
  Wolf CE on a game whose machine Wolf CE does not know: they skip with a
  reason instead (found by a new fuzz harness). The Lua analysis
  functions (`enumerateFunctions`, `findStatics`, `findCodeCaves` and the
  others) give nil and the reason there instead of an error from inside
  Wolf CE, and `wolfce-cli analyze` says why it cannot analyze the game.

- Arch Linux: two AUR packages are ready, `wolf-ce-bin` (the release's own
  package) and `wolf-ce` (built from the release's source). The Arch
  packages now keep the ptrace capability you gave Wolf CE across updates:
  a pacman hook gives it back to the programs that had it, and a new
  install never gets it by itself. `docs/INSTALL.md` also shows how to
  install the release's package with pacman straight from its URL.

- Wolf CE builds on Alpine (musl) again: since 2.2.13 the crash report
  needed glibc's `backtrace`. On musl the report says the stack is not
  available.

- C++ Classes (REDengine games): a frame on a thread's stack that held a
  class's address next to a return address is no longer listed as an
  object of that class.

- Console games: an anonymous mapping of more than 64 GiB (a reservation,
  such as a sanitizer's shadow) is no longer offered as the console's RAM,
  where a scan of it would take hours.

## v2.2.16: a table's openProcess attaches the window (2026-12-05)

- Lua: the hex view's `OnValueRender` and `OnCharacterRender` change the
  text a value or a character shows.

- Lua: the hex view's `History`, the Memory Viewer's back history as
  Cheat Engine's OrderedList (`Count`, `push`, `pop`, `peek`).

- Lua: `disassemble(address)` answers in Cheat Engine's form, "address -
  bytes - opcode", so `splitDisassembledString` takes it apart; before it
  gave only the opcode. The size and the RIP-relative target are still
  its second and third answers.

- Lua: a table's `openProcess(pid)` attaches the window, as in Cheat
  Engine (before, only the table's Lua saw the game: the address list and
  the memory view stayed where they were). The memory view's Lua members:
  `DisassemblerView` and `HexadecimalView` with their selection, address,
  display type and events, marked addresses, and
  `disassembleSelectedFunction`.

- Lua: a VirtualStringTree's `Header` with its `Columns`; a pipe's
  `readIntoStream` and `writeFromStream`; TableFile `DoNotSave` (the file
  is left out of the table's next save); CECustomButton's face colours
  answer clDefault until set.

- Lua: Object `fieldAddress`, `methodAddress` and `methodName`, and the CE
  server interface's `getFile`, `getFilePart`, `putFile` and
  `getLoadModuleError`, return nil and the reason instead of being missing;
  MemScan `Customtype` is kept as set.

- Lua: `form.saveCurrentStateAsDesign()` makes a table form's current
  state (UDF1, a trainer's form) the design the table keeps, written at the
  table's next save; what Wolf CE's form text does not hold (fonts,
  colours, controls it does not model) is kept from the stored design.

- C++ classes (games without a reflection system): when no place in the
  game's program points to a class's object, the object list, the value
  search, the CLI (`wolfce-cli rtti --objects`, `--value`) and the agents'
  `rtti_objects` give a path through one holder object the program points
  to, `[game.exe+X]+Y`, so a table can keep the object after a restart
  (in The Witcher 3 and Doom: The Dark Ages no place in the program points
  to the player itself).
- Lua: a bitmap's `Canvas` draws on the bitmap (a HUD drawn into a bitmap,
  then shown in an Image), with `PixelFormat` and `TransparentColor`;
  SynEdit's `Undo`, `Redo`, `ClearUndo`, clipboard methods, `SelEnd`,
  `ReadOnly`, `CharWidth`, `LineHeight` and `Gutter`; a diagram block's
  `getLinks`, `overlapsWith` and `intersectsWithLine`, and a link's ends,
  bend points (`addPoint`, `getPointIndexAt`) and `hasLinkToBlock`;
  VirtualStringTree's node methods (`getFirstChild`, `getNextSibling`,
  `enumChildren`, `deleteNode`, node data); SQLQuery's `findFirst`...
  `findPrior`, `lookup` and `StatementType`; the address list's colours
  answer clDefault until a table sets them; the SQLite connection's
  `BeforeConnect`/`AfterConnect`/`BeforeDisconnect`/`AfterDisconnect`
  events, its `UserName`, `HostName` and `Password`, `Params` lists and
  `Params:AddParam`. The class
  audit now also measures the SQL objects, SynEdit, the diagram's blocks and
  links and the image classes a bitmap is built on.

## v2.2.15: a table's own forms open (2026-12-04)

- A table's own forms open: the windows a Cheat Engine table keeps in its
  `<Forms>` (a user form such as `UDF1`, a made trainer's `CETrainer`) are
  built when the table loads, hidden, as Lua globals of their names, so
  the table's Lua can show them and their buttons call the table's
  functions. Before, they were kept for saving but never made. Forms in
  the XML layout of Cheat Engine 5 and 6 are not read; the status bar
  names one that cannot be.
- Unreal games before 4.20 (Ace Combat 7): finding an object or a class
  by name (`wolfce-cli unreal --find`, `--properties Player`, the Unreal
  Engine browser's search and the agents' tools) found nothing, because
  the search read their flat object list as chunks. Lies of P, Mortal
  Shell, Atomic Heart and Ace Combat 7 were read on the running games.
- Lua: a form saves itself as Lazarus form text (`saveToFile`,
  `saveToStream`), which `createFormFromFile` reads back; Diagram
  `getObjectAt`, `saveToStream` and `loadFromStream`; ComboBox
  `getExtraWidth`; the find dialog's `OnHelp` (with a Help button);
  ListColumns `setColumn`; Form `printToRasterImage`; the disassembler's
  `syntaxhighlighting`.

## v2.2.14: more engines named in game profiles (2026-12-04)

- Game profiles name the Unreal Engine version of more games: from the
  program's file version, which Unreal fills with its own and a studio's
  build keeps (Expedition 33 5.4, Myst 5.3, Lies of P 4.27), and from the
  build name kept as text in the program (Ace Combat 7 4.18, Stellar Blade
  4.26). Of the Unreal games checked, only Days Gone does not say.
- Game profiles name Source (Portal), Source 2, Frostbite (Dead Space) and
  Techland's Chrome Engine (Dying Light) by their engine files.

## v2.2.13: crash reports (2026-12-03)

- Crash reports: if Wolf CE itself crashes, it saves a short report (the
  version, the system, where it happened; the home folder written as `~`)
  in `~/.local/share/WolfCE/crashes`, and the next start offers it once as
  a new GitHub issue that you see before it is posted. Nothing is sent by
  itself. `WOLFCE_NO_CRASH_REPORT=1` turns it off.
- `tools/check-gui-asan.sh`: every GUI test, the walk through all windows,
  menus and dialogs, and optionally a real game on a private headless
  screen, under AddressSanitizer and UBSan (both crashes found while
  recording on 2.2.11 were memory used after it was freed). No report on
  the current code.

## v2.2.12: Appearance Finder crash fixed (2026-12-03)

- Game Engines > Appearance Finder... crashed when it opened on a game
  with a game profile (Hollow Knight): it matched the game against a
  temporary list of profiles and then used the match after the list was
  gone. The list is kept now, and a temporary list no longer compiles.

## v2.2.11: Steam Deck controls for the overlay, older kernels checked (2026-12-03)

- Steam Deck: with the controller's cheats on (Settings > Gamepad), Back
  with the right stick pressed in (R3) shows or hides the in-game
  overlay, and the overlay names that combination instead of a keyboard
  key a Deck in Game Mode does not have at hand. Checked under gamescope
  (Game Mode's compositor) in a container: Wolf CE started as the launch
  option attached to the game and drew the overlay in its frames.
- `docs/INSTALL.md` has a Steam Deck section: the portable build, the
  launch option, the table and the controller.
- The regression suite gives the same results on Linux 5.15, 6.1, 6.6
  and 7.3 (`tools/check-kernels.sh`, in emulated machines).
- Clicking the game chip at the top of the main window ("Pick a
  game...") could crash Wolf CE: the hidden open button it clicks was
  freed with the window's interim widgets. The header keeps it now, and
  the GUI smoke test checks that it does.
- A value scan under an address-space limit (`ulimit -v`, 1 GiB) failed
  with "Resource temporarily unavailable": each scan thread's allocator
  reserves memory of its own and the system refused the threads. The
  workers it refuses now run on the calling thread, and the pointer map
  does the same, so the scan is slower there but complete. Checked
  against a target with 2,000 threads and under an open-file limit of 64.

## v2.2.10: Alpine, and a Lua lock fix (2026-12-02)

- Closing a Lua state (a table's Lua engine, a sandboxed condition) left
  its lock held in the freed memory. glibc does not notice; on musl the
  next lock of the same thread wrote into that memory and crashed. The
  lock is now released and destroyed before the state is freed.
- Builds and runs its tests on Alpine Linux (musl): 1104 of 1108 checks
  pass; the speedhack does not work in a musl program yet, and one
  pointer-scan check of the test suite fails there. `docs/INSTALL.md` lists Alpine's packages.
- `tools/check-distros.sh` builds from source and runs the tests in
  fresh Fedora, Debian, Ubuntu and Alpine containers.
- The update script for packages checks its copy with any `sha256sum`,
  busybox's too.
- Checked on game files: Legend of Grimrock (171 classes) and
  Undertale's runner (105) with the class reader of 2.2.9.

## v2.2.9: C++ classes in more program files, KDE and Hyprland checks (2026-12-02)

- C++ classes from a program's file (`wolfce-cli pe-classes <file>`,
  without a running game) are found in programs built without PIE, as
  older native Linux games are, and in programs linked with packed
  relocations (`-z pack-relative-relocs`, the default of some
  distributions' compilers, Fedora's among them). Both showed no classes
  before. For a program built without PIE the addresses shown are its own.
- Builds from source on Fedora 44, Debian 13 and Ubuntu 24.04, checked in
  fresh containers; `docs/INSTALL.md` lists each system's packages. The
  32-bit test programs and the static C++ runtime are used only where the
  system has them.
- The cheat keys and the in-game overlay are checked on KDE Plasma and
  Hyprland through their shortcuts portals, besides X11 and Sway
  (`tools/check-desktops.sh`).
- Fuzzing: every reader ran thirty minutes; a wrong expectation in the
  Cyberpunk class reader's harness was fixed.

## v2.2.8: Cyberpunk 2077 objects, the last Cheat Engine Lua functions (2026-12-02)

- Cyberpunk 2077: `wolfce-cli red4 <pid> --class C --objects` lists the
  class's objects as the engine lays them out, the live ones first, and
  reads their script fields from where they really are (the object's
  value holder). Before, it listed places that only name the class. The
  rule was found and checked on the running game with a save loaded: one
  live `PlayerPuppet` among 615 places that name the class.
- Lua: the last Cheat Engine functions Wolf CE lacked: `createRegion`,
  `registerBinUtil`, `getCEServerInterface`, `getCodeFilter`,
  `getHotkeyHandlerThread` (its `state` pauses hotkeys), `resetLuaState`,
  and in the window `createDiagram` and `createVirtualStringTree`. The
  compatibility audit lists none missing now (docs/LUA_COMPAT.md).
- Cyberpunk 2077 in the C++ class browser: expanding a class lists its
  objects first, live ones at the top, each with the values of its number
  fields; right-click a value to add it to the address list. The AI
  assistant's and the MCP server's `rtti_objects` gives the same for a
  Cyberpunk class.

## v2.2.7: a weak signing key is refused (2026-12-01)

- Signatures: a public key that is one of the curve's points of small
  order (a key of zero bytes is one) is refused. With such a "key" a
  signature anyone can write verified for some messages. The key Wolf CE
  trusts for its releases is a real one, and a trainer's signer is a key
  you chose, so nothing signed so far is affected. Found by the fuzzer of
  the update reader.

## v2.2.6: shared tables, Dolphin as a core, the newer mGBA (2026-12-01)

- Shared tables: File > Browse Shared Tables... searches a public list of
  tables by game, shows the tables of the game that is open, and downloads
  one into the tables folder. A download is kept only when its size and
  SHA-256 are the ones the list names and it is plain text; nothing is
  run, and a table's scripts ask before they run as always. The list is
  the public repository `wolfyrion/Wolf-CE-tables`; how to add a table is
  in its README.
- File > Share Table... also says what the shared tables list's check
  will find in the copy, before you send it.
- Shared tables for the game that is open are found by the names its
  program goes by (a Windows game with or without `.exe`), its Steam app
  ID, or its title.
- The Game page's "Find tables online" menu starts with Wolf CE's shared
  tables. The AI assistant and the MCP server have
  `review_table_for_sharing`.
- `wolfce-cli table-review` reads a table without running it and says
  what a shared table should not do: start programs, touch files, use the
  network, load libraries, hide its code, carry files inside it.
  `table-catalog` writes a list from a folder of tables and `table-search`
  searches one. See docs/SHARED_TABLES.md.
- The roadmap says why there will be no Flatpak: a Flatpak app cannot
  see a game running outside its sandbox.
- Emulators: Dolphin as a RetroArch core is the GameCube (its RAM from
  `0x80000000`, also by `0xC0000000` and by the physical address), with
  Gecko codes; checked on the running core. bsnes-hd is told apart like
  bsnes: it reports no RAM, and Wolf CE says so.
- mGBA cores from September 2026 on: a Game Boy Advance game was taken
  for a Game Boy game, so its addresses were wrong (the core now names 32
  KiB of RAM for both). The two are told apart by the core's video RAM,
  and the Advance's 256 KiB are used.
- A value added to the address list from the Find Console RAM window is
  read in the console's byte order when the emulator keeps it big-endian
  (Dolphin, standalone or as a core): it showed byte-swapped.

## v2.2.5: the PlayStation 2 on a running emulator, 21 cores, a pointer scan from an object (2026-12-01)

- Emulators: the PlayStation 2 on the Play! RetroArch core. Wolf CE finds
  its RAM by the console's addresses (the mirrors at `0x20000000` and
  `0x80000000` fold to the same bytes), the disassembler and the assembler
  work in the console's 64-bit MIPS, and raw codes and `.pnach` lines are
  applied. Checked on the running core with a small test program, which
  Play! starts without a BIOS.
- Code that a program keeps executable but not readable is read now (the
  Play! core's translated code is mapped that way): "find what writes"
  showed `??` for such an instruction and break and trace found nothing.
- Spot what changed with the look (Appearance Finder, `spot_look_change`):
  it compares up to 1 GiB of the game's memory, and when a game uses more
  and nothing is found it now says that part of the memory was left out.
  After a step that left nothing it says so; it said how to begin.
- The README, the credits and Help > About say plainly that
  cheat-engine-linux, which Wolf CE began from, is a separate project and
  not Cheat Engine itself.
- Help > About: the link to Ko-fi is a button with a coffee cup. The
  README shows Ko-fi's own button.
- Emulators: nine more RetroArch cores are in the live check and pass it
  (Mesen-S, ParaLLEl N64, PicoDrive for the Mega Drive and the Master
  System, BlastEm, Mesen, SameBoy, Beetle PCE and SuperGrafx, DeSmuME):
  the console's RAM found, read, written and frozen by console address,
  cheat codes where the console has a format, and the agents' tools.
  Twenty-one cores in all with the PlayStation 2 above.
- C++ classes: an object the game's program does not point to directly
  has "Find a path to it from the game's program..." in its menu, which
  opens the pointer scan for it (The Witcher 3 keeps its player behind
  other objects).
- The user guide says how an update is trusted since 2.2.4 (the release
  key's signature) and that the check needs no token.

## v2.2.4: signed releases, credits, C++ games and Cyberpunk on the running game (2026-11-30)

- Cyberpunk 2077: where a class's fields sit in memory is now read from
  the running game. The first try on the game (2.x under Proton) found
  none: the game names a script field without its "m_"
  (`m_quickSlotsManager` in the script file is `quickSlotsManager` in the
  class record). With that, all 149 fields of `PlayerPuppet` match their
  records (offsets 0x420 to 0x9AC), and its record points to
  `ScriptedPuppet` as its base.
- C++ classes: a class with no object of its own shows the objects of the
  classes built on it, each with its class. In Horizon Zero Dawn `Player`
  has none and `PlayerGame`, built on it, is the player. In the window, in
  `wolfce-cli rtti --objects` and for AI agents.
- C++ classes, Find a value: when no place went from the last number to
  the new one, the places that hold the change are listed first. Skyrim
  keeps health as 100 and a damage of -20 beside it, so no place goes from
  100 to 80; the -20 is what a table needs. `wolfce-cli rtti --value
  <Class> <number> --was <number before>` and the agents' `rtti_find_value`
  with `was` do the same.
- `wolfce-cli rtti --objects` and the agents' `rtti_objects` list the
  objects the program points to first, as the window does (Elden Ring has
  15 player objects, one of them the player's).
- Checked on the running game: The Witcher 3, Horizon Zero Dawn, Doom:
  The Dark Ages and Elden Ring (offline), after Skyrim
  (`docs/ENGINE_GAMES.md`).
- Releases are signed from this version on: the project has its release
  key (`packaging/release-key.pub`), and a copy built with it installs an
  update only when its checksum file carries that key's signature. Copies
  of 2.2.3 and older go on checking the SHA-256 alone.
- Credits: `CREDITS.md` and Help > About > Credits name the project Wolf
  CE began from (cheat-engine-linux by Taceddin Sancak and contributors),
  Cheat Engine and its author, the libraries, what the checks run on, and
  that Wolf CE is written with an AI coding assistant.

## v2.2.3: a program started with Create Process is no longer called "exited" while it is traced (2026-11-30)

- A program started with Process > Create Process... could be reported as
  "Process has exited" and dropped while Find what writes or the debugger
  had it stopped: the look for an ended program took the stop for the
  end. Games opened after they were started another way (Steam, Home's
  Play, a terminal) were not affected.
- The engine browsers, the C++ classes window and the RE Engine classes
  window show their column titles whole ("Offset / address", "Type / base
  class"), and the console RAM window's message starts with a capital.

## v2.2.2: the AppImage on Wayland, trainer names on the runner's screen (2026-11-30)

- Trainers: a trainer's names can no longer rewrite the runner's start
  screen (terminal escape codes in them become spaces), and a signature
  the system cannot check is shown as not signed.
- An AUR recipe (`packaging/aur`, `wolf-ce-bin`: a release's own Arch
  package) for when the project is public; a copy installed that way is
  told to update through the AUR.
- The AppImage and the portable app carry Qt's Wayland plugins again, as
  their description says. Since the packages are built by the release
  workflow they had X11 only and ran through XWayland on every desktop; a
  desktop without XWayland could not start them. The release now fails
  when the plugins are missing. (On GNOME Wolf CE goes on using XWayland
  by choice; `WOLF_CE_WAYLAND=1` changes that.)
- Updates: a copy built with the publisher's key says up front that an
  unsigned release is not signed, with no Install button, and
  `packaging/release-key.pub` may list several keys so the key can be
  changed (`docs/LOCAL_CI.md`).

## v2.2.1: signed updates, more emulator codes, a shorter front page (2026-11-30)

- Updates: Restart Wolf CE now starts the new version (it closed both
  before), a .deb or Arch package is installed from root's own copy,
  checked again, and the release's text is shown as plain text.
- Emulator cheat codes: Pro Action Replay for the Master System and Game
  Gear, decrypted Action Replay codes for the GameCube and Wii (with "AR:"
  in front; Dolphin's [ActionReplay] section is read too), and the Action
  Replay DS offset codes (D3, DC, D2). Checked on Genesis Plus GX and
  melonDS.
- Updates can be signed. A build that carries the publisher's key
  installs a release only when its checksum file has that key's signature
  and names the package; an unsigned release, another key's signature, or
  a signed checksum of another file installs nothing. `wolfce-cli
  release-key` says what a build asks for, `release-sign` and
  `release-verify` are the publisher's and the careful downloader's side
  (`docs/LOCAL_CI.md`). No key is set yet, so this release still checks
  the SHA-256 alone.
- Updates: a release's file is taken only when its name carries the
  release's version, so an older package offered under a newer tag is not
  installed.
- Help > About and the README have a link to support the project on Ko-fi.

- This changelog is shorter: the releases before 2.0.0 are summed up in a
  few lines each. The roadmap is one page of what is planned.

- Tests: the Unity window's test reads a copy of itself made before any
  search. Read in its own process it met stale copies of the class pointer
  left by the window's searches and failed about one run in two on the
  Ubuntu job.

- The README is one page: what Wolf CE does, a table of what has been
  checked on real games and what by tests only, how to install, and how
  it is made. The long feature list moved to `docs/FEATURES.md`, the
  install details to `docs/INSTALL.md`. `CONTRIBUTING.md` is rewritten
  around three rules (no Cheat Engine code, no anti-cheat bypass,
  untrusted input); issue forms and a pull request template are added.

- `THIRD_PARTY.md` lists the software Wolf CE uses, with versions and
  licences, and the packages carry the licences of the libraries they
  bundle (Capstone, and Keystone with its FOSS License Exception).

- Lua: `OnPopup` on popup menus (and for the items a script adds to the
  address list's menu) is called just before the menu shows, and a list
  box has `OnSelectionChange`. Cheat Engine's own scripts use both.

- Lua: a table's hooks for a newly opened process are called, as Cheat
  Engine documents them: the global `onOpenProcess(processid)` and
  `MainForm.OnProcessOpened(processid, processhandle, caption)`, when the
  window opens a process and when a script calls `openProcess`. The global
  `MainForm` exists now (scripts name the main window by it, not only
  through `getMainForm()`).

- Lua: `OnDblClick` works on any control (it was dropped on labels, list
  boxes, panels, edits and forms; Cheat Engine's own scripts use it on
  list boxes), and the last ten of Cheat Engine's named numbers are
  defined: `soIncreasedValueBy`, `soDecreasedValueBy` (next scans by a
  difference) and the message dialog buttons from `mbAbort` to
  `mbYesToAll`.

- One table for several game versions: a script whose pattern fits both
  versions but whose [DISABLE] would write back the other version's bytes
  no longer counts as fitting, so the cheat takes the right script. Found
  by a new gate that follows one table across two real builds of a
  program (`test/script_versions_gate.py`).

- The Nintendo DS, PSP and Dreamcast cheat codes, and the agents' emulator
  tools, are checked on real RetroArch cores (melonDS, PPSSPP, Flycast,
  snes9x, Genesis Plus GX, Mupen64Plus-Next) by `tools/check-emulators.sh`,
  and Gecko codes on Dolphin by `tools/check-bios-emulators.sh`.

- AI agents can work on a game in an emulator: `console_ram` finds the
  emulated console's RAM, `console_scan` searches and narrows it by the
  console's own addresses, `console_read` and `console_write` use them,
  and `console_cheat` says what a cheat code writes (and applies it when
  writes are allowed). They had no emulator tools before.

- RE Engine: Lua's `reEngineFields` also gives `ObjectFields`, what an
  object of the class holds with its base classes' fields, by offset.
- The example scripts (among them the painted trainer) are installed
  with Wolf CE, in `share/doc/wolfce/examples`.

## v2.2.0: Wolf CE updates itself, one table for several game versions, painted trainers, more consoles (2026-11-30)

- Wolf CE updates itself. **Help > Check for Updates...** asks GitHub for
  the latest release, and Wolf CE looks once a day when it starts (a
  switch in Settings > Network). A newer version is shown with its notes
  and the choices Install, Later and Skip This Version; nothing is
  installed without your click. The download comes from GitHub only and
  is used only when its SHA-256 equals the one the release publishes. The
  AppImage and the portable folder are replaced in place (the old folder
  is kept), the `.deb` and the Arch package are installed by the system's
  package manager, which asks for your password; a build from source is
  told to update its source. While the repository is private the check
  needs a GitHub token, kept in the desktop's keyring and sent to
  api.github.com alone.

- Emulators: cheat codes for five more consoles become table records:
  Nintendo DS (Action Replay), PSP (CWCheat, with its two-line series),
  PlayStation 2 (raw codes and `.pnach` lines), GameCube and Wii (Gecko)
  and Dreamcast (CodeBreaker), with their conditions. Import Cheats also
  reads PCSX2's `.pnach`, PPSSPP's CWCheat file and the `[Gecko]` section
  of a Dolphin game settings file. Pointer codes, inserted program code
  and encrypted codes are refused with the reason.
- RetroArch: 30 more cores are known by name, among them the cores of
  seven more consoles (Master System and Game Gear, Neo Geo Pocket,
  WonderSwan, Virtual Boy, ColecoVision, Atari 2600, Atari Lynx).
  Genesis Plus GX and PicoDrive running a Master System game, and mGBA
  running a Game Boy game, are told apart by the size of their RAM.

- RE Engine: **Game Engines > RE Engine classes...** lists a game's
  classes from the running game or from its program file, and what an
  object of a class holds: its fields and the inherited ones by offset,
  then the statics. `wolfce-cli re-engine --type` prints the same and AI
  agents have `re_engine_classes`. Array types are named by their
  elements (`via.gui.Control[]`); 14,278 types of Street Fighter 6 and
  the 28,393 fields of such a type had no name before.

- Trainers that paint their own window. A trainer written the way they
  are in the wild (no title bar, a gradient, painted switches, dragged by
  its header: `examples/painted_trainer.lua`) showed what was missing:
  - 334 of Cheat Engine's named numbers for Lua: colors (`clRed`,
    `clBtnFace`), form borders and positions (`bsNone`,
    `poScreenCenter`), mouse buttons (`mbLeft`), cursors
    (`crHandPoint`), close actions, file modes and more. A script that
    used one got nil before.
  - Mouse and window events on forms and controls: `OnMouseDown`,
    `OnMouseUp`, `OnMouseMove`, `OnMouseEnter`, `OnMouseLeave`,
    `OnMouseWheel`, `OnResize`, `OnShow`, `OnHide`, `OnActivate`,
    `OnDeactivate`.
  - System colors (`clBtnFace`, `clWindowText`, ...) are the desktop's
    own colors, `clNone` is transparent.

- One table for several versions of a game. A repaired copy can keep the
  scripts it replaced (a box in the review, on by default), and two
  tables of one game are merged with `wolfce-cli table-versions a.CT
  --keep b.CT --label "GOG 1.5" --out both.CT`. When the table meets a
  game, each cheat that is off takes the script whose patterns find
  their code there. Cheat Engine ignores the extra scripts.
- After a game update that broke cheats a repair can fix, a small window
  offers Repair a Copy... at once, without blocking Wolf CE.

- Cyberpunk 2077 in the C++ classes window with the game running:
  expanding a class lists its fields with their offsets in the object,
  read from the game's own class records. Without them the fields are
  listed by name as before.
- The reader of those records takes a base class only when its class
  points to it, and a class with a single field only when its list is
  exactly as long as the game says: a chance match in memory is refused.
  Base classes are followed by the records' own pointers, so a base
  without fields no longer hides the classes above it.
- `wolfce-cli red4 <pid> --class PlayerPuppet --objects` also lists the
  class's live objects with the numbers in their named fields. Where an
  object keeps the pointer to its class is found by a vote among the
  places that hold it, not assumed.
- AI agents: `rtti_classes` with a Cyberpunk class's whole name gives its
  fields with their offsets when the game runs.

## v2.1.14: the value search narrows by itself, Cyberpunk 2077 in the classes window (2026-11-30)

- "Find a value..." narrows by itself: a second search on the same class
  keeps only the places that held the old number and hold the new one,
  which is the value that changed in the game.
- A whole number also finds the decimals a game shows as it: health kept
  as 99.6 and shown as 100 is found by typing 100, in the window, in
  `wolfce-cli rtti --value` and for AI agents. `--type float` looks for
  exactly 100.
- Cyberpunk 2077 in the C++ Classes window: its program has no class
  names, so the window reads them from the game's script file by itself
  (9,977 classes, the player's first; expand one for its fields and their
  types, the inherited ones named). They are names and types, not
  addresses. AI agents get the same from `rtti_classes`.
- Cyberpunk 2077 with the game running: `wolfce-cli red4 <pid> --class
  PlayerPuppet` lists where each field of a class sits in its objects,
  from the game's own class records, found by name and checked against
  the script file's field names. Not yet confirmed on the running game.

## v2.1.13: from a class name to a table entry, Cyberpunk 2077's classes (2026-11-30)

- From a class name to a table entry: "Find a value..." in the C++
  classes window (and `wolfce-cli rtti <pid> --value <Class> <number>`,
  the agent tool `rtti_find_value`) looks for a number you see in the
  game inside the live objects of a class and inside the objects they
  point to. Each place comes as a path that starts where the game's own
  program points to the object, such as `[SkyrimSE.exe+20B7728]+E8`, so
  it is still right after the game restarts, and goes to the address
  list with a right-click.
- Cyberpunk 2077 (REDengine 4): its program has no C++ class names, but
  its script bundle names every class the scripts know. `wolfce-cli
  redscripts <game>/r6/cache/final.redscripts` lists the 9,977 classes
  (the likely player classes first), and `--class PlayerPuppet` its base
  classes and its fields with their types: 149 of its own, more
  inherited. The game need not run. The file holds names and types, not
  where a field sits in memory. A game profile names the engine
  "REDengine 4" and points there.

## v2.1.12: class names from Linux game files, function types in names (2026-11-30)

- `wolfce-cli pe-classes` reads Linux programs and libraries too (ELF,
  x86-64 and i386): the class names of a native game from its file,
  without the game running, with base classes, also those from other
  libraries. Portal's `server.so` gives 1,753 classes (`CBasePlayer`),
  its `client.so` 1,166 (`C_Portal_Player : C_BaseHLPlayer,
  C_BasePlayer`).
- Fixed for native Linux games (GCC and Clang): a base class could get a
  wrong vtable (a pointer inside a derived class's type information was
  taken for it), so the class list showed it but no live object of it
  was found. Since 2.1.8.
- Template names with function types read as C++ too: `std::function<bool
  __cdecl(NS_SPRJ::ChrIns const &)>`, pointers to functions and to member
  functions, the address of a function as an argument, and classes local
  to a function (`` `public: void __cdecl Scope::f(void)'::`2'::Local ``).
  Of the 60,718 class names of six games, 60 are now left in the
  compiler's spelling (it was 2,118), and every other one reads as LLVM's
  demangler reads it.

## v2.1.11: readable template names, the engine of C++ games (2026-11-29)

- Lua `getRTTIStaticPointers(object)`: where the game's program keeps a
  pointer to an object, as `{Address, Module, Offset}`.
- A game profile names the engine of C++ games from the class names in
  the game's program: FromSoftware's engine (Dark Souls, Sekiro, Elden
  Ring), REDengine 3 (The Witcher 3), Creation Engine (Skyrim), id Tech
  (Doom: The Dark Ages, The Great Circle) and Decima (Horizon Zero Dawn);
  another game with class names is called a C++ game, and the profile
  points to the C++ classes browser. Checked on the folders of sixteen
  games; it adds about a tenth of a second.
- Template classes have readable names: `BSListBase<BSTempEffectDebris *>`
  and `FD4::FD4Singleton<CS::CSMsbPointMan, CS::CSMsbPointManImp>` where
  the list showed the compiler's text (`.?AV?$BSListBase@PEAV...`), in
  the class list and in base classes. Compared with LLVM's demangler on
  the 60,718 class names of six games: 96 to 98 percent of a game's names
  are read, each the same as LLVM reads it; the rest (function types,
  addresses of objects as template arguments) stay as the compiler wrote
  them.

## v2.1.10: the class list on running 64-bit games (2026-11-29)

- The C++ class list of a running 64-bit Windows game was empty in 2.1.8
  and 2.1.9 (`wolfce-cli rtti <pid> --classes`, the C++ classes window,
  Lua and the agent tools; reading a game's file with `pe-classes` was
  not affected). Under Wine and Proton the end of a program's memory is
  reserved and cannot be read, and the reader then dropped the whole
  program instead of keeping what it had read.
- Found by a new check: the Windows test program of the Wine checks now
  carries C++ class information as a compiler writes it, and its class,
  its live object and the program's own pointer to it are read on the
  running program, 64-bit and 32-bit, under Wine, Wine's WoW64 mode and
  Proton.

## v2.1.9: the player's class first, the pointer that survives a restart, other desktops (2026-11-29)

- The C++ classes browser is also on the Inspect page, and
  `docs/WALKTHROUGH.md` has the shorter way to a table from class names.
- C++ classes: without a text to look for, the classes most likely to
  hold the player's state come first, chosen by their names: on Elden
  Ring `CS::PlayerIns` and `CS::PlayerGameData`, on Skyrim
  `PlayerCharacter`, on The Witcher 3 `CPlayer` and `CR4Player`, on Doom:
  The Dark Ages `idPlayer`. Middleware (Havok, Scaleform, CRI), templates
  and network classes are left out. In the window (bold), in
  `wolfce-cli rtti --classes` and `pe-classes`, and for AI agents.
- C++ classes: with each live object, where the game's own program keeps
  a pointer to it (in the form "eldenring.exe+3D5DF38"). That place is the same after
  the game restarts, so a table can start from a class name without the
  search for a pointer by hand. In the C++ classes window (with "Add the
  game's pointer to it"), in `wolfce-cli rtti <pid> --objects <Class>`
  and in the agent tool `rtti_objects`.
- The overlay's key (Ctrl+Alt+Shift+0) works without a table too. It was
  only taken from the desktop when a table had been loaded.
- `tools/check-desktops.sh` checks the cheat keys on plain X11 and on
  Sway in containers; `docs/OVERLAY.md` lists what each desktop does and
  what was checked.

## v2.1.8: C++ games read by name (2026-11-29)

- A game's C++ classes by name, and the live objects of one, without
  knowing an address first. `wolfce-cli rtti <pid> --classes player` lists
  the classes whose name contains "player" with their vtable and base
  classes (shortest names first), and `wolfce-cli rtti <pid> --objects
  CS::PlayerIns` lists the objects of that class. It reads the type
  information (RTTI) a C++ program keeps, of Windows games under Proton
  and of Linux games. This is the way into games whose engine has no
  reflection system: FromSoftware's games, REDengine, Creation Engine,
  Decima, id Tech and Source. AI agents have the same as the tools
  `rtti_classes` and `rtti_objects`. Checked on a running Linux program;
  not yet on one of those games. A program built without RTTI gives no
  classes, and a word that only equals a class's vtable address is
  reported as an object too.
- In the window: Game Engines > C++ classes... lists the classes, filters
  them by part of a name, shows a class's live objects, and opens one in
  the Structure Dissector or sends it to the address list.
- Lua: `getRTTIClasses(text, limit)` and `getRTTIObjects(class, limit)`.
- `wolfce --press "Ctrl+Alt+Shift+1"` runs a hotkey of the running Wolf
  CE by its keys, without showing the window. A desktop that gives no
  keys to programs (Sway and other wlroots desktops without the
  shortcuts portal) can bind the cheat keys itself, for example in Sway:
  `bindsym Ctrl+Alt+Shift+1 exec wolfce --press Ctrl+Alt+Shift+1`.
- `wolfce-cli pe-classes <file> [text]`: the same class list from a
  Windows game's program file, without the game running. Read on the
  files of twelve games: the FromSoftware games (Elden Ring 9,750
  classes, `CS::PlayerIns`), The Witcher 3 (11,440, `CR4Player`), Skyrim
  Special Edition, Doom: The Dark Ages (`idPlayer`), The Great Circle,
  Horizon Zero Dawn. Cyberpunk 2077 is built without RTTI and gives only
  its libraries' classes. The table is in `docs/ENGINE_GAMES.md`.

## v2.1.7: safer cheat keys, another trainer noticed, the latest engines on running games (2026-11-29)

- Unreal Engine 5.2, 5.4 and 5.5 checked on running games (Robocop: Rogue
  City, Expedition 33, Greedland), and Godot 4.1.4 (Until Then): names, objects, engine and game classes with their
  properties. `wolfce-cli unreal --list` takes more than 100,000 objects,
  and where the game holds no engine branch name the engine line comes
  from the program's version resource.
- Unity checked on running games under Proton: RimWorld (2022.3, Mono)
  and Disco Elysium (2020.3, IL2CPP), classes, fields and live objects.
  "Likely player classes" leaves out the classes of online services and
  stores (Epic Online Services ranked above the game's own
  `PlayerCharacterState` on Disco Elysium).
- Another trainer in the same game. Robocop: Rogue City ended within its
  first minutes in runs with Aurora (Cheat Happens) while Wolf CE was
  open. (Corrected the same evening: with Wolf CE closed the game ends
  the same way, so that is Aurora's trainer with this game, not Wolf CE.)
  Two trainers on one game remain a risk, so Wolf CE now notices another trainer in
  a game (Aurora, WeMod, PLITCH, Cheat Engine), does not pick such a game
  up by itself and says why. Attaching by hand still works, with a
  warning. Use one trainer on a game.
- The overlay's key (Ctrl+Alt+Shift+0) hides the overlay completely. The
  small "Wolf CE" tag that stayed in the corner is gone; the same key
  brings the overlay back.
- Safer cheat keys. The keys Wolf CE gives to starred cheats and to the
  overlay are now Ctrl+Alt+Shift+0 to 9: three keys held at once, which
  are hard to press by accident and which no desktop or program uses.
  Settings > Hotkeys > Cheat keys offers Ctrl+Shift+0 to 9 (as before) and
  Ctrl+F1 to F10 instead. Keys Wolf CE gave before move to the chosen
  scheme by themselves; a key you typed yourself stays.
- The cheat keys are taken from the desktop only while a game is open.
  Without a game, they stay with your other programs. On a Wayland
  desktop this brings no new question: the list asked for is the one
  already allowed. The desktop asks once more after this update, for the
  new default keys.
- A table someone shared no longer makes the Game page say "The game was
  updated" at its first check on your PC: the check result that came
  with the table was made on another PC, and only a result of your own
  PC is compared.
- `wolfce-cli watch`, `break` and `trace` no longer say an address "is
  not mapped" (or "not executable") when the
  read was refused (a program this user may not trace, as with the
  default `ptrace_scope` on most desktops): it goes on and gives the real
  reason, such as "traced by another debugger".
- Lua `getFileVersion(path)` answers for Windows programs (a Wine or
  Proton game's `.exe` or DLL): the 64-bit file version and a table with
  `major`, `minor`, `release`, `build` and the version strings
  (`ProductName`, `ProductVersion`, ...), as in Cheat Engine 7.7. It
  returned nil for every file. Tables use it to check that the game is
  the version they were made for.
- `wolfce-cli table-game-check` and the agent tool `check_table_in_game`
  say how many of the broken cheats a repaired copy would fix
  (`repairable_cheats`), as the Game page does.
- `{$luacode}` (Lua run from the game's code): the game's code now waits
  200 ms for Wolf CE's answer, measured with the CPU's time stamp counter.
  It used to count pause loops, which is about 70 ms on some CPUs and a
  tenth of that on others; when the window was busy for longer, that one
  pass went on without its Lua. After one wait in vain the code no longer
  waits at all, until Wolf CE looks again, so a game does not stall when
  Wolf CE is closed with such a cheat on. On 64-bit Linux games the code no
  longer writes into the 128 bytes below the stack pointer (the red zone),
  which a function may be using at that place.

## v2.1.6: the shortcuts question from Steam and a terminal too, more emulator cheat codes (2026-11-29)

- GNOME's shortcuts question, one more cause closed: started as a game's
  launch command in Steam or from a terminal, Wolf CE was filed by the
  desktop under that program's name, with its own list of allowed keys, so
  the question came again. Wolf CE now gives its own name to the desktop
  portal before its first request (the host registry of xdg-desktop-portal
  1.20 and later; older portals behave as before).
- Emulators: GameShark repeat codes (`50`, Nintendo 64 and PlayStation) are
  read: the code after one is written to a row of addresses, as "have all
  items" cheats do. Before, such cheats were refused.
- Emulators: Game Boy Advance CodeBreaker conditions (`7`, `A`) and slide
  codes (`4`, two lines) are read. AND codes and master codes are refused
  with the reason.

## v2.1.5: the shortcuts question once, forms that paint themselves, conditional cheat codes (2026-11-29)

- GNOME's "Add Keyboard Shortcuts" window no longer comes back at every
  start or with every table. GNOME asks about each shortcut that was not in
  the last list a program asked for; Wolf CE asked first for the overlay
  key and then for the overlay key and the table's keys, with names taken
  from the table's records, so there was always something new. It now asks
  once, in one request, for Ctrl+Shift+0 to 9 and every other key allowed
  before, each named after its key. The window comes one more time after
  this update, then only for a key combination used for the first time.
  Settings > Hotkeys shows the keys held in games and can forget the extra
  ones.
- Emulators: conditional GameShark codes ("only while a button is held")
  are read: Nintendo 64 `D0`-`D3` and PlayStation `D0`-`D3` and `E0`-`E3`.
  The code after the condition becomes a script record that writes while
  the condition holds. Before, such cheats were refused, also on import
  of a RetroArch `.cht` file. `wolfce-cli console-ram ... cheat` applies
  one only if its condition holds at that moment.
- Lua: a form and a panel have a Canvas that draws, as in Cheat Engine,
  where a trainer paints its own window: the drawing lies under the
  form's controls, `OnPaint` is called when the form needs painting, and
  `Repaint` asks for it. Text is measured and drawn in the form's font and
  text colour. Before, only a paint box drew.
- Lua: the Canvas of any other control (a button, a label: it measures
  text and draws nothing) answers every drawing method of the paint box canvas
  (`rectangle`, `roundRect`, `drawFocusRect`, `getPixel`, `getPenPosition`,
  `setPenPosition`, `getClipRect` and others), so a script that calls one
  runs on. The Lua audit measures the paint box canvas: Canvas, Pen and
  Brush are complete (885 of 1412 class members present).

## v2.1.4: a table that follows its game across an update, and better game profiles (2026-11-28)

- New from This Game was run over a library of 68 installed games (file
  names only). Two kinds it missed are now recognised: an Unreal game
  linked into one program at the top of its folder (Ace Combat 7), by its
  `Engine` folder and `<Project>/Content/Paks`, and the Ruby-based RPG
  Makers (XP, VX, VX Ace) by their `.rgssad`, `.rgss2a` or `.rgss3a`
  archive. Driver checkers, test programs, a multiplayer server and
  art book programs that come with a game are no longer listed as its
  programs.
- `wolfce-cli pe-info <program or DLL file> [--imports] [--exports]`: what
  the PE Info window shows, from a terminal: headers, sections, the link
  day, version strings (and the Unreal Engine version where they name
  it), imports and exports.
- A table follows its game across an update. Repair a Copy names the
  copy after the game's version ("Game (2.7.2.0).wce") where the program
  says one. When the game is opened later, the table that was checked on
  the running version with every cheat finding its code is the one
  loaded, in place of the original the update broke. A table that was
  never checked on this version is not passed over.
- After a game update the Game page and the notification say how many of
  the broken cheats Repair a Copy would fix, before anything is pressed
  (or that none can be repaired automatically).

## v2.1.3: icons, RE Engine classes and fields, and the game's version in the table check (2026-11-28)

- RE Engine games (format version 71: Street Fighter 6, Resident Evil 4,
  Monster Hunter Rise: Sunbreak): the type database is read. `wolfce-cli
  re-engine <program file | pid> --find <text>` lists classes by name and
  `--type <name>` a class's parent and fields with their offsets; Lua has
  `reEngineTypes` and `reEngineFields`. It works on the game's program
  file, so the game does not have to run. Checked on Street Fighter 6's
  file (215,196 types). Other versions and reading live objects by field
  name come next.
- A new game profile names an Unreal game's engine version ("Unreal
  Engine 4.27", "Unreal Engine 5.5") where the game's program says it in
  its version resource; only that one file is read. Of 15 installed Unreal
  games, 9 said it; the others stay "Unreal Engine".
- The check of a table against the running game names the game's version
  where its program says one: "eldenring.exe (version 2.7.2.0, built
  2026-09-17)" on the Game page, in `wolfce-cli table-game-check` and in
  the agent tool's result (`version`, `built`). After a game update the
  message says which version the table was last checked on. Engine branch
  names and linker hashes are not taken for a version or a date. A saved
  `.wce` table keeps that version with its check, so a shared table says
  which game version it was checked on.
- PE Info lists a program's version strings (product, version, company)
  and shows the link time stamp as a day when it is one.
- Icons in the sidebar's line style on the buttons of Home and the Game
  page (Play, All processes, Open tables folder, Edit table, Find tables
  online and others) and on about 45 menu items people use most (Open
  Process, Save, Load, Share Table, Settings, Help, the tools). Seventeen
  new icons; they are drawn again in the colours of the theme when it
  changes. Items with a check mark keep the mark, and the app icon is
  unchanged.

## v2.1.2: game profiles for any game, pictures on Home, and the AI Assistant's new tool (2026-11-28)

- Home shows a picture for games outside Steam too: one found among the
  game's own files (a console dump's `sce_sys/icon0.png`, a cover, icon,
  logo or banner file, the icon a GOG, Unity, Ren'Py or Godot game ships,
  an icon named like the program, in its largest size), or the one you pick
  with "Picture..." in the card's menu. The Game page shows it as well.
- A search that can cross a page (a grouped search, text, a byte pattern)
  skips memory the program reserved and never touched, as number searches
  did already: each touched run is read one page further on both sides, so
  matches at its edges are still found. Before, such a search read all of
  the reserved address space; in a program with a huge reservation it did
  not end (the sanitizer build of Wolf CE's own tests has 16 TiB).
- Game Profiles: **New from This Game** makes a profile for the open game
  from the names of its files (engine, the game's own program, Steam id, an
  installed anti-cheat), and `wolfce-cli game-profile <folder>` does the
  same from a terminal. Tried on 67 installed games.
- Fifteen more built-in profiles (32 in all): NieR:Automata, Lies of P,
  Black Myth: Wukong, Hogwarts Legacy, Clair Obscur: Expedition 33, Stellar
  Blade, Lords of the Fallen (2023), God of War, Ghost of Tsushima, Horizon
  Zero Dawn, Assassin's Creed Odyssey, Dead Space (2023), Shadow of the
  Tomb Raider, Dying Light and Bayonetta. All untested for the look.
- Game Profiles: **Copy as Text** and **Paste Profile** share a profile
  through any message, without a file.
- New agent tool `find_together`: two or more numbers the game shows
  together (health 402 of 954) are searched where they sit side by side, in
  either order. In NieR:Automata that gave the HP's one address at once.
- The AI Assistant and the MCP tools are told three things the
  NieR:Automata table taught: try `find_together` for two shown numbers
  first; a watch that finds nothing on a Wine or
  Proton game is repeated on every thread, and a writer that runs every
  frame is a copy to follow back; a one-instruction change is patched in
  place, with the changed bytes left open in the pattern.

## v2.1.1: the overlay in the game's window, and what NieR:Automata taught (2026-11-28)

- `table-game-check` (and the Game page's build check) no longer calls a
  cheat that is on a "wrong restore" when it patches in place with `db`
  bytes: the game then holds the bytes [ENABLE] writes. `--repair` would
  have copied the cheat's own bytes into [DISABLE], so switching it off
  did nothing afterwards.
- The overlay window sits in the game's window, not in the corner of the
  screen: a game played in a window had its box out on the desktop, and a
  game on a second monitor had it on the first. It follows the window when
  it is moved or resized and scales its text with it (X11 and XWayland
  games; checked several times a second).
- The overlay window belongs to the game's window (X11 and XWayland
  games): the window manager keeps it right above the game. It is there
  whenever the game is visible, whichever program has the focus; whatever
  covers the game covers it too, and it is minimised and restored with the
  game. Before, it floated above every window and was shown only while the
  game had the focus. The window is only as big as the box, so the
  game's own title bar and edges stay free for the mouse.
- Find what writes on a Wine or Proton game asks which threads to watch:
  "Main thread" (the safe choice, as before) or "Every thread", for a game
  that changes its values on another thread. NieR:Automata does: the main
  thread showed nothing for HP there, every thread found the code at once.
  The last choice is the default the next time. Before, every thread needed
  `WOLFCE_WINE_WATCH_ALL_THREADS=1` in the environment.
  The AI Assistant and the MCP tools have the same choice: `find_what_writes`
  takes `all_threads`, and says so when the main thread showed nothing.
- New `docs/WALKTHROUGH.md`: how a table for a game Wolf CE had never seen
  was made with the command line, with the dead ends left in.

## v2.1.0: home screen, themes, simple mode, overlay and hotkeys (2026-11-28)

The 2.1 list: a home screen, themes and accents, a simple mode, a refreshed
look and the in-game overlay, with the fixes testing on real games asked for.

### Home

- Home (the Start page under its new name) lists Your games: the games a
  table was used with, most recent first, with their Steam cover, their
  table and when they were last played. Play starts a Steam game and Wolf CE
  attaches and loads the table when it is running, without the watch switch.
  Open table opens it without the game, and the menu forgets a game. A game
  outside Steam gets Play once you give its start command (Set up Play...,
  with the command it last ran with as the suggestion). A card says how many
  cheats turn on by themselves.
- Home: the cards of Running now and Your games are three equal columns.
- Home > Your games with more than six games: a search over all of them (by
  game or table name) and "Show all N"; the page still opens with the six
  most recent, whatever the size of the library.

### Themes and look

- Themes and accents (Settings > Display): two more dark themes, Midnight
  (neutral near-black) and Forest (green), beside Light, Dark and Crimson,
  and an accent color for any of them: red, blue, green, purple, amber, teal
  or pink. The accent colors the main buttons, switches, links and the
  selection. `tools/check-contrast.py` checks every theme with every accent.
- A refreshed look, first part: cards and the sidebar have quiet lines in
  the theme's own colour (they were a bright default grey on dark themes),
  Advanced is a switch, About shows the logo, and a splash with the logo and
  version shows while the window is built (`ui/splash=false` in the settings
  file turns it off).
- A cheat without a matching icon gets a wand, not a second star beside the
  favourite star.
- Cheat cards have eight more icons, picked from the cheat's name: a gift
  for give and unlock cheats, a bin for remove, a sword for weapons, a key,
  a clock, a flask for consumables, a gem for stones and materials, and a
  person for level and attributes. Most cards of a give table had the wand.

### Simple mode

- Simple mode (the Advanced switch in the sidebar, View > Simple Mode):
  only Home, Game and Hunt a value, and the File, View and Help menus. The
  pages and menus for making cheats come back with the switch; Edit table
  and the search (Ctrl+K) reach everything in either mode. A new
  installation is asked once on Home which one to use.

### Game page

Most of this was found with a Bloodborne table (529 entries in 30
groups) on the running game.

- The list kept its place: switching a cheat or opening a group built the
  page again and jumped back to the top. The scroll position and the
  keyboard focus stay where they were.
- Opening a group no longer freezes the window: the page was laid out again
  for every widget it added (about a second with every group open, with a
  flash of squeezed rows); it is built hidden and shown once (a quarter of a
  second in the same case).
- Groups are parts of the list that open and close with an arrow and show
  how many cheats they hold; a group with nothing under it is the note its
  author wrote. Only real cheats have switches. A script that must be on
  first says so while it is off.
- The switch, the star and the Pin button of a cheat card have a name a
  screen reader can say (the cheat's), not just "check box".
- The Game page starts with the cheats: Create with AI, the build check, the
  table's options and the presets fold into one line ("Table tools") once a
  table is trusted or has favourites. A warning of the build check opens it.
- The Game page tells the menu from a loaded save by the table's values:
  "In the menu: load your save and the values appear" beside the game's
  name while most of them cannot be read (in place of the list of 20 or 31
  values that "cannot be read now"), "In game" once they can. Favourites
  that could not turn on in the menu are tried again when the save loads.
- A group named "Coordinates & Teleport" showed as "Coordinates_Teleport".
- "Give all: Chalices" and the other give, remove and unlock cheats of the
  Bloodborne table (471 of its 484 scripts) flipped back off: they hand
  their record to a helper that turns it off. They are recognised as
  actions too and have Run buttons. A switch that turns itself off within a
  moment, with nothing to undo, becomes a Run button from then on, whatever
  its script looks like; Run works again on a script that stayed marked on.
- A script that does its work and switches itself off again ("Echoes =
  999,999,999", "Insight = 99") has a Run button, not a switch: as a switch
  it went back off at once and looked as if it had failed.
- The line above the cheats counts the cheats that can be on ("8 of 484
  cheat(s) on") and follows every switch; it counted values too and went
  stale. A table that finds its code by its own script no longer reports
  "all 0 code pattern(s) found".

### Overlay and hotkeys

- Global hotkeys on Wayland work with the capability set. The kernel shows
  a process that holds a capability to no process without it, so
  xdg-desktop-portal could not identify a Wolf CE with `setcap
  cap_sys_ptrace` ("Could not register app ID: Unable to open
  /proc/<pid>/root") and the portal, which hands out the global shortcuts
  there, refused it: a cheat's key did nothing while the game had the
  keyboard. Wolf CE now starts itself once more as a helper
  (`--hotkey-helper`) that gives up every capability, asks the portal and
  reports each key press back. The helper opens no game. On GNOME, where
  Wolf CE itself runs on XWayland, it used X11 grabs only, which never see
  a key pressed in a native Wayland window: the portal is used on every
  Wayland session now, beside the X11 grab, and one press counts once.
- A hotkey given on the Game page is kept in the settings for that table,
  as favourites are: it is there at the next load without saving the table.
- Closing Wolf CE switches its cheats off in the game (what was on stays
  saved and a trusted table gets it back). Left in, the next Wolf CE put
  them in a second time on top: Bloodborne crashed 17 seconds
  after such a second start. After a Wolf CE that did not close normally,
  the next attach to that same run of the game says so and switches
  nothing on.
- The in-game overlay crashed a game linked against the Vulkan loader
  (Bloodborne on the Lantern engine) at start-up. Inside such a game the
  layer's `vkGetInstanceProcAddr` resolved to the loader's function of the
  same name, so the layer handed the loader's own entry points down the
  chain and `vkEnumeratePhysicalDevices` called itself until the stack ran
  out. The layer is linked with `-Bsymbolic` now; a probe with the loader's
  symbols in the global scope checks it.
- The overlay's text follows the picture's height: twice the glyph size up
  to 1440p, three times at 2160p, one step smaller or larger with the size
  picked on the Game page. `WOLFCE_OVERLAY_SCALE` (1 to 6) picks one.
- The overlay window (Tools > Overlay, drawn over any game) shows what the
  Vulkan layer's box shows: the game, the cheats that are on, pinned values,
  hotkeys and the last change, in the Crimson colours, with text that grows
  with the screen. It said "CE Linux" and "Records 3/529 active". The switch
  "Show my cheats inside the game" opens it for the attached game, and
  leaves the drawing to the layer when the game has it.
- The overlay sits in the top centre by default (in the top left it covered
  the health bar in Bloodborne) and the Game page picks its corner and its
  size (small, medium, large) beside the switch, live. Medium is a third
  smaller at 1440p than before. Only cheats are listed as on: no groups and
  no script that heads others ("Open [ACTIVATE FIRST]").
- The overlay hides down to a small "Wolf CE" tag in its corner and comes
  back with Ctrl+Shift+0, from inside the game too, or with "Hidden" on the
  Game page.
- The overlay window shows only while the game's window is the active one.
  It no longer stays on the desktop when the game is minimised, behind
  another window or closed (X11 and XWayland games, found by their Steam
  window class or their process).
- The script check of the AI Assistant and the MCP tools (`aa_check`, and
  the dry run before `aa_enable`) refused a script with `alloc(name,size,near)`
  on a game whose heap fills the 2 GiB above its code (NieR:Automata under
  Proton): it looked for free memory only above the hook. It now looks on
  both sides, nearest first, as the real allocation does.
- The Game page keeps its width with the AI panel docked: the overlay row's
  state line and "Copy the Steam launch option" sit on their own line.
- Hotkeys from the Game page and in the overlay. A cheat card has a
  "Hotkey..." button (it shows the key once there is one): press the key, or
  Suggest takes a free one from Ctrl+Shift+1 to Ctrl+Shift+9 (then the F
  keys), which
  GNOME and KDE leave alone. "Give my favourites hotkeys" does it for every
  favourite without one. The overlay shows each cheat that has a hotkey on
  one line with its key, green when it is on and grey when it is off, and
  the Game page picks how many it lists (3, 5, 8 or 12). The overlay lists
  the favourites and nothing else (the cheats that are on, for a table
  without favourites), and its last line says which key hides it. Starring
  a cheat gives it the next free key by itself. Favourites that got a
  Ctrl+Shift+F key from the first builds are renumbered once to
  Ctrl+Shift+1, 2, 3... in table order.
- In-game overlay: it says what just changed ("God Mode ON", "Echoes =
  999,999,999: done"), lists the hotkeys of cheats that are off, favourites
  first ("[F1] Infinite Stamina"), and wears the Crimson colours. The Game
  page has its switch ("Show my cheats inside the game", under Table tools),
  says whether the attached game shows it, and copies the Steam launch
  option when it does not.

### Tables and scripts

- A table was set aside as "for another game or version" when a script only
  mentioned a program in a message (`error("Attach to bb-probe.exe ...")`):
  its Open script, and so all 579 records under it, were hidden behind
  Show them. A record now needs the programs its code uses (before `+`, a
  comma, a bracket or a quote), and a native program counts as the `.exe`
  of the same name.
- A table's own messages are shown. `showMessage` and `messageDialog` only
  wrote to the terminal, so "Activate Open first." or the summary of a give
  cheat ("Added: 0. Not added (inventory full or invalid item): 25") never
  reached the person and the cheat seemed to do nothing. They open a box
  that does not block the game, and show in the status bar.

### Platforms

- File > Convert to Wolf CE Table (.wce)...: a dialog that says what a
  Cheat Engine table (.CT) and a Wolf CE table (.wce) each hold, with one
  Convert button. The `.wce` is written beside the `.CT` with the table's
  presets and favorites inside (for a `.CT` they live only in Wolf CE's
  settings on this PC), it becomes the open table, and the `.CT` is left
  untouched.
- 32-bit ARM programs: the Memory Viewer decodes Thumb code. Going to a
  Thumb function's address (its low bit set, as the symbol table gives it)
  decodes Thumb from the even address below, and the disassembly's menu has
  Decode as Thumb for code reached another way. It decoded everything as ARM
  before, so a Thumb function showed nothing useful.
- ceserver, 32-bit ARM programs: the Memory Viewer's disassembly was empty
  ("ARM instruction byte order is unknown"), because the remote link did not
  say the instructions are little-endian. It does now.
- 32-bit ARM: Wolf CE builds and runs natively on a 32-bit ARM Linux machine
  (checked in a full Ubuntu VM: the GUI, wolfce-cli, Lua and ceserver scan,
  write and pointer-scan a program there, and say why hooks, watchpoints,
  native calls and the debugger are not available in that build). 2.0.0
  recorded this as untested.

## v2.0.2: Older Unreal Engine 4 games, and a better Unity player list (2026-11-26)

- Unreal Engine before 4.20: the Unreal browser, `wolfce-cli unreal` and the
  Lua functions read games whose objects are one flat array, with 16- or
  24-byte items, and the older UProperty layout (offsets, booleans' bits and
  struct types). Checked on Days Gone, a modified 4.11, which showed
  nothing before: 469,125 objects, and Actor's properties with their
  offsets.

- Unity "find the player": the classes of libraries a game ships with
  (Rewired, Photon, Mirror, DOTween, Zenject and others) are left out;
  `Rewired.Player`, an input library's class, was ranked first on
  Blasphemous.
  A class named Player or Hero under a namespace of operations, options,
  targets, tutorials, demos or tests is left out too (on Skul the first
  entries were `Characters.Operations.FindOptions.Player` and
  `Tutorials.Hero`; now it is `Characters.CharacterStatus`, the class with
  the character's values).

## v2.0.1: Fixes from testing 2.0.0 on 17 real games (2026-11-25)

Found by testing 2.0.0 on real games (Stardew Valley, Vampire Survivors,
Hollow Knight, Remnant: From the Ashes and Bayonetta, through Steam and
Proton):

- The process list shows a Steam game once. Steam's launch helpers (reaper,
  the container's srt-bwrap and pv-adverb, Proton's script and its
  steam.exe) carry the game's .exe in their arguments and were all listed
  under the game's name, six entries for one game; they keep their own
  names now.
- Open Process: with a filter typed, the likeliest process is selected: one
  whose own name matches, and the biggest of those. Typing a Steam game's
  name selected the first of its helper processes (explorer.exe), not the
  game.
- The setcap advice works as written. The README, the Arch package's install
  note and the "cannot read this process" dialog gave one capability for two
  files (`setcap cap_sys_ptrace+ep wolfce wolfce-cli`), which setcap refuses
  for the second file; the capability is now written before each.
- The README says how to install outside /usr so that the programs still
  start with the capability (a fixed library path at configure time): a
  capability makes the loader ignore the path relative to the program, and
  an install in `~/.local` stopped starting after `setcap`. The message for
  an unreadable game points there.
- Game profiles: the profile of a .NET game (Stardew Valley) was not picked,
  because such a game lists its assemblies before the program itself.
- Appearance Finder on .NET games: on Stardew Valley it listed hat and shirt
  data with values that made no sense, and nothing of the farmer. It now
  asks the runtime for every class of the game (the farmer's class is not
  named after its look), reads a value kept in a wrapper object (Netcode's
  NetInt and NetColor: `Farmer.hair`, `skin`, `hairstyleColor`,
  `newEyeColor`, `pantsColor`), and leaves out places in memory that only
  look like an object of the class.

## v2.0.0: Console games in depth, more engines and architectures, a Debian 13 package (2026-11-25)

- RISC-V64: Wolf CE builds and runs natively on a RISC-V64 Linux machine
  (checked in a full Ubuntu VM: the GUI, wolfce-cli, Lua and ceserver scan,
  write and pointer-scan a program there, and say why hooks, watchpoints,
  native calls and the debugger are not available). A native build on a
  32-bit ARM machine is untested: the GUI did not finish building in a 3 GB
  VM.

- RISC-V64: the frontend gate passes on a RISC-V64 machine (34 checks: scans,
  writes and pointer scans in the CLI, Lua and the GUI, also over ceserver),
  and every feature without a RISC-V backend (code caves, watchpoints, the
  debugger, trace, native calls, library injection) is refused with its
  reason. Fixed on the way: opening the debugger window ended Wolf CE on a
  machine whose Capstone has no RISC-V decoder; Wolf CE's ceserver did not
  name RISC-V, so every remote write failed (it answers with its own codes
  0x40 and 0x41 now); `wolfce-cli call` said "no thread is running user
  code" where the target has no native call backend.
- The .deb installs on Debian 13: its dependencies name both the Ubuntu
  24.04 and the Debian 13 package of each library (libqt6gui6t64 or
  libqt6gui6, ...), and it no longer needs libcapstone4, which Debian 13 does
  not have (1.15.0's .deb could not be installed there).
- Lua: Cheat Engine's value type numbers. `vtAutoAssembler` (11) was
  missing, and `vtPointer`, `vtCustom` and `vtGrouped` had this build's own
  numbers (13, 12, 11) instead of CE's (12, 13, 14), so a table comparing
  `Type` with a number, or setting one, got the wrong type. A memory
  record's `Type` is `vtAutoAssembler` for a script record, and
  `vtUnicodeString` and `vtWideString` are defined.
- Lua: an address expression set on a record (`r.Address =
  "game.exe+1234"`) was dropped when `wolfce-cli lua` saved the table
  without a game attached; it is kept as written. Both found by an upgrade
  check from 1.15.0: settings, the autorun folder and saved tables carry
  over unchanged.
- GDB / QEMU guests: `wolfce-cli gdb <host> <port> pointerscan <target>
  <start> <size> [depth] [max offset]` finds pointer paths in a guest range,
  and the Pointer scan window works on a guest (checked on a real QEMU ARM64
  CPU). Call Function Here... on a Go program with `WOLFCE_GO_CALLS=1`
  (checked in the GUI too).
- Ren'Py and Python games: `wolfce-cli python <pid> <module> --set <name>
  <value>` and Lua `pythonSetValue(module, name, value)` change a float
  variable in place by name; an int, a string or a bool is refused with the
  reason (Python shares them). The Ren'Py / Python browser edits a float's
  value in place too, and shows floats as Python prints them (0.6, not
  0.59999999999999998). Checked on Ren'Py 8.6.1, Ren'Py 7.8.7 and Pygame,
  where the game prints each change.
- A ThreadSanitizer CI job (`tsan`) runs the scanners, the code finder,
  Break and Trace and the native call service on several threads.
- `wolfce-cli trace <pid> <addr> [steps]` single-steps the first thread that
  runs an instruction and lists each step, and `wolfce-cli break <pid>
  <addr>` stops it once and prints its registers; both wait up to
  `--timeout` seconds and let the program run on. Break and Trace on Go
  programs no longer stops after the first step (the kernel reports some of
  those steps as TRAP_UNK).
- Lua debugger: the line hook finds its debugger through the Lua state
  instead of a process-wide map behind a mutex, so stepping and breakpoints
  cost less on every line.
- The ceserver keeps a program's symbols between createThread calls and
  refuses an entry outside executable memory before loading them.
  `WOLFCE_ASM_DEADLINE_MS` sets the assembler worker's deadline.
- The assembler (Keystone) runs in a small worker process with a deadline:
  a malformed line that made Keystone loop forever ("+1", "(", ".6", a long
  number, many lines on ARM) or abort used to freeze or close Wolf CE; it is
  now refused at once or reported as an error after two seconds. On ARM
  only the data and alignment directives are accepted (`.incbin` and
  `.include` read files). Found by the new fuzz harnesses for the GDB remote
  protocol, the ceserver's createThread and the console scan and pointer
  path parsers.
- Go programs (experimental, `WOLFCE_GO_CALLS=1`): `wolfce-cli call`, Lua
  `executeCodeEx` and Call Function Here... call a Go function with Go's
  register arguments on one of the program's threads in Go code. Without
  the switch, a call into a Go function is refused with the reason (it used
  to pass C's registers), and a new thread is never started on one.
- Native calls: a call whose function ran but whose cleanup a signal
  interrupted now reports its result instead of "Interrupted system call",
  and a call a signal interrupted before it started is tried again.
- Over a ceserver, find what writes and break and trace work on 32-bit
  (i386) programs too: the server sends their registers in the x86-64
  layout, marked as 32-bit.
- Help: a link in the README to another document opens it in the same
  window (Back returns), and every document in `docs/` is installed with
  the program.
- Memory Viewer > Tools > Call Function Here... runs the function at the
  view's address in the game and shows what it returned. On a local
  program it runs on the program's running thread (so static programs
  without thread functions work too); over a ceserver it runs on a new
  thread there; Wine games are pointed to Lua's `executeCode`. Checked on
  static musl, static glibc and dynamic programs, locally and over a
  ceserver (`test/frontend_target_gate.py --gui --ceserver`).
- Attaching to a static program no longer warns "Process memory not
  readable" when the program's lowest mapping is the kernel's `[vvar]`
  page, which no tool can read: the check skips the kernel's pages and
  tries a few regions.
- GDB / QEMU guests: `wolfce-cli gdb` assembles into guest RAM (`asm`),
  reads a write back (`write --verify`) and single-steps the CPU (`step`);
  Lua gains `stepGdb`. Checked on a real ARM64 QEMU CPU through the CLI, Lua
  and the GUI (a numeric first and next scan in the main window), with a
  write past the guest's RAM refused (`test/gdb_transport_gate.py`,
  `test/gdb_gui_gate.py`).
- Native calls over a ceserver: `wolfce-cli ceserver` answers
  `CMD_CREATETHREAD` (it used to refuse it), and Lua's `executeCode` on a
  process opened through a ceserver uses it: the program's function runs on
  a new thread there.
- Static programs (musl or glibc): the frontend gate now checks that
  `wolfce-cli call` and Lua `executeCodeEx` run the program's own function
  on its running thread (only `executeCode`, which starts a thread, needs
  thread functions a static program may not carry).
- Godot C# games: the game's assembly, which Godot loads from bytes, is
  named by its metadata (it had no name, so Lua and the browsers could not
  find its classes); Godot's own assemblies no longer use up the Appearance
  Finder's class budget, and a Godot `Color` is read as four floats. Checked
  on the official Godot 4.7.2 .NET build (`--engine godotcs`), a row of the
  coverage matrix.
- Spot What Changed found nothing in a game whose process reserves a lot
  of memory up front (seen under AddressSanitizer: its shadow mappings come
  first and used up the 1 GiB snapshot budget): it now takes only the pages
  in memory (`Snapshot::captureResident`).
- Godot 4.5 and later are read again (checked on 4.7.2): node names, script
  variables and Arrays came out wrong after 4.5 changed how StringName and
  CowData keep their text and sizes. The Godot gate now also runs the Godot
  browser, the Appearance Finder and `find_appearance` on the official 4.7.2
  and 3.6.3 builds (`tools/check-engines.sh`), and the coverage matrix has
  Godot 4 and Godot 3 rows in its Game engines group.
- Security (review in `docs/SECURITY_REVIEW.md`): a table's Lua could use
  the pipe and socket functions on any of Wolf CE's own sockets by number
  (its D-Bus session among them); they now act only on pipes and sockets the
  script opened. MCP `save_table` replaces an existing file only with
  `--allow-writes`.
- Keyboard and screen readers: the scan value, the result and cheat tables,
  the Lua console, the Hunt page's number and the browsers' tables and
  filters have names a screen reader says; the Start page keeps its Tab order
  when its game cards are rebuilt; Alt+1 to Alt+7 open the sidebar pages and
  Ctrl+, opens Settings (listed in Help > Keyboard Shortcuts). Text contrast
  reaches 4.5:1 in every theme (the crimson accent is a little brighter, the
  light theme's group titles a little darker, disabled buttons more legible).
  Checked by `gui_lifecycle_smoke --a11y` and `tools/check-contrast.py`.
- Faster on large processes (8 GiB, `BENCHMARK.md`): a rounded float scan
  1.3 s to 0.23 s (its pre-filter window is now as wide as the rounding
  allows), and the pointer map of a pointer scan 3.3 s to 0.6 s (built on
  up to 16 threads).
- Break and trace on the emulator's writer of a console value: **Break and
  Trace** in Find Console RAM..., `wolfce-cli console-ram <pid> trace` and Lua
  `traceConsoleWriter()` stop the emulator where it writes the value and step
  through what it does next.
- Find what writes and Break and trace work on a target opened through a
  ceserver (`wolfce-cli ceserver` or Cheat Engine's): the GUI and Lua's
  `findWhatWrites` and `breakAndTrace` use the server's own watchpoint and
  debugger instead of failing. The watch and the trace no longer starve the
  rest of Wolf CE of the connection while they wait.
- Help > Wolf CE Help showed only headings and code: Qt's Markdown reader
  dropped all the plain text after the README's `<img>` lines, which are now
  left out of the Help window. Settings > Gamepad: the controllers line no
  longer overlaps the rows around it at large text sizes. The screenshot
  review also covers the LÖVE / Lua browser.
- Find what writes a console address: the emulator's instructions that write
  it, from a hardware watchpoint on the bytes that hold it (**Find What
  Writes** in Find Console RAM..., `wolfce-cli console-ram <pid> watch`, Lua
  `findWhatWritesConsoleRam()`); an emulator that writes its RAM through a
  second mapping (melonDS) is reported as such. Injected calls into an emulator
  wait up to five seconds for a thread outside the kernel (a busy PC).
- Ren'Py 7 games are read: their own Python 2 keeps the names a script
  gives as UCS-2 text, which was not read, so the store did not show the
  game's variables. Checked on the Ren'Py 7.8.7 SDK with the same test game
  as Ren'Py 8.6.1 (`test/renpy_game_gate.py`, `tools/check-engines.sh`).
- Defold games checked: a Defold 1.14.1 test game (built with its `bob.jar`)
  is read and changed through `wolfce-cli luajit`, Lua, the agent tools, the
  LÖVE / Lua browser and the Appearance Finder (`test/engine_games_gate.py
  --engine defold`), a row of the coverage matrix's Game engines group.
- LÖVE and other LuaJIT games are read: the game's LuaJIT state is found in
  memory (no symbols) and its globals and tables listed, with numbers and
  booleans changed in place: Game Engines > LÖVE / Lua browser...,
  `wolfce-cli luajit <pid> [table] [--set name value]`, Lua
  `luajitVariables` and `luajitSetValue`, the Appearance Finder and
  `find_appearance` (docs/LUAJIT.md). Checked on a LÖVE 11.5 test game
  (`test/engine_games_gate.py --engine love`), and fuzzed (`fuzz_luajit`).
- MonoGame and FNA games checked: one XNA test game built on MonoGame (from
  NuGet) and on FNA (its 26.11 release) is read through Lua's
  `getDotNetDataCollector`, `find_appearance` / `set_appearance` and the
  Appearance Finder (`test/engine_games_gate.py`); both are rows of the
  coverage matrix's Game engines group.
- Lua: `createExecuteCodeExStub`, `createExecuteMethodStub`,
  `createRemoteExecutor` (with buffer parameters) and
  `getSelectedStructElement`. Fixed: `getAddress(4096)` read the number as
  hex text (0x4096).
- Ren'Py 8.6 games are read: the interpreter was not found when a game's
  buffers used up the search first (its library's data is now searched
  first), and Ren'Py 8's stores (a `StoreModule` over a `StoreDict`) now list
  as modules. The Appearance Finder reads Ren'Py stores' float variables by
  name. Checked on the official Ren'Py 8.6.1 SDK with a test game
  (`tools/check-engines.sh`).
- Pygame games: the Appearance Finder also reads a Python game's own script
  (`__main__`), and `test/engine_games_gate.py` checks a Pygame test game
  through the CLI, Lua and the GUI. The coverage matrix has a Game engines
  group (Ren'Py, Pygame).
- Console RAM scans of every value type: 64-bit integers, floats, doubles,
  text and byte patterns, compared in the console's byte order, in Find
  Console RAM... (Float, Double and Text types), `wolfce-cli console-ram <pid>
  scan <value> <u64|f32|f64|string|bytes>` and Lua `scanConsoleRam(value,
  "float"|"double"|"string"|"bytes")`.
- Pointer scans inside emulated consoles: the game's own pointer paths to a
  console address, read the way the console uses pointers, and a rescan after
  the value moves: **Find Pointers** and **Rescan Pointers** in Find Console
  RAM..., `wolfce-cli console-ram <pid> pointerscan|rescan|pointer` and Lua
  `pointerScanConsoleRam()` and `resolveConsolePointer()`.
- The console's own code: **Disassemble** in Find Console RAM... lists code in
  console RAM in the console's CPU (MIPS, ARM/Thumb, SH-4, 68000, 65816, 6502,
  65C02, 16-bit x86), and `wolfce-cli console-ram <pid> disasm|asm` and Lua
  `disassembleConsoleRam()`/`assembleConsoleRam()` also assemble MIPS, ARM,
  Thumb and x86 into it. The bundled Keystone now includes MIPS, and the
  .deb, AppImage and portable builds have Capstone 5 built in (Ubuntu's
  Capstone 4 has no SH-4 or 65xx).

## Earlier releases, in short

The full text of these sections is long and mostly lists single fixes. What
each release brought:

## v1.15.0: cheats for emulated consoles, modding tools (2026-11-24)

- The console's memory of an emulated game is found by itself (RetroArch
  cores and standalone emulators), with value searches in console addresses.
- Emulator cheat codes: Pro Action Replay, GameShark, Game Genie and others
  turned into table entries.
- Appearance Finder, game profiles and a modding guide in the Game Engines
  menu.

## v1.14.0 to v1.10.0: Cheat Engine tables and Lua in depth (2026-11-24)

- Tables from Cheat Engine keep everything through a load and a save:
  comments, records without a checkbox, dropdown links, hotkey sounds,
  big-endian custom types.
- Lua: Canvas, report list views, tree nodes, streams, record hotkeys,
  memory scans with their properties and events, saved scans, the Settings
  and Internet objects, symbol lists.
- Auto Assembler `{$luacode}`, tables that repair themselves after a game
  update, Compare to a saved scan.

## v1.9.0 to v1.7.0: Windows games under Wine and Proton (2026-11-23, 2026-11-24)

- 32-bit Windows games, calls into the game, DLL injection from the app
  and the command line.
- Find what writes can watch every thread of a Wine game when asked.
- .NET (CoreCLR) games such as Stardew Valley in the Unity and .NET
  browser and the .NET data collector.
- Module names in Auto Assembler operands, and about 240 more members of
  the Lua classes.

## v1.6.0 and v1.5.0: Java games and more of the Lua library (2026-11-23)

- Java games: classes, objects, values and freezing them.
- Value searches made for GameMaker and RPG Maker games.
- Lua: TCP sockets, pipes, SQLite, `compile`, the .NET data collector.
- Process > Inject Library..., and Check in the Lua Studio.

## v1.4.0: Lua Studio, RPG Maker, GameMaker and Ren'Py (2026-11-22)

- A Lua editor with a debugger.
- RPG Maker MV and MZ save files, GameMaker data files, Ren'Py and
  Python 3 games.
- The table check runs every script's enable and disable part on a private
  copy of the game's memory.

## v1.3.0: engine browsers (2026-11-21)

- Unreal Engine, Unity (IL2CPP and Mono) and Godot browsers with Find the
  player.
- C++ class names from run time type information.
- Find a Value, and tables that survive a game update.

## v1.2.1 and v1.2.0: the name Wolf CE (2026-11-19)

- The project is renamed to Wolf CE, with its own `.wce` table format and a
  tables folder.
- Trainers: a `.wce` trainer or a program trainer made of one fixed runner
  and the cheats as data, signed with the author's key.
- Share Table, the repair of a table after a game update, Unity games
  under Proton.
- Two new tutorial games, fuzzing of every reader of untrusted input, and
  builds with clang.

## v1.1.0: AI Assistant, tutorial games, a correctness and security pass (2026-10-21)

- An AI Assistant in the app and an MCP server (`mcp` on the command
  line) for AI agents; changes to the game need the user's Allow.
- Tutorial games that teach the tool step by step.
- Many fixes to Cheat Engine table loading, saving, the debugger and the
  agent tools. Process hiding is removed.

## v1.0.0: first stable release (2026-10-13)

- A review of every window, menu and dialog.
- The command line program is built and tested for RISC-V 64, s390x,
  PowerPC64LE and 32-bit ARM, and the debugger on ARM64 and 32-bit ARM.
- Table saves that cannot leave a half-written file.

## v0.9.5 and v0.9.0: correctness, safety, portability (2026-09-29, 2026-10-03)

- Auto Assembler templates made for the place they are used at.
- Fixes to scans (duplicate rows, compact byte patterns, large
  snapshots), to table round trips, and to out-of-bounds reads in file
  parsers.
- The debugger no longer stops a whole Wine game for a short operation.

## v0.8.0 to v0.5.0: the scanner, the look, Wine games (2026-07-14 to 2026-07-20)

- The scanner is several times faster: all cores, SIMD comparisons, batched
  next scans, compact results.
- Find what writes and code injection work on Wine and Proton games.
- Emulators, sandboxed apps (Flatpak, Snap), values stored in a disguised
  form.
- A new look for every panel, global labels, code pages for text scans,
  Lua scripts run at start.
- The Mono and IL2CPP dissectors for Unity games, and diagnostic logging.

## v0.4.1 to v0.1.0: the beginning (2026-05-08 to 2026-07-13)

- The memory scanner, the address list, Cheat Engine table loading and
  Auto Assembler scripts.
- An interactive debugger, a remote server, 32-bit and Wine targets.
- Every tool of the app also from the command line and from Lua.
