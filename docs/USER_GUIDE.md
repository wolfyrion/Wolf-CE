# Wolf CE user guide: finding, reading and keeping cheats

This guide covers the tools added in November 2026, by what you want to do.
Each section gives the GUI steps first, then the `wolfce-cli` command that
does the same, then what is not done yet.

| You want to... | Use |
|---|---|
| find a table someone made for your game | [Find tables online](#find-tables-online) |
| make a cheat by describing it ("infinite health") | [Create a cheat with AI](#create-a-cheat-with-ai) |
| find a number the game shows (health, gold, ammo) | [Hunt a value](#hunt-a-value-page) (Tools > Find a Value) |
| see how a table is made for a game nobody made one for | [A table for a new game, step by step](WALKTHROUGH.md) |
| have Claude or another AI app use Wolf CE's tools | [From another app: MCP](MCP.md#from-another-app-mcp) |
| see what an object in an Unreal game holds | [Unreal Engine browser](#unreal-engine-browser) |
| see a Godot game's nodes and script variables | [Godot games](#godot-games) |
| see what an object in a Unity game (IL2CPP or Mono) holds | [Unity browser](#unity-browser) |
| change a variable in a LÖVE, Defold, Ren'Py or Pygame game | [Lua and Python games](#lua-and-python-games) |
| change how a character looks (hair, skin, outfit) | [Mod this game](MODDING.md) (Game Engines > Appearance Finder) |
| run one of the game's functions | [Inject a library](#inject-a-library) (Memory Viewer > Tools > Call Function Here...) |
| work on a game on another machine, in a container or in QEMU | [Remote and QEMU targets](#remote-and-qemu-targets) |
| know which C++ class a pointer points to | [Class names from RTTI](#class-names-from-rtti) |
| keep a table working after the game updates | [Make Update-Proof Copy](#make-update-proof-copy) |
| fix a table a game update already broke | [Repair a Copy](#repair-a-copy-after-an-update) |
| get a newer Wolf CE | [Updating Wolf CE](#updating-wolf-ce) |
| see which of your tables work, and what Lua they lack | [Check a folder of tables](#check-a-folder-of-tables) |
| understand why a Unity table's script fails | [Unity tables: Mono errors](#unity-tables-mono-errors) |
| build a trainer with pictures, controller or window checks | [For trainer makers: new Lua](#for-trainer-makers-new-lua) |

Open the game's process first (File > Open Process..., Ctrl+O).
None of these tools change the game unless you write a value yourself, and
the table tools always write a **copy**: your original table is not touched.

---

## The Game page

Each cheat of the open table is a card. A script or group card has a
switch that turns the cheat on. A value card (health, gold) shows the value
as it is now, and its switch **freezes** it: while the switch is on, the
game cannot change the value. Click the value to type a new one. **Watch**
on a value card shows the value in the sidebar on every page (and in the
in-game overlay); it does not freeze it.

---

## Find tables online

Most games already have a Cheat Engine table made by someone. On the Game
page, **Find tables online** offers searches for the attached game (its
Steam name, or else the table's or program's name) on the FearLess Cheat
Engine forum, on GitHub (`.CT` files) and on the web, opened in your browser.
Download a table there, then bring it in with **+ Import** on the Start page;
the table check then says whether it fits your version of the game. Wolf CE
only opens those searches: it downloads nothing from these sites itself.

The first entry of that menu, and **File > Browse Shared Tables...**, is
Wolf CE's own list: tables that were checked before they were listed,
shown for the game that is open and downloaded into your tables folder
with a click. See [SHARED_TABLES.md](SHARED_TABLES.md) for what is checked
and what goes over the network.

---

## Create a cheat with AI

For a game without a table. On the Game page, type what you want ("infinite
health", "9999 gold") or pick one of the suggestions, and press **Create
with AI**. The AI Assistant opens and makes the cheat with you, step by step:
it asks what the game shows for the value, asks you to change it in the game
(take some damage, spend some gold), narrows the search, then freezes the
value or writes a script that stops the change, and asks you to try it.
Every change to the game waits for your **Allow**. At the end, **Add to
address list** puts the cheat in your table, and its switch shows on the
Game page.

It needs a model: your API key (Anthropic or OpenAI) or a local server such
as Ollama or LM Studio. With nothing set up, Wolf CE uses LM Studio or
Ollama by itself when one runs on this computer with a chat model loaded:
no key, and nothing leaves the computer. Picking a provider in Settings, AI
Assistant takes over from that. A capable model finishes in a few minutes;
a small local model may need more help.

Two things the assistant does since 2.1.2, which you can ask for by name:
when the game shows two numbers together (health 402 of 954), it searches
for both at once and often has the place without you changing anything; and
on a Wine or Proton game, when a watch on the main thread shows nothing, it
watches every thread. By hand the same choice is in the prompt of Find what
writes: **Main thread** or **Every thread**.

---

## Steam Deck view

**View > Steam Deck View** shows the Game page for a gamepad and a small
screen: each cheat is a big tile in two columns (lit when on), and values
are shown large. With gamepad navigation on (Settings, Gamepad) the D-pad
moves between tiles and A switches the one in focus. Create with AI, the
table options and presets stay on the normal view. It turns on by itself
under Steam's Game Mode (SteamDeck=1, or gamescope), and the menu item
turns it on or off for good.

## Find a Value

**Tools > Find a Value** (Ctrl+Shift+F) opens the **Hunt a value** page: a
guided version of the scan you know from Cheat Engine, for when you only
want one number. (Wolf CE 1.4 and earlier also had a separate Find a Value
window that did the same job; the page is now the one place for it.)

The AI assistant uses the same steps (its `hunt_value` tool), so you can
also ask it "find my health, it is 100" and answer its questions.

**Not yet:** values the game stores encrypted or as a different number than
it shows (health 100 kept as 1.0) need the normal scan with unknown initial
value.

### Hunt a value (page)

The **Hunt a value** page in the sidebar shares its results with the table
editor:

1. Type the number the game shows and press **Find**. For a bar or a value
   the game does not show, press **I Can't See a Number** instead (an empty
   box with Find now asks for the number, rather than keeping every value).
2. Change it in the game, then type the new number, or press **It went
   up**, **It went down**, **It changed** or **It stayed the same**.
   Standing still and pressing *It stayed the same* removes the most.
3. Cards show the value now and *before:* (the value at your last answer).
   **Undo Last Answer** steps back one answer.
4. With a few left, press **Add to table** on the one that follows the game.

The type starts as **Any number** (whole numbers and decimals at once); a
place found that way is added as the type that fits it. For a bar with Any
number, the search keeps whole numbers (4 bytes) and, if nothing is left,
says to try *Decimal (float)*.

Scans run at a lower priority and leave a few CPU threads free, so the game
stays smooth while you search.

---

## Unreal Engine browser

**Game Engines > Unreal Engine browser...** For Unreal Engine 4 and 5 games,
including under Proton. Wait until the game is past its menus, then click
the search button: Wolf CE finds the game's name table and object list by
itself.

- The status line shows the engine version and the layout it detected,
  for example *layout UE 4.22 to 4.24 UStruct, UProperty* or
  *layout UE 4.25+ / 5 UStruct, FProperty*. Field
  offsets depend on it, so check this line first if values look wrong.
- Search classes or objects by name (`Actor`, `PlayerController`, a full
  path...).
- Field types are shown as the game declares them: `Actor*`,
  `TArray<Weapon*>`, `TMap<FName, int32>`, `TSubclassOf<Pawn>`.
- A field that is a struct (a `Vector`, `Transform`, or the game's own)
  has an arrow: open it to see the fields inside, with their offsets.
- Double-click a field of a live object (**Add Unreal property**) to add
  it to your table.

The command line does the same:

```
wolfce-cli unreal <pid> --find Actor          # objects by name
wolfce-cli unreal <pid> --properties Pawn     # a class's fields and offsets
```

It prints the `layout` line first. Details, and the Lua functions for
tables, are in [Unreal Engine games](UNREAL.md).

**Not yet:** games built with a modified engine (some studios move fields)
may show the wrong generation; tell us the game and the line it printed.

## Godot games

**Game Engines > Godot browser...** For Godot 3 and 4 games: the nodes with their
classes; expand a node for its script variables (values and addresses) and
double-click one to add it to your table. *Register as symbol...* on a node
makes the entries `player.health`, which keep working after a restart. The
command line does the same:

```
wolfce-cli godot <pid> --find '"'           # the nodes, with their classes
wolfce-cli godot <pid> --members Player     # a node's script variables and their addresses
```

In the Structure Dissector, **Type as Godot...** on a node's address shows
its script variables by name.

Details and the Lua functions are in [Godot games](GODOT.md).

Arrays and dictionaries open to their items.

Godot 4 games written in C# keep their values in .NET: the Unity and .NET
browser reads them.

**Not yet:** Godot 3's C# scripts and packed arrays.

---

## Lua and Python games

**Game Engines > LÖVE / Lua browser...** For LÖVE, Defold and other LuaJIT
games: the game's globals; double-click a table to open it (Up goes back),
and double-click a number or a boolean to change it in the game. Right-click
a number to add it to the address list.

**Game Engines > Ren'Py / Python browser...** For Ren'Py 8 and 7 and other
Python games (Pygame): the game's modules (`store` first) and their
variables. A float changes in place (double-click its value, or
`wolfce-cli python --set`, Lua `pythonSetValue`) and can go to the address
list; ints and strings are
shared Python objects and are not changed in place.

```
wolfce-cli luajit <pid> player              # the table player and its values
wolfce-cli luajit <pid> player --set gold 999
wolfce-cli python <pid> store               # a Ren'Py game's variables
wolfce-cli python <pid> store --set skin_tone 0.25
```

Details are in [LÖVE and Defold](LUAJIT.md) and [Ren'Py](RENPY.md).

---

## Unity browser

**Game Engines > Unity browser...** For Unity games, native or under Proton.

1. Click **Read the game's classes**. For an IL2CPP game (the game folder
   has `GameAssembly.dll` or `GameAssembly.so` and `global-metadata.dat`)
   Wolf CE reads the class layout from the game's files and runs nothing
   inside the game. For a Mono game it asks first, then asks Mono through a
   small helper in the game (the one tables' `mono_*` functions use); the
   list then holds the game's own classes, not the runtime's.
2. Search for a class by part of its name (`Player`, `Inventory`), or press
   **Find the player**: the classes most likely to hold the player's values,
   best first, with the first one open.
3. *Fields* lists the class's fields and offsets, static fields at the end
   (marked: they are not part of an object). In a Mono game a static field
   shows its address; double-click it to add it.
4. *Live objects* lists the objects of that class in memory right now.
   **Refresh live objects** after a level loads.
5. Double-click a live object to add its fields to your table, or
   **Register as symbol...** to name it: `player.health` then works in any
   address field and in scripts.

Lua: `unityClasses`, `unityPlayerClasses`, `unityFields`, `unityInstances`, `unityRegister`,
`unityUnregister`. See [Unity games](UNITY.md).

---

## Java games

Game Engines > Java classes... with a Java game open (Minecraft, Project Zomboid,
Starsector...) lists its classes with how many objects of each it has;
filter by name to find the player's class. Double-click a class: after a
Yes, the game's JVM loads Wolf CE's small helper, and the class's live
objects show with every field's value. Edit a number to change it in the
game; right-click it to freeze it, or Add to Table, Frozen... for a table
script that keeps it while enabled. See [Java games](JAVA.md).

## RPG Maker and GameMaker values

With an RPG Maker MV or MZ game open, Game Engines > RPG Maker save editor... has
**Value in the game**: First Scan with the number the game shows (gold, HP,
an item count), change it in the game, Next Scan with the new number. It
finds the number as the game's JavaScript engine keeps it, which a plain
scan misses. Game Engines > GameMaker data... has the same for GameMaker games,
searching only GameMaker's own numbers. See [RPG Maker](RPGMAKER.md) and
[GameMaker](GAMEMAKER.md).

The save editor (and `wolfce-cli rpgmaker-save`) opens the saves of RPG
Maker MV, MZ, XP (`Save1.rxdata`), VX (`Save1.rvdata`) and VX Ace
(`Save01.rvdata2`) with no game running: gold, the party, items, variables
and switches, changed in place, named as the game names them when its data
is beside the save.

## Inject a library

Process > Inject Library... loads a shared library (`.so`) of your choice
into the open game, after a Yes; `wolfce-cli inject <pid> <lib.so>` does
the same, and `wolfce-cli call <pid> <function> [args]` calls a function in
the game and prints its result.

To run a function you found in the disassembler, open the Memory Viewer at
its first instruction and choose **Tools > Call Function Here...**: after a
Yes it runs once, with no arguments, and Wolf CE shows what it returned.
On a game opened through a ceserver it runs on a new thread there (its
result is not sent back); for a Windows game under Wine, use Lua's
`executeCode`.

## Remote and QEMU targets

**A game on another machine or in a container.** Start the Wolf CE server
where the game runs, then connect from Wolf CE with **File > Connect to
Wolf CE Server...** (Cheat Engine's own ceserver works the same way):

```
wolfce-cli server --port 52736      # serves this machine's processes on 127.0.0.1
```

Scans, edits, Auto Assembler scripts, pointer scans, the memory view, Find
What Writes, Break and Trace and Call Function Here... then work as on a
local game, for 64-bit and 32-bit programs. The server listens on
127.0.0.1 only: reach it from another machine through an SSH tunnel
(`ssh -L 52736:127.0.0.1:52736 host`). In Lua, `connectToCeserver(host,
port, pid)`.

**A QEMU guest or another GDB stub.** Start QEMU with `-gdb tcp::1234 -S`
and choose **File > Connect to GDB / QEMU...**. Wolf CE scans and edits the
guest's memory, reads its registers, and disassembles in the guest's
instruction set. The command line also assembles into guest memory and
single-steps the CPU:

```
wolfce-cli gdb 127.0.0.1 1234 info
wolfce-cli gdb 127.0.0.1 1234 asm 0x40200000 "mov x0, #42"
wolfce-cli gdb 127.0.0.1 1234 step 2
```

**Not yet:** native calls and watchpoints in a GDB guest (refused with the
reason), and changing ARM code over a ceserver.

---

## Class names from RTTI

Many games written in C++ (FromSoftware's games, most custom engines) keep
the name of each class in the program for the language's own use. Wolf CE
reads it, for Windows games (also under Proton) and Linux games:

- **Structure Dissector**: the window title shows the class of the object
  you dissect, and the pointer column shows the class of what each pointer
  points to. A field pointing to `ChrIns` or `PlayerGameData` tells you
  where to look next without guessing.
- Command line: `wolfce-cli rtti <pid> <address> [--fields 64]` prints the
  class, its base classes, and with `--fields N` the class of everything
  its first N bytes point to.
- Lua: `getRTTIClassName(address)`.
- **Game Engines > C++ classes...**: read the game's classes (the ones
  likely to hold the player's state are listed first, in bold), type part of
  a name (player, inventory), expand a class to see its live objects, and
  right-click an object to dissect it or add it to the address list. An
  object the game itself points to says where ("the game points to it at
  eldenring.exe+3D5DF38", an example of the form): that place is the same after the game restarts,
  and "Add the game's pointer to it" puts it in the address list.
- **Find a value...** in that window: select the class that should hold a
  number you see in the game (the player's class for health or money),
  type the number, and the places that hold it are listed under the
  class, in the object itself or in an object it points to. A place whose
  path starts with `[game.exe+...]` stays right after the game restarts.
  A whole number also finds the decimals shown as it (health kept as 99.6
  when the game shows 100).
  Change the value in the game and search again with the new number:
  only the places that follow stay. Then right-click the one that is
  left: Add to the address list. On the command
  line: `wolfce-cli rtti <pid> --value PlayerCharacter 100`.
- A game's classes by name, and the live objects of one, without knowing
  any address first: `wolfce-cli rtti <pid> --classes player` lists the
  classes whose name contains "player" with their vtable and base classes,
  and `wolfce-cli rtti <pid> --objects CS::PlayerIns` lists the objects of
  that class. This is the way into games without an engine reflection
  system (FromSoftware's games, REDengine, Creation Engine, Decima, id
  Tech, Source). AI agents have the same as `rtti_classes` and
  `rtti_objects`. A program built without RTTI gives no classes.
- The same list without starting the game, from a game's program file (a
  Windows `.exe` or `.dll`, a Linux program or `.so`):
  `wolfce-cli pe-classes "path/to/eldenring.exe" player`. It takes a
  tenth of a second and touches nothing but the file, so it is the first
  look at a game: does it have class names at all, and what is the
  player's class called.
- A Unity Mono game's classes (or those of a MonoGame, FNA or XNA game)
  the same way, from its files: `wolfce-cli dotnet-classes "path/to/game
  folder" player` finds `Assembly-CSharp.dll` (or the game's own program)
  and lists the classes with their base class and their fields with their
  types (`int health`, `List<Item> items`). With no text it starts with
  the classes likely to hold the player's state.

Template classes are shown as C++ writes them
(`BSListBase<BSTempEffectDebris *>`); a very few (about one in a thousand:
the address of an object as an argument, a constructor as a scope) stay in
the compiler's own spelling (`.?AV?$...`).

Cyberpunk 2077 is built without these names. Its classes and their fields
are in its script file instead. With the game open, the C++ classes
window reads that file by itself and lists the classes, the player's
first; expand one for its fields. Without the game running:

```bash
wolfce-cli redscripts "<game>/r6/cache/final.redscripts"                 # the likely player classes first
wolfce-cli redscripts "<game>/r6/cache/final.redscripts" --class PlayerPuppet
```

The second prints the class's base classes and every field with its type
(`m_mountedVehicle  wref:VehicleObject`). The file holds names and types,
not where a field sits in memory. That is read from the running game:

```bash
wolfce-cli red4 <pid> --class PlayerPuppet       # each field with its offset in the object
```

The game keeps a record for every class, with the class's name and a
list of its properties, each with a name and an offset. Wolf CE finds the
record by the class's name and accepts it only when the list beside it
carries the field names the script file gives for that class, so after a
game update it either still reads the right record or says it found
none. A property the scripts do not name is shown by its number
(`#...`). The C++ classes window shows the same offsets when a class is
expanded. This was written from the layout of the game's records and is
tested on made-up memory; on the running game it is not confirmed yet.

Nothing is shown for objects that have no virtual functions (plain data
such as a vector of floats): the compiler keeps no name for those.

---

## Make Update-Proof Copy

**Table > Make Update-Proof Copy...** Most tables break after a game
update because their addresses are written as `"game.exe"+1A2B3C`, and
the update moves the code. This makes a copy that finds those places
again by itself.

For each record whose address starts from the game's module, Wolf CE
finds the instruction in the game's code that uses that address, and
writes a short script into the copy that searches for that instruction
when the table is opened and names the result (`game_1A2B3C`). The
records then use the name instead of the number.

1. Open the game **on the version the table works with** and open the
   table.
2. Table > Make Update-Proof Copy..., read the report (how many records
   were made update-proof and why any were not), and save the copy.
3. Keep using the copy. After an update it should still find its places.

Command line: `wolfce-cli table-update-proof <pid> <in.CT> <out.CT>`.

**Not yet:** a record whose address no instruction refers to (found only
through a pointer, for example) stays as it was, and the report says so.
Pointer records are handled by Repair a Copy below.

---

## Updating Wolf CE

**Help > Check for Updates...** asks GitHub for the latest release. When
there is a newer one, a window shows its version, what is new and three
choices:

- **Install** downloads the file for the way your Wolf CE was installed,
  checks it and puts it in place:
  - the AppImage: the new file takes the place of the old one;
  - the portable folder: the new version is unpacked beside it and takes
    its place, the old folder is kept with `.old` at the end of its name;
  - the `.deb` and the Arch Linux package: the system's package manager
    installs it and asks for your password itself (Wolf CE never sees
    it). The password prompt names `/bin/sh`: a short script copies the
    file into a folder only root can write, checks its SHA-256 again and
    installs that copy, so a file changed after Wolf CE checked it is never
    installed. Without `pkexec` on the system the file is downloaded and
    the command to type is shown;
  - a build from source: nothing is installed; update the source, build
    and install again.

  Then **Restart Wolf CE** closes this Wolf CE and starts the new
  version, which waits for the old one to end first.
- **Later** closes the window; the Help menu keeps "Install Wolf CE
  2.x.y..." until you do.
- **Skip This Version** stops the check by itself from mentioning that
  version again.

Install is refused while Wolf CE is attached to a game: the restart that
follows would leave the game's scripts and frozen values behind. Detach
or close the game first.

Wolf CE also looks by itself and says so in the status bar and the tray
when a newer version is out; it does not open a window by itself.
**Settings > Network > Look for updates** chooses when: only when you
ask, when Wolf CE starts (the default), or when it starts and then every
hour while it runs.

What is sent: one https request to `api.github.com` for the latest
release, with "WolfCE" and its version as the program's name. Nothing
about you, your games or your tables. What is trusted: the download is
taken from GitHub's own hosts only, must be exactly as large as the
release says, and is used only when its SHA-256 equals the one published
beside it in the release. From 2.2.4 that checksum file must also carry
the signature of Wolf CE's release key, so a release somebody else put in
the project's place is refused; `wolfce-cli release-key` shows the key
your copy asks for.

The check needs no account and no token. (A token is only for a build
that looks at a private repository: **Settings > Network > GitHub token >
Set Token...** keeps it in your desktop's keyring, and it is sent to
`api.github.com` alone.)

After an update, the first start of the new version shows **What's New in
Wolf CE**: the changes since the version you had, from the changelog. It
comes once per version. Tick "Do not show this after updates" to stop it;
**Help > What's New...** shows the notes of your version at any time.

## Repair a Copy after an update

When a table already broke, the Game page (View > Game Page) shows
which cheats broke. If any did, **Repair a Copy...** writes a copy
with what can be fixed:

- byte patterns (AOB) that moved: the closest matching place is found;
- pointer records whose start moved: Wolf CE tries the same offsets from
  nearby starting points and keeps the one most records agree on. A
  record you know the value of (you can see your health in the game)
  is checked against it.

The report lists every change. Nothing changes in your table: open the
copy, check that the values look right, then keep it.

The copy is named after the game's version where the game's program says
one ("Game (2.7.2.0).wce"), and you keep both. Open the copy once with the
game running, so it is checked on that version. From then on, opening the
game loads the table that finds all its code in the version that is
running: the copy after the update, the original if you go back to the
older version.

**One table for both versions.** The review of the repair has a box, on
by default: "Keep the earlier scripts in the copy too". The copy then
holds, for each repaired cheat, the script for the new game version and
the one it replaced. When the table meets a game, each cheat that is off
takes the script that fits it (its patterns find their code, and what it
writes back when switched off is what the game has there), and the status bar says so
("3 cheats use their script for version 2.7.1.0"). The same works for
two tables of one game, such as its Steam and its GOG build:

```
wolfce-cli table-versions steam.CT --keep gog.CT --label "GOG 1.5" --current "Steam 1.6" --out both.CT
wolfce-cli table-versions both.CT                 # what it keeps
wolfce-cli table-versions both.CT --for <pid>     # which scripts fit the running game
```

Cheat Engine ignores the extra scripts: opened there, the table has the
scripts it was saved with. A program trainer made from the table carries
only those.

**As soon as an update is seen.** When a game you open has a new build
and cheats of its table broke, a small window says how many and offers
**Repair a Copy...** at once, when at least one can be fixed. It does
not block Wolf CE; "Later" leaves the offer on the Game page.

Command line:

```
wolfce-cli table-game-check <pid> <table> --repair <out>
wolfce-cli table-game-check <pid> <table> --repair <out> --keep-old "1.0"   # the copy keeps the earlier scripts
wolfce-cli pointermap repair <pid> game+4018 20 8 --value 100 --type i32
```

More in [Pointer records after a game update](POINTER_REPAIR.md).

---

## Check a folder of tables

```
wolfce-cli table-corpus ~/Tables [--json report.json] [--min-score 90]
```

Opens every table in the folder (and below) without running anything, and
gives each one a score: the share of its checks that pass. Each Auto
Assembler script's [ENABLE] and [DISABLE] sections go through the syntax
check (each instruction assembled with made-up addresses for the names only
the game can give, as Cheat Engine's syntax check does), and each Lua chunk
must compile, call functions Wolf CE has and look up symbols the table
registers. At the end the missing functions are ranked by how many of your
tables need them. If you send us that list, it tells us which functions to
add next. With `--min-score`, the command exits with code 3 when a table
scores lower.

---

## Unity tables: Mono errors

Tables for Unity games (Mono, under Proton too) ask the game's Mono runtime
for classes and fields. When the game has changed since the table was made,
a class may be gone or moved, and the table's script fails, often with a
message like *bad argument #2 to 'writeQword' (number expected, got nil)*.

The error now ends with the Mono call that failed and why, for example:

> (the last Mono call that failed: mono_findClass: no class Progress
> without a namespace in the game; the game has Data.Progress (the table
> may be for an older version))

That tells you what to change in the table (here `mono_findClass('Data',
'Progress')`), or that the table needs an update from its author. A missing
class never reaches the game: before, such a table could freeze a Proton
game for good.

Check a class yourself in **Lua studio**:

```lua
print(mono_findClass('', 'Progress'))   -- nil and the reason when missing
```

---

## For trainer makers: new Lua

Wolf CE now runs 384 of Cheat Engine 7.7.1's 594 Lua functions (71 more are
Windows-only and answer "not available on Linux"). New this week, useful for
trainers:

| Want | Functions |
|---|---|
| a logo or picture on a form | `createImage`, `createPicture`, `createPNG`, `createJpeg`; `Picture.loadFromStream(findTableFile('logo.png').Stream)` |
| a date or a code box | `createCalendar`, `createSynEdit` |
| controller buttons, sticks, rumble | `getXBox360ControllerState` (`getControllerState`), `setXBox360ControllerVibration` |
| act only when the game is in front | `getForegroundWindow`, `getWindowProcessID`, `findWindow`, `getWindowCaption`, `getWindowlist` |
| press keys or move the mouse | `keyDown`, `keyUp`, `doKeyPress`, `setMousePos`, `mouse_event` |
| edit a save file | `openFileAsProcess`, `getOpenedFileSize`, `saveOpenedFile` |
| guess a value's type, open handles | `autoGuess`, `onAutoGuess`, `getHandleList` |
| hotkeys that do not repeat too fast | `setGlobalDelayBetweenHotkeyActivation`, a hotkey's `DelayBetweenActivate` |

Windows and input work with X11 windows: Wine and Proton games are, also in
a Wayland session (where the desktop may ask once before allowing simulated
input). Saving files from Lua (`saveOpenedFile`, `saveToFile`) stays off
unless Wolf CE is started with `WOLFCE_LUA_ALLOW_UNSAFE=1`, as before.

The full list: [Lua compatibility](LUA_COMPAT.md).

---

## Where to report problems

Open an issue with the game's name, its store (Steam, GOG...), whether it
runs under Proton, and what the tool printed. For Unreal games the
`layout` line, for update-proof and repair the report text.

If Wolf CE itself crashes, it saves a short report in
`~/.local/share/WolfCE/crashes`: the version, your system (distribution,
kernel) and where in Wolf CE it happened, with your home folder written as
`~`. The next start shows it once and offers **Report on GitHub...**, which
opens a new issue with the report filled in; nothing is sent until you post
it. `WOLFCE_NO_CRASH_REPORT=1` turns the reports off.
