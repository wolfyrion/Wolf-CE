# Unreal Engine games (first step)

Unreal Engine 4 and 5 keep every name in one global table (GNames) and every
object in one global array (GObjects). With both, Wolf CE can read any
object's class, name and outers and show its full name, the way Unreal
itself writes it:

```
$ wolfce-cli unreal <pid> --names Game-Win64-Shipping.exe+0x6A1B2C0 --objects Game-Win64-Shipping.exe+0x6A5E3D0
objects: 7
      0  0x555ba1a61140  Package /Script/CoreUObject
      4  0x555ba1a611e0  Class /Script/Engine.Actor
      6  0x555ba1a61230  Function /Script/Engine.Actor.K2_GetActorLocation
$ wolfce-cli unreal <pid> --names ... --objects ... --find K2_GetActorLocation
```

- Without `--names` and `--objects`, both are found: the game module's data
  and the memory right after it (its `.bss`) are searched for an `FNamePool`
  or a `TNameEntryArray` that starts with `None`, `ByteProperty` (the first
  two names of every UE build) and an `FUObjectArray` whose object 0 is the
  package `/Script/CoreUObject`. The module is the game's executable, or
  under Wine and Proton its largest `.exe` (a `-Shipping.exe` first);
  `--module <name>` picks another. The shape is searched, not code
  signatures, so it does not depend on the engine version or compiler.
  `analysis/unreal_finder`.
- `--names` is the address of `FNamePool` (UE 4.23 and later, UE 5), or of
  `TNameEntryArray` with `--legacy` (UE 4.11 to 4.22).
- `--objects` is the address of `GUObjectArray` (`FUObjectArray`).
- The UStruct and property layout is read from the game: where
  `SuperStruct` sits (it moved in 4.22) and whether properties are
  `FProperty` (4.25+) or `UProperty` objects. The CLI prints it as
  `layout UE 4.22 to 4.24 UStruct, UProperty`. A build that does not show it
  falls back to the engine branch string.
- Both take a number or `module+offset`, so the offsets that Unreal dumper
  tools publish for a game can be used as they are.
- `--find <name>` lists objects by name, path or full name; `--name <index>`
  prints one name; `--list <count>` the first objects (20 by default).
- `--properties <class>` (a name, full name or `0x` address) lists the
  class's properties, its own first and then each parent's: offset, type,
  `Owner.Name`, array size and bytes: `FProperty` in UE 4.25 and later,
  the `UProperty` objects in `Children` before (functions skipped). A bool
  kept in one bit of a byte shows that bit (`0x0070 bit 3`), so a table can
  change it alone. Object, class, soft and struct properties show what they
  hold, at the end of the line (`-> BUS_PlayerDataComp`, `-> Vector`).
- `--instances <class>` lists the live objects of a class and of the classes
  derived from it, without class default objects or the objects inside them
  (`--list <n>` for more than
  64): the game's actual player, controller or game mode.
- GNames and GObjects are looked for in the game module's code and data
  (and the memory right after it). Only when asked (`--all-memory` here,
  `unrealGlobals("all")` in Lua, the browser's Find GNames and GObjects
  button after a warning) does Wolf CE search all of the game's writable
  memory: it reads up to 1 GB, takes up to a minute, and Remnant: From the
  Ashes (UE 4.22, Proton) crashed twice soon after it.
- With the tables found, the engine's branch string compiled into the game
  is shown too (`engine ++UE4+Release-4.27`), when the game has one; Lua's
  `unrealGlobals()` gives it as `EngineVersion` and the GUI on its status line.
- `--search <text>` lists the classes and structs whose name contains the
  text, any case, the game's own first (they load after the engine's;
  `--list <n>` for more than 50): `--search attr` to find where a game keeps
  its attributes.

```
$ wolfce-cli unreal <pid> --names ... --objects ... --properties Pawn
objects: 8
0x02a0        FloatProperty      Pawn.Health  (4 bytes)
0x02a4        IntProperty        Pawn.Speed[3]  (12 bytes)
0x0130        IntProperty        Actor.RootComponent  (4 bytes)
```

Only memory is read; nothing runs in the game. The reader is
`analysis/unreal_reader` (Qt-free); every offset it uses is in
`UnrealLayout`, so a game that moved a field needs data, not a new build.

## In the GUI

Game Engines > Unreal Engine browser... (also on the Inspect page) finds GNames
and GObjects when it opens. Type part of a class name and press Enter: the
game's own classes come first. Expand a class for its properties (offset,
bit, type, and what it holds written as C++: `Actor*`, `TArray<FItemSlot>`,
`TMap<FName, int32>`; inherited ones name their class) and its live
objects. Expand a struct property (a `Vector`, a game's own struct) for its
fields at their place in the object. Double-click a property to add it to the
address list: at the class's live object when there is one, or at the one
you double-clicked, or else at an address you type. **Register as
symbol...** (right-click a class) adds a table script that runs
`unrealRegister`; with it enabled, properties are added as
`player.Health`, which keeps working after the game restarts.
`gui/unrealbrowser.cpp`, tested by `gui_unreal_smoke`.

In the Structure Dissector, **Type as Unreal...** labels the bytes at the
base address with its object's own class (or a class you name): every
property, inherited ones too, at its offset, typed from its kind (a float
property as a Float, an object property as a pointer, bools that share a
byte named together, a fixed array or a struct as bytes).

## In tables (Lua)

Wolf CE's own Lua functions (Cheat Engine has no Unreal reader) let a table
find its values by class and property name, so an entry keeps working after
the game restarts or updates. The GNames and GObjects search runs once per
process.

```lua
[ENABLE]
{$lua}
-- "player" is your character, "player.Health" its Health field, and so on
-- for every property of the class (and of its parents).
if not unrealRegister("Unit_Player_Wukong_C", "player") then
  error("the player is not loaded yet")
end
[DISABLE]
{$lua}
unrealUnregister("player")
```

Entries then use `player.Health` (or `[player.SomeComponent]+10` for a field
of a component) as their address.

| Function | Returns |
| --- | --- |
| `unrealGlobals([names, objects, legacy])` | `{Names, Objects, ObjectCount, NameTable}`, or nil and why; `unrealGlobals("all")` also searches all writable memory |
| `unrealFindClass(name)` | a class or struct's address |
| `unrealFindObject(name)` | an object by name, path or full name |
| `unrealInstances(class [, limit])` | the live objects of a class (and of classes derived from it) |
| `unrealInstance(class)` | the first of them |
| `unrealOffset(class, property)` | the offset, and the bit of a bitfield bool |
| `unrealProperties(class)` | `{Name, Type, Owner, Offset, Size, Count, Bit, Target, Inner, CppType}` per property |
| `unrealObjectName(address)` | an object's full name |
| `unrealSearch(text [, limit])` | classes whose name contains the text, the game's own first |
| `unrealPlayer([n])` | the n-th local player's pawn (its character): address, class name, and its PlayerController's address; nil in a menu |
| `unrealRegister(class, symbol [, n])` | registers `symbol` (the n-th live object) and `symbol.Property` |
| `unrealUnregister(symbol)` | removes them |

A class is a name, a full name or an address. `scripting/lua_unreal.cpp`;
tested end to end by `test/unreal_gate.py`.

## Tested so far

- `cecore_test` ("Unreal Engine names and objects"): an FNamePool with narrow
  and wide (UTF-16) names, numbered names (`Actor_2`), a legacy
  TNameEntryArray, a chunked FUObjectArray with packages, classes and a
  function, a free slot, an outer cycle and garbage indices; properties of a
  class and its parent, with cycles in `Next` and `SuperStruct`; before
  4.25, UProperty objects in `Children` between functions.
- Hogwarts Legacy (UE 4.27, modified engine, under Proton): GNames and
  GObjects found without addresses, 425,955 objects, and the properties of
  Actor and Character read with offsets that add up (2026-11-20).
- Black Myth: Wukong (UE 5, gameplay in C#, under Proton): GNames and
  GObjects found, 200,047 objects, UE 5's double-precision vectors in the
  property sizes, the live player controller and character, and bool bits.
  Its stats live in C# memory, outside Unreal's reflection: there the value
  scan is the tool (2026-11-20).
- Greedland (UE 5.5, under Proton): GNames and GObjects found without
  addresses in about a second, 62,764 objects, `engine ++UE5+Release-5.5`,
  the properties of Actor and Character with offsets that add up (a Quat
  of 32 bytes, a Vector of 24), and the game's own classes
  (`/Script/NewGreedland.ActorHasHealth` with `HealthSet` at 0x2B8). The
  game kept running. Read at its menu; no value was written (2026-11-29).
- Robocop: Rogue City (UE 5.2, under Proton): GNames and GObjects found
  on the first try while the game was still loading, 170,269 objects, the
  properties of Character, and the game's own classes
  (`/Script/Game.LootItem`, `BackpackItem`). The game kept running. Read at
  its menu; no value was written. It showed two gaps, both closed in
  2.1.7: `--list` stopped at 100,000 objects, and a game built from an
  engine release has no branch name in memory, so the engine line now
  falls back to the program's version resource (2026-11-29).
- `cecore_test` ("GNames and GObjects found without addresses"): both name
  table kinds, a decoy pointer to the name block, a decoy object array, the
  search ranges and byte budget, and a process without Unreal tables.
- `test/unreal_gate.py`: `wolfce-cli unreal` against a running process laid
  out like a UE 4.23+/5 game (`test/unreal_fixture.c`), with and without
  the addresses.
- `fuzz_unreal`: the reader and the search on arbitrary memory.

**Not tested on a real game yet.** Before this goes to `main`: try it on a UE
4.23+ and a UE 5 game (Proton is fine), and on a game from before 4.23 with
`--legacy`.

## Next

1. More games from before 4.25 checked by hand (Ace Combat 7 is 4.18 to
   4.20 era).
2. Unreal classes as ready-made structures in the dissect window: done
   (Type as Unreal...).
