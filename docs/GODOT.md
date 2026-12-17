# Godot games (first step)

Godot 4 keeps every object in ObjectDB, one global array of slots (Godot 3:
a hash map of ObjectID to object). Wolf CE finds it without addresses, names each object's class, shows node names, and
reads the variables of a node's GDScript with their addresses.

**Game Engines > Godot browser...** lists the game's nodes (tick *All objects* for
the rest) with their classes; expand a node for its script variables and
double-click one to add it to the address list (an `int` as 8 bytes, a
`float` as a double, a `bool` as a byte; a `Vector2`, `Vector3` or `Color`
at its first component). *Register as symbol...* on a node adds a table
script that runs `godotRegister`, so the variables added after it are
`player.health` and keep working after the game restarts. The command line
does the same:

```
$ wolfce-cli godot <pid> --find '"'
ObjectDB 0x6eb3de0 (slots 0x2b531d40, id at +0x60), 1356 objects
layout: node name +0x230, script instance +0x98, members +0x58
   1337  0x2b619890  Window "root"
   1350  0x2b64f920  Node3D "World"
   1351  0x2b64fe40  CharacterBody3D "Player"
   1352  0x2b6705a0  Sprite2D "Badge"
$ wolfce-cli godot <pid> --members Player
0x2b64fe40  CharacterBody3D "Player"  id 25367151943
  health                   int        0x2b64bcf8  4242
  gold                     int        0x2b64bd10  777
  player_name              String     0x2b64bd28  "Wolf"
```

- ObjectDB is a pointer in the game's data to 16-byte slots: a validator
  (bits 0 to 38), the next free slot, a ref-counted flag (bit 63), then the
  `Object*`. An object's ObjectID is `(validator << 24) | slot`, and every
  object stores its own. The finder looks for that shape in the game module
  and the memory right after it, then in all writable memory, so it needs no
  code signatures. `analysis/godot_reader`.
- Godot 3: ObjectDB is a `HashMap<ObjectID, Object*>` (a bucket array, its
  size as a power of two, the element count; each element holds the hash,
  the next element, the ID and the object), found by the same check that
  each object stores its own ID. Its scripts name their variables in a
  `Map` (a red-black tree, walked in order) instead of a `HashMap`, and its
  Variant types are numbered differently (`Vector3` is 7, not 9).
- Class names come from C++ RTTI, which Godot's release builds keep, so the
  class is the engine's own (`CharacterBody3D`, `GDScript`, ...). A node
  is any object whose class derives from `Node`.
- The other offsets are learned from the objects, because they move between
  versions: the node name (the `StringName` field whose texts differ most
  across nodes), the script instance (a field pointing at a structure that
  points back at the object and at a `GDScript`), and the script's variable
  names (a `HashMap` of names to indices 0 to n-1) matched with the
  instance's `Vector<Variant>` of the same size.
- `--find <text>` lists objects whose class or node name contains the text
  (`'"'` lists the nodes only), `--list <count>` how many (40 by default),
  `--members <node name | ObjectID | 0xaddress>` the GDScript variables of
  one object, in declaration order. The address is the value inside the
  Variant: an `int` is 8 bytes, a `float` a double, a `bool` one byte.
- An `Array`'s items (`[0]`, `[1]`, ...) and a `Dictionary`'s values
  (`["str"]`, ...) are listed under it, up to 256 and three levels deep:
  in Godot 4 the Dictionary's `HashMap` elements, in Godot 3 its
  `OrderedHashMap`'s list in insertion order. Their addresses are where the
  value is now; an Array's storage moves when it grows, so an entry for an
  item is good until then (a symbol from `godotRegister` covers the
  top-level variables only).
- Tested on Godot 4.2.2, 4.3, 4.4.1 and 4.7.2 and on Godot 3.6 and 3.6.3
  (official Linux builds; the `linux_server` or `linux_headless` one for 3.6)
  by `test/godot_gate.py` with `WOLFCE_GODOT` (or `WOLFCE_GODOT3`) set to the
  binary, which also writes a variable through its address and sees the game
  change it, and on a real engine runs the Godot browser and the Appearance
  Finder (`gui_godot_smoke --pid`) and `find_appearance`/`set_appearance` on
  the player's `skin_tone`. `tools/check-engines.sh` downloads 4.7.2 and
  3.6.3 and runs it in a container. Without them the gate runs
  `test/godot_fixture.cpp`, a process laid out the same way, as Godot 4, with
  `--godot3` as Godot 3, with `--godot45` as Godot 4.5 and later and with `--godot48` as Godot 4.8.
- Godot's C# games (the .NET build) run on .NET: their classes and fields are
  read like any .NET game's (Game Engines > Unity and .NET browser, Lua's
  `getDotNetDataCollector`, the Appearance Finder, `find_appearance`). Godot
  loads the game's assembly from bytes, so the helper names it by its
  metadata, and a `Color` there is four floats. Checked on the official
  Godot 4.7.2 .NET build with `test/godot_csharp_probe`
  (`test/engine_games_gate.py --engine godotcs`).
- Godot 4.5 changed two layouts the reader learns from the game: a
  StringName keeps no `cname` (its String comes right after the counts), and
  a CowData has a capacity before its size, with the data aligned to 16 (the
  size is 16 bytes before the data). The size's place is learned from a node
  name whose length is known.
- Godot 4.8 keeps a script instance's variables in a `LocalVector` (a
  32-bit count and capacity, then the data pointer) instead of a
  `Vector<Variant>`. Each script instance that agrees with a layout votes
  for it by its number of variables, so a small helper script that agrees
  by chance does not decide. Checked on ARISTOS (Godot 4.8, Windows build
  under Proton) and by the gate's `--godot48` fixture.

In the Structure Dissector, **Type as Godot...** on an object's address
shows its GDScript variables: Godot keeps them in an array of Variants of
their own, so after asking the view moves to that array and names each
value (an int as an 8-byte integer, a float as a double, a Vector2,
Vector3 or Color as its Float components, an Object as its ObjectID then
its pointer in Godot 4, a String, Array or Dictionary as a pointer).
Tested by `gui_godot_smoke`.

The AI Assistant (and `wolfce-cli mcp`) has `godot_nodes` and
`godot_variables`, the same reads as tools.

## Lua

Tables can find a value by node and variable name, so the entry keeps
working after the game restarts:

```lua
godotObjects([text [, limit]])   -- {Address, Id, Slot, Class, Name} per object
godotFindNode("Player")          -- the address of the first node named Player, or nil
godotMembers("Player")           -- {Name, Type, Address, Value, Elements} per variable
godotMemberAddress("Player", "health")   -- one variable's address, or nil
godotRegister("Player", "player")  -- symbols player and player.<variable>; address and count, or nil
godotUnregister("player")
```

An object is a node name, an ObjectID (`get_instance_id()`) or an address.
ObjectDB and the offsets are found once per process.

## Not yet

- Double-precision builds (`precision=double`, 40-byte Variants).
- Godot 3's C# scripts run on Mono, not in Variants; the Unity Mono tools
  may work on them (Godot 4's C# games are read through .NET, above).
- Packed arrays (`PackedInt32Array` and the like), and engine properties
  such as a node's position (their offsets are C++ fields, not script
  variables).
