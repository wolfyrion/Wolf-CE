# RE Engine

Capcom's RE Engine runs Resident Evil 2, 3, 4, 7 and Village, Monster
Hunter Rise and Wilds, Street Fighter 6, Dragon's Dogma 2 and others, mostly
played on Linux under Proton. Every RE Engine game loads a type database: a
header that starts with `TDB` and a format version, then the counts of its
types, methods and fields and the places of their tables. It names every
class and field the game has, as `global-metadata.dat` does for Unity.

Started on 22 November 2026 with finding it:

```bash
wolfce-cli re-engine <pid>
```

```lua
for _, c in ipairs(reEngineTypeDatabases()) do   -- the best 8; reEngineTypeDatabases(n) for more
  print(string.format("TDB %d at %X (%s)", c.Version, c.Address, c.Region), table.concat(c.Counts, " "))
end
```

Each candidate is a `TDB` word followed by a version from 40 to 120 and at
least three header words that read as counts (16 to 10 million). The loaded
database is in the game's private memory; a copy of the header in a mapped
file (a `.pak` or the program) comes after it.

## Classes and fields (format version 71)

Since 2.1.3 the database is read: every class with its full name, its parent
and its fields (name, type, offset, static or not). Version 71 is Street
Fighter 6, Resident Evil 4 and Monster Hunter Rise: Sunbreak. The layout was
checked on Street Fighter 6's program file: 215,196 types and 266,683
fields, among them `via.vec3` with `x`, `y`, `z` at 0, 4 and 8.

The database is in the game's program file too, so the game does not have
to run:

```bash
wolfce-cli re-engine StreetFighter6.exe --find vitalgauge     # classes by a part of the name
wolfce-cli re-engine StreetFighter6.exe --type via.vec3       # one class: parent, fields, offsets
wolfce-cli re-engine <pid> --type app.UIPartsVitalGauge       # the same from the running game
```

```lua
for _, t in ipairs(reEngineTypes("VitalGauge")) do print(t.Index, t.Name, t.FieldCount) end
local c = reEngineFields("via.vec3")            -- or an index
for _, f in ipairs(c.Fields) do print(f.Static and "static" or string.format("+%X", f.Offset), f.Name, f.Type) end
for _, f in ipairs(c.ObjectFields) do print(string.format("+%X", f.Offset), f.Name, f.Type, f.Class) end   -- with the base classes' fields
```

`--type` lists what an object of the class holds: its own fields and
those of its base classes, by offset, each inherited one with the class
that declares it, then the class's static fields. The offsets of all of
them count from the same place, where an object's fields start. On Street
Fighter 6's file no instance field lies outside its class's size (178,168
fields checked), and in 64,749 of 64,865 classes the first own field
starts at or after the base class's size, so the chain reads as one
layout:

```
app.UIPartsVitalGauge (type 31232) : app.UIPartsGaugeBase, 96 byte(s) of fields
  +0x0     <Name>k__BackingField            System.String        app.UIPartsBase
  +0x30    mDangerFlag                      System.Boolean       app.UIPartsGaugeBase
  +0x40    mValueBack                       System.Int32         app.UIPartsGaugeBase
  +0x48    _NUM_MAX                         System.Int32
  +0x58    mCtrlBg                          via.gui.Control[]
```

An array type has no name of its own in the database; it is named by its
elements (`via.gui.Control[]`). Before the build after 2.1.14 these
14,278 types, and the 28,393 fields of such a type, were shown without a
type name.

In Wolf CE: **Game Engines > RE Engine classes...** reads the database
from the running game or from a program file you choose (the game does
not have to run), finds classes by part of their name and expands one to
its fields. AI agents have `re_engine_classes` (find, or class for one
class's fields).

Both Lua functions return nil and a reason when the database cannot be read
(another version, or a game that is not an RE Engine game).

The input is not trusted: every count is capped, every index and string
offset checked, and a libFuzzer harness (`fuzz_re_engine`) reads whole
database images.

## Not yet

- Other format versions (69 and 70: Resident Evil 2, 3, 7 and Village; 73
  and later: Dragon's Dogma 2, Monster Hunter Wilds). Their records are laid
  out differently; each needs a game's file to check against.
- Where a class's fields start inside a live object (the object's own
  header comes before them), and from there reading and changing an
  object's values by field name (the Appearance Finder by name). That
  needs a running game: Street Fighter 6 is an online game with
  anti-cheat and is never started with Wolf CE, so it waits for an
  offline RE Engine game on this PC. Until then: find one field's value
  with a scan, and reach the class's other fields by the differences of
  their offsets.
- Methods and properties.
- The reader was checked on one real game file and on a small database made
  for the tests; the path through a running game's memory only with that
  small one.
