# GameMaker

Started on 22 November 2026 with the game's data file: `data.win` (Windows
and Proton), `game.unx` (Linux) or `game.ios`. It names what a cheat needs
before reading memory: the game's name and version, its objects, rooms and
scripts, and the variables its code uses, global ones apart.

In Wolf CE: Game Engines > GameMaker data... lists the names by section with a
filter; with a game open it reads the data file next to the game's program.

```bash
wolfce-cli gamemaker-data "/path/to/game/data.win"
```

```lua
local d = gamemakerData("/path/to/game/data.win")
print(d.DisplayName, d.Version)
for _, name in ipairs(d.Globals) do print(name) end
```

`gamemakerData` returns `Name`, `DisplayName`, `Version` and the lists
`Objects`, `Rooms`, `Scripts`, `Globals` and `InstanceVariables`.

## Values in memory

The runner keeps every variable, global or an instance's, as an `RValue`:
16 bytes, the value (a double for any number), a word of flags, then the
kind (0 for a number). Health, money and ammo are doubles there. A plain
Double scan finds every copy of the number in memory; searching for the
double with the kind word after it keeps only GameMaker variables. 32 and
64-bit runners use the same 16 bytes, native or under Wine and Proton.

With a game open, Game Engines > GameMaker data... has **Value in the game**: type
the number the game shows, First Scan; change it in the game, type the new
number, Next Scan; double-click a place to add it to the address list as a
Double. 0 cannot be the first search (all zeroed memory looks like it).

```lua
local places = gamemakerFindValue(100)          -- first scan
-- lose some health in the game, then:
places = gamemakerFindValue(85, places)          -- next scan
writeDouble(places[1], 100)
```

`gamemakerFindValue(value [, previous [, tolerance]])` returns the
addresses of the doubles; a tolerance finds a value the game shows rounded.

## The file

IFF: `FORM`, its size, then chunks with a four-letter name and a size each.
A name is the absolute file offset of its text in `STRG`, right after the
text's 32-bit length. `OBJT`, `ROOM` and `SCPT` are pointer lists (a count,
then the offset of each entry, whose first word is its name; 0 for a
deleted asset). `VARI` (bytecode 15 and later) holds three counts, then 20
bytes per variable: name, instance type (-5 global, -1 an instance's own,
-7 local), id, occurrences and first use. `FUNC` lists the functions the
code calls. A YYC game (compiled to machine code) has an empty `CODE`.

## Not yet

- Names for the values in memory: the runner finds a variable's `RValue`
  through its id (`VARI`) in a hash map of the instance or of the global
  object, laid out differently by runner version. The value search above
  finds the places; naming them (`global.gold`) is the next step.
- Bytecode before 15 (GameMaker: Studio 1.4 and earlier): its `VARI` and
  `FUNC` are laid out otherwise and are left out; the asset lists read.
- Checked on files made for the tests, not yet on a real game's data.win.
