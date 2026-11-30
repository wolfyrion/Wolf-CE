# RPG Maker MV and MZ

Started on 22 November 2026 with the save files, then the running game's
whole numbers. RPG Maker MV and MZ games run on NW.js (Chromium's
JavaScript engine, V8); naming `$gameParty` in a running game means walking
that engine's heap, which is not done yet. Saves need no game running.

In Wolf CE: Game Engines > RPG Maker save editor... opens a save, lists gold, the
party's actors, items, variables and switches with their values to change
in place, sets any other value by its path, and saves (keeping the original
as `.bak`).

```bash
wolfce-cli rpgmaker-save www/save/file1.rpgsave              # gold, party, items, variables, switches
wolfce-cli rpgmaker-save file1.rpgsave --get party._gold
wolfce-cli rpgmaker-save file1.rmmzsave --set party._gold=99999 \
    --set variables._data.12=5 --set 'actors._data.1._name="Wolf"' --out file1.rmmzsave
```

Writing over the save itself keeps the old one as `file1.rmmzsave.bak`. A
path names object members and array elements with dots; the summary prints
the paths of what it shows (`party._items.<id>`, `variables._data.<n>`,
`switches._data.<n>`, `actors._data.<id>`). A value is JSON: `5`, `true`,
`"text"`. Setting an array element past its end adds nulls before it, as
the game does when a variable is set for the first time.

## Values in the running game

Gold, HP, MP, item counts and most variables are whole numbers, which V8
keeps inside the property's slot as a "small integer", not as a plain int:

- a 32-bit slot (V8 with pointer compression) holds the number doubled:
  gold 1234 is the int32 2468;
- a 64-bit slot (builds without it) holds the number in its upper half:
  gold 1234 is the int32 1234 four bytes into the slot.

A plain 4-byte scan finds the second only and misses the first. With a game
open, Game Engines > RPG Maker save editor... has **Value in the game**, which
searches both: type the number the game shows, First Scan; change it in the
game, type the new number, Next Scan. Double-click a place to add it to the
address list as an Int32: a 64-bit slot's number as it is, a 32-bit slot's
doubled (its description says so: write twice the number you want). Numbers
with a fraction are separate doubles (a Double scan finds them).

```lua
local places = rpgmakerFindValue(1234)          -- first scan
-- spend some gold in the game, then:
places = rpgmakerFindValue(1100, places)         -- next scan
rpgmakerWriteValue(places[1], 99999)             -- in the place's own layout
```

Each place is `{Address, Layout}` with Layout `"compressed"` or `"full"`.
Checked with values laid out in memory for the tests, not yet on a real
game.

## Saves from Lua

From Lua (reading only; table Lua does not write files):

```lua
local s = rpgmakerSave("/path/to/www/save/file1.rpgsave")
print(s.Format, s.Gold, s.Actors[1].Name, s.Items[1], s.Variables[2], s.Switches[3])
print(rpgmakerSaveValue("/path/to/file1.rpgsave", "player._x"))
```

## The formats

- **MV** (`www/save/fileN.rpgsave`): the save's JSON compressed by LZString's
  `compressToBase64`, one line of text. Wolf CE has its own LZString.
- **MZ** (`save/fileN.rmmzsave`): the JSON deflated by pako at level 1 and
  written as a binary string, so each byte above 0x7F is two UTF-8 bytes in
  the file. Raw zlib files read too and are written back the same way.
- The JSON is JsonEx's (`"@": "Game_Party"` class names, `@c`/`@r` ids for
  repeated objects); it is kept as it is, numbers with their exact text.

The LZString and pako conversions are tested by writing and reading back;
a check on saves made by a real game is still to do.
