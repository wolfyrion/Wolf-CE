# RPG Maker MV, MZ, XP, VX and VX Ace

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

## XP, VX and VX Ace saves

The older RPG Maker games (XP `Save1.rxdata`, VX `Save1.rvdata`, VX Ace
`Save01.rvdata2`, in the game's folder) save with Ruby's Marshal. The same
command, save editor and Lua functions read them, with the same paths: Ruby
names an object's variables with "@" (`@gold`), and Wolf CE writes them with
"_" as MV does (`_gold`), so `party._gold`, `variables._data.12` and
`actors._data.1._hp` work in every version.

```bash
wolfce-cli rpgmaker-save Save01.rvdata2                       # gold, party, items, variables, switches
wolfce-cli rpgmaker-save Save01.rvdata2 --get header.playtime_s
wolfce-cli rpgmaker-save Save01.rvdata2 --set party._gold=99999 --set 'actors._data.1._hp=9999' --out Save01.rvdata2
```

- VX Ace writes a header (the party's character pictures and the play
  time, as `header.<name>`) and then the game in one hash (`party`, `actors`,
  `variables`, `switches`, `map`, `player`, `system`...). XP and VX write
  each part on its own; Wolf CE names them as the games do (`party`,
  `frame_count`...). XP calls MP "SP" (`_sp`).
- The change is made in the Ruby data itself, and the rest of the file is
  written back byte for byte. Numbers (whole numbers from -2147483648 to
  2147483647), true, false and nil can be set where one of those is, and
  added to an array past its end or to a hash with number keys (an item's
  count, `party._items.<id>`); a float where a float is and a string where
  a string is. Other changes are refused with the reason: they would add
  objects to the file and move the links Ruby keeps between its objects.
- An object that Ruby wrote once and links to again (two places holding the
  same object) is shown in each place, and changing it changes it in all.
  A class's own packed data (RGSS's `Table`, `Color`, `Tone`) is shown by
  its class and size, and is not changed.
- The game's data files (`Data/Actors.rvdata2`, `Data/System.rvdata2`...)
  read the same way as "RPG Maker data":
  `wolfce-cli rpgmaker-save Actors.rvdata2 --get 0.1._name`.

## The game's names, and its archive

The summary and the save editor name what the save holds by number, from
the game's own data: "Variable 2 (MiniMap Off) = 42", "Item 1 (Small Hp
Pill) x3", "Switch 1 (Talked To Mike)", and the game's title. They look
beside the save: MV's `www/data/*.json`, MZ's `data/*.json`, and XP, VX and
VX Ace's `Data` folder or, when the game is packed, its archive
(`Game.rgss3a`, `Game.rgss2a`, `Game.rgssad`). `--game <folder>` names
another folder.

```bash
wolfce-cli rpgmaker-archive Game.rgss3a                                  # every file and its size
wolfce-cli rpgmaker-archive Game.rgss3a --extract Data/System.rvdata2 --out System.rvdata2
wolfce-cli rpgmaker-save Save01.rvdata2 --game "/path/to/the game"
```

An archive is the game's files with each byte changed by a running key:
version 1 (XP and VX) starts its key at 0xDEADCAFE and keeps each file after
its entry; version 3 (VX Ace) keeps the key in its header and an index
first. Only the index is read when an archive opens, and a file's bytes
when it is taken out. Checked on Elements of Power's `Game.rgss3a` (630
files; all 301 Data files taken out match a separate extraction byte for
byte), and on archives of both versions packed in the tests.

Checked on the 301 data files of a VX Ace game (Elements of Power: each one
read and written back byte for byte, names and levels changed), and on
XP, VX and VX Ace saves written byte by byte in the tests; a save made by
a real game is still to try.

## From an AI agent

The `rpgmaker_save` tool (MCP and the AI Assistant, `docs/MCP.md`) gives
an agent the same summary with the game's names, values by path, and
changes as `path=value`. A change needs writes enabled (`wolfce-cli mcp
--allow-writes`) and, in the AI Assistant, the user's Allow; the old save
is kept as `.bak` and the new one written beside it, then put in its place.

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
local names = rpgmakerGameNames("/path/to/Game/Save01.rvdata2")   -- or the game's folder
print(names.Title, names.Variables[12], names.Switches[3], names.Items[1])
local files, version = rpgmakerArchive("/path/to/Game/Game.rgss3a")
print(version, #files, files[1].Name, files[1].Size)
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
