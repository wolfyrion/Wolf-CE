# LÖVE, Defold and other LuaJIT games

Started on 24 November 2026. Games written in Lua on LuaJIT (LÖVE, Defold,
and engines that embed LuaJIT) keep their variables in globals or in tables
reached from them: `money`, `player.skin_tone`, `game.state.level`. Wolf CE
finds the game's LuaJIT state in memory and reads its tables, without
symbols and without running anything in the game (`analysis/luajit_reader`).
A number or a boolean lives in its table's own slot, so changing that slot
changes the game's value in place.

In Wolf CE: Game Engines > LÖVE / Lua browser... shows the globals; a
double-click opens a table, Up goes back, and a number or boolean is changed
by editing its value. A number goes to the address list from its menu (as a
Double). The Appearance Finder and the agent tools' `find_appearance` read
the same tables: each table under the globals (two levels deep, without
Lua's and LÖVE's own libraries) is a class named by its path, its numbers
the fields.

```bash
wolfce-cli luajit <pid>                              # the globals
wolfce-cli luajit <pid> player                       # the table at a dotted path
wolfce-cli luajit <pid> player --set skin_tone 0.25  # a number or boolean, in place
```

From Lua:

```lua
for _, v in ipairs(luajitVariables("player")) do print(v.Name, v.Type, v.Value) end
local money
for _, v in ipairs(luajitVariables()) do if v.Name == "money" then money = v end end
luajitSetValue(money.Address, 99999)
```

`luajitVariables([path])` gives each entry's `Name` (a string key as it is,
a number key as `[3]`), `Type`, `Value` as text, `Table` for a table and
`Address` for a number's or boolean's slot (a number's slot is a plain
double, so a table record can point at it). `luajitSetValue(address, text)`
writes a number or `true`/`false` there and refuses any other type.

## Checked on LÖVE and Defold

`tools/check-engines.sh` runs a small LÖVE game made for the test
(`test/engines/love_game`) on Arch Linux's `love` package (LÖVE 11.5 on
LuaJIT 2.1) in a container: `wolfce-cli luajit` and Lua read its globals,
the player table, an array and a frame counter that moves; numbers and a
boolean are written through the CLI, Lua, `set_appearance` and the browser,
and the game prints each change back; the Appearance Finder finds
`player.skin_tone` by its name and changes it (`test/engine_games_gate.py
--engine love`). The same game logic built with Defold 1.14.1's
`bob.jar` (its GitHub release) and run on Defold's own engine
(`test/engines/defold_game`) passes the same checks (`--engine defold`)
with nothing changed in the reader. `cecore_test` checks the same layout
built in memory, and `fuzz_luajit` fuzzes the reader.

## How it finds things

LuaJIT allocates its main `lua_State` and its `global_State` together, so
the main thread is an object whose type byte (9 bytes in) says thread and
whose link to the global state (16 bytes in) points just past itself; the
global state links back to it. The thread's environment (72 bytes in) is the
globals table. A value is a double unless its top 17 bits tag another type
(GC64), and a string keeps its length 20 bytes in (16 in LuaJIT 2.1 before
its string hashing change), told apart by the globals' own `_G` key.

## Limits

- 64-bit LuaJIT 2.1 with GC64 (the default on x86-64 and ARM64) only:
  LuaJIT 2.0, 32-bit builds and PUC Lua (5.1 to 5.4) are not read yet.
- Strings, functions and userdata are shown but not changed (a Lua string is
  shared and immutable).
- Several LuaJIT states (LÖVE's threads) are found; the one with the most
  globals is the game's.
