# Ren'Py and other Python games

Started on 22 November 2026. Ren'Py games keep their variables (money,
affection points, flags) in the `store` module of the CPython interpreter
they run on. Wolf CE reads that interpreter's modules and their variables
from memory, without symbols and without running anything in the game
(`analysis/python_reader`).

In Wolf CE: Game Engines > Ren'Py / Python browser... lists the modules (store
first) and a module's variables with their types and values; a float's
double goes to the address list from its menu.

```bash
wolfce-cli python <pid>          # the modules
wolfce-cli python <pid> store    # the store's variables with their values
wolfce-cli python <pid> store --set skin_tone 0.25   # change a float in place
```

From Lua:

```lua
for _, m in ipairs(pythonModules()) do print(m.Name) end
for _, v in ipairs(pythonVariables("store")) do print(v.Name, v.Type, v.Value) end
```

`pythonVariables` gives each variable's `Name`, `Type`, `Value` (as text,
for int, float, str and bool) and `Object`, and for a float the `Address`
of its double, which a table record can point at.
`pythonSetValue("store", "skin_tone", 0.25)` changes a float in place, as
does double-clicking its value in Game Engines > Ren'Py / Python browser....

Only floats change in place. Python's ints, strings and bools are shared,
immutable objects (every variable holding 1234 may point at the same one),
so a write is refused with that reason. A float the game reassigns becomes
a new object, so the change lasts until the game sets the variable again,
and such a value cannot be frozen by address.

## Checked on Ren'Py itself

`tools/check-engines.sh` downloads the official Ren'Py 8.6.1 SDK
(Python 3.12) and runs a small game made for the test
(`test/engines/renpy_game`) in a container: `wolfce-cli python` and Lua
read the store's ints, string, bool and float and a counter that moves, a
float is written in place, and the Ren'Py / Python browser and the
Appearance Finder (which finds `skin_tone` by its name and changes it) work
on it (`test/renpy_game_gate.py`). Two things this found and fixed: the
interpreter's types are looked for in its own library's data first (a
Ren'Py 8.6 game has some 800 MB of buffers, which used up the search before
it reached them), and Ren'Py 8 keeps each store as a `StoreModule` over a
`StoreDict` rather than as a module, so such a dict now counts as the
module of its `__name__`.

Ren'Py 7.8.7 (Python 2.7) runs the same game and passes the same checks
(the gate takes both SDKs). Its own Python is a UCS-2 build: the names a
script gives (`default money = 1234`) are unicode keys of 16-bit characters,
and the store's text values are unicode too, so both widths are read (a
unicode object's text ends in a NUL character, which tells them apart).

Other Python games work the same way: a Pygame game keeps its variables in
`__main__` (`wolfce-cli python <pid> __main__`, Lua
`pythonVariables('__main__')`, and the Appearance Finder reads that module's
floats too). `test/engine_games_gate.py` checks a Pygame test game
(`test/engines/pygame_game.py`, Arch Linux's `python-pygame` in
`test/engines/Containerfile`) the same way as the Ren'Py one.

## How it finds things

- The type objects by their shape: the object whose type is itself and whose
  name is "type", then the objects of that type named dict, str, int,
  float, bool and module (built-in ones live in the interpreter's own data).
- Modules: objects of the module type; each one's `__dict__` is read and its
  `__name__` gives the name. A dict subclass with dict's layout (Ren'Py's
  `StoreDict`) reads as a dict.
- The layouts that differ between versions come from the data: dict keys of
  3.6 to 3.10 or of 3.11 and later; compact strings with their text 48 or 40
  bytes in (the latter from 3.12, where ints also use `lv_tag`).

## Limits

- Read only. Python's ints and strings are shared, cached and immutable:
  writing one in place would change it everywhere in the game (the int 5
  for every 5). A float's double is the one value a record can safely point
  at, and even that object can be replaced when the game assigns a new
  value. Changing a variable properly means running Python in the game,
  which is not done yet.
- Tested on Python 3.14 here, 3.12 in CI, on Ren'Py 8.6.1's Python 3.12
  and Ren'Py 7.8.7's Python 2.7 (above). Older Ren'Py 8 releases ship
  Python 3.9: both older layouts (3.9's dict and strings; 2.7's byte str, C long int, unicode
  and open dict table) are checked on memory images in cecore_test. Python 2 is told by its
  `unicode` type.
- Split dicts (instance attributes of classes) are not read yet; module
  dicts are never split.
