# Wolf CE tables (.wce)

`.wce` is Wolf CE's own table format: one UTF-8 JSON file, readable and easy
to compare in version control. Cheat Engine tables (`.CT`, `.CETRAINER`) and
PINCE tables (`.pct`) still open and save as before; a table converts to
`.wce` and back to `.CT` without losing anything Cheat Engine wrote.

What `.wce` adds over `.CT`:

- the cheats as a tree, with readable names for types, freezing and hotkeys;
- for each cheat, the game programs it needs (`needs`), worked out from its
  scripts (`aobscanmodule`, `Module.exe+offset`) and its address, so Wolf CE
  can tell which cheats belong to which game (a table for Remnant 1 and 2);
- the table's favorites, its source page for update checks, presets, and
  the results of checking it against game versions (which cheats a version
  broke), so a shared table says what it was checked against;
- for a table exported as a trainer, its title, the game programs it
  attaches to and its author (`wolf.trainer`), so opening it (or
  `wolfce --trainer file.wce`) shows it as a trainer;
- a signature (`wolf.signature`: an Ed25519 public key and signature, hex)
  over the table as Wolf CE writes it without the signature, so a signed
  trainer says who made it and whether it changed since (docs/TRAINERS.md);
- everything Cheat Engine stores that Wolf CE does not model, kept under
  `ce` keys so that exporting to `.CT` writes it back unchanged.

## Top level

```json
{
  "format": "wolfce-table",
  "version": 1,
  "title": "Remnant: From the Ashes",
  "gameVersion": "",
  "author": "",
  "notes": "the table's comment",
  "lua": "the table's Lua script",
  "games": [{"programs": ["Remnant-Win64-Shipping.exe"]}],
  "cheats": [ ... ],
  "structures": [ ... ],
  "comments": [{"address": "game.exe+1234", "comment": "", "label": ""}],
  "wolf": {"favorites": [46464], "source": "https://...", "presets": [],
           "checks": [{"program": "Remnant-Win64-Shipping.exe", "build": "...", "checked": "2026-11-19 07:30",
                       "version": "version 1.0, built 2021-05-28", "patterns": 3, "broken": [], "wrongRestore": []}],
           "trainer": {"title": "Remnant", "programs": ["Remnant-Win64-Shipping.exe"], "author": "wolf"},
           "signature": {"key": "<64 hex digits>", "signature": "<128 hex digits>"}},
  "ce": {"forms": "<Forms>...</Forms>", "sections": "<UserdefinedSymbols/>..."}
}
```

`format` and `version` are required; a reader refuses another `format` and a
`version` newer than it knows. Every other key is optional. `games` lists the
programs the table's cheats need, as a summary.

## Cheats

```json
{
  "id": 46467,
  "name": "HealthNormalized",
  "kind": "value",
  "address": "Dax_PeT3R",
  "offsets": ["10", "20", "38", "0", "30", "360", "870"],
  "type": "float",
  "needs": ["Remnant-Win64-Shipping.exe"],
  "children": []
}
```

- `kind`: `group`, `script` or `value` (informational; a reader goes by the
  keys present).
- `address`: as written in the table: a number, `module+offset`, a symbol or
  an expression. `offsets`: a pointer path in hex, applied first to last
  (the first offset is added to the base's pointer, the last one gives the
  value).
- `type`: `byte`, `int16`, `int32`, `int64`, `float`, `double`, `string`,
  `unicode`, `bytes`, `binary`, `pointer` or `custom` (with `customType`).
  `length` for strings and byte arrays; `bits` (`start`, `length`,
  `showAsBinary`) for binary records.
- `value`, `active`, `collapsed`, `color` (`RRGGBB`), `freeze` (`normal`,
  `increase-only`, `decrease-only`, `never-increase`, `never-decrease`).
- `display`: `hex`, `signed`, `byteOrder` (`little`, `big`), `pointerWidth`.
- `dropdown`: `list` (one `value:label` per line) and `attributes`.
- `script`: `asm` (an Auto Assembler script with `[ENABLE]` and
  `[DISABLE]`), `lua`, `async`.
- `cascade`: `activate` and `deactivate`, whether switching a group switches
  its children.
- `hotkeys`: `toggle`, `increase`, `decrease`, `set` (key sequences such as
  `Ctrl+F1`), `setValue` and `step`.
- `needs`: the programs the cheat's scripts and address name. Written by Wolf
  CE when it saves; a reader may ignore it.
- `ce`: Cheat Engine's own pieces of the record that Wolf CE keeps as written
  (`options`, `extra`, `extraHotkeys`, `unparsedAddress`, `unparsedOffsets`).

## Safety

A `.wce` file is untrusted input like a `.CT`: Wolf CE caps its size (64 MB),
the number of cheats (200,000) and the nesting (64 levels), and runs none of
its scripts without asking, exactly as for Cheat Engine tables.
