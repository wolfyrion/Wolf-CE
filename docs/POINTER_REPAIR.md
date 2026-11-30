# Pointer records after a game update

When a game updates, a pointer record such as `[[game+4018]+0x20]+0x8`
usually stops working because the static global it starts from moved, while
the structure offsets inside (`0x20`, `0x8`) stayed. `pointermap repair`
tries the same offsets from the other static pointer slots of that module
near the old base and lists the paths that still lead somewhere:

```
$ wolfce-cli pointermap repair <pid> game+4018 20 8 --value 4242 --type i32
[[game+4018]+0x20]+0x8: 6 candidates with the same offsets near the old base:
  [[game+4028]+0x20]+0x8  -> 0x5559cdf622d8  (base +16, holds 4242)
  [[game+4020]+0x20]+0x8  -> 0x5559cdf62328  (base +8, not 4242)
  ...
```

In the GUI, right-click a pointer record in the address list and choose
**Repair Pointer Path...**. Type the value you see in the game (optional),
click Find Paths: the game's pointers are read in the background, and the
candidates are listed with where each leads and the value there, the ones
holding your value in bold and first. Use Selected Path (or a double-click)
changes that record's address; nothing changes before. Save the table to
keep it. `gui/pointer_repair_dialog.cpp`, tested offscreen by
`gui_pointerrepair_smoke` (the test process plays a game whose base moved).
The record's address is read back as a path by `pointerPathFromExpression`
(the `[[module+base]+off]+off` form, quoted names, hex with or without 0x).

Ranking, best first:

1. The path ends at the value the record should show (`--value`, `--type`).
2. It led to the target in more saved sessions of the new version
   (`--map file.pmap`, maps saved with `pointermap save`, each with its target).
3. Its base moved the least.

`--window <KiB>` sets how far from the old base to look (16 MiB each way by
default). Nothing in the table changes: the command only proposes. The work
is `scanner/pointer_repair` (Qt-free, resolved through pointer maps, so the
search reads no game memory after the map is built).

Tested by `cecore_test` ("pointer records repaired after a game update") and
`test/pointer_repair_gate.py`, which builds two versions of a small game
whose global moved and repairs version 1's path against version 2. **Not yet
tried on a real game update**, and not yet in the GUI: the next step is a
"Suggest a new path" entry beside Repair a Copy... for pointer records that
no longer read.

## Tables that repair themselves

While a table works, Table > Remember Bases for Repair... (or `wolfce-cli
table-remember-bases <pid> <in.CT> <out.CT>`) saves a copy that keeps, beside
each "game.exe"+offset base its records use, a byte pattern of the game's own
instruction that reads that base. The records keep their plain addresses, so
the copy is still an ordinary Cheat Engine table: the patterns are in a
`<WolfCEBaseSignatures>` section, which Cheat Engine ignores.

After an update moves the base, Repair a Copy... (and `table-game-check
--repair`) finds each remembered instruction again by its pattern, reads
where it points now, and moves every record on that base to the new offset,
listed as "its base moved with the game's code". A pattern the game no longer
has is listed for a fix by hand. This runs before the pointer vote above, so
the vote only sees the records still broken.

The instruction is found as Make Update-Proof Copy... finds it
(core/update_proof): the code that reads the base itself, else the start of
a struct it is a field of, with a pattern unique in the module. The work is
`core/base_signatures` (Qt-free); a saved signature is untrusted input and is
dropped when it is malformed. Tested by `cecore_test` ("update-proof table
copies"): the signature survives a save and a load in both file formats, the
record follows a base an update moved, and changed code is listed.
