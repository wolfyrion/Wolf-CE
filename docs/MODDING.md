# Mod this game

Wolf CE can change how a single-player game looks and plays without a mod
loader: it reads the game's own objects while it runs. Only use it on games
you play offline. A game with online play and anti-cheat can ban an account
for any change to its memory, and Wolf CE has no way around anti-cheat and
will not get one.

## Appearance Finder

Game Engines > Appearance Finder... lists the fields that hold how a
character looks, read from the game's live objects:

| Part | Field names it looks for |
|------|--------------------------|
| Hair | hair, hairstyle, beard, mustache, ponytail, facial hair |
| Skin | skin, skin tone, complexion, tattoo, makeup, scars, freckles |
| Eyes | eye, iris, pupil, sclera, eyelashes |
| Face | face, nose, mouth, lips, jaw, chin, cheeks, brows, ears |
| Body | body type, morphs, blend shapes, sliders, muscle, gender, voice |
| Outfit | outfit, costume, clothes, cosmetics, transmog, hat, shirt |
| Colour | color, colour, tint, hue, dye, palette |
| Look | appearance, customization, preset |

A field also counts when its class is about the look, such as
`HairSettings.index` or every number in `CharacterAppearance`. Names that
only contain a look word are left out: `LookAtTarget` and `BaseEyeHeight`
are the camera, `skinWidth` is physics, `healthBarColor` is the interface.

Supported now:

- **Unity IL2CPP**: every class in the game's files with a plain field
  (numbers, enums, `Color`, `Color32`, `Vector3`); the live objects are found
  by their class pointer. Nothing runs in the game. When the files cannot be
  read, the classes come from the IL2CPP runtime through the helper below.
- **Unity Mono** (native and Proton): the classes whose names are about the
  look or the player (up to 60) and their fields come from Mono itself,
  through the small helper Wolf CE starts in the game after asking you.
- **.NET** (Stardew Valley and other CoreCLR games): the same classes through
  the runtime's own data library in `wolfce-dotnet-helper`; nothing runs in
  the game. A value type named like a colour is read as four bytes (XNA).
  Godot games written in C# (Godot's .NET build) are read the same way.
  Checked on an XNA test game built on MonoGame and on FNA, and on a Godot
  4.7 C# game (`test/engine_games_gate.py`).
- **Unreal Engine 4 and 5**: the player's character and its components
  first (through the PlayerController), then every class whose name is about
  the look, with their properties (`LinearColor`, `Color`, `Vector` too).
  Nothing runs in the game.
- **Godot 3 and 4** (4.0 to 4.7): every node's GDScript variables (bool,
  int, float, Color, Vector3), the node's name standing for its class.
  Checked on real Godot 3.6 and 4.7 games (`test/godot_gate.py`).
- **LÖVE, Defold and other LuaJIT games**: the numbers of every table
  under the globals (two levels), each table named by its path
  (`player`); see [LUAJIT.md](LUAJIT.md).
- **Ren'Py and Python games** (Ren'Py 8 on Python 3, Ren'Py 7 on Python
  2, Pygame): the float variables of the game's stores, or of its main
  script for a Pygame game; ints and strings are shared, immutable Python
  objects and cannot be changed in place, so they are not listed.
- Other engines (RE Engine, the FromSoftware and Creation engines, RPG
  Maker, GameMaker): use **Spot What Changed**.

How to use it: load your character (or open the game's character creator),
click Find, and double-click a value to change it. A colour takes
`r, g, b, a` (0 to 1 for a float colour, 0 to 255 for a byte colour) or
`#RRGGBB`. To see which field is which, change the look in the game and
click Read Again: the values that moved turn bold. Add to Table puts the
selected fields in the cheat table, one record per colour component.

The same is open to AI agents: `find_appearance` and `set_appearance`
(docs/MCP.md).

## Spot What Changed

The second tab works in any game, whatever its engine, because it does not
need names: you change the look in the game and Wolf CE finds the memory
that changed with it.

1. Open the game's character screen (or wardrobe, barber, mirror) and click
   **Start**.
2. Wait a moment without touching anything and click **Nothing Changed**:
   Wolf CE learns what moves on its own (timers, animation) and leaves it out.
3. Change one thing, such as the hair colour, and click **Changed**.
4. Repeat: change it again and click **Changed**, wait and click
   **Nothing Changed**, or set it back as it was and click **Changed Back**,
   until a few places are left.

Each place is read the way games keep a look: a colour of three or four
floats from 0 to 1 (listed first), a slider float, a style number from 0 to
255, or a byte. Double-click a value to try it in the game, and add the
ones that work to the table. The agent tool is `spot_look_change`.

Many games only apply a new value when the character is rebuilt: after
leaving and entering the character screen, changing an outfit, or loading
the save. Save before changing anything.

## Game profiles

Game Engines > Game Profiles... shows what Wolf CE knows about changing a
game's look: where in the game the look is changed, whether online play has
anti-cheat, which finder works for its engine, the mod tools people use,
and the look fields found so far. When the open game has a profile, the
Appearance Finder shows it on top (an anti-cheat warning first) and searches
its look fields first.

Profiles that come with Wolf CE: Elden Ring, Dark Souls Remastered, Dark
Souls II, Dark Souls III, Sekiro, Skyrim, Fallout 4, The Witcher 3,
Cyberpunk 2077, Baldur's Gate 3, Stardew Valley, Hollow Knight, Remnant:
From the Ashes, and older games: Oblivion, Fallout 3, Fallout: New Vegas and
GTA San Andreas. Since 2.1.2 also NieR:Automata, Lies of P, Black Myth:
Wukong, Hogwarts Legacy, Clair Obscur: Expedition 33, Stellar Blade, Lords
of the Fallen (2023), God of War, Ghost of Tsushima, Horizon Zero Dawn,
Assassin's Creed Odyssey, Dead Space (2023), Shadow of the Tomb Raider,
Dying Light and Bayonetta: their programs, Steam ids and anti-cheat were
read from installed copies. None of the profiles was checked on the game
with Wolf CE yet for the look, so each is marked **untested** until someone
does.

**A profile for any other game.** With the game open, **New from This
Game** in Game Profiles makes one from the names of the game's files: the
engine (Unity, Unreal Engine, Godot, RE Engine, GameMaker, RPG Maker,
MonoGame, FNA, Ren'Py, LÖVE where the files show it), the game's own
program, its Steam id, and an anti-cheat that is installed with it (Easy
Anti-Cheat, BattlEye and others, by their folders). Only names are read,
with one exception: an Unreal game's own program is opened to read the
engine version from its version resource ("Unreal Engine 5.5"). From a terminal: `wolfce-cli game-profile <game folder>
[--name <name>] [--steam <app id>] [--save]`. What the files cannot tell,
where in the game the look is changed, is yours to add.

A profile is a small JSON file, easy to share:

```json
{"format": "wolfce-game-profile", "version": 1, "id": "my-game", "name": "My Game",
 "engine": "Unity IL2CPP", "status": "untested", "executables": ["mygame.x86_64"],
 "steam": [123456], "anti_cheat": "", "where_to_change": "The barber in town.",
 "finder": "names",
 "looks": [{"part": "hair", "label": "Hair colour", "class": "CharacterAppearance", "field": "hairColor"}],
 "tools": [{"name": "BepInEx", "kind": "loader"}], "notes": []}
```

Looks name the class and the field, not addresses, so they keep working
after the game updates. In the Appearance Finder, select the fields that
worked and click **Save to Profile**: they go into the game's profile in
`~/.local/share/WolfCE/profiles`. Export... in Game Profiles writes the file
to share, and Import... checks and adds one someone shared (a profile from
that folder replaces the built-in one with the same id). **Copy as Text**
puts the profile on the clipboard for a message or a forum post, and
**Paste Profile** checks and adds one that was sent that way. The agent tool is
`game_profile`.

## Modding Guide and ROM patches

Game Engines > Modding Guide... explains what goes beyond memory edits, on
Linux and under Proton: the mod loaders for each kind of game (BepInEx and
MelonLoader for Unity, UE4SS and pak mods for Unreal, SMAPI, the Bethesda
script extenders), the tools for a game's assets, texture packs for
emulators (Dolphin, PCSX2, DuckStation, PPSSPP, Mupen64Plus, Citra) and ROM
patches. The agent tool `modding_guide` gives the same text by section.

**Apply a ROM Patch...** in that window applies an IPS or BPS patch (fan
translations, hacks, fixes) to a copy of a ROM; the ROM itself is never
changed. A BPS patch checks that the ROM is the one it was made for and
says so when it is not.
