# Engines and the games they were checked on

This page lists every game Wolf CE's maintainer has at hand
whose engine Wolf CE reads by name, with the engine's version and what was
checked on it. "Files" means the game's files were read with the game not
running; "running" means the game was open and Wolf CE read its memory.
A game that is not listed still works by scanning.

Online games and games with anti-cheat are checked offline or not at all.

## Unity

| Game | Unity | Scripting | Checked |
|---|---|---|---|
| Blasphemous | 2017.4.40 | Mono | running, under Proton (Mono classes and values) |
| Disco Elysium | 2020.3.12 | IL2CPP, metadata 27 | running, under Proton (2026-11-29, twice): 16,187 classes read from the game, `PlayerCharacterState` found by name with XpAmount, Level, SkillPoints and Money and two live objects; the game kept running, nothing is loaded into it |
| Skul | 2020.3.34 | Mono | files (2026-12-13): 6,329 types from `Assembly-CSharp.dll` with their fields (`Characters.Health`, `Characters.CharacterStatus`); not running |
| Insect Swarm | 2021.2.7 | Mono | files (2026-12-13): 496 types; `GameData` first of the likely classes, with ShipLevel, WeaponLevel and the player's attributes; not running |
| RimWorld | 2022.3.35 | Mono | running, under Proton (2026-11-29): classes by name in about a second (`Verse.Game`...), fields and live objects through the Mono helper; the game kept running |
| Soulstone Survivors | 2022.3.62 | IL2CPP, metadata 31 | files (14,600 types); not running |
| Hollow Knight | 6000.0.61 (Unity 6) | Mono, native Linux | running (PlayerData, health and geo read and written) |
| Vampire Survivors | 6000.0.62 (Unity 6) | IL2CPP, metadata 31 | files (42,100 types) and running under Proton (classes, values, a hook, a call) |

A Mono game's classes can also be read from its files, with the game not
running: `wolfce-cli dotnet-classes <game folder> [text]` reads
`<Name>_Data/Managed/Assembly-CSharp.dll` (names, base classes, fields with
their types, and the classes likely to hold the player's state). Read that
way on 13 December 2026: Blasphemous (3,312 types), RimWorld (16,228),
Hollow Knight (3,425; `PlayerData` first, with health and maxHealth), Skul
and Insect Swarm. The same reads the program of a MonoGame or FNA game:
Stardew Valley (`Stardew Valley.dll`, 1,886 types) and TMNT: Shredder's
Revenge (`ParisEngine.dll`, 2,863 types, `Paris.Engine.System.PlayerInfo`).
An IL2CPP game has no such file; its classes are in `global-metadata.dat`
(`wolfce-cli il2cpp`).

Open: Unity 6 releases after 6000.0, and Skul as a Mono game under Proton.

## Unreal Engine

The version is the one the game's program names in its version resource
(`wolfce-cli pe-info`), or the one the browser finds. Since 2.2.14 a game
profile (`wolfce-cli game-profile <folder>`) also takes it from the
resource's fixed file version, which Unreal fills with the engine's version
and a licensee's build keeps when its strings name the studio's own stream
(only 4.0 to 4.27 and 5.0 to 5.9 count: Days Gone's 1.36 and Stellar
Blade's 1.5 are the games' own), and then from Unreal's build name kept as
text in the program (`++UE4+Release-4.18`). On 4 December 2026 that named
the engine of every Unreal game here but Days Gone; since 13 December the
engine version string kept in the program (`4.11.1-0+UE4`, UTF-16) names
Days Gone's too.

| Game | Unreal | Checked |
|---|---|---|
| Remnant: From the Ashes | 4.22 | running (names, objects, calls into the game) |
| Mortal Shell | 4.25 | running, under Proton (2026-12-04, reads only, at the main menu): 224,167 objects; `LocalPlayer.PlayerController` (+0x30) points to the live `MainMenuPC_C`, its `PlayerState` (+0x228) to the live `PlayerState`; the game kept running |
| The King of Fighters XV | 4.26 | online game: not checked |
| Atomic Heart | 4.27 | running, under Proton (2026-12-04, reads only): 92,364 objects, the live `LocalPlayer_0`. Started through Aurora (Cheat Happens), which the owner found makes some games crash, it ends by itself about three minutes after it starts (its own report: the game thread waited 120 s for the render thread), also once when Wolf CE never read it |
| The First Berserker: Khazan | 4.27 | files (2026-12-13): the version from the program; not running |
| Witchfire | 4.27 | files (2026-12-13): the version from the program; not running |
| Hogwarts Legacy | 4.27, modified | running (425,955 objects, Actor and Character properties) |
| Stellar Blade | 4.26, by its build name in the program (UTF-16) | not yet |
| Lies of P | 4.27 (file version 4.27.2) | running, under Proton (2026-12-04, reads only, at the title screen): 132,174 objects; `LocalPlayer.PlayerController` (+0x30) points to the live `LPCControllerDefault`, its `PlayerState` (+0x1E8) to the live `PlayerState`; no pawn before a save is loaded; the game kept running |
| Mortal Kombat 1 | 4.27 (file version) | online parts: not checked |
| Ace Combat 7 | 4.18, by its build name in the program | running, under Proton (2026-12-04, reads only, at the menu): the old name table and the flat object array (`--legacy`), 159,373 objects; `LocalPlayer.PlayerController` (+0x30) points to the live `NimbusPlayerController_0`, its `Pawn` (+0x370) to the menu's `UIPawn_0` and `PlayerState` (+0x388) to the live `PlayerState`. A search by name found nothing on the flat array before this check (fixed: it read it as chunks); the game kept running |
| Myst | 5.3 (file version 5.3.2) | running, under Proton (2026-12-04, 2.2.14, at the main menu, reads only): GNames and GObjects found by themselves in about a minute, 70,576 objects, engine and game classes with their properties; the live `MystPlayerController_C`, whose `Controller.Pawn` (+0x368) and `Character` (+0x378) both point to the live `MystPlayerCharacter_C`, `PlayerState` (+0x330) to the live `PlayerState` and `PlayerCameraManager` (+0x3E0) to the live camera manager; the game kept running |
| Black Myth: Wukong | 5.0 | running (200,047 objects, the player's controller and character) |
| Lords of the Fallen | 5.1 | running offline, under Proton (2026-12-04, 2.2.14, at the main menu, reads only): GNames and GObjects found by themselves, 169,178 objects, classes with their properties; the live `AnathemaMainMenuCharacterController_BP_C`, whose `PlayerState` (+0x2A8), `Pawn` (+0x2E0) and `PlayerCameraManager` (+0x360) point to the live `LOTF2PlayerState_BP_C`, `CustomizationCharacter_C` and camera manager; the game kept running. Easy Anti-Cheat guards online play: offline only |
| Robocop: Rogue City | 5.2 | running, under Proton (2026-11-29): 170,269 objects, engine classes with their properties, the game's own classes (`/Script/Game.LootItem`...); the game kept running. Started through Aurora (Cheat Happens) it ends within two minutes on this PC, with or without Wolf CE |
| Clair Obscur: Expedition 33 | 5.4 (file version 5.4.4) | running, under Proton (2026-11-29): 233,135 objects, engine classes with their properties, 117 game classes under `/Script/SandFall`; the game kept running. Files (2026-12-08): `pe-info` names Unreal 5.4.4 and build CL-68322; `pe-classes` lists 637 C++ classes, and the hint at the player no longer shows ICU's `CharacterIterator` |
| Greedland | 5.5 | running, under Proton (2026-11-29): tables found without addresses in about a second, 62,764 objects, engine and game classes with their properties; the game kept running |
| Days Gone | 4.11, by its engine version string in the program (UTF-16; its file version is the game's, 1.36) | not yet |

Open: a property's value written in an Unreal 5 game of 5.1 or later (read
on 5.1 and 5.3), and what 5.6 and 5.7 changed, for which the library has no
game.

## Godot

| Game | Godot | Checked |
|---|---|---|
| Until Then | 4.1.4, custom build | running, under Proton (2026-11-29): ObjectDB found, 5,291 objects, nodes by name (`Game`, `Store`, `Story`) and their GDScript variables with addresses; the game kept running |
| ARISTOS | 4.8 (Windows build) | running, under Proton (2026-12-17): a script instance's variables are a LocalVector since 4.8, read since this check; the game screen, player and Config variables by name, god mode, lives, energy, super charge and power-up times written from a table (`ARISTOS.CT`, Lua by variable name) |

## GameMaker and RPG Maker

| Game | Engine | Checked |
|---|---|---|
| Abathor | GameMaker, compiled to C++ (YYC), bytecode 17 | files (2026-12-13, `wolfce-cli gamemaker-data`): version 2.0.0.0, 947 objects, 69 rooms, 8,433 scripts; a compiled game keeps no variable names in `data.win`, so values are found by scanning; not running |
| Elements of Power | RPG Maker VX Ace (`Game.rgss3a`) | files: the engine is named; its saves are Ruby data, which `rpgmaker-save` reads since 13 December 2026: all 301 data files of `Game.rgss3a` read and written back byte for byte, and `rpgmaker-archive` takes the same 301 out of it (630 files in all), an actor's name and level changed (the database's title is "Destiny Warriors: The Way of the Ninja"); no save yet to try; not running |

## RE Engine

| Game | Format | Checked |
|---|---|---|
| Street Fighter 6 | type database 71 | files (215,196 types, every one named since 30 November, arrays by their elements; 178,168 instance fields, none outside its class's size; a class's fields with the inherited ones read as one layout); online game with anti-cheat: not attached to |

Open: a running offline RE Engine game, and the other format versions.

## Engines without a reflection system

These engines are plain C++: their way in is the type information (RTTI)
the program keeps. `wolfce-cli pe-classes <file> [text]` reads the classes
from the program's file, without the game running; on a running game
`wolfce-cli rtti <pid> --classes <text>` and `--objects <Class>` give the
classes and their live objects (since 2.1.8; on a running 64-bit game
since 2.1.10, checked on a Windows test program under Wine and Proton).

A game profile (`wolfce-cli game-profile <folder>`, the Game Profiles
window, the agent tool `game_profile`) names these engines from the class
names: FromSoftware's by its `DLRF::` and `FD4::` classes, REDengine 3 by
`CR4Game`, Creation Engine by `TESForm` and `PlayerCharacter`, id Tech by
its `idDecl...` classes, Decima by `RTTIRefObject`. Since 2.2.14 it also
names four by their engine files: Source (`bin/engine.so` or `engine.dll`:
Portal), Source 2 (`engine2.dll`), Frostbite (`Data/layout.toc`: Dead Space
2023) and Techland's Chrome Engine (`engine_x64_rwdi.dll`: Dying Light).

Every C++ game's program read again on 4 December 2026 (`pe-classes`,
the files only): the counts below were within 20 of these. Programs with
few or no classes, so no engine by class names: Baldur's Gate 3 (98),
Ghost of Tsushima (134), Bayonetta (14), Metro Exodus (12), The Witcher
Enhanced Edition (31), Resident Evil HD Remaster (0); Assassin's Creed
Odyssey (853), Far Cry Primal (1,044), Shadow of Mordor (623), God of War
(1,636), Catherine Classic (1,836), Castlevania: Lords of Shadow (992),
Nioh (2,354), Shadow of the Tomb Raider (3,251), The Evil Within (3,729) and
Uncharted (4,157) are named "C++ (class names in the program)". Hades keeps
its game in Lua scripts beside a small launcher: no engine is named.

Read from the files on 2026-11-29 (no game was started):

| Game | Engine | Classes in the program | The player's class, for example |
|---|---|---|---|
| Dark Souls Remastered | FromSoftware | 6,477 | `DLNRD::PlayerData` |
| Dark Souls II: Scholar of the First Sin | FromSoftware | 5,087 | 135 classes with "player" in the name |
| Dark Souls III | FromSoftware | 10,292 | `NS_SPRJ::PlayerIns : NS_SPRJ::ChrIns` |
| Sekiro | FromSoftware | 10,747 | `NS_SPRJ::PlayerIns : NS_SPRJ::ChrIns`. Running under Proton at its title screen (2026-12-06, 2.2.17 and later, reads only): the class list in 0.3 seconds with `DLNRD::PlayerData` and `NS_SPRJ::PlayerIns : NS_SPRJ::ChrIns, NS_SPRJ::FieldInsBase` first, one live `NS_SPRJ::DsPlayerDataMan`, no `PlayerIns` or `PlayerGameData` yet (no save loaded: the title screen took no key sent from outside). With a save loaded (2026-12-16, 2.2.21, with the owner): health at `[[[[sekiro.exe+3D7A1E0]+88]+1FF8]+18]+130` (i32, maximum at +134) in the `NS_SPRJ::SprjChrDataModule` whose +8 is the `PlayerIns`; freezing it held through a hit. The live `PlayerIns` was not listed: it sits in one 4.44 GiB Wine heap, and the object search skipped regions over 4 GiB (16 GiB from 2.2.22) |
| Elden Ring | FromSoftware | 9,750 | `CS::PlayerIns : CS::ChrIns, CS::FieldInsBase`. Running under Proton without its anti-cheat (2026-11-30, 2.2.3): `CS::PlayerIns` and `CS::PlayerGameData` first of the likely classes, 15 live `CS::PlayerIns` and 21 `CS::PlayerGameData` objects, one of which the program points to at `eldenring.exe+3D64FD8` |
| The Witcher 3 | REDengine 3 | 11,440 | `CR4Player : CPlayer, CActor, CGameplayEntity`. Running under Proton (2026-11-30, 2.2.3): the likely player classes with `CPlayer` and `CR4Player` first, four live `CR4Player` objects, no place in the program found that points to one (the game holds its player by handle). Again under Proton (2026-12-16, 2.2.21, with the owner): five `CR4Player` objects and a path to the live one, `[[witcher3.exe+5ECD518]]`, the same after a game restart; its position at +A0 and +A4 moved as Geralt walked. Vitality (shown in the inventory) is not a field of that object |
| Cyberpunk 2077 | REDengine 4 | 153, all of libraries | none in the program (built without RTTI). Its script bundle `r6/cache/final.redscripts` names 9,977 classes with their fields: `wolfce-cli redscripts <file> --class PlayerPuppet` (`PlayerPuppet : ScriptedPuppet, gamePuppet...`, 149 fields of its own), names and types only, no memory offsets. Since 2.1.14 the C++ Classes window and the agents' `rtti_classes` read the file by themselves when the game is open (checked on the file: 9,977 classes in 27 ms, `PlayerPuppet` first). Running under Proton (2026-11-30): the class record of `PlayerPuppet` holds 149 field records at 0x420 to 0x9AC, named as in the script file without the "m_" (145) or as they are (4); its base pointer leads to `ScriptedPuppet` |
| Skyrim Special Edition | Creation Engine | 7,376 | `PlayerCharacter`. Running under Proton (2026-11-29, 2.1.11): the class list in a second, one live `PlayerCharacter`, four places in the program that point to it (`SkyrimSE.exe+20B7728`...), and its fields named (`TESRace`, `TESObjectCELL`, `ActorMagicCaster`); the game kept running. Value search (2026-11-30, 2.2.3): health 100 at five places in the class, none of which followed a loss of 20; the game keeps health as a base plus a damage value, which is the float at `[SkyrimSE.exe+20B7728]+238` (-20, back to 0 when healed). The game's plugins, from the files (2026-12-16): `wolfce-cli esm Data/Skyrim.esm "iron sword"` lists the items with their console ids and names (`IronSword` 00012EB7) |
| Doom: The Dark Ages | id Tech 8 | 13,477 | `idPlayer : idActorPlayer, idActor, idAnimatedEntity, idEntity`. Running under Proton (2026-11-30, 2.2.3): `idPlayer` first of the likely classes; at the main menu no object, with a chapter loaded one live `idPlayer`, one `idPlayerHealth` (inside it) and one `idPlayerController`; no place in the program found that points to them. The engine's type information, from the file (2026-12-16): 11,467 classes with their variables, offsets and comments (`wolfce-cli idtech DOOMTheDarkAges.exe --class idPlayer`: 912 of its own) |
| Indiana Jones and the Great Circle | id Tech 7 | 13,968 | 395 classes with "player" in the name. No type information tables in the program (2026-12-16): its classes are named only by the C++ RTTI |
| Horizon Zero Dawn | Decima | 7,928 | `Player : NetReplicatedObject, RTTIObject, WeakPtrTarget`. Running under Proton (2026-11-30, 2.2.3): `Player` first of the likely classes; the live object belongs to `PlayerGame : Player` (one object, none under `Player` itself), two `PlayerGameState`, and one `PlayerProfile` that the program points to at `HorizonZeroDawn.exe+7152580`. The engine's own type records, from the file (2026-12-16): 6,185 classes, 5,985 with their bases and fields (`wolfce-cli decima HorizonZeroDawn.exe --class PlayerParams`: 27 fields with types and offsets), 608 enums |
| NieR:Automata | PlatinumGames | 2,769 | `UIPlayerHpGauge` and 18 more |
| Portal | Source, native Linux (32-bit) | `portal/bin/server.so` 1,753, `client.so` 1,166, `bin/engine.so` 530 | `CBasePlayer`, `C_Portal_Player : C_BaseHLPlayer, C_BasePlayer` (from the files, 2026-11-30). Running (2026-12-04, 2.2.14, in a level, reads only): 1,748 classes of `server.so`, `CPortal_Player : CAI_ExpresserHost<CHL2_Player>, CHL2_Player, CBasePlayer` with one live object that three places in `server.so` point to (`server.so+DFD044`...); health 100 at ten places in it, the first `[server.so+DFD044]+F0` |
| Legend of Grimrock | its own, native Linux (32-bit, built without PIE) | 171 | `engine::CharacterController` first of the likely classes (from the file, 2026-12-02; 2.2.8 found none: a program built without PIE was not read until 2.2.9) |
| Undertale | GameMaker runner, native Linux (32-bit, built without PIE) | 105 (the runner's own C++) | the runner's classes only; the game's values are GameMaker variables (`engine_find_value`). From the file, 2026-12-02; 2.2.8 found none |
| Dota 2 | Source 2, native Linux | `game/dota/bin/linuxsteamrt64/libserver.so` 16,370, the `dota2` program 14 | from the files, 2026-12-02 (an online game: not read while running) |

Creation Engine plugins (since the version after 2.2.20): the items,
spells, perks, people and global values of Skyrim's `.esm`, `.esp` and
`.esl` files with their console ids and names, by `wolfce-cli esm` and the
agents' `bethesda_forms`. The names of a localized plugin come from its
strings file, loose or inside the game's archives.

id Tech 8's type information (since the version after 2.2.20): DOOM: The
Dark Ages' program names every class's variables with types, offsets and
the engine's comments, read by `wolfce-cli idtech <program> [text] [--class
Name] [--all]`, the agents' `idtech_classes` and the C++ Classes window.

Decima's type records (since the version after 2.2.20): Horizon Zero
Dawn's program names its classes' fields with their types and offsets, read
from the file by `wolfce-cli decima <program> [text] [--class Name] [--all]`,
the agents' `decima_classes` and the C++ Classes window. Only fields the
engine saves or shows in its editor are there; run-time components
(`Inventory`, `HealthBarComponent`) have none.

Open: each of the others on the running game (offline): the live objects of the player's class and a value in
one. Cyberpunk 2077: where its script fields sit in memory (its own type
system at run time), which needs the game running.

Cyberpunk 2077 live objects, 1 December 2026 (2.2.6, the game at its main
menu; no save could be loaded: the desktop was locked).
`red4 <pid> --class C --objects` is not yet a list of objects. For
`gameuiMenuGameController` it named 20 places that hold the class
record's address, and reading them shows three other things: class
records inside the program (0x1450xxxxx: another class's record naming
this one), property records (for `PlayerPuppet`, 0x30 apart, each naming
its owner class), and a chain of 0x2E0-byte records on the heap
(`{previous record, 0x2E0, 0x143577C60, 0, class, two 64-bit name
hashes, ...}`, the class at +0x20), which is a per-class table of the
menu system and not instances. None of the places has a vtable of the
program 0x30 before the class address, where a scripted object would
keep it (`IScriptable`: vtable at +0, the class at +0x30). Next step,
with a save loaded: find the player through the game's own lists (an
object's vtable is in the program; an instance of a native class does
not store its class record), and leave places inside the program's image
out of `--objects`.

Cyberpunk 2077 with a save loaded, 1 December 2026 (2.2.7, reads only):
the player's live object is found. Of 500 odd places that hold
`PlayerPuppet`'s class record, 411 are property records and most others
are script code; two have a vtable of the program 0x30 before the record,
the same one (0x1436559F8). An object of a scripted class is laid out as
`+0x00` vtable, `+0x08` a pointer to itself (set on the live object, zero
on the class's default object), `+0x10` its reference count block,
`+0x30` the class record, `+0x38` the value holder. The script fields are
in the value holder, at the offsets the class record names: on the live
object `m_curInventoryWeight` (+0x508) read 6.5 and
`m_playerDetachedCallbackID` (+0x780) 145, on the default object both 0;
read at object + offset the same fields are nonsense. Next step:
`red4 --objects` by this rule (the record at +0x30 behind a program
vtable, live when +0x08 points to the object), fields read through
+0x38, and the same in the C++ class browser and the agents' tools.

Checked with the installed build of #437 on the running game (1 December
2026, a save loaded): `red4 <pid> --class PlayerPuppet --own --objects`
names 4 objects among 615 places that hold the class record's address,
1 of them live, and reads `m_curInventoryWeight` 6.5 from its value
holder. Since 2.2.8 the C++ class browser and the agents' tools use
the same list.
