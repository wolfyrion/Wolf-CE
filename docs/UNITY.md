# Unity games (Mono and IL2CPP), also under Proton

Cheat Engine tables for Unity games call CE's Mono functions
(`LaunchMonoDataCollector`, `mono_findClass`, `mono_findMethod`,
`mono_compile_method`, ...) and use method names as addresses
(`Framework.Managers.Core:Update`, `"VampireSurvivors.UI.LevelUpPage.Reroll"+153`).
Wolf CE provides them for:

| Game | How | Static field addresses |
|---|---|---|
| Mono, Windows build under Wine or Proton (`mono.dll`, `mono-2.0-bdwgc.dll`) | A small agent runs in the game and asks its Mono runtime | Yes |
| IL2CPP, under Proton (`GameAssembly.dll`) or native (`GameAssembly.so`, `libil2cpp.so`) | Read from `global-metadata.dat` and GameAssembly; static field addresses come from the game's runtime | Yes (Unity 2021.2 or newer): Proton through the agent, native through a call on a game thread |
| Mono, native Linux build (`libmonobdwgc-2.0.so`, `libmonosgen-2.0.so`, or Mono built into the program) | The same agent, as a native thread in the game | Yes |

## What runs in the game (Mono under Wine and Proton)

`LaunchMonoDataCollector` (or the first `mono_*` call) starts an agent: about
3 KiB of code Wolf CE assembles itself, in one 64 KiB block it asks Wine to
allocate in the game, running as a Windows thread the Wine helper starts
(`CreateRemoteThread`). For a Proton game the helper joins the game's Steam
container first; only a container of the same user is joined.

The agent attaches to Mono and waits. Wolf CE writes a list of calls into the
block (an exported Mono function and its arguments), the agent runs them and
writes the results back. It detaches and ends when Wolf CE closes or after
about five idle minutes, and the next Wolf CE run reuses the same block, so a
game holds one block per agent kind for its whole run. No Cheat Engine code
and no Windows binary is shipped or used.

## Native Linux Mono games

A native Linux Unity game on Mono (`libmonobdwgc-2.0.so`) gets the same
`mono_*` functions and `Namespace.Class:Method` names. Wolf CE finds Mono's
exported functions in the game's own modules, allocates the same 64 KiB
block, and starts the agent as a native thread (`pthread_create`, called on
one of the game's threads while it runs the game's own code; a game that is
waiting for its next frame gets a few more tries). The agent attaches to
Mono, answers the same lists of calls, and detaches and ends as under Wine.
`test/native_mono_gate.py` checks it on a stand-in game under `mono-sgen`,
with Mono loaded privately as `libmonobdwgc-2.0.so`, the way a Unity player
loads it, and with Mono built into a program named for the game.

The same works for Mono games that are not Unity: FNA and MonoGame games
(Terraria, Celeste and others) ship Mono built into their own program
(`Terraria.bin.x86_64`) or as `libmonosgen-2.0.so`, and map their managed
assemblies (`mscorlib.dll`, the game's `.exe`); either marks the process as
a Mono game. Their classes are not under `Assembly-CSharp`, so a nested
class is found by its full name there.

Games on .NET's own runtime (CoreCLR: Stardew Valley 1.6, .NET 6 and
later) have no Mono API. Reading them needs the runtime's data access
library (`libmscordaccore.so`), which ships with the runtime; that is the
next step on the roadmap, not done yet.

The same agent carries `executeCodeEx` (and `executeMethod`) for any Windows
game under Wine or Proton, and `injectDLL` (`LoadLibraryW`).

## IL2CPP static fields (Proton)

Classes, methods and instance field offsets of an IL2CPP game come from its
files, so nothing runs in the game for them. A static field's address only
exists in the running game, so `mono_class_getStaticFieldAddress(0, class)`
starts the same agent (an `il2cpp` kind of it) and asks GameAssembly.dll: the
assembly (`il2cpp_domain_assembly_open`), the class
(`il2cpp_class_from_name`), its static constructor
(`il2cpp_runtime_class_init`, as on the class's first use in the game) and its
static data (`il2cpp_class_get_static_field_data`). A field's address is that
plus the field's `offset` from `mono_class_enumFields`. Each step is checked
before the next, so a missing class gives an error instead of a crash.
Verified in Vampire Survivors under Proton 11: `UnityEngine.Vector3`'s
statics read as (0,0,0), (1,1,1), up, down and the infinities.

A native Linux build (GameAssembly.so or libil2cpp.so) gets the same calls
on one of the game's own threads (the call `executeCodeEx` uses). There the
static data is asked for first and the static constructor runs only when it
is still null, so in a running game normally no game code runs. Tested with
a stand-in game and GameAssembly.so (`test/fake_il2cpp_game.c`); no native
IL2CPP game was at hand.

A GameAssembly of Unity before 2021.2 lacks
`il2cpp_class_get_static_field_data`; Wolf CE then says so.

## IL2CPP games whose files cannot be read

Some IL2CPP games encrypt or change `global-metadata.dat`, so the class
layout cannot come from the files. The game's IL2CPP runtime still knows
every class, so the Unity browser offers to ask it, through the same helper
(the `il2cpp` agent, a Windows thread under Wine and Proton, a pthread in a
native Linux game): the assemblies (`il2cpp_domain_get_assemblies`), each
image's classes (`il2cpp_image_get_class_count`, `il2cpp_image_get_class`),
their names, namespaces and flags, and when a class is opened its fields
with offsets and types (`il2cpp_class_get_fields`, base classes through
`il2cpp_class_get_parent`) and its statics' addresses
(`il2cpp_class_get_static_field_data`, without running the static
constructor). Live objects are found as for a readable game: every object
starts with its class. Needs Unity 2018.3 or later (the image class
functions) and exported il2cpp_* functions. Checked with the stand-in game
(`test/fake_il2cpp_game.c`), not yet on a real game with protected
metadata.

## Live IL2CPP objects

Every managed object starts with a pointer to its runtime class, and the
class keeps pointers to its name and namespace. Wolf CE reads those to tell
which class an object is, then lays the class's fields (its base classes'
too) over the object from the game's files and reads their values. Nothing
runs in the game.

- **Structure dissector**: open an address and press Type as Unity or
  .NET...; the class of the object there is filled in. Its fields, base
  classes included, label the bytes. In a Mono game (native or under Proton)
  it asks first, then asks Mono through the helper; in a .NET (CoreCLR) game
  such as Stardew Valley it reads the runtime through wolfce-dotnet-helper.
  Leave the class empty for the object's own class.
- **Lua**: `mono_object_getClass(address)` returns a class handle that works
  with `mono_class_getName`, `mono_class_enumFields` and the rest;
  `il2cpp_viewObject(address)` returns `{class, namespace, name, fields}`, each
  field with `name`, `offset`, `type`, `value` and, for a reference,
  `reference` (the address it points to) and `referenceClass`.
- **Agent tools**: `il2cpp_object` shows the same, so an assistant can follow
  references from object to object.

Values are shown for numbers, booleans, chars, strings (`System.String`),
arrays (their class and length), Unity's `Vector2`/`Vector3`/`Vector4`,
`Quaternion`, `Color` and `Rect`, and references (the class they point to).
Other value types show their first four bytes as an integer, which is right
for enums. Tested with objects made in memory for the test; check it on a real
IL2CPP game before relying on it.

## .NET games (Stardew Valley and other CoreCLR games)

The same browser opens a .NET (CoreCLR) game, such as Stardew Valley on
Linux, without asking: Wolf CE reads its classes through the game's own
.NET runtime library (`libmscordaccore.so`), which runs in
`wolfce-dotnet-helper`, a process without Wolf CE's ptrace capability.
Nothing runs in the game. The browser lists the game's own classes (not
the framework's), a class's fields with their offsets (the parents'
too), static fields at their addresses and the live objects; the first
live object is chosen, and a double-clicked field goes to the address list
as `object+offset`. Lua tables reach the same through
`getDotNetDataCollector`.

## Unity browser and player.field symbols

Game Engines > **Unity and .NET browser...** reads the game's classes from its files and
searches them by part of their name. Expand a class for its fields (offset,
type and the class that declares it, base classes included) and its live
objects. Double-click a field to add it to the address list at the class's
live object (the only one, or the one you double-clicked). Right-click a
class > **Register as symbol...** adds a table script that runs
`unityRegister`; with it enabled, fields are added as `player.health`, which
keeps working after the game restarts.

The live objects are found in memory, without running anything in the
game: the runtime class is the place whose name pointer holds the class's
name in the metadata strings (and whose namespace pointer its namespace),
and its objects are the slots of the GC heap (private writable memory, not
a module's data) that point at that class and read back as it.

| Lua | Returns |
|---|---|
| `unityClasses(text [, limit])` | the full names of the classes whose name holds `text` |
| `unityPlayerClasses([limit])` | the classes most likely to hold the player's values, best first (20 by default) |
| `unityFields(class)` | `{Name, Offset, Type, Owner, Static}` per field, base classes' too |
| `unityInstances(class [, limit])` | the live objects' addresses |
| `unityRegister(class, symbol [, n])` | registers `symbol` (the n-th object) and `symbol.<field>`; the address and the symbol count, or nil |
| `unityUnregister(symbol)` | removes them |

A class is `Ns.Class`, or a plain name when one class has it.

**Find the player** (the browser's toolbar, and `unityPlayerClasses`) ranks
the classes by name alone: `Player`, `Hero`, `PlayerData`, `PlayerStats`
first, then controllers and managers (`HeroController`, `GameManager`).
Classes about the player that hold none of its values (`PlayerUI`,
`PlayerInput`, `CameraFollowPlayer`, compiler-made classes) are left out,
and so are abstract and static ones. The browser opens the first class, so
its fields and live objects show at once.

**Mono games** (native, or under Wine and Proton): the browser asks first,
then lists the classes of the game's own assemblies from Mono's TypeDef
tables (read from the game's memory once Mono says where they are, so no
class is loaded until you expand it), and Mono gives a class's fields and
its static fields' addresses. Every object starts with the class's vtable,
so the live objects are the GC heap's slots holding it (not the C heap,
where Mono keeps its own tables) that something else in memory points at:
a dead object the collector has not reused yet keeps its vtable (Hollow
Knight's Boehm heap held 207 PlayerData objects, one in use). They come
most referenced first, so the first is the one the game uses; the
reference pass reads the writable memory once (about two seconds on Hollow
Knight). `findMonoInstances` and the Mono dissector use the same search.
`unityInstances` and `unityRegister` work
the same way for them, and so do `unityClasses`, `unityPlayerClasses` and
`unityFields`, which ask Mono through the helper (an IL2CPP game whose files
cannot be read is asked the same way, through its IL2CPP runtime).

## Tables written on Windows, played under Proton

A Windows Mono table often fails under Proton although every function works,
for two reasons in the table, not in Wolf CE:

1. **Shorter instructions.** Wine places Mono's static data below 4 GiB, so
   the JIT compiler uses 32-bit forms (`B8 imm32`, `8B 04 25 disp32`,
   `BA imm32`) where Windows gets 64-bit ones (`48 B8 imm64`, ...). An
   `aobscan` pattern copied from Windows code does not match, and fixed
   distances inside the code (`jmp INJECT+183`) differ too.
2. **Code that is not compiled yet.** Mono compiles a method the first time it
   runs. A pattern in a method you have not used yet (an attack, a trap) is not
   there yet. Wolf CE says so when such a pattern is missing.

`wolfce-cli aobcheck <pid> TABLE.CT`, or Table > Make a Proton Copy... in the
GUI with the table loaded and the game open, checks every `aobscan` of a
table against the running game and, for a pattern that finds nothing, gives
its Proton form (the instruction rewrites above) and whether that matches.
The GUI ticks each Proton form that matches exactly once and writes the
ticked ones into `<Name> (Proton).CT` next to the table; everything else in
the file stays byte for byte, and the original is not changed. Jump
distances inside a pattern (`E9 26 01 00 00`) change too and are not guessed:
compare them with the game's code.

The way to fix a table, as done for Blasphemous:

1. Keep the original; make a copy named `<Game> (Proton).CT`. Wolf CE prefers
   it for a game under Proton and tags it in Your tables.
2. Find the method a pattern hooks (`mono_image_enumClasses`,
   `mono_class_enumMethods`), get its code (`getAddressSafe("Ns.Class:Method")`
   compiles it), disassemble it and write the Proton pattern and distances.
3. In the table's Mono step, compile every hooked method
   (`mono_compile_method(mono_findMethod("Ns.Class:Method"))`), so the scripts
   find them before the game first runs them.
4. Check each pattern matches once (`AOBScan`), then try the script once with
   `wolfce-cli autoasm <pid> script.aa --disable-after 5`.

IL2CPP code is compiled ahead of time, so (2) does not apply there, but a
table made for the Windows build does not match a native Linux build of the
same game: different compilers produce different code. Run the Windows build
under Proton for such a table.
