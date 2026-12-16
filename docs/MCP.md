# AI agents

An AI model can drive Cheat Engine for you: find a value, narrow it down as it
changes in the game, freeze it, follow pointers, find the code that changes it,
write an Auto Assembler script that changes that code, and save a cheat table.
Use it from the app (the AI Assistant) or from another AI app over MCP; both
use the same tools.

## In the app: the AI Assistant

Open **Tools > AI Assistant** (Ctrl+Shift+I) and describe what you want, for
example "My health shows 100. Find it and keep it at 100." The assistant works
on the process you have open.

- **Your model, your key.** In **Settings > AI Assistant**, pick Anthropic
  (Claude) or any OpenAI-compatible API: OpenAI, or a model on your own
  computer with Ollama (`http://localhost:11434/v1`) or LM Studio. Paste your
  API key there; local servers usually need none. Until a provider is
  picked there, a local LM Studio (port 1234) or Ollama (port 11434) with a
  chat model loaded is used by itself when no API key is set up.
- **Keys stay in your keyring.** The key is saved in the system keyring
  (GNOME Keyring, KWallet or any Secret Service), never in Cheat Engine's
  settings file. `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` in the environment
  takes precedence, but only for that provider's own API: it is never sent to
  another server you enter as the API address. A saved key belongs to the API
  address it was entered for: change the address and it is not sent until you
  enter it again, and it is never sent over plain http except to this
  machine. Without a keyring the key lasts until Cheat Engine closes.
- **You approve every change.** Scanning, reading and disassembling run on
  their own; writing a value, freezing, enabling or disabling a script,
  watching which addresses an instruction accesses (a breakpoint in the game's
  code), saving a file and opening any process other than yours wait for your
  Allow in the panel. Allow for this chat covers only the process it was given
  for, and never opening another process or overwriting a file. Stop ends a
  turn at any time.
- **What leaves your computer.** Your messages and what the tools find in the
  game (process names, addresses, values, code) are sent to the provider you
  chose, and nothing else. With a local model nothing leaves your computer.
- **Keep the results.** Add to address list copies the values, pointer paths
  and scripts the assistant saved into your table. Scripts it enabled are
  undone when you close Cheat Engine or open another process.

## From another app: MCP

`wolfce-cli mcp` speaks the Model Context Protocol over stdin/stdout, so any MCP
client can drive Cheat Engine with the model of your choice.

### Connect

Claude Code:

```bash
claude mcp add cheat-engine -- wolfce-cli mcp --allow-writes
```

Claude Desktop and other clients take the same command in their MCP server
settings, for example:

```json
{ "mcpServers": { "wolf-ce": { "command": "wolfce-cli", "args": ["mcp", "--allow-writes"] } } }
```

Without `--allow-writes` the agent can look but not touch: scanning, reading
and disassembling work, while writing values, freezing, enabling and
disabling scripts, and `find_accessed_addresses` (which puts a breakpoint in
the game's code) are refused, `save_table` writes only a new file (replacing one needs
the opt-in), and `rpgmaker_save` only reads. Turning writes off ends any freeze. Scripts
checked or enabled by the agent cannot load libraries or binaries, include
local files, start threads or compile C code; both their [ENABLE] and
[DISABLE] sections are dry-run first. When the session ends or the agent
attaches elsewhere, its scripts are undone by restoring the saved bytes, not by
running their [DISABLE] sections. The server only talks to the
client that started it; it opens no network port.

### Tools

| Tool | What it does |
|---|---|
| `list_processes`, `attach`, `target_info` | Find and open the game |
| `hunt_value` | The guided way to find a value the user sees: `start` with the number the game shows (or none), `refine` with the new number or a change; every numeric type at once, with `next_step` saying what to ask the user |
| `first_scan`, `next_scan`, `undo_scan`, `scan_results` | Scan for a value and narrow the results (including increased or decreased by an amount) |
| `find_together` | Find two or more numbers the game shows together (health 402 of 954) where they sit side by side; often one address at once |
| `read`, `write` | Read or change a typed value |
| `rtti_class` | The C++ class of the object at an address (MSVC or GCC/Clang RTTI), its base classes, and the classes its first bytes point to (read only) |
| `rtti_classes` | A C++ game's classes by part of their name, from the RTTI in its program, with vtable and base classes: for games without an engine reflection system; without a text also `likely_player_classes` (read only) |
| `rtti_objects` | The live objects of one class from `rtti_classes`, those the program points to first, and `static_pointers`: where the game's program keeps a pointer to one; when there is none, `pointer_paths` (`[game.exe+X]+Y`, through one object the program points to). A class with no object of its own gives those of the classes built on it (read only) |
| `rtti_classes` on Cyberpunk 2077 | The program has no class names: the classes come from the game's script file, with one class's fields when `find` is its whole name: names and types, and each field's offset when the running game's class records are found |
| `console_ram` | The emulated console's RAM of a game running in an emulator, found (RetroArch's core is asked; the standalone emulators by their own memory) or placed by hand; the other `console_` tools use the console's own addresses |
| `console_scan` | Search the console's RAM for a value as the console sees it; `next` narrows the earlier hits (read only) |
| `console_read`, `console_write` | A value at a console address; writing needs writes to be allowed |
| `console_cheat` | What a cheat code for that console writes, with its conditions, or why it cannot be read; `apply` writes it once (needs writes) |
| `re_engine_classes` | An RE Engine game's classes by part of their name, or one class with what an object of it holds: fields with offsets and types, the inherited ones named, and its statics (format version 71, read only) |
| `rtti_find_value` | Where a number the user sees sits in the live objects of a class and in the objects they point to, each with a path that survives a restart; with `was` (the number before) also the places that hold the change itself (read only) |
| `disassemble` | Show the code at an address, with symbols |
| `find_what_writes` | Watch an address and report the instructions that write to it, with the pointer each one followed; `all_threads` watches every thread of a Wine or Proton game |
| `find_accessed_addresses` | Watch one instruction and list every address it touches (code shared by player and enemies) |
| `compare_structures` | Dissect structures side by side and find the field that tells two groups apart, such as a team |
| `il2cpp_object` | In a Unity IL2CPP game, the managed object at an address: its class (from its class pointer) and every field with its value; references name the class they point to |
| `unreal_classes` | In an Unreal Engine 4 or 5 game, classes and structs whose name contains a word, the game's own first |
| `unreal_class` | An Unreal class's properties (offset, type, size, bit, the class an object property points to) and its live objects |
| `godot_nodes` | In a Godot 3 or 4 game, the nodes whose name or class contains a word, with class, address and ObjectID |
| `godot_variables` | A Godot node's GDScript variables: name, type, value and the address of the value, with Array items and Dictionary values |
| `modding_guide` | The modding guide by section or engine: mod loaders, asset tools, emulator texture packs, IPS/BPS patches (read only) |
| `game_profile` | The attached game's profile: engine, tested or not, online anti-cheat, where in the game the look is changed, mod tools, look fields found so far (read only) |
| `find_appearance` | In a Unity (IL2CPP, Mono: needs writes for the helper), .NET, Unreal Engine 4/5 or Godot game, the live fields that hold the look (hair, skin, eyes, face, body, outfit, colours), found by name, with values and an index (read only) |
| `spot_look_change` | In any game: start, nothing, changed, back while the user changes the look; the memory that changed with it, read as colours, sliders and style numbers, with indexes for `set_appearance` (read only) |
| `set_appearance` | Change a field from the last `find_appearance` or `spot_look_change` by its index: a number, a colour (r, g, b, a or #RRGGBB) or a vector (needs writes; the AI Assistant asks first) |
| `decima_classes` | A Decima game's classes (Horizon Zero Dawn) from the type records in its program file, without the game: by part of their name with size and base classes, or one class with its fields, their types and offsets, the inherited ones included (read only) |
| `idtech_classes` | An id Tech 8 game's classes (DOOM: The Dark Ages) from the type information in its program file, without the game: by part of their name, or one class with its variables, types, offsets and the engine's comments, the inherited ones included (read only) |
| `bethesda_forms` | A Creation Engine game's plugin (Skyrim Special Edition, Fallout 4) without the game: items, spells, perks, people, quests and global values with their console form ids, editor names and names (read only) |
| `rpgmaker_save` | An RPG Maker save file (MV, MZ, XP, VX, VX Ace) without the game: gold, party, items, variables and switches, named as the game names them; values by path, and changes written with a `.bak` copy (writes enabled; in the AI Assistant, the user's Allow) |
| `engine_find_value` | In a GameMaker or RPG Maker MV/MZ game, a number the user sees, the way the engine keeps it (start, then refine; read only) |
| `java_classes` | In a Java game, the classes whose name contains a word, with their object and byte counts (read only) |
| `java_objects` | A Java class's live objects with every field's value and its statics, through Wolf CE's helper in the game's JVM (needs writes) |
| `java_set` | Set a number or boolean field of one Java object (its tag) or a static field (needs writes) |
| `java_freeze` | Keep a Java field at a value, or let it go (needs writes) |
| `check_trainer` | A trainer file, without running it: for a `.wce`, whether it is signed and unchanged; for a program, whether its runner is this Wolf CE's, the signer, whether it changed, the game it changes and what each cheat does. Read only |
| `check_table_in_game` | A table file's patterns against the attached game version: cheats an update broke, cheats for another game, cheats whose switch-off writes back wrong bytes, how many of the broken cheats a repaired copy would fix (`repairable_cheats`), and what it would change (patterns moved to the closest code, restore bytes set to the game's) or leave for a fix by hand. Read only |
| `review_table_for_sharing` | A table file read without running it: what the shared tables list would hold it for (programs started, files, the network, libraries, hidden code, files inside it) |
| `check_script_safety` | An Auto Assembler script read without running it: the game's instructions moved into the cave but never run, a restore of the wrong length |
| `pointer_scan`, `pointer_rescan` | Find pointer paths to a value the game moves, and keep the ones that still work after it moves |
| `repair_pointer` | After a game update, propose the same offsets from nearby static slots for a pointer record that stopped reading; with the value the game shows, the slot that leads to it comes first (changes nothing) |
| `aa_template` | Build a code-injection script for an instruction |
| `aa_check` | Check a script by assembling it against the game without changing anything |
| `aa_enable`, `aa_disable`, `aa_list` | Apply a script to the game and undo it |
| `add_record`, `list_records`, `set_frozen`, `save_table` | Build, freeze and save a cheat table, including pointer paths (followed on every freeze) and scripts |

Results are short summaries (counts and the first candidates), never memory
dumps. Scripts are checked by assembling them against the live game with every
change kept aside, so a misspelled instruction or an `assert` that no longer
matches is reported before anything is patched. Agent scripts cannot run
embedded Lua (`{$lua}`), and when the session ends every script the agent
enabled is disabled, restoring the original code. Addresses in saved tables are module-relative (`game+0x301C`), so the
table keeps working after the game restarts.

### Example

> **You:** My health is 100 in the game window. Find it and keep it at 100.
>
> The agent attaches, scans for 100, asks you to take some damage, scans for
> the new value, confirms the address, freezes it at 100, and offers to save
> `game.CT`.
>
> **You:** Make health never go down instead.
>
> The agent watches what writes health while you take damage, builds an
> injection at that instruction, removes the store, checks and enables the
> script, asks you to confirm, and saves it to the table as "Infinite health".

## Try it on the tutorials

`wolfce-tutorial` and `wolfce-gtutorial` (also in the app's Help menu) are
games made to be changed. Ask the agent to finish a lesson, for example "Do
lesson 9 of the tutorial". `test/tutorial_gate.py` plays every lesson and level through these
tools the way an agent would, and runs in CI.

Use it on single-player games and software you are allowed to analyze.
