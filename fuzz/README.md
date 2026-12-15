# Fuzzing

libFuzzer harnesses for the readers of untrusted input: a table or trainer
that someone sends, and the ELF files of a game, must never crash Wolf CE.

| Harness | What it reads |
|---|---|
| `fuzz_json` | the JSON parser behind `.wce`, trainer data and the agent tools; a parsed value must write and parse back unchanged |
| `fuzz_cheat_table` | `.CT` XML, Wolf CE's older JSON tables and PINCE `.pct` sessions |
| `fuzz_wce` | `.wce` tables, their signature check and the trainer plan made from them |
| `fuzz_trainer` | program trainer data, the footer, and Check a Trainer... on a whole file |
| `fuzz_elf_symbols` | symbol tables, relocations and version data of an ELF module |
| `fuzz_dwarf` | DWARF line tables, function names and structure layouts (libdw) |
| `fuzz_cetrainer` | password-protected `.CETRAINER` files (CETRAINER1 and the sealed CETRAINER2) and format sniffing |
| `fuzz_unreal` | Unreal Engine names and objects (`analysis/unreal_reader`) read from arbitrary game memory |
| `fuzz_expression` | address expressions such as `[[game+0x10]+8]` |
| `fuzz_console_cheats` | emulator cheat codes and RetroArch cheat files (`.cht`) |
| `fuzz_appearance` | the appearance finder: field and class names from game memory, values typed for a look field, look-change guesses over memory |
| `fuzz_game_profile` | game profile files people share (`core/game_profile`) |
| `fuzz_rom_patch` | IPS and BPS ROM patches (`core/rom_patch`) |
| `fuzz_table_file` | files embedded in a table (Ascii85, compressed) |
| `fuzz_table_forms` | forms stored in a table: the `<Forms>` list and Lazarus binary form streams (TPF0) as form text |
| `fuzz_table_updates` | table update checks: the pages a table names, the table files a fetched page lists, and the saved sources file |
| `fuzz_game_build` | a table checked against the running game: its patterns in game memory, the nearest match after an update, the [DISABLE] bytes; and /proc/kallsyms text |
| `fuzz_update_proof` | the table repairs that read a table and game memory together: update-proof copies of module bases and the repair of broken pointer records |
| `fuzz_rtti` | C++ class names from game memory and from program files (MSVC and Itanium RTTI, PE and ELF) and their demanglers |
| `fuzz_redscripts` | REDengine 4 script bundles (`final.redscripts`): class names and fields |
| `fuzz_table_catalog` | The shared tables list from the network, and a table's scripts as the review reads them |
| `fuzz_app_update` | A release's description from GitHub's API and a checksum file, for the updater |
| `fuzz_red4_types` | REDengine 4 class and property records in game memory: field offsets |
| `fuzz_il2cpp_instances` | live Unity IL2CPP classes and objects found in game memory, and an object's fields and strings as the object viewer reads them |
| `fuzz_godot` | Godot 4 ObjectDB, node names and GDScript variables found in game memory |
| `fuzz_python` | CPython type objects, modules and their dicts (strings, ints, floats) found in game memory |
| `fuzz_luajit` | LuaJIT main states (GC64) and their tables (strings, numbers, booleans, nested tables) found in game memory |
| `fuzz_rpgmaker_save` | RPG Maker MV (LZString) and MZ (zlib) save files, their summary and a change written back |
| `fuzz_ruby_marshal` | Ruby Marshal data: RPG Maker XP, VX and VX Ace saves and data files, shown by path, changed and written back |
| `fuzz_rgss_archive` | RPG Maker XP, VX and VX Ace archives (`Game.rgssad`, `.rgss2a`, `.rgss3a`): the index and every file taken out |
| `fuzz_gamemaker_data` | GameMaker data.win files: chunks, GEN8, object, room and script lists, VARI and FUNC names |
| `fuzz_gamemaker_values` | GameMaker numbers (RValue reals) in a piece of game memory |
| `fuzz_re_engine` | RE Engine type database headers (TDB) read from game memory |
| `fuzz_v8_values` | JavaScript (V8) small integers in a piece of game memory, both slot layouts |
| `fuzz_java_histogram` | A JVM's class histogram answer, class names, the read-only command check |
| `fuzz_mono_dump` | The Mono agent's answer: IMG, CLS and FLD lines |
| `fuzz_dac_reply` | The .NET helper's lines (it runs the game's own libmscordaccore.so): READ requests, OK JSON, ERR |
| `fuzz_il2cpp_metadata` | A Unity game's global-metadata.dat: string pools, type, field, method and image tables |
| `fuzz_dotnet_metadata` | A .NET game's assembly (Assembly-CSharp.dll, a MonoGame or FNA program): the PE and CLI headers, the metadata tables and each field's type signature |
| `fuzz_il2cpp_binary` | A Unity game's GameAssembly (ELF or PE) with its metadata: field offsets and methods resolved |
| `fuzz_pe` | Windows executables and DLLs: headers, exports, imports and base relocations |
| `fuzz_console_query` | console RAM scan values for every type and console pointer paths, which must format and parse back unchanged |
| `fuzz_gdb_remote` | the GDB remote protocol client against a stub that answers with the input (packets, run-length and escaped data, qSupported, target XML, register and memory replies), and an instruction assembled as `wolfce-cli gdb asm` does (AArch64, and x86-64) |
| `fuzz_ceserver_thread` | the ceserver's `CMD_CREATETHREAD` from a hostile client: real, made-up and closed handles, start addresses, parameters and cut requests, served into a child the harness starts (nothing else is opened). Slow: each request creates a thread |
| `fuzz_script_safety` | Auto Assembler scripts of a table someone sends: the safety warnings, the bytes `[DISABLE]` puts back and the bytes `[ENABLE]` writes |
| `fuzz_agent_chat` | a model's reply as the AI Assistant reads it (Anthropic and OpenAI-style): text, tool calls with odd arguments, the conversation kept for the next request. The assistant is stopped at the first tool call, so no tool runs |
| `fuzz_mcp_server` | MCP requests from a client (`wolfce-cli mcp`): single requests, batches, notifications, broken JSON-RPC; tool calls are left out, as they would attach to this machine's processes |

Build them with clang; everything gets coverage, ASan and UBSan:

```bash
CC=clang CXX=clang++ cmake -S . -B build-fuzz -G Ninja \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCECORE_FUZZ=ON -DCECORE_BUILD_TESTS=OFF
cmake --build build-fuzz --target fuzzers
tools/fuzz.sh build-fuzz 60        # every harness for 60 seconds
tools/fuzz.sh build-fuzz 600 wce   # one harness for ten minutes
```

`fuzz/corpus/<harness>/` holds small seeds. `tools/fuzz.sh` copies them to
`build-fuzz/corpus/<harness>/`, where libFuzzer keeps the inputs it finds,
and adds an ELF file and a `.wce` table made by Wolf CE as seeds. A crash
leaves `build-fuzz/crash-*`: rerun the harness with that file as its only
argument to reproduce it, fix the reader, and add the file to
`fuzz/corpus/<harness>/` so it stays covered. CI fuzzes every harness for a
short time on each push (the `fuzz` job in `.github/workflows/build.yml`).

A log line `LLVM ERROR: ...` followed by `ERROR: libFuzzer: fuzz target
exited`, after which the run goes on and ends with `Done N runs`, is not a
crash. Keystone ends its process on some malformed lines (LLVM's
`report_fatal_error` calls `exit`). Wolf CE assembles in a forked worker
(`arch/assembler.cpp`), so only the worker ends, and the line gets an
error. The worker is a fork of the harness, so it still runs libFuzzer's
exit handler, which prints the message. `fuzz_gdb_remote` met one on
2 December 2026 (`b+7e-mE` as an AArch64 operand). A real crash stops the
harness and leaves a `crash-*` file.
