/// cescan: Cheat Engine CLI for Linux
/// Usage: cescan <command> [args...]

#include <regex>
#include "core/app_update.hpp"
#include "core/script_versions.hpp"
#include "core/game_profile.hpp"
#include "platform/linux/wine_mono.hpp"
#include "core/proton_patterns.hpp"
#include "core/secure_exec.hpp"
#include "core/log.hpp"
#include <clocale>
#include "platform/linux/linux_process.hpp"
#include "platform/gdb_process.hpp"
#include "platform/linux/ptrace_wrapper.hpp"
#include "debug/tracer.hpp"
#include "platform/linux/ceserver_server.hpp"
#include "scanner/memory_scanner.hpp"
#include "arch/disassembler.hpp"
#include "arch/assembler.hpp"
#include "core/autoasm.hpp"
#include "symbols/elf_symbols.hpp"
#include "scanner/pointer_scanner.hpp"
#include "debug/code_finder.hpp"
#include "debug/instruction_access.hpp"
#include "scripting/table_check.hpp"
#include "scripting/table_corpus.hpp"
#include "scripting/lua_engine.hpp"
#include "core/simple_address_list.hpp"
#include "core/types.hpp"   // ce::moduleOffsetString
#include "core/target_profile.hpp"
#include "core/target_capabilities.hpp"
#include "arch/target_arch.hpp"
#include "core/guest_view.hpp"
#include "core/value_codec.hpp"
#include "core/value_transform.hpp"
#include "core/value_io.hpp"
#include "core/expression.hpp"
#include "core/ns_attach.hpp"
#include "core/mcp_server.hpp"
#include <type_traits>
#include <utility>
#include <functional>
#include "analysis/il2cpp_metadata.hpp"
#include "analysis/dotnet_metadata.hpp"
#include "analysis/pe_exports.hpp"
#include "analysis/re_engine.hpp"
#include "platform/linux/jvm_attach.hpp"
#include <array>
#include "platform/linux/injector.hpp"
#include "analysis/mono_dissector.hpp"
#include "analysis/il2cpp_binary.hpp"
#include "analysis/signature.hpp"
#include "analysis/unreal_reader.hpp"
#include "analysis/unreal_finder.hpp"
#include "analysis/godot_reader.hpp"
#include "analysis/python_reader.hpp"
#include "analysis/luajit_reader.hpp"
#include "core/rpgmaker_save.hpp"
#include "core/rgss_archive.hpp"
#include "core/gamemaker_data.hpp"
#include "scanner/pointer_repair.hpp"
#include "analysis/red4_types.hpp"
#include "analysis/redscripts.hpp"
#include "analysis/decima_types.hpp"
#include "analysis/idtech_types.hpp"
#include "core/bethesda_plugin.hpp"
#include "analysis/rtti.hpp"
#include "analysis/unity_player.hpp"
#include "core/update_proof.hpp"
#include "core/base_signatures.hpp"
#include "core/pointer_table_repair.hpp"
#include "analysis/code_analysis.hpp"
#include <filesystem>
#include <fstream>
#include "core/wce_file.hpp"
#include "core/game_build.hpp"
#include "core/table_repair.hpp"
#include "core/trainer_export.hpp"
#include "core/trainer_pack.hpp"
#include <sstream>
#include <iostream>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <sys/stat.h>
#include <cerrno>
#include <climits>
#include <cmath>
#include <string>
#include <csignal>
#include <ctime>
#include <set>
#include <chrono>
#include "core/table_catalog.hpp"
#include "core/json.hpp"
#include <fcntl.h>
#include <vector>
#include <algorithm>
#include <getopt.h>
#include "platform/linux/console_ram_finder.hpp"
#include "core/console_cheats.hpp"
#include "core/console_disasm.hpp"
#include "platform/linux/console_writers.hpp"
#include <unistd.h>

using namespace ce;
using namespace ce::os;

// ── Helpers ──

static void usage() {
    fprintf(stderr,
        "wolfce-cli: the Wolf CE command line (also installed as cescan)\n"
        "\n"
        "Usage: cescan <command> [args...]\n"
        "\n"
        "Commands:\n"
        "  list                          List all processes\n"
        "  gdb <host> <port> info|read|write|reg|step|disasm|asm|scan|pointerscan [args] [--le|--be] [--width 4|8]\n"
        "                                Inspect a stopped GDB/QEMU target. read: addr size;\n"
        "                                write: addr hex-bytes [--verify] (reads them back);\n"
        "                                reg: name [hex-bytes];\n"
        "                                step [count] (single steps, then pc);\n"
        "                                disasm: addr count; asm: addr \"instruction\" (assembles\n"
        "                                for the guest's CPU and writes it); scan: addr size aob-pattern;\n"
        "                                pointerscan: target start size [depth] [max offset] (paths\n"
        "                                from pointers stored in that guest range).\n"
        "  scan <pid> [options]          Scan process memory\n"
        "                                --byte-order auto|little|big --pointer-width 4|8 --from ADDR --to ADDR\n"
        "  read <pid> <addr> [size] [--type <t>] [--codec <c>] [--be]  Read memory: hex\n"
        "                                dump, or the interpreted value with --type (i32,\n"
        "                                float, pointer, string, ...); size caps a string\n"
        "                                read; --codec shows the decoded value; --be reads\n"
        "                                big-endian\n"
        "  write <pid> <addr> <val> [--type <t>] [--codec <c>] [--be] [--verify[-ms <n>]]\n"
        "        [--find-writer[-secs <s>]]  Write value to address (--codec writes the\n"
        "                                encoded form; --verify re-reads after n ms\n"
        "                                (default 200) to detect a protected/reverted\n"
        "                                value; --find-writer then finds what reverts it)\n"
        "  freeze <pid> <addr> <val> [--type <t>] [--codec <c>] [--be] [--interval <ms>]\n"
        "         [--count <n>] [--mode normal|floor|ceil]  Lock a value: re-write it until Ctrl-C\n"
        "                                (floor = never let it drop, ceil = never rise;\n"
        "                                 --codec locks an obfuscated value by its value;\n"
        "                                 a [pointer]+offset path is followed on every write)\n"
        "  watch <pid> <addr> [--access] [--regs] [--size <n>] [--duration <s>]\n"
        "        [--mode hw|sw|st]       Find what writes (or --access: reads+writes) an\n"
        "                                address: lists the instructions that touch it.\n"
        "                                Wine-safe by default (main-thread hardware watch;\n"
        "                                WOLFCE_WINE_WATCH_ALL_THREADS=1: every thread);\n"
        "                                --regs dumps registers + the base-pointer for a\n"
        "                                pointer path\n"
        "  trace <pid> <addr> [steps] [--timeout <s>]\n"
        "                                Break and trace: single-step the first thread that\n"
        "                                runs the instruction at addr (16 steps, waits up\n"
        "                                to 30 s), listing each instruction\n"
        "  break <pid> <addr> [--timeout <s>]\n"
        "                                Stop the first thread that runs addr, print its\n"
        "                                registers, and let the program run on\n"
        "  accessed <pid> <instruction> [--duration <s>]  List the addresses one\n"
        "                                instruction reads or writes, with hit counts\n"
        "                                (shared code: which objects it touches)\n"
        "  disasm <pid> <addr> [count] [--arch x86-32|x86-64|arm32|arm64]  Disassemble\n"
        "                                instructions (arch auto-detected from the target)\n"
        "  asm \"<instr>\" [--arch x86-32|x86-64|arm32|arm64]  Assemble to bytes (no target\n"
        "                                needed; default x86-64; newline-separate for several)\n"
        "        [--origin <address>]     Address where the assembled code will execute\n"
        "  autoasm <pid> <script.aa> [--disable-after <seconds>]  Execute Auto Assembler\n"
        "                                script, optionally restore it after a delay or Ctrl-C\n"
        "  modules <pid>                 List loaded modules\n"
        "  server [--port <n>]           The Wolf CE server: serve local processes on\n"
        "                                127.0.0.1 (default port 52736) over the ceserver\n"
        "                                protocol, for Wolf CE or Cheat Engine (old name:\n"
        "                                ceserver)\n"
        "  symbols <pid> [name] [--all]  List symbols (ELF tables, debug files);\n"
        "                                a name substring lists every match\n"
        "  regions <pid>                 List memory regions\n"
        "  info <pid>                    Probe the target: arch, Wine/emulator/runtime,\n"
        "                                sandbox, already-traced, and what that limits\n"
        "  tree <pid>                    List a process and its descendants (a sandboxed\n"
        "                                / Electron app's tree), largest RSS first\n"
        "  guest-scan <pid> <value> [--type <t>] [--be] [--align <n>]\n"
        "                                Scan a recognized emulator's guest RAM for a\n"
        "                                value (--be byte-swaps for big-endian consoles)\n"
        "  guest-scan <pid> --unknown [--type <t>] [--be]\n"
        "                                Snapshot guest RAM for an unknown initial value\n"
        "  guest-scan <pid> [<value>] --next|--changed|--unchanged|--increased|--decreased\n"
        "                                Narrow the previous guest scan (--next needs a\n"
        "                                value; the comparisons do not)\n"
        "  guest-write <pid> <guest-addr> <value> [--type <t>] [--be]\n"
        "                                Write a value to a guest address (region/type\n"
        "                                reused from the last guest-scan)\n"
        "  lua <script.lua>|-e <code>|-  Run a Lua script (same API as the GUI console)\n"
        "  lua                           Interactive Lua REPL\n"
        "  table-check <file.CT>         Report what in a cheat table would not work here\n"
        "  table-review <table> [--json] The review before a table is shared: programs started,\n"
        "                                files, the network, hidden code (1 when something is found)\n"
        "  table-catalog <folder>        The index of a shared tables repository (--approved <file>)\n"
        "  table-search <index> [words]  Tables in an index (--process <name>: for that game)\n"
        "  table-versions <table>        The scripts a table keeps for other game versions;\n"
        "                                --keep <other> --label <version> --out <file> merges two tables\n"
        "  table-game-check <pid> <table> Check a table's aobscan patterns in the running\n"
        "                                game (each in the module it names): which cheats\n"
        "                                a game update broke; prints the game's build.\n"
        "                                --repair <out> writes a repaired copy: broken\n"
        "                                patterns moved to the closest place, wrong\n"
        "                                [DISABLE] bytes set to the game's\n"
        "  trainer-build <table> <out>   A program trainer: Wolf CE's runner with the cheats\n"
        "                                a program can do as data [--title] [--program]\n"
        "                                [--key <key file>] signs it\n"
        "  trainer-verify <file>         Check a trainer before using it: for a program,\n"
        "                                genuine runner, signature, what it changes; for a\n"
        "                                .wce trainer, its signature\n"
        "  trainer-key new|show <file>   A signing key for trainers [--author <name>]\n"
        "  release-key|release-sign|release-verify   Signed releases (docs/LOCAL_CI.md)\n"
        "  trainer-export <table> <out.wce>  Every top-level cheat as a Wolf CE trainer\n"
        "                                (one .wce) [--title] [--program] [--key <key file>]\n"
        "  table-corpus <folder> [--json out.json] [--min-score N]\n"
        "                                Check every table in a folder: a score per table\n"
        "                                (Auto Assembler sections, Lua chunks), the missing\n"
        "                                Lua functions ranked by how many call them; exit 3\n"
        "                                when a table scores below N\n"
        "  rpgmaker-save <file> [--get <path>] [--set <path>=<json> ...] [--out <file>] [--game <folder>]\n"
        "  rpgmaker-archive <Game.rgss3a|.rgss2a|.rgssad> [--extract <name> --out <file>]\n"
        "                                An RPG Maker MV (.rpgsave) or MZ (.rmmzsave) save: gold,\n"
        "                                party, items, variables, switches; --set changes a value\n"
        "                                (party._gold=99999, variables._data.12=5) into --out (the\n"
        "                                same file keeps a .bak copy)\n"
        "  game-profile <game folder> [--name <name>] [--steam <app id>] [--save]\n"
        "                                A new game profile from the names of the game's files:\n"
        "                                engine, programs, an anti-cheat installed with it (JSON;\n"
        "                                --save puts it with your profiles)\n"
        "  gamemaker-data <data.win>     A GameMaker game's name and version, objects, rooms,\n"
        "                                scripts, global and instance variables\n"
        "  pe-info <program or DLL file> [--imports] [--exports]\n"
        "                                A Windows program's headers, sections, version strings\n"
        "                                and the counts (or lists) of its imports and exports\n"
        "  re-engine <pid | program file> [--find <text>] [--type <name or index>]\n"
        "                                An RE Engine game's type database, in the running game\n"
        "                                or in its program file: its version and counts; --find\n"
        "                                lists classes by name, --type a class's fields with\n"
        "                                their offsets (format version 71)\n"
        "  java <pid> [classes [text] | <jcmd command>]\n"
        "                                A Java game's JVM: its version, its classes with\n"
        "                                instance counts (a short pause), or a read-only\n"
        "                                jcmd command (VM.flags, Thread.print, ...)\n"
        "  lua-check <file.lua>          A Lua script's syntax error and the functions it\n"
        "                                calls that this build lacks, by line (runs nothing)\n"
        "  inject <pid> <library.so>     Load a shared library into the process (dlopen)\n"
        "  console-ram <pid> [read <addr> [u8|u16|u32] | write <addr> <value> [u8|u16|u32]\n"
        "                    | freeze <addr> <value> <u8|u16|u32> [count]\n"
        "                    | scan <value> <u8|u16|u32|u64|f32|f64|string|bytes>\n"
        "                    | pointerscan <addr> [depth] [max offset] | pointer <path> | rescan <file> <addr>\n"
        "                    | disasm <addr> [count] [thumb] | asm <addr> <instructions> [thumb]\n"
        "                    | watch <addr> [seconds] [u8|u16|u32] [access] | trace <addr> [steps] [u8|u16|u32]\n"
        "                    | cheat <code> | cht <file.cht>]\n"
        "                                An emulator's console RAM (RetroArch cores): where it is,\n"
        "                                values by console address, a cheat code applied once\n"
        "                                (Pro Action Replay, GameShark, CodeBreaker, ADDRESS:VALUE),\n"
        "                                or the codes of a RetroArch cheat file. Before the command,\n"
        "                                place <console> <console address> <host address> places\n"
        "                                the RAM by one known value, for any other emulator\n"
        "  call <pid> <symbol|address> [args]\n"
        "                                Call a function on one of the process's threads with\n"
        "                                up to 6 integer arguments; prints its result\n"
        "  java <pid> fields <class> | objects <class> [limit] | set <class> <tag|static> <field> <value>\n"
        "  java <pid> freeze <class> <tag|static|all> <field> <value> | unfreeze ... | frozen\n"
        "                                Through Wolf CE's helper in the game: a class's\n"
        "                                fields, its live objects' values, one value set,\n"
        "                                or a value kept set (frozen) by the helper\n"
        "  table-convert <in> <out>      Convert a table: .CT, .CETRAINER (no password),\n"
        "                                .pct or .json to .wce or .CT, by the out name\n"
        "  table-update-proof <pid> <in.CT> <out.CT>  A copy whose \"game.exe\"+offset bases\n"
        "                                are found again from the game's code after updates\n"
        "  table-remember-bases <pid> <in.CT> <out.CT>  A copy that keeps, beside its\n"
        "                                addresses, the code that reads each base, so\n"
        "                                table-game-check --repair moves the records later\n"
        "  aobcheck <pid> <file.CT>      Check a table's aobscan patterns against a running game;\n"
        "                                for one that finds nothing, try its Proton form\n"
        "                                (Lua that does not compile, missing functions,\n"
        "                                unregistered symbols); runs nothing from the table\n"
        "  mcp [--allow-writes]          Serve AI agents over MCP (stdin/stdout)\n"
        "  godot <pid> [--find <text>] [--members <node|id|0xaddr>] [--list <count>]\n"
        "                                Godot 3 and 4 objects from ObjectDB with their classes and\n"
        "                                node names; --find by class or node name, --members the\n"
        "                                GDScript variables of one object with their addresses\n"
        "  python <pid> [module] [--set <name> <value>]\n"
        "                                A Python 3 or 2.7 game's modules (Ren'Py: store); with a\n"
        "                                module name, its variables with their values; --set\n"
        "                                changes a float variable in place\n"
        "  luajit <pid> [table] [--set <name> <value>]\n"
        "                                A LuaJIT game's globals (LÖVE, Defold), or the table at a\n"
        "                                dotted path (player, game.player); --set changes a number\n"
        "                                or a boolean in that table in place\n"
        "  unreal <pid> [--names <addr> --objects <addr> [--legacy] | --module <name>] [--properties <class>]\n"
        "                                Unreal Engine 4/5 names and objects: GNames (FNamePool,\n"
        "                                or TNameEntryArray with --legacy for UE before 4.23) and\n"
        "                                GObjects (FUObjectArray), each an address or module+offset.\n"
        "                                --find <name> objects by name or full name, --name <index>\n"
        "                                one name, --list <count> the first objects (default 20)\n"
        "  il2cpp <global-metadata.dat>|--pid <pid>  Browse a Unity IL2CPP game's classes,\n"
        "                                fields (with byte offsets) and method RVAs. --pid\n"
        "                                resolves a running game directly (auto-locates the\n"
        "                                metadata + GameAssembly, incl. Proton/Flatpak).\n"
        "                                [--class <substr>] [--fields] [--methods] [--object <class>]\n"
        "  signature <pid> <addr> [max]  Generate a unique AOB signature for a code address\n"
        "  pointerscan <pid> <addr> [depth] [max-offset] [--all]  Find pointer paths to an address\n"
        "                                (--all: from any address, not only static ones)\n"
        "  pointermap save <pid> <addr> <file.pmap>  Save the pointers and the value's address\n"
        "  pointermap compare <paths> <map.pmap>...  Keep saved paths that reach the target in every map\n"
        "  pointermap repair <pid> <module+offset> <off>... [--value <v> --type <t>] [--window <KiB>] [--map <f>]...\n"
        "                                After a game update: the same offsets from other static slots\n"
        "                                near the old base, those holding the value first\n"
        "  deref <pid> <module+offset> [off...]  Follow a pointer path (offsets in hex)\n"
        "  rtti <pid> <address>... [--fields N]  C++ class of an object from its RTTI (and of\n"
        "                                what its first N bytes point to)\n"
        "  rtti <pid> --classes [text] | --objects <Class>  [--module <name>] [--limit N]\n"
        "                                The game's C++ classes by name from its RTTI, or the live\n"
        "                                objects of one (those the program points to first; a class\n"
        "                                with none of its own gives those of the classes built on it)\n"
        "  rtti <pid> --value <Class> <number> [--was <number before>] [--type T]\n"
        "                                Where a number you see in the game sits in the objects of a\n"
        "                                class (and the objects they point to), as a path a table can\n"
        "                                keep; with --was also the places that hold the change itself\n"
        "  pe-classes <file> [text] [--limit N]  The C++ classes of a program from the RTTI in its\n"
        "                                file (Windows .exe or .dll, Linux program or .so):\n"
        "                                the game need not run\n"
        "  decima <program> [text] [--class Name] [--all] [--limit N]\n"
        "                                The classes of a Decima game (Horizon Zero Dawn) from the\n"
        "                                type records in its program: size, base classes, and with\n"
        "                                --class its fields with their types and offsets (--all adds\n"
        "                                the inherited ones); the game need not run\n"
        "  idtech <program> [text] [--class Name] [--all] [--limit N]\n"
        "                                The classes of an id Tech 8 game (DOOM: The Dark Ages) from\n"
        "                                the type information in its program: size, base class,\n"
        "                                and with --class its variables with their types, offsets\n"
        "                                and the engine's comments (--all adds the inherited ones)\n"
        "  esm <plugin> [text] [--type WEAP,ALCH...] [--load-index N] [--language L] [--limit N]\n"
        "                                The items, spells, perks, people and global values of a\n"
        "                                Creation Engine game (Skyrim, Fallout 4) from its plugin\n"
        "                                (.esm, .esp, .esl): form id for the console, editor name and\n"
        "                                name (a localized plugin's from its strings file)\n"
        "  dotnet-classes <assembly or game folder> [text] [--limit N] [--fields]\n"
        "                                The classes of a .NET game from its files (a Unity Mono\n"
        "                                game's Assembly-CSharp.dll, MonoGame, FNA, XNA): names,\n"
        "                                base classes and fields with their types; the game need\n"
        "                                not run\n"
        "  redscripts <final.redscripts> [text] [--class Name]  The classes of a REDengine 4 game\n"
        "  red4 <pid> --class <Name> [--own] [--objects]  Where a class's fields sit in a running REDengine 4 game\n"
        "                                (Cyberpunk 2077) from its script bundle: names, base\n"
        "                                classes and fields; the game need not run\n"
        "  analyze <pid> <what> [...]    Static RE toolkit: strings, statics, caves [min],\n"
        "                                functions, xrefs <addr>, asm \"<insn>\"  [--module <name>]\n"
        "\n"
        "Scan options:\n"
        "  --type <type>     byte, i16, i32, i64, pointer, float, double, string, unicode, aob, binary, all, grouped, custom (default: i32)\n"
        "  --value <val>     Value to search for\n"
        "  --value2 <val>    Second value (for 'between')\n"
        "  --encoding <enc>  String encoding/codepage for --type string (e.g. UTF-8, ISO-8859-1, CP1252)\n"
        "  --value-size <n>  Custom value byte size (for --type custom, default: 4)\n"
        "                    grouped --value format: type:value@offset;type:value@offset\n"
        "                    custom --value must be a Lua chunk returning true/false\n"
        "  --compare <cmp>   exact, greater, less, between, changed,\n"
        "                    unchanged, increased, decreased, unknown, samefirst,\n"
        "                    increasedby, decreasedby (--value is the amount)\n"
        "  --previous <dir>  Previous scan result directory (for next scan)\n"
        "  --percent <pct>   Percentage threshold for next-scan compare\n"
        "  --percent2 <pct>  Upper bound for percentage 'between'\n"
        "  --rounding <mode> Float exact mode: exact, rounded, truncated, extreme\n"
        "  --tolerance <n>   Override tolerance for extreme float matching\n"
        "  --align <n>       Scan alignment (default: the value size, at most 4)\n"
        "  --codec <c>       Obfuscated value: search for the encoded form of --value.\n"
        "                    c = xor:0xKEY | add:N | rol:N | ror:N (exact integer scans).\n"
        "                    Pair with `write --codec` / `read --codec` to edit and verify.\n"
        "  --writable        Only scan writable memory (--no-writable for read-only)\n"
        "  --executable      Only scan executable memory (--no-executable to exclude code)\n"
        "\n"
        "Targets accept a PID or an unambiguous process name. Host addresses accept\n"
        "numbers, module+offset, symbols and [pointer]+offset expressions.\n"
        "Read/write/freeze support --encoding; write/freeze --terminate appends a NUL.\n"
        "Unsigned read types: u8, u16, u32, u64. freeze --count 0 runs until Ctrl-C.\n"
        "\n"
        "Write options:\n"
        "  --type <type>     byte, i16, i32, i64, pointer, float, double,\n"
        "                    string, unicode, aob (\"90 90 05\" hex bytes) (default: i32)\n"
    );
}

// Parse a non-negative decimal/hex integer token, validating the whole token
// and rejecting negatives, overflow, and trailing garbage. Bounds to [0, maxVal].
// Errors out (matching parseType/parseCompare idiom) so callers stay simple.
static unsigned long long parseUInt(const char* s, const char* what,
                                    unsigned long long maxVal) {
    if (!s || *s == '\0') {
        fprintf(stderr, "Missing %s argument\n", what);
        exit(1);
    }
    // strtoull silently negates a leading '-' into a huge value; reject it.
    const char* p = s;
    while (*p == ' ' || *p == '\t') ++p;
    if (*p == '-') {
        fprintf(stderr, "Invalid %s '%s': must not be negative\n", what, s);
        exit(1);
    }
    errno = 0;
    char* end = nullptr;
    // 0x is hex, anything else decimal: a leading 0 is not octal ("010" is ten).
    const bool hex = (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'));
    unsigned long long v = strtoull(s, &end, hex ? 16 : 10);
    if (end == s || *end != '\0') {
        fprintf(stderr, "Invalid %s '%s': not a number\n", what, s);
        exit(1);
    }
    if (errno == ERANGE || v > maxVal) {
        fprintf(stderr, "Invalid %s '%s': out of range (max %llu)\n", what, s, maxVal);
        exit(1);
    }
    return v;
}

// Parse a PID token: validate numeric and positive (PIDs are > 0).
static pid_t parsePid(const char* s) {
    if (s && *s && !std::all_of(s, s + std::strlen(s), [](unsigned char c) { return std::isdigit(c); })) {
        LinuxProcessEnumerator enumerator;
        std::vector<ProcessInfo> matches;
        for (auto& process : enumerator.list())
            if (process.name == s || std::filesystem::path(process.path).filename() == s) matches.push_back(process);
        if (matches.size() == 1) return matches.front().pid;
        if (matches.empty()) fprintf(stderr, "No process named '%s' was found\n", s);
        else {
            fprintf(stderr, "Process name '%s' is ambiguous; choose a PID:", s);
            for (const auto& process : matches) fprintf(stderr, " %d", process.pid);
            fprintf(stderr, "\n");
        }
        exit(1);
    }
    unsigned long long v = parseUInt(s, "pid", static_cast<unsigned long long>(INT_MAX));
    if (v == 0) { fprintf(stderr, "PID must be positive\n"); exit(1); }
    // Say so instead of printing an empty table and reporting success.
    const auto pid = static_cast<pid_t>(v);
    if (::kill(pid, 0) != 0 && errno == ESRCH) { fprintf(stderr, "No process with PID %d\n", pid); exit(1); }
    if (!ce::processOwnedByCaller(pid)) { fprintf(stderr, "Process %d belongs to another user; only root can open it\n", pid); exit(1); }
    return pid;
}

static uintptr_t parseAddress(const char* target, const char* expression) {
    // 0x is hex and plain digits decimal, as cescan always took them; a leading
    // 0 is the zero-padded hex these listings print, never octal. Anything else
    // goes to the GUI's expression syntax.
    errno = 0; char* end = nullptr;
    const bool prefixed = expression[0] == '0' && (expression[1] == 'x' || expression[1] == 'X');
    const bool zeroPadded = expression[0] == '0' && expression[1] != '\0' && !prefixed;
    unsigned long long numeric = std::strtoull(expression, &end, prefixed || zeroPadded ? 16 : 10);
    if (end != expression && *end == 0 && *expression != '-' && errno != ERANGE && numeric <= UINTPTR_MAX)
        return static_cast<uintptr_t>(numeric);
    LinuxProcessHandle process(parsePid(target));
    if (auto address = ExpressionParser(&process).parse(expression)) return *address;
    SymbolResolver resolver; resolver.loadProcess(process);
    if (auto address = ExpressionParser(&process, &resolver).parse(expression)) return *address;
    fprintf(stderr, "Cannot resolve address '%s'; use a number, module+offset, symbol, or [pointer]+offset\n", expression);
    exit(1);
}

static ValueType parseType(const char* s) {
    if (auto type = ce::parseValueType(s)) return *type;
    fprintf(stderr, "Unknown type: %s\n", s); exit(1);
}

static ScanCompare parseCompare(const char* s) {
    if (!strcmp(s, "exact"))     return ScanCompare::Exact;
    if (!strcmp(s, "greater"))   return ScanCompare::Greater;
    if (!strcmp(s, "less"))      return ScanCompare::Less;
    if (!strcmp(s, "between"))   return ScanCompare::Between;
    if (!strcmp(s, "changed"))   return ScanCompare::Changed;
    if (!strcmp(s, "unchanged")) return ScanCompare::Unchanged;
    if (!strcmp(s, "increased")) return ScanCompare::Increased;
    if (!strcmp(s, "decreased")) return ScanCompare::Decreased;
    if (!strcmp(s, "increasedby") || !strcmp(s, "increased-by")) return ScanCompare::IncreasedBy;
    if (!strcmp(s, "decreasedby") || !strcmp(s, "decreased-by")) return ScanCompare::DecreasedBy;
    if (!strcmp(s, "unknown"))   return ScanCompare::Unknown;
    if (!strcmp(s, "samefirst") || !strcmp(s, "same-as-first") || !strcmp(s, "sameasfirst"))
        return ScanCompare::SameAsFirst;
    fprintf(stderr, "Unknown compare: %s\n", s);
    exit(1);
}

static int parseRounding(const char* s) {
    if (!strcmp(s, "exact")) return 0;
    if (!strcmp(s, "rounded")) return 1;
    if (!strcmp(s, "truncated")) return 2;
    if (!strcmp(s, "extreme")) return 3;
    return -1;
}

static size_t typeSize(ValueType vt) {
    switch (vt) {
        case ValueType::Byte:   return 1;
        case ValueType::Int16:  return 2;
        case ValueType::Int32:  return 4;
        case ValueType::Int64:  return 8;
        case ValueType::Pointer: return sizeof(uintptr_t);
        case ValueType::Float:  return 4;
        case ValueType::Double: return 8;
        default: return 4;
    }
}

// ── Commands ──

static int cmd_list() {
    LinuxProcessEnumerator enumerator;
    auto procs = enumerator.list();
    printf("%-8s  %s\n", "PID", "NAME");
    for (auto& p : procs)
        printf("%-8d  %s\n", p.pid, p.name.c_str());
    printf("\n%zu processes\n", procs.size());
    return 0;
}

static int cmd_regions(pid_t pid) {
    LinuxProcessHandle proc(pid);
    auto regions = proc.queryRegions();
    printf("%-18s  %-18s  %10s  %-4s  %s\n", "START", "END", "SIZE", "PERM", "PATH");
    size_t totalReadable = 0;
    for (auto& r : regions) {
        char perms[4] = "---";
        if (r.protection & MemProt::Read)  perms[0] = 'r';
        if (r.protection & MemProt::Write) perms[1] = 'w';
        if (r.protection & MemProt::Exec)  perms[2] = 'x';
        printf("%018lx  %018lx  %10zu  %s   %s\n",
            r.base, r.base + r.size, r.size, perms, r.path.c_str());
        if (r.protection & MemProt::Read) totalReadable += r.size;
    }
    printf("\n%zu regions, %zu bytes (%.1f MB) readable\n",
        regions.size(), totalReadable, totalReadable / 1048576.0);
    return 0;
}

static int cmd_modules(pid_t pid) {
    LinuxProcessHandle proc(pid);
    auto mods = proc.modules();
    printf("%-18s  %10s  %s\n", "BASE", "SIZE", "NAME");
    for (auto& m : mods)
        printf("%018lx  %10zu  %s\n", m.base, m.size, m.name.c_str());
    printf("\n%zu modules\n", mods.size());
    return 0;
}

static int cmd_read(pid_t pid, uintptr_t addr, size_t size, const char* typeStr = nullptr,
                    ce::ValueCodec codec = {}, bool bigEndian = false, const std::string& encoding = "UTF-8", std::optional<ByteOrder> byteOrder = std::nullopt) {
    LinuxProcessHandle proc(pid);

    if (typeStr) {
        ValueIoOptions options;
        options.size = size; options.codec = codec; options.bigEndian = bigEndian; options.byteOrder = byteOrder; options.encoding = encoding;
        options.isSigned = !(std::tolower(static_cast<unsigned char>(typeStr[0])) == 'u' && typeStr[1] >= '0' && typeStr[1] <= '9');
        auto value = readTypedValue(proc, addr, parseType(typeStr), options);
        if (!value) { fprintf(stderr, "Read failed: %s\n", value.error().c_str()); return 1; }
        printf("0x%lx: %s\n", addr, value->c_str());
        return 0;
    }

    std::vector<uint8_t> buf(size);
    auto r = proc.read(addr, buf.data(), size);
    if (!r) {
        fprintf(stderr, "Read failed: %s\n", r.error().message().c_str());
        return 1;
    }
    size_t n = *r;
    for (size_t i = 0; i < n; i += 16) {
        printf("%018lx  ", addr + i);
        for (size_t j = 0; j < 16 && i + j < n; ++j)
            printf("%02x ", buf[i + j]);
        for (size_t j = n - i; j < 16; ++j)
            printf("   ");
        printf(" ");
        for (size_t j = 0; j < 16 && i + j < n; ++j) {
            uint8_t c = buf[i + j];
            printf("%c", (c >= 32 && c < 127) ? c : '.');
        }
        printf("\n");
    }
    return 0;
}

// Forward declaration: write --find-writer chains into find-what-writes after the write.
static int cmd_watch(pid_t pid, uintptr_t addr, bool writesOnly, int watchSize,
                     int durationSec, int modeOverride, bool showRegs = false);

static int cmd_write(pid_t pid, uintptr_t addr, const char* valStr, ValueType vt,
                     ce::ValueCodec codec = {}, int verifyMs = 0, int findWriterSecs = 0,
                     bool bigEndian = false, bool terminate = false, const std::string& encoding = "UTF-8", std::optional<ByteOrder> byteOrder = std::nullopt) {
    LinuxProcessHandle proc(pid);

    ValueIoOptions options;
    options.codec = codec; options.bigEndian = bigEndian; options.byteOrder = byteOrder; options.terminate = terminate; options.encoding = encoding;
    options.pointerWidth = proc.pointerWidth();
    auto targetOptions = valueOptionsForTarget(proc, addr, vt, options);
    if (!targetOptions) { fprintf(stderr, "Value format: %s\n", targetOptions.error().c_str()); return 1; }
    options = *targetOptions;
    auto bytes = encodeTypedValue(vt, valStr, options);
    if (!bytes) { fprintf(stderr, "Write failed: %s\n", bytes.error().c_str()); return 1; }
    if (findWriterSecs > 0 && bytes->size() != 1 && bytes->size() != 2 && bytes->size() != 4 && bytes->size() != 8) {
        fprintf(stderr, "find-writer needs a 1, 2, 4, or 8-byte value; watch a byte within this value instead\n"); return 1;
    }
    auto written = writeTypedValue(proc, addr, vt, valStr, options);
    if (!written) { fprintf(stderr, "Write failed: %s\n", written.error().c_str()); return 1; }
    printf("Wrote %zu bytes to 0x%lx\n", *written, addr);
    bool changed = false;
    if (verifyMs > 0) {
        const struct timespec delay{verifyMs / 1000, static_cast<long>(verifyMs % 1000) * 1000000L};
        nanosleep(&delay, nullptr);
        std::vector<uint8_t> current(bytes->size());
        auto read = proc.read(addr, current.data(), current.size());
        if (!read || *read != current.size()) { fprintf(stderr, "verify: incomplete memory read\n"); return 1; }
        if (current == *bytes) printf("verify: value held after %d ms\n", verifyMs);
        else { changed = true; printf("verify: value changed after %d ms\n", verifyMs); }
    }
    if (findWriterSecs > 0) {
        const int watched = cmd_watch(pid, addr, true, static_cast<int>(bytes->size()), findWriterSecs, 0);
        return changed ? 1 : watched;   // a reverted value stays a failure
    }
    return changed ? 1 : 0;
}

static volatile sig_atomic_t g_freezeStop = 0;
static void onFreezeSignal(int) { g_freezeStop = 1; }

// Ends a long-running command cleanly, so its cleanup (a breakpoint taken out
// of the game's code, a page guard lifted, enabled scripts disabled) runs
// before cescan exits. A closed terminal or dropped ssh session (SIGHUP) and
// Ctrl-\ (SIGQUIT) must do that too, not only Ctrl-C and SIGTERM.
static constexpr int kStopSignals[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};
static void catchStopSignals() {
    g_freezeStop = 0;
    for (int sig : kStopSignals) signal(sig, onFreezeSignal);
}

// An ostream target that writes straight to a file descriptor: pipes, sockets
// and files alike.
class FdOutputBuffer : public std::streambuf {
public:
    explicit FdOutputBuffer(int fd) : fd_(fd) {}

protected:
    int_type overflow(int_type c) override {
        if (traits_type::eq_int_type(c, traits_type::eof())) return traits_type::not_eof(c);
        const char ch = traits_type::to_char_type(c);
        return writeAll(&ch, 1) ? c : traits_type::eof();
    }
    std::streamsize xsputn(const char* data, std::streamsize size) override { return writeAll(data, size) ? size : 0; }

private:
    bool writeAll(const char* data, std::streamsize size) {
        while (size > 0) {
            const ssize_t written = ::write(fd_, data, static_cast<size_t>(size));
            if (written < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            data += written;
            size -= written;
        }
        return true;
    }
    int fd_;
};

// Continuously re-write a value so the game cannot change it (CE's freeze/lock).
// --mode floor/ceil use the directional FreezeMode logic; --codec locks an obfuscated
// value by its logical value. Runs until SIGINT/SIGTERM.
static int cmd_freeze(pid_t pid, uintptr_t addr, const char* valStr, ValueType vt,
                      ce::ValueCodec codec, unsigned intervalMs, ce::FreezeMode mode,
                      bool bigEndian = false, size_t maxCycles = 0, bool terminate = false, const std::string& encoding = "UTF-8", bool isSigned = true, std::optional<ByteOrder> byteOrder = std::nullopt,
                      const char* expression = nullptr) {
    LinuxProcessHandle proc(pid);
    // A pointer path ([[game+0x10]+8]) is followed again before every write, so
    // the freeze keeps up when the game moves the value, as a table record does.
    std::unique_ptr<SymbolResolver> resolver;
    const bool followPointer = expression && std::strchr(expression, '[');
    if (followPointer) { resolver = std::make_unique<SymbolResolver>(); resolver->loadProcess(proc); }
    if (codec.active() && (vt == ValueType::Float || vt == ValueType::Double)) {
        fprintf(stderr, "freeze: --codec applies to integer types only\n"); return 1;
    }
    ValueIoOptions options; options.codec = codec; options.bigEndian = bigEndian; options.byteOrder = byteOrder; options.terminate = terminate; options.encoding = encoding;
    options.pointerWidth = proc.pointerWidth(); options.isSigned = isSigned;
    auto targetOptions = valueOptionsForTarget(proc, addr, vt, options);
    if (!targetOptions) { fprintf(stderr, "Value format: %s\n", targetOptions.error().c_str()); return 1; }
    options = *targetOptions;
    auto bytes = encodeTypedValue(vt, valStr, options);
    if (!bytes) { fprintf(stderr, "freeze: %s\n", bytes.error().c_str()); return 1; }
    if (mode != FreezeMode::Normal && !scalarWidth(vt)) {
        fprintf(stderr, "freeze: floor and ceil compare numbers; use --mode normal for strings and byte arrays\n"); return 1;
    }

    g_freezeStop = 0;
    catchStopSignals();
    const char* modeStr = mode==ce::FreezeMode::NeverDecrease ? " (floor)"
                        : mode==ce::FreezeMode::NeverIncrease ? " (ceiling)" : "";
    if (followPointer)
        printf("Freezing %s (now 0x%lx) = %s%s%s every %u ms, following the pointer. Ctrl-C to stop.\n", expression, addr,
               valStr, codec.active() ? " [encoded]" : "", modeStr, intervalMs);
    else
        printf("Freezing 0x%lx = %s%s%s every %u ms. Ctrl-C to stop.\n", addr, valStr,
               codec.active() ? " [encoded]" : "", modeStr, intervalMs);
    fflush(stdout);

    unsigned long long writes=0, misses=0; size_t cycles = 0;
    const struct timespec ts{ intervalMs/1000, (long)(intervalMs%1000)*1000000L };
    while (!g_freezeStop && (!maxCycles || cycles < maxCycles)) {
        ++cycles;
        // Writes to a process that is gone only fail: with no cycle limit the
        // loop would spin forever and a script waiting on it would hang.
        if (::kill(proc.pid(), 0) != 0 && errno == ESRCH) {
            printf("\nThe target exited after %llu write(s).\n", writes);
            return 1;
        }
        if (followPointer) {
            auto resolved = ExpressionParser(&proc, resolver.get()).parse(expression);
            if (!resolved) { ++misses; if (maxCycles && cycles >= maxCycles) break; nanosleep(&ts, nullptr); continue; }
            addr = *resolved;
        }
        bool doWrite = true;
        if (mode != ce::FreezeMode::Normal) {
            auto comparison = compareTypedValue(proc, addr, vt, valStr, options);
            if (comparison) doWrite = mode == FreezeMode::NeverDecrease ? *comparison < 0 : *comparison > 0;
            else { ++misses; doWrite = false; }
        }
        if (doWrite) { auto wr = proc.write(addr, bytes->data(), bytes->size()); if (wr && *wr == bytes->size()) ++writes; else ++misses; }
        if (maxCycles && cycles >= maxCycles) break;
        nanosleep(&ts, nullptr);
    }
    printf("\nStopped: %llu write(s)%s.\n", writes,
           misses ? (" (" + std::to_string(misses) + " miss(es))").c_str() : "");
    return misses ? 1 : 0;
}

// Dump the general-purpose registers captured at a writer instruction and, for a
// pointer path, flag any register that holds the target address or a base such that
// target == [reg + offset] (the struct base you would pointer-scan for).
static void dumpWriterRegs(const CpuContext& c, uintptr_t target) {
    struct Reg { std::string n; uint64_t v; };
    std::vector<Reg> gp;
    if (c.hasArmRegisters()) {
        // An ARM stop has no x86 registers: those fields are all zero.
        const int count = c.architecture == CpuArchitecture::Arm64 ? 31 : 13;
        for (int i = 0; i < count; ++i)
            gp.push_back({(c.architecture == CpuArchitecture::Arm64 ? "x" : "r") + std::to_string(i), c.x[i]});
        gp.push_back({"sp", c.sp});
    } else {
        gp = {{"rax",c.rax},{"rbx",c.rbx},{"rcx",c.rcx},{"rdx",c.rdx},
              {"rsi",c.rsi},{"rdi",c.rdi},{"rbp",c.rbp},{"rsp",c.rsp},
              {"r8", c.r8}, {"r9", c.r9}, {"r10",c.r10},{"r11",c.r11},
              {"r12",c.r12},{"r13",c.r13},{"r14",c.r14},{"r15",c.r15}};
    }
    for (size_t i = 0; i < gp.size(); ++i) {
        printf("    %-3s=%016llx%s", gp[i].n.c_str(), (unsigned long long)gp[i].v,
               (i % 4) == 3 || i + 1 == gp.size() ? "\n" : "  ");
    }
    for (const auto& r : gp) {
        if (r.v == target)
            printf("    -> %s holds the target address (a direct pointer to it)\n", r.n.c_str());
        else if (r.v < target && target - r.v <= 0x1000)
            printf("    -> target = [%s + 0x%llx]  (candidate base for a pointer path)\n",
                   r.n.c_str(), (unsigned long long)(target - r.v));
    }
}

// Find what writes/accesses an address (CE's headline feature), exposed for scripting.
// modeOverride: 0=auto (single-thread hardware on Wine, all-thread hardware natively),
// 1=hw all-thread, 2=software page-guard, 3=single-thread hardware.
static int cmd_watch(pid_t pid, uintptr_t addr, bool writesOnly, int watchSize,
                     int durationSec, int modeOverride, bool showRegs) {
    LinuxProcessHandle proc(pid);
    // A watch on memory the program has not mapped would never fire.
    uint8_t probe = 0;
    if (auto readable = proc.read(addr, &probe, 1); !readable || *readable != 1) {
        // "Not mapped" only when that is what the system said. A read that was not
        // permitted (ptrace_scope, a program of another user) says nothing about the
        // address: go on, and the attach below gives the real reason.
        const bool refused = !readable && (readable.error() == std::errc::operation_not_permitted ||
                                           readable.error() == std::errc::permission_denied);
        if (!refused) {
            fprintf(stderr, "0x%lx is not mapped in process %d: nothing can write there\n", (unsigned long)addr, pid);
            return 2;
        }
    }
    LinuxDebugger dbg;
    CodeFinder finder;

    // Wine-safe backend selection, mirroring the GUI: never seize a Wine game's whole
    // thread group or use the software page-guard (both freeze it); watch a hardware
    // debug register on the main thread only.
    ce::TargetProfile prof = ce::probeTarget(pid);
    bool software = false, singleThread = prof.wine && !ce::wineWatchAllThreads();
    if      (modeOverride == 1) { software = false; singleThread = false; }
    else if (modeOverride == 2) { software = true;  singleThread = false; }
    else if (modeOverride == 3) { software = false; singleThread = true;  }

    const char* backend = software ? "software page-guard"
                        : singleThread ? "single-thread hardware (Wine-safe)" : "hardware";
    printf("Watching 0x%lx for %s via %s watchpoint (size %d) for up to %ds. Ctrl-C to stop.\n",
           addr, writesOnly ? "writes" : "accesses", backend, watchSize, durationSec);

    if (!finder.start(proc, dbg, addr, writesOnly, watchSize, software, singleThread)) {
        auto error = finder.lastError();
        fprintf(stderr, "watch: could not arm the watchpoint: %s\n",
                ce::targetOperationError(proc, software ? ce::TargetFeature::SoftwareWatchpoint
                                                        : ce::TargetFeature::HardwareWatchpoint, error).c_str());
        if (error == std::errc::operation_not_permitted)
            fprintf(stderr, "watch: ptrace needs cap_sys_ptrace or a permissive kernel.yama.ptrace_scope\n");
        return 1;
    }

    g_freezeStop = 0;   // reuse the interrupt flag
    catchStopSignals();
    const struct timespec tick{0, 200 * 1000000L};   // 200 ms
    // The monitor ends on an error or when the target exits: stop waiting then,
    // and say why rather than report a quiet watch.
    for (long long i = 0; i < 5LL * durationSec && !g_freezeStop && finder.running(); ++i) nanosleep(&tick, nullptr);
    finder.stop();
    const auto failure = finder.lastError();
    if (failure) fprintf(stderr, "watch: monitoring ended early: %s\n", failure.message().c_str());

    auto results = finder.results();
    if (results.empty()) {
        if (failure) return 1;
        printf("No %s to 0x%lx observed in %ds.%s\n", writesOnly ? "writes" : "accesses",
               addr, durationSec,
               prof.wine && singleThread ? " (Wine: only the main thread was watched; if the value is "
                           "written by a background thread, that write is not caught. "
                           "WOLFCE_WINE_WATCH_ALL_THREADS=1 watches every thread.)" : "");
        return 0;
    }

    // Symbolicate each writer instruction (symbol, else module+offset), like disasm.
    SymbolResolver resolver; resolver.loadProcess(proc);
    auto modules = proc.modules();
    printf("\n%zu instruction(s) %s 0x%lx (most hits first):\n", results.size(),
           writesOnly ? "wrote" : "accessed", addr);
    for (auto& r : results) {
        // For a hardware trap (after the store), recover the exact store from the trap
        // rip; the software page-guard already stops on the faulting instruction.
        uintptr_t insAddr = r.instructionAddress;
        std::string insText = r.instructionText;
        const bool x86 = r.firstContext.architecture == ce::CpuArchitecture::X86_64 ||
                         r.firstContext.architecture == ce::CpuArchitecture::X86_32;
        if (!software && x86) {
            auto rec = ce::recoverStoreInstruction(proc, resolver, r.firstContext.instructionPointer(),
                                                   r.firstContext.architecture == ce::CpuArchitecture::X86_64);
            if (rec.ok) { insAddr = rec.address; insText = rec.text; }
        }
        std::string loc = resolver.resolve(insAddr);
        if (loc.empty()) loc = ce::moduleOffsetString(modules, insAddr);
        printf("  %6llu x  0x%lx  %s%s%s\n", static_cast<unsigned long long>(r.hitCount), (unsigned long)insAddr,
               insText.c_str(), loc.empty() ? "" : "   ; ", loc.c_str());
        if (showRegs) dumpWriterRegs(r.firstContext, addr);
    }
    return failure ? 1 : 0;
}

// Find out what addresses this instruction accesses: break on it each time it
// runs and tally the address its memory operand resolves to.
static int cmd_accessed(pid_t pid, uintptr_t instruction, int durationSec) {
    LinuxProcessHandle proc(pid);
    printf("Watching the instruction at 0x%lx for %ds. Ctrl-C to stop.\n", (unsigned long)instruction, durationSec);
    fflush(stdout);
    // Ctrl-C ends the watch, and the breakpoint comes out of the game's code
    // before cescan exits: left behind it would kill the game the next time
    // the instruction runs.
    g_freezeStop = 0;
    catchStopSignals();
    auto accesses = ce::findInstructionAccesses(proc, instruction, 1 << 20, durationSec * 1000,
                                                [] { return g_freezeStop != 0; });
    if (accesses.empty()) {
        printf("No accesses observed: the instruction did not run, has no memory operand, or could not be traced.\n");
        return 1;
    }
    const auto modules = proc.modules();
    printf("\n%zu address(es) accessed (most hits first):\n", accesses.size());
    for (const auto& access : accesses) {
        std::string loc = ce::moduleOffsetString(modules, access.address);
        printf("  %6d x  0x%lx%s%s\n", access.hitCount, (unsigned long)access.address,
               loc.empty() ? "" : "   ; ", loc.c_str());
    }
    return 0;
}

// Absolute target of a DIRECT branch ("jmp 0x401234"); 0 for register/indirect
// operands ("call rax", "jmp qword ptr [0x...]"). Mirrors the GUI's parseImmediate.
static uintptr_t branchImmTarget(const std::string& operands) {
    if (operands.find('[') != std::string::npos) return 0;
    auto pos = operands.find("0x");
    if (pos == std::string::npos) return 0;
    try { return (uintptr_t)std::stoull(operands.substr(pos + 2), nullptr, 16); }
    catch (...) { return 0; }
}

// Pick the disassembler arch for a target: the ELF/probe architecture, refined by the
// process bitness for x86. WoW64 (64-bit host running 32-bit code) and other ambiguous
// cases are handled by the `--arch` override at the call site.
static std::expected<Arch, std::string> autoDisasmArch(pid_t pid, uintptr_t address) {
    LinuxProcessHandle proc(pid);
    return ce::disassemblerArchFor(proc, address);
}

static const char* archName(Arch a) {
    switch (a) { case Arch::X86_32: return "x86-32"; case Arch::X86_64: return "x86-64";
                 case Arch::ARM32: return "arm32"; case Arch::ARM64: return "arm64";
                 case Arch::ARMThumb: return "thumb";
                 case Arch::ARM32_BE: return "arm32-be";
                 case Arch::ARMThumb_BE: return "thumb-be";
                 case Arch::RISCV32: return "riscv32"; case Arch::RISCV64: return "riscv64";
                 case Arch::PPC64: return "ppc64le"; case Arch::PPC64_BE: return "ppc64";
                 case Arch::S390X: return "s390x"; case Arch::MIPS64: return "mips64el"; case Arch::MIPS64_BE: return "mips64"; }
    return "?";
}

static std::optional<Arch> parseArch(const std::string& s) {
    if (s == "x86" || s == "x86-32" || s == "i386" || s == "32") return Arch::X86_32;
    if (s == "x64" || s == "x86-64" || s == "amd64" || s == "64") return Arch::X86_64;
    if (s == "arm" || s == "arm32") return Arch::ARM32;
    if (s == "arm64" || s == "aarch64") return Arch::ARM64;
    if (s == "thumb") return Arch::ARMThumb;
    if (s == "arm32-be") return Arch::ARM32_BE;
    if (s == "thumb-be") return Arch::ARMThumb_BE;
    if (s == "riscv32" || s == "rv32") return Arch::RISCV32;
    if (s == "riscv64" || s == "rv64") return Arch::RISCV64;
    if (s == "ppc64le") return Arch::PPC64;
    if (s == "ppc64") return Arch::PPC64_BE;
    if (s == "s390x") return Arch::S390X;
    if (s == "mips64el") return Arch::MIPS64;
    if (s == "mips64") return Arch::MIPS64_BE;
    return std::nullopt;
}

static int cmd_disasm(pid_t pid, uintptr_t addr, size_t count, Arch arch) {
    LinuxProcessHandle proc(pid);

    // Load symbols for annotation
    SymbolResolver resolver;
    resolver.loadProcess(proc);
    auto modules = proc.modules();   // for module+offset fallback on unnamed targets

    std::vector<uint8_t> buf(count * 15);
    auto r = proc.read(addr, buf.data(), buf.size());
    if (!r) {
        fprintf(stderr, "Read failed: %s\n", r.error().message().c_str());
        return 1;
    }

    fprintf(stderr, "# arch: %s\n", archName(arch));
    Disassembler dis(arch);
    auto insns = dis.disassemble(addr, {buf.data(), *r}, count);
    for (auto& i : insns) {
        // Resolve the instruction address itself
        auto addrSym = resolver.resolve(i.address);
        if (!addrSym.empty())
            printf("  ; %s\n", addrSym.c_str());
        // Annotate a direct call/jmp target with its symbol, or its module+offset
        // when unnamed (stripped binary), matching the GUI disassembler.
        std::string anno;
        const bool branch = i.mnemonic == "call" || i.mnemonic == "jmp" ||
                            (!i.mnemonic.empty() && i.mnemonic[0] == 'j');
        if (branch) {
            if (uintptr_t target = branchImmTarget(i.operands)) {
                auto sym = resolver.resolve(target);
                if (!sym.empty()) anno = "  ; " + sym;
                else if (i.mnemonic == "call" || i.mnemonic == "jmp") {
                    auto mo = ce::moduleOffsetString(modules, target);
                    if (!mo.empty()) anno = "  ; " + mo;
                }
            }
        }
        // RIP-relative data reference (mov/lea/cmp [rip+x], ...): the operand
        // already shows the absolute effective address; annotate what lives there
        // (symbol, else module+offset), like the GUI's data-ref annotation.
        if (anno.empty() && i.ripTarget) {
            auto sym = resolver.resolve(i.ripTarget);
            if (!sym.empty()) anno = "  ; -> " + sym;
            else if (auto mo = ce::moduleOffsetString(modules, i.ripTarget); !mo.empty())
                anno = "  ; -> " + mo;
        }
        printf("%s%s\n", i.toString().c_str(), anno.c_str());
    }
    printf("\n%zu instructions\n", insns.size());
    return 0;
}

// Standalone inline assembler: assemble one or more instructions (newline-separated) to
// bytes, for any supported arch. No target needed -- useful for crafting AA patches /
// signatures.
static int cmd_asm(const char* code, Arch arch, uintptr_t origin) {
    const auto aa = ce::assemblerArchFor(arch);
    if (!aa) { fprintf(stderr, "asm (%s): %s\n", archName(arch), aa.error().c_str()); return 1; }
    try {
        Assembler as(*aa);   // throws if this Keystone build lacks the arch
        auto r = as.assemble(code, origin);
        if (!r) { fprintf(stderr, "asm (%s): %s\n", archName(arch), r.error().c_str()); return 1; }
        for (size_t i = 0; i < r->size(); ++i) printf("%02x%s", (*r)[i], i + 1 < r->size() ? " " : "");
        printf("\n");
        fprintf(stderr, "# %zu bytes (%s)\n", r->size(), archName(arch));
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "asm (%s): %s (this Keystone build may lack %s support)\n",
                archName(arch), e.what(), archName(arch));
        return 1;
    }
}

// A process's identity across PID reuse: its start time (/proc/<pid>/stat field 22).
static std::string processIdentity(pid_t pid) {
    std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
    std::string text((std::istreambuf_iterator<char>(stat)), {});
    const auto close = text.rfind(')');
    if (close == std::string::npos) return std::to_string(pid);
    std::istringstream fields(text.substr(close + 2));
    std::string field;
    for (int i = 3; i <= 22 && fields >> field; ++i) {}
    return std::to_string(pid) + ":" + field;
}

// Saved next to a scan's results: what they hold and from which process, so a
// later --previous cannot compare float bits as integers or another game's.
static void writeScanMeta(const std::filesystem::path& dir, ValueType type, pid_t pid) {
    std::ofstream meta(dir / "cescan.meta");
    meta << "type=" << static_cast<int>(type) << "\nprocess=" << processIdentity(pid) << "\n";
}

static std::optional<std::pair<int, std::string>> readScanMeta(const std::filesystem::path& dir) {
    std::ifstream meta(dir / "cescan.meta");
    if (!meta) return std::nullopt;
    int type = -1; std::string process;
    for (std::string line; std::getline(meta, line);) {
        if (line.rfind("type=", 0) == 0) type = std::atoi(line.c_str() + 5);
        else if (line.rfind("process=", 0) == 0) process = line.substr(8);
    }
    if (type < 0) return std::nullopt;
    return std::pair{type, process};
}

static int cmd_scan(pid_t pid, int argc, char** argv) {
    ScanConfig config;
    config.valueType = ValueType::Int32;
    config.compareType = ScanCompare::Exact;
    config.alignment = 4;
    bool alignmentGiven = false;
    const char* previousDir = nullptr;
    const char* valueStr = nullptr;
    const char* value2Str = nullptr;
    const char* percentStr = nullptr;
    const char* percent2Str = nullptr;
    const char* roundingStr = nullptr;
    const char* toleranceStr = nullptr;
    const char* valueSizeStr = nullptr;
    const char* encodingStr = nullptr;
    bool typeGiven = false;
    ce::ValueCodec codec;

    static struct option long_opts[] = {
        {"codec",    required_argument, nullptr, 1003},
        {"byte-order", required_argument, nullptr, 1004},
        {"pointer-width", required_argument, nullptr, 1005},
        {"from", required_argument, nullptr, 1006},
        {"to", required_argument, nullptr, 1007},
        {"type",     required_argument, nullptr, 't'},
        {"value",    required_argument, nullptr, 'v'},
        {"value2",   required_argument, nullptr, '2'},
        {"encoding", required_argument, nullptr, 'e'},
        {"value-size", required_argument, nullptr, 's'},
        {"compare",  required_argument, nullptr, 'c'},
        {"previous", required_argument, nullptr, 'p'},
        {"percent",  required_argument, nullptr, 'P'},
        {"percent2", required_argument, nullptr, 'q'},
        {"rounding", required_argument, nullptr, 'r'},
        {"tolerance", required_argument, nullptr, 'T'},
        {"align",    required_argument, nullptr, 'a'},
        {"writable", no_argument,       nullptr, 'w'},
        {"executable",    no_argument,  nullptr, 'x'},
        {"no-writable",   no_argument,  nullptr, 1001},
        {"no-executable", no_argument,  nullptr, 1002},
        {nullptr, 0, nullptr, 0}
    };

    optind = 1; // reset getopt
    int opt;
    while ((opt = getopt_long(argc, argv, "t:v:2:e:s:c:p:P:q:r:T:a:wx", long_opts, nullptr)) != -1) {
        switch (opt) {
            case 1004:
                if (!std::strcmp(optarg,"auto")) config.byteOrder=ByteOrder::Unknown;
                else if (!std::strcmp(optarg,"little")) config.byteOrder=ByteOrder::Little;
                else if (!std::strcmp(optarg,"big")) config.byteOrder=ByteOrder::Big;
                else {fprintf(stderr,"Scan byte order must be auto, little or big\n");return 1;}
                break;
            case 1005: {
                const auto width=parseUInt(optarg,"scan pointer width",8);
                if (width!=4 && width!=8) {fprintf(stderr,"Scan pointer width must be 4 or 8\n");return 1;}
                config.pointerWidth=static_cast<uint8_t>(width);break;
            }
            case 1006: config.startAddress=parseAddress(std::to_string(pid).c_str(),optarg);break;
            case 1007: config.stopAddress=parseAddress(std::to_string(pid).c_str(),optarg);break;
            case 't': config.valueType = parseType(optarg); typeGiven = true; break;
            case 'v': valueStr = optarg; break;
            case '2': value2Str = optarg; break;
            case 'e': encodingStr = optarg; break;
            case 's': valueSizeStr = optarg; break;
            case 'c': config.compareType = parseCompare(optarg); break;
            case 'p': previousDir = optarg; break;
            case 'P': percentStr = optarg; break;
            case 'q': percent2Str = optarg; break;
            case 'r': roundingStr = optarg; break;
            case 'T': toleranceStr = optarg; break;
            case 'a': config.alignment = std::max<size_t>(1,
                          static_cast<size_t>(parseUInt(optarg, "alignment", SIZE_MAX)));
                      alignmentGiven = true; break;
            case 'w': config.writableMatch = ce::ProtMatch::Yes; break;
            case 'x': config.executableMatch = ce::ProtMatch::Yes; break;
            case 1001: config.writableMatch = ce::ProtMatch::No; break;
            case 1002: config.executableMatch = ce::ProtMatch::No; break;
            case 1003: {
                auto c = ce::ValueCodec::parse(optarg);
                if (!c) { fprintf(stderr, "Invalid --codec '%s' (use xor:0xKEY, add:N, rol:N, ror:N)\n", optarg); return 1; }
                codec = *c;
                break;
            }
            default: return 1;
        }
    }
    if (optind!=argc) {fprintf(stderr,"Unexpected scan argument: %s\n",argv[optind]);return 1;}
    if (config.startAddress>config.stopAddress) {fprintf(stderr,"Scan From must not exceed To\n");return 1;}

    // Without --align, values are aligned to their own size as the GUI scans
    // them: a 2 byte value at an odd multiple of 2 is found, a byte anywhere.
    if (!alignmentGiven) {
        if (config.valueType == ValueType::Int16) config.alignment = 2;
        else if (config.valueType == ValueType::Byte) config.alignment = 1;
    }
    if (valueSizeStr)
        config.customValueSize = std::max<size_t>(1, parseUInt(valueSizeStr, "value size", 4096));
    if (encodingStr)
        config.stringEncoding = encodingStr;

    if (percentStr) {
        ScanConfig percentages;
        percentages.compareType = percent2Str ? ScanCompare::Between : ScanCompare::Exact;
        if (!percentages.parseAllValues(percentStr, percent2Str ? percent2Str : "") ||
            !std::isfinite(percentages.floatValue) || (percent2Str && !std::isfinite(percentages.floatValue2))) {
            fprintf(stderr,"Scan percentage values must be finite numbers\n");return 1;
        }
        config.percentageScan = true;
        config.percentageValue = percentages.floatValue;
        config.percentageValue2 = percent2Str ? percentages.floatValue2 : percentages.floatValue;
    } else if (percent2Str) {
        fprintf(stderr,"--percent2 requires --percent\n");return 1;
    }

    if (config.valueType == ValueType::All) {
        if (!config.parseAllValues(valueStr ? valueStr : "", value2Str ? value2Str : "")) {
            fprintf(stderr,"Invalid All scan value or Between upper bound\n");return 1;
        }
    } else if (config.valueType == ValueType::Float || config.valueType == ValueType::Double) {
        if (!config.parseFloatingValues(valueStr ? valueStr : "", value2Str ? value2Str : "")) {
            fprintf(stderr,"Invalid floating scan value or Between upper bound\n");return 1;
        }
    } else if (valueStr) {
        if (config.valueType == ValueType::String || config.valueType == ValueType::UnicodeString) {
            config.stringValue = valueStr;
            config.alignment = 1;
        } else if (config.valueType == ValueType::ByteArray) {
            if (!config.parseAOB(valueStr)) {fprintf(stderr,"Invalid scan byte pattern\n");return 1;}
            config.alignment = 1;
        } else if (config.valueType == ValueType::Binary) {
            config.parseBinary(valueStr);
            config.alignment = 1;
        } else if (config.valueType == ValueType::Pointer) {
            bool valid=false;config.intValue=parseIntegerScalar(valueStr,false,valid);
            if (!valid) {fprintf(stderr,"Invalid scan pointer\n");return 1;}
            if (value2Str) {config.intValue2=parseIntegerScalar(value2Str,false,valid);if (!valid) {fprintf(stderr,"Invalid second scan pointer\n");return 1;}}
        } else if (config.valueType == ValueType::Grouped) {
            std::string error;
            if (!config.parseGrouped(valueStr, &error)) {
                fprintf(stderr, "Invalid grouped expression: %s\n", error.c_str());
                return 1;
            }
        } else if (config.valueType == ValueType::Custom) {
            config.customFormula = valueStr;
            if (config.compareType == ScanCompare::Exact && config.customFormula.empty()) {
                fprintf(stderr, "Custom scan with exact compare requires a Lua formula in --value\n");
                return 1;
            }
        } else {
            bool valid=false;config.intValue=parseIntegerScalar(valueStr,false,valid);
            if (!valid) {fprintf(stderr,"Invalid scan integer\n");return 1;}
            if (value2Str) {config.intValue2=parseIntegerScalar(value2Str,false,valid);if (!valid) {fprintf(stderr,"Invalid second scan integer\n");return 1;}}
        }
    } else if (config.valueType == ValueType::Grouped) {
        fprintf(stderr, "Grouped scan requires --value expression\n");
        return 1;
    } else if (config.valueType == ValueType::Custom && config.compareType == ScanCompare::Exact) {
        fprintf(stderr, "Custom exact scan requires --value Lua formula\n");
        return 1;
    }
    // A comparison against a value needs one: scanning for 0 instead would
    // quietly narrow to zeros.
    {
        const auto compare = config.compareType;
        const bool takesValue = !config.percentageScan &&
            (compare == ScanCompare::Exact || compare == ScanCompare::Greater || compare == ScanCompare::Less ||
             compare == ScanCompare::Between || compare == ScanCompare::IncreasedBy || compare == ScanCompare::DecreasedBy);
        const bool integer = config.valueType == ValueType::Byte || config.valueType == ValueType::Int16 ||
            config.valueType == ValueType::Int32 || config.valueType == ValueType::Int64 || config.valueType == ValueType::Pointer;
        const bool literal = integer || config.valueType == ValueType::String || config.valueType == ValueType::UnicodeString ||
            config.valueType == ValueType::ByteArray || config.valueType == ValueType::Binary;
        if (takesValue && literal && !valueStr) { fprintf(stderr, "scan: this comparison needs --value\n"); return 1; }
        if (takesValue && integer && compare == ScanCompare::Between && !value2Str) {
            fprintf(stderr, "scan: between needs --value2\n"); return 1;
        }
    }

    LinuxProcessHandle proc(pid);
    if (auto problem = ce::memoryAccessProblem(proc)) {
        fprintf(stderr, "scan: %s\n", problem->c_str());
        return 1;
    }
    if (codec.active()) {
        // Obfuscated values: search for the ENCODED needle so the user scans by the
        // logical value the game displays. Only exact integer scans make sense (a
        // non-order-preserving codec like xor breaks changed/increased/decreased).
        const bool intType =
            config.valueType == ValueType::Byte  || config.valueType == ValueType::Int16 ||
            config.valueType == ValueType::Int32 || config.valueType == ValueType::Int64 ||
            config.valueType == ValueType::Pointer;
        if (config.compareType != ScanCompare::Exact || !intType || !valueStr) {
            fprintf(stderr, "--codec applies to exact integer scans only "
                            "(byte/i16/i32/i64/pointer, --compare exact, with --value)\n");
            return 1;
        }
        const int wbytes = config.valueType==ValueType::Pointer
            ? (config.pointerWidth ? config.pointerWidth : proc.targetDescription().program.pointerWidth)
            : static_cast<int>(typeSize(config.valueType));
        if (wbytes!=1 && wbytes!=2 && wbytes!=4 && wbytes!=8) {
            fprintf(stderr,"Pointer width is unknown; use --pointer-width 4 or 8\n");return 1;
        }
        const uint64_t stored =
            codec.encode(static_cast<uint64_t>(config.intValue), wbytes);
        config.intValue = static_cast<int64_t>(stored);
        printf("scanning for %s-encoded value (stored bytes = 0x%llx)\n",
               codec.describe().c_str(), (unsigned long long)(stored & ce::ValueCodec::maskFor(wbytes)));
    }

    if (roundingStr) {
        config.roundingType = parseRounding(roundingStr);
        if (config.roundingType<0) {fprintf(stderr,"Invalid scan rounding mode\n");return 1;}
    }
    if (toleranceStr) {
        ScanConfig tolerance;
        if (!tolerance.parseFloatingValues(toleranceStr) || !std::isfinite(tolerance.floatValue) || tolerance.floatValue<0) {
            fprintf(stderr,"Scan tolerance must be a finite nonnegative number\n");return 1;
        }
        config.floatTolerance=tolerance.floatValue;
    }

    MemoryScanner scanner;

    try {
        std::unique_ptr<ScanResult> result;
        if (previousDir) {
            // Opening a directory without results would create an empty one.
            const std::filesystem::path previousPath(previousDir);
            if (!std::filesystem::exists(previousPath / "shards.txt") && !std::filesystem::exists(previousPath / "offsets.bin")) {
                fprintf(stderr, "No scan results in %s\n", previousDir);
                return 1;
            }
            if (auto meta = readScanMeta(previousPath)) {
                if (meta->second != processIdentity(pid)) {
                    fprintf(stderr, "The results in %s are from another process\n", previousDir);
                    return 1;
                }
                if (meta->first != static_cast<int>(config.valueType)) {
                    if (typeGiven) {
                        fprintf(stderr, "The results in %s are %s values, not %s\n", previousDir,
                                ce::valueTypeName(static_cast<ValueType>(meta->first)), ce::valueTypeName(config.valueType));
                        return 1;
                    }
                    fprintf(stderr, "The results in %s are %s values: pass the same --type\n", previousDir,
                            ce::valueTypeName(static_cast<ValueType>(meta->first)));
                    return 1;
                }
            }
            ScanResult previous{previousPath};
            printf("Next scan on %zu previous results...\n",previous.count());
            result=std::make_unique<ScanResult>(scanner.nextScan(proc,config,previous));
        } else {
            // A first scan has nothing to compare with: "increased" etc. would
            // silently compare against 0 and report every non-zero value.
            const auto c = config.compareType;
            if (c != ScanCompare::Exact && c != ScanCompare::Greater && c != ScanCompare::Less &&
                c != ScanCompare::Between && c != ScanCompare::Unknown) {
                fprintf(stderr, "This comparison needs the previous scan: pass --previous <dir>\n");
                return 1;
            }
            printf("Scanning PID %d...\n",pid);
            result=std::make_unique<ScanResult>(scanner.firstScan(proc,config));
        }
        if (result->hasWriteError()) {
            fprintf(stderr,"Incomplete scan result files%s%s\n",result->writeErrorReason().empty() ? "" : ": ",
                    result->writeErrorReason().c_str());
            return 1;
        }
        result->keepFiles();   // for a later --previous scan
        writeScanMeta(result->directory(), config.valueType, pid);
        printf("Found: %zu results\nResults: %s\n",result->count(),result->directory().c_str());
        const size_t size=result->valueSize();
        std::vector<uint8_t> value(size);
        const size_t show=std::min(result->count(),size_t(20));
        for (size_t i=0;i<show;++i) {
            result->value(i,value.data(),size);
            const size_t shownSize=result->hasAllTypeCandidates() ? result->allTypeValueSize(i) : size;
            printf("  0x%lx = ",static_cast<unsigned long>(result->address(i)));
            ValueIoOptions display;display.byteOrder=result->byteOrder();
            display.pointerWidth=result->pointerWidth();display.size=shownSize;display.encoding=config.stringEncoding;
            auto text=decodeTypedValue(config.valueType,{value.data(),shownSize},display);
            if (text) printf("%s",text->c_str());
            else for (size_t j=0;j<shownSize;++j) printf("%02x",value[j]);
            puts("");
        }
        if (result->count()>show) printf("  ... and %zu more\n",result->count()-show);
    } catch (const std::exception& error) {
        fprintf(stderr,"Scan: %s\n",error.what());return 1;
    }
    return 0;
}

// Guest-scan state (candidates + their last value + region/type) is persisted
// per-pid so a later --next / --changed / --increased / --decreased can narrow it
// (cescan is stateless across invocations; the running pid keeps its region base).
//
// The state lives where only this user can create or read it ($XDG_RUNTIME_DIR,
// else a 0700 directory of our own in /tmp), named with the process's start
// time so a reused PID never picks up an older scan.
static std::string guestStateDir() {
    if (const char* runtime = getenv("XDG_RUNTIME_DIR"); runtime && *runtime == '/') return runtime;
    const std::string dir = "/tmp/cescan-" + std::to_string(getuid());
    (void)mkdir(dir.c_str(), 0700);
    struct stat st{};
    if (lstat(dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 077)) {
        fprintf(stderr, "guest-scan: %s is not a private directory of this user\n", dir.c_str());
        exit(1);
    }
    return dir;
}
static std::string processStartTag(pid_t pid) {
    std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
    std::string line;
    std::getline(stat, line);
    const auto close = line.rfind(')');
    if (close == std::string::npos) return "0";
    std::istringstream fields(line.substr(close + 1));
    std::string field;
    for (int i = 0; i < 20 && (fields >> field); ++i) {}   // field 22: start time
    return field.empty() ? "0" : field;
}
static std::string guestResultPath(pid_t pid) {
    return guestStateDir() + "/cescan-guest-" + std::to_string(pid) + "-" + processStartTag(pid);
}

template <class T> static uint64_t valBits(T v) { uint64_t u = 0; std::memcpy(&u, &v, sizeof(T)); return u; }
template <class T> static T bitsVal(uint64_t u) { T v; std::memcpy(&v, &u, sizeof(T)); return v; }
// A guest value: the whole text must be a number that fits the type (either
// sign for integers, as elsewhere), or nothing.
template <class T> static std::optional<T> parseVal(const char* s) {
    if (!s || !*s) return std::nullopt;
    char* end = nullptr;
    errno = 0;
    if constexpr (std::is_floating_point_v<T>) {
        const double v = strtod(s, &end);
        if (*end || errno == ERANGE) return std::nullopt;
        return static_cast<T>(v);
    } else {
        const bool hex = s[0] == '0' && (s[1] == 'x' || s[1] == 'X');
        const long long v = strtoll(s, &end, hex ? 16 : 10);
        if (*end || errno == ERANGE) return std::nullopt;
        using U = std::make_unsigned_t<T>;
        if (v < static_cast<long long>(std::numeric_limits<T>::min()) ||
            (v > 0 && static_cast<unsigned long long>(v) > std::numeric_limits<U>::max()))
            return std::nullopt;
        return static_cast<T>(v);
    }
}

static bool writeGuestResults(pid_t pid, const ce::TargetProfile::GuestRegion& g, bool be,
                              ValueType vt, const std::vector<std::pair<uint64_t, uint64_t>>& hits) {
    FILE* f = fopen(guestResultPath(pid).c_str(), "w");
    if (!f) { fprintf(stderr, "guest-scan: cannot save the results: %s\n", strerror(errno)); return false; }
    fprintf(f, "GUESTSCAN 2 base %lx size %lx be %d type %d gbase %lx\n",
            (unsigned long)g.base, (unsigned long)g.size, be ? 1 : 0, (int)vt,
            (unsigned long)g.guestBase);
    for (const auto& [a, v] : hits)
        fprintf(f, "%llx %llx\n", (unsigned long long)a, (unsigned long long)v);
    if (fclose(f) != 0) { fprintf(stderr, "guest-scan: cannot save the results\n"); return false; }
    return true;
}

enum class GsOp { ExactFirst, UnknownFirst, ExactNext, Compare };

static std::string guestSnapPath(pid_t pid) { return guestResultPath(pid) + ".snap"; }

static int cmd_guest_scan(pid_t pid, const char* valStr, ValueType vt, bool be, size_t align,
                          GsOp op, ce::GuestCompare cmpOp) {
    LinuxProcessHandle proc(pid);
    if (auto problem = ce::memoryAccessProblem(proc)) {
        fprintf(stderr, "guest-scan: %s\n", problem->c_str());
        return 1;
    }
    ce::TargetProfile::GuestRegion region;
    std::vector<std::pair<uint64_t, uint64_t>> prev;   // (guest addr, value bits)
    std::vector<uint8_t> snapOld;
    bool fromSnapshot = false;

    // Unknown-value first scan: snapshot the whole region, defer picking candidates
    // to the first comparison narrowing.
    if (op == GsOp::UnknownFirst) {
        ce::TargetProfile p = ce::probeTarget(pid);
        if (p.guestCandidates.empty()) {
            fprintf(stderr, "guest-scan: no guest-RAM region for pid %d (recognized emulator?)\n", pid);
            return 1;
        }
        region = p.guestCandidates.front();
        ce::GuestView gv{ &proc, region.base, region.size, be };
        auto bytes = ce::guestReadRegion(gv);
        // Only report a snapshot that was really saved: the next comparison
        // needs it.
        FILE* sf = fopen(guestSnapPath(pid).c_str(), "wb");
        const bool snapSaved = sf && fwrite(bytes.data(), 1, bytes.size(), sf) == bytes.size();
        if (sf && fclose(sf) != 0 && snapSaved) { fprintf(stderr, "guest-scan: cannot save the snapshot\n"); return 1; }
        if (!snapSaved) { fprintf(stderr, "guest-scan: cannot save the snapshot\n"); return 1; }
        FILE* f = fopen(guestResultPath(pid).c_str(), "w");
        if (!f) { fprintf(stderr, "guest-scan: cannot save the scan state\n"); return 1; }
        fprintf(f, "GUESTSCAN 3 base %lx size %lx be %d type %d gbase %lx\n",
                (unsigned long)region.base, (unsigned long)region.size, be ? 1 : 0, (int)vt,
                (unsigned long)region.guestBase);
        if (fclose(f) != 0) { fprintf(stderr, "guest-scan: cannot save the scan state\n"); return 1; }
        printf("snapshot taken: %zu MB of %s guest RAM (%s-endian). Change the value "
               "in-game, then narrow with:\n"
               "  cescan guest-scan %d --changed | --increased | --decreased | --unchanged\n",
               static_cast<size_t>(bytes.size() >> 20), p.emulator.c_str(), be ? "big" : "little", pid);
        return 0;
    }

    if (op != GsOp::ExactFirst) {
        FILE* f = fopen(guestResultPath(pid).c_str(), "r");
        if (!f) { fprintf(stderr, "guest-scan: no prior scan for pid %d\n", pid); return 1; }
        int ver = 0, beI = 0, typeI = 0; unsigned long base = 0, size = 0, gbase = 0;
        if (fscanf(f, "GUESTSCAN %d base %lx size %lx be %d type %d gbase %lx",
                   &ver, &base, &size, &beI, &typeI, &gbase) < 5) {
            fclose(f); fprintf(stderr, "guest-scan: corrupt state file\n"); return 1;
        }
        region.base = base; region.size = size; be = beI != 0; vt = (ValueType)typeI;  // carry over
        region.guestBase = gbase;
        if (ver >= 3) {
            fclose(f);
            if (op != GsOp::Compare) {
                fprintf(stderr, "guest-scan: after --unknown, narrow first with a comparison "
                                "(--changed/--increased/--decreased/--unchanged)\n");
                return 1;
            }
            fromSnapshot = true;
            FILE* sf = fopen(guestSnapPath(pid).c_str(), "rb");
            if (!sf) { fprintf(stderr, "guest-scan: snapshot missing; re-run --unknown\n"); return 1; }
            fseek(sf, 0, SEEK_END); long n = ftell(sf); fseek(sf, 0, SEEK_SET);
            if (n > 0) { snapOld.resize((size_t)n); snapOld.resize(fread(snapOld.data(), 1, (size_t)n, sf)); }
            fclose(sf);
        } else {
            unsigned long long a, v;
            while (fscanf(f, "%llx %llx", &a, &v) == 2) prev.push_back({a, v});
            fclose(f);
        }
    } else {
        ce::TargetProfile p = ce::probeTarget(pid);
        if (p.guestCandidates.empty()) {
            fprintf(stderr, "guest-scan: no guest-RAM region for pid %d (recognized emulator? "
                            "try `cescan info %d`)\n", pid, pid);
            return 1;
        }
        region = p.guestCandidates.front();   // largest, already sorted
    }

    ce::GuestView gv{ &proc, region.base, region.size, be };
    const char* verb = op == GsOp::ExactFirst ? "scanning"
                     : op == GsOp::Compare    ? "compare-scanning" : "next-scanning";
    printf("%s %zu MB guest RAM at host 0x%lx (%s-endian)\n", verb,
           static_cast<size_t>(region.size >> 20), static_cast<unsigned long>(region.base),
           be ? "big" : "little");

    std::vector<uint8_t> liveBytes;
    if (fromSnapshot) liveBytes = ce::guestReadRegion(gv);

    std::vector<std::pair<uint64_t, uint64_t>> result;
    bool badValue = false;
    auto run = [&]<class T>() {
        if (op == GsOp::Compare) {
            if (fromSnapshot) {
                for (const auto& h : ce::guestCompareBuffers<T>(snapOld, liveBytes, be, cmpOp,
                                                                align ? align : sizeof(T)))
                    result.emplace_back(h.first, valBits(h.second));
            } else {
                std::vector<std::pair<uint64_t, T>> pairs;
                pairs.reserve(prev.size());
                for (const auto& [a, v] : prev) pairs.emplace_back(a, bitsVal<T>(v));
                for (const auto& h : ce::guestNextCompare<T>(gv, pairs, cmpOp))
                    result.emplace_back(h.first, valBits(h.second));
            }
        } else {
            const auto parsed = parseVal<T>(valStr);
            if (!parsed) { badValue = true; return; }
            const T val = *parsed;
            const uint64_t vb = valBits(val);
            std::vector<uint64_t> hits;
            if (op == GsOp::ExactFirst) {
                hits = ce::guestScanExact<T>(gv, val, align ? align : sizeof(T));
            } else {
                std::vector<uint64_t> addrs; addrs.reserve(prev.size());
                for (const auto& p : prev) addrs.push_back(p.first);
                hits = ce::guestNextExact<T>(gv, addrs, val);
            }
            for (uint64_t h : hits) result.emplace_back(h, vb);
        }
    };
    switch (vt) {
        case ValueType::Byte:   run.template operator()<int8_t>();  break;
        case ValueType::Int16:  run.template operator()<int16_t>(); break;
        case ValueType::Int32:  run.template operator()<int32_t>(); break;
        case ValueType::Int64:  run.template operator()<int64_t>(); break;
        case ValueType::Float:  run.template operator()<float>();   break;
        case ValueType::Double: run.template operator()<double>();  break;
        default: fprintf(stderr, "guest-scan supports byte/i16/i32/i64/float/double\n"); return 1;
    }
    if (badValue) { fprintf(stderr, "guest-scan: '%s' is not a value of this type\n", valStr ? valStr : ""); return 1; }

    if (fromSnapshot) remove(guestSnapPath(pid).c_str());   // now have an explicit set
    if (!writeGuestResults(pid, region, be, vt, result)) return 1;
    printf("%zu match(es):\n", result.size());
    const size_t shown = std::min<size_t>(result.size(), 200);
    for (size_t i = 0; i < shown; ++i)
        printf("  guest 0x%llx  (host 0x%lx)\n",
               (unsigned long long)(region.guestBase + result[i].first),
               (unsigned long)gv.toHost(result[i].first));
    if (result.size() > shown) printf("  ... (%zu more)\n", result.size() - shown);
    return 0;
}

static int cmd_guest_write(pid_t pid, uint64_t guestAddr, const char* valStr,
                           ValueType vt, bool be, bool typeSet, bool beSet) {
    LinuxProcessHandle proc(pid);
    ce::TargetProfile::GuestRegion region{};
    bool haveRegion = false;
    // Reuse the last scan's region/endian/type so `guest-scan` then `guest-write
    // <addr> <val>` just works; explicit --type/--be override.
    if (FILE* f = fopen(guestResultPath(pid).c_str(), "r")) {
        int ver = 0, beI = 0, typeI = 0; unsigned long base = 0, size = 0, gbase = 0;
        const int fields = fscanf(f, "GUESTSCAN %d base %lx size %lx be %d type %d gbase %lx",
                                  &ver, &base, &size, &beI, &typeI, &gbase);
        if (fields >= 5) {
            region.base = base; region.size = size; haveRegion = true;
            if (fields == 6) region.guestBase = gbase;
            if (!beSet) be = beI != 0;
            if (!typeSet) vt = (ValueType)typeI;
        }
        fclose(f);
    }
    if (!haveRegion) {
        ce::TargetProfile p = ce::probeTarget(pid);
        if (p.guestCandidates.empty()) {
            fprintf(stderr, "guest-write: no guest-RAM region for pid %d (scan first, or "
                            "recognized emulator?)\n", pid);
            return 1;
        }
        region = p.guestCandidates.front();
    }
    // guest-scan prints guest addresses (with the emulator's guest base, such as
    // Dolphin's 0x80000000); the view takes offsets into the region.
    const uint64_t requested = guestAddr;
    if (region.guestBase && guestAddr >= region.guestBase) guestAddr -= region.guestBase;
    ce::GuestView gv{ &proc, region.base, region.size, be };
    bool ok = false, badValue = false;
    auto run = [&]<class T>() {
        const auto value = parseVal<T>(valStr);
        if (!value) { badValue = true; return; }
        ok = gv.write<T>(guestAddr, *value);
    };
    switch (vt) {
        case ValueType::Byte:   run.template operator()<int8_t>();  break;
        case ValueType::Int16:  run.template operator()<int16_t>(); break;
        case ValueType::Int32:  run.template operator()<int32_t>(); break;
        case ValueType::Int64:  run.template operator()<int64_t>(); break;
        case ValueType::Float:  run.template operator()<float>();   break;
        case ValueType::Double: run.template operator()<double>();  break;
        default: fprintf(stderr, "guest-write supports byte/i16/i32/i64/float/double\n"); return 1;
    }
    if (badValue) { fprintf(stderr, "guest-write: '%s' is not a value of this type\n", valStr); return 1; }
    if (ok) printf("wrote %s to guest 0x%llx (host 0x%lx, %s-endian)\n", valStr,
                   (unsigned long long)requested, (unsigned long)gv.toHost(guestAddr), be ? "big" : "little");
    else    fprintf(stderr, "guest-write: failed (guest 0x%llx out of range or unwritable)\n",
                    (unsigned long long)requested);
    return ok ? 0 : 1;
}

// List a process and its descendants (a sandboxed / multi-process app's tree), largest
// RSS first -- the process holding the game state is usually the biggest. Helps pick
// the right renderer/helper of a browser or Electron game.
static int cmd_tree(pid_t root) {
    struct Row { pid_t pid; std::string comm; uint64_t rss; bool sandboxed; };
    auto readRow = [](pid_t p) {
        Row r{ p, {}, 0, ce::isPidNamespaced(p) };
        { std::ifstream f("/proc/" + std::to_string(p) + "/comm"); std::getline(f, r.comm); }
        { std::ifstream f("/proc/" + std::to_string(p) + "/statm"); unsigned long sz = 0, res = 0;
          if (f >> sz >> res) r.rss = (uint64_t)res * (uint64_t)sysconf(_SC_PAGESIZE); }
        return r;
    };
    std::vector<Row> rows;
    rows.push_back(readRow(root));
    for (pid_t d : ce::processDescendants(root)) rows.push_back(readRow(d));
    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) { return a.rss > b.rss; });
    printf("%zu process(es) in the tree of %d (largest RSS first; the game state is "
           "usually in the largest):\n", rows.size(), root);
    for (const auto& r : rows)
        printf("  %8d  %6llu MB  %s%s\n", r.pid, (unsigned long long)(r.rss >> 20),
               r.comm.c_str(), r.sandboxed ? "  [sandboxed]" : "");
    return 0;
}

static int cmd_info(pid_t pid) {
    ce::TargetProfile p = ce::probeTarget(pid);
    if (!p.valid) { fprintf(stderr, "pid %d: not inspectable (gone, or permission)\n", pid); return 1; }
    printf("pid:      %d\n", pid);
    printf("summary:  %s\n", p.summary().c_str());
    printf("arch:     %s\n", p.archName().c_str());
    printf("wine:     %s\n", p.wine ? "yes" : "no");
    LinuxProcessHandle proc(pid);
    auto target = proc.targetDescription();
    printf("host-abi: %s\n", ce::targetAbiName(target.host.abi));
    if (target.pendingRecovery) printf("recovery: pending syscall restoration/cleanup\n");
    printf("program:  %s (%s, %u-byte pointers, %s)\n",
        ce::cpuArchitectureName(target.program.architecture), ce::targetAbiName(target.program.abi),
        unsigned(target.program.pointerWidth), ce::byteOrderName(target.program.byteOrder));
    printf("\ncapabilities (backend availability; permissions checked at use):\n");
    for (const auto& c : ce::targetCapabilities(target))
        printf("  %-27s %-11s %s\n", ce::targetFeatureName(c.feature),
               ce::capabilityStateName(c.state), c.reason.c_str());
    if (p.tracerPid)      printf("tracer:   %d (already being traced)\n", p.tracerPid);
    if (p.seccomp)        printf("seccomp:  filter active\n");
    if (p.pidNamespaced)  printf("sandbox:  PID namespace (Flatpak/Snap/container)\n");
    if (!p.emulator.empty()) printf("emulator: %s\n", p.emulator.c_str());
    for (const auto& g : p.guestCandidates)
        printf("guest-ram:0x%lx (%zu MB)\n", (unsigned long)g.base, g.size >> 20);
    for (const auto& r : p.runtimes) printf("runtime:  %s\n", r.c_str());
    if (!p.notes.empty()) {
        printf("\nnotes:\n");
        for (const auto& n : p.notes) printf("  - %s\n", n.c_str());
    }
    return 0;
}

// A name filter (substring) lists every match; otherwise the first 200, or
// all of them with --all.
static int cmd_symbols(pid_t pid, const std::string& filter, bool all) {
    LinuxProcessHandle proc(pid);
    SymbolResolver resolver;
    resolver.loadProcess(proc);
    printf("%-18s  %-8s  %-30s  %s\n", "ADDRESS", "SIZE", "NAME", "MODULE");
    size_t shown = 0, matched = 0;
    const bool capped = filter.empty() && !all;
    for (auto& s : resolver.symbols()) {
        if (s.address == 0 || (!filter.empty() && s.name.find(filter) == std::string::npos)) continue;
        ++matched;
        if (capped && shown >= 200) continue;
        printf("%018lx  %8zu  %-30s  %s\n", s.address, s.size, s.name.c_str(), s.module.c_str());
        ++shown;
    }
    if (shown < matched) printf("... and %zu more (filter by name or pass --all)\n", matched - shown);
    if (!filter.empty()) printf("\n%zu of %zu symbols match \"%s\"\n", matched, resolver.count(), filter.c_str());
    else printf("\n%zu symbols loaded\n", resolver.count());
    return 0;
}

// pointermap save <pid> <addr> <file>: snapshot the process's pointers with the
// value's address. pointermap compare <paths> <map>...: keep the saved paths
// (Pointer Scanner > Save...) that reach their target in every map.
static int cmd_pointermap(int argc, char** argv) {
    if (argc >= 6 && !strcmp(argv[2], "save")) {
        const pid_t pid = parsePid(argv[3]);
        LinuxProcessHandle proc(pid);
        if (auto problem = ce::memoryAccessProblem(proc)) { fprintf(stderr, "pointermap: %s\n", problem->c_str()); return 1; }
        PointerScanConfig config;
        config.targetAddress = parseAddress(argv[3], argv[4]);
        const PointerMap map = buildPointerMap(proc, config);
        std::string error;
        if (!savePointerMapWithTarget(map, config.targetAddress, argv[5], &error)) { fprintf(stderr, "pointermap: %s\n", error.c_str()); return 1; }
        printf("Saved %zu pointers with target 0x%lx to %s\n", map.size(), (unsigned long)config.targetAddress, argv[5]);
        return 0;
    }
    if (argc >= 5 && !strcmp(argv[2], "compare")) {
        std::string error;
        auto paths = loadPointerPaths(argv[3], &error);
        if (!error.empty()) { fprintf(stderr, "pointermap: %s\n", error.c_str()); return 1; }
        std::vector<std::pair<std::string, uintptr_t>> maps;
        for (int i = 4; i < argc; ++i) maps.emplace_back(argv[i], 0);
        const size_t before = paths.size();
        paths = keepPathsInSavedMaps(std::move(paths), maps, &error);
        if (!error.empty()) { fprintf(stderr, "pointermap: %s\n", error.c_str()); return 1; }
        printf("Kept %zu of %zu paths (they reach the target in all %zu maps):\n", paths.size(), before, maps.size());
        for (const auto& path : paths) printf("  %s\n", path.toString().c_str());
        return 0;
    }
    if (argc >= 5 && !strcmp(argv[2], "repair")) {
        // pointermap repair <pid> <module+offset> <off>... [--value <v> --type <t>] [--window <KiB>] [--map <file.pmap>]...
        const char* target = argv[3];
        const pid_t pid = parsePid(target);
        PointerPath broken;
        std::string base = argv[4];
        const auto plus = base.rfind('+');
        if (plus == std::string::npos || plus == 0) { fprintf(stderr, "pointermap repair: the base must be module+offset\n"); return 1; }
        broken.module = base.substr(0, plus);
        char* end = nullptr;
        errno = 0;
        broken.baseOffset = std::strtoull(base.c_str() + plus + 1, &end, 16);
        if (errno || *end) { fprintf(stderr, "pointermap repair: bad offset in '%s'\n", argv[4]); return 1; }
        const char *value = nullptr, *type = "i32";
        std::vector<std::pair<std::string, uintptr_t>> mapFiles;
        PointerRepairOptions options;
        for (int i = 5; i < argc; ++i) {
            const bool more = i + 1 < argc;
            if (!strcmp(argv[i], "--value") && more) value = argv[++i];
            else if (!strcmp(argv[i], "--type") && more) type = argv[++i];
            else if (!strcmp(argv[i], "--window") && more) options.window = uintptr_t(parseUInt(argv[++i], "window (KiB)", 1u << 22)) << 10;
            else if (!strcmp(argv[i], "--map") && more) mapFiles.emplace_back(argv[++i], 0);
            else if (argv[i][0] != '-' || (argv[i][1] >= '0' && argv[i][1] <= '9')) {
                errno = 0;
                const long long offset = std::strtoll(argv[i], &end, 16);
                if (errno || *end || offset < INT32_MIN || offset > INT32_MAX) { fprintf(stderr, "pointermap repair: bad offset '%s'\n", argv[i]); return 1; }
                broken.offsets.push_back(static_cast<int32_t>(offset));
            } else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
        }
        if (broken.offsets.empty()) { fprintf(stderr, "pointermap repair: give the path's offsets after the base\n"); return 1; }
        LinuxProcessHandle proc(pid);
        if (auto problem = ce::memoryAccessProblem(proc)) { fprintf(stderr, "pointermap: %s\n", problem->c_str()); return 1; }
        // A value the record should show: a candidate whose end holds it comes first.
        std::vector<uint8_t> expected;
        if (value) {
            ValueIoOptions io;
            io.pointerWidth = proc.pointerWidth();
            auto bytes = encodeTypedValue(parseType(type), value, io);
            if (!bytes) { fprintf(stderr, "pointermap repair: %s\n", bytes.error().c_str()); return 1; }
            expected = *bytes;
            options.plausible = [&](uintptr_t address) {
                std::vector<uint8_t> now(expected.size());
                auto read = proc.read(address, now.data(), now.size());
                return read && *read == now.size() && now == expected;
            };
        }
        std::vector<PointerMap> sessions;
        std::vector<std::pair<const PointerMap*, uintptr_t>> sessionRefs;
        sessions.reserve(mapFiles.size());
        for (const auto& [file, unused] : mapFiles) {
            std::string error;
            sessions.push_back(PointerMap::load(file, &error));
            const uintptr_t sessionTarget = savedPointerMapTarget(file);
            if (!error.empty() || !sessionTarget) { fprintf(stderr, "pointermap repair: %s: %s\n", file.c_str(), error.empty() ? "no .target beside it" : error.c_str()); return 1; }
            sessionRefs.emplace_back(&sessions.back(), sessionTarget);
        }
        printf("Reading the game's pointers...\n");
        PointerScanConfig config;
        const PointerMap map = buildPointerMap(proc, config);
        const auto found = findShiftedPointerPaths(map, broken, sessionRefs, options);
        printf("%s: %zu candidate%s with the same offsets near the old base:\n", broken.toString().c_str(), found.size(), found.size() == 1 ? "" : "s");
        for (const auto& candidate : found) {
            printf("  %s  -> 0x%lx  (base %+lld", candidate.path.toString().c_str(), (unsigned long)candidate.address,
                   (long long)candidate.baseShift);
            if (value) printf(candidate.plausible ? ", holds %s" : ", not %s", value);
            if (!sessionRefs.empty()) printf(", %zu of %zu sessions", candidate.sessions, sessionRefs.size());
            printf(")\n");
        }
        if (found.empty()) { fprintf(stderr, "pointermap repair: nothing found; widen --window or scan for the value again\n"); return 1; }
        return 0;
    }
    fprintf(stderr, "Usage: pointermap save <pid> <addr> <file.pmap>\n       pointermap compare <paths-file> <map.pmap>...\n"
                    "       pointermap repair <pid> <module+offset> <off>... [--value <v> [--type <t>]] [--window <KiB>] [--map <file.pmap>]...\n");
    return 1;
}

static int cmd_pointerscan(pid_t pid, uintptr_t target, int depth, int maxOffset, bool staticOnly = true) {
    LinuxProcessHandle proc(pid);
    PointerScanner scanner;
    PointerScanConfig config;
    config.targetAddress = target;
    config.maxDepth = depth;
    config.maxOffset = maxOffset;
    config.staticOnly = staticOnly;   // --all: paths from any address (a JIT runtime's heap objects)

    // An unreadable target yields no paths: say so, do not report 0 found.
    if (auto problem = ce::memoryAccessProblem(proc)) {
        fprintf(stderr, "pointerscan: %s\n", problem->c_str());
        return 1;
    }
    printf("Pointer scan: PID %d, target 0x%lx, depth %d, offset %d\n", pid, target, depth, maxOffset);
    printf("Building reverse pointer map...\n");

    auto results = scanner.scan(proc, config);
    sortPointerPaths(results, PointerSortKey::Depth);   // the 50 shown are the shortest
    printf("Found %zu pointer paths:\n\n", results.size());
    switch (scanner.limitReached()) {
        case ce::PointerScanLimit::Results:
            printf("  (the path limit was reached: longer paths may be missing; lower depth or offset)\n\n");
            break;
        case ce::PointerScanLimit::Work:
            printf("  (the work limit was reached: longer paths may be missing; lower depth or offset)\n\n");
            break;
        case ce::PointerScanLimit::MapEntries:
            printf("  (memory held more pointer-like values than the scan keeps: some paths may be missing)\n\n");
            break;
        case ce::PointerScanLimit::None:
            break;
    }
    if (scanner.mapTruncated() && scanner.limitReached() != ce::PointerScanLimit::MapEntries)
        printf("  (memory also held more pointer-like values than the scan keeps)\n\n");

    const auto modules = proc.modules();   // one maps parse for every row
    for (size_t i = 0; i < std::min(results.size(), size_t(50)); ++i) {
        auto& p = results[i];
        auto current = PointerScanner::dereference(proc, modules, p);
        printf("  %s", p.toString().c_str());
        if (current) printf("  -> 0x%lx", current);
        printf("\n");
    }
    if (results.size() > 50) printf("  ... and %zu more\n", results.size() - 50);
    return 0;
}


// wolfce-cli luajit <pid> [table] [--set name value]: a LuaJIT state's globals
// or one of its tables (analysis/luajit_reader).
static int cmd_luajit(int argc, char** argv) {
    // argv[0] is "luajit", argv[1] the pid.
    if (argc < 2) { fprintf(stderr, "usage: wolfce-cli luajit <pid> [table] [--set <name> <value>]\n"); return 1; }
    LinuxProcessHandle proc(parsePid(argv[1]));
    std::string path;
    const char* setName = nullptr;
    const char* setValue = nullptr;
    for (int i = 2; i < argc; ++i) {
        if (!strcmp(argv[i], "--set") && i + 2 < argc) { setName = argv[i + 1]; setValue = argv[i + 2]; i += 2; }
        else if (argv[i][0] == '-') { fprintf(stderr, "luajit: unknown option %s\n", argv[i]); return 1; }
        else path = argv[i];
    }
    const auto states = findLuaJitStates(proc);
    if (states.empty()) { fprintf(stderr, "luajit: no LuaJIT state found in this process (LÖVE, Defold and other LuaJIT games)\n"); return 2; }
    const auto& state = states.front();
    auto table = luaTableAt(proc, state, path);
    if (!table) { fprintf(stderr, "luajit: no table at %s (names are case-sensitive; list the globals without a table)\n", path.c_str()); return 2; }
    const auto variables = luaTableVariables(proc, state, *table);
    if (setName) {
        for (const auto& v : variables) {
            if (v.name != setName) continue;
            if (!v.valueAddress) { fprintf(stderr, "luajit: %s is a %s; only numbers and booleans change in place\n", setName, v.type.c_str()); return 2; }
            if (auto done = writeLuaValue(proc, v.valueAddress, setValue); !done) { fprintf(stderr, "luajit: %s\n", done.error().c_str()); return 2; }
            printf("%s = %s\n", setName, setValue);
            return 0;
        }
        fprintf(stderr, "luajit: no %s in %s\n", setName, path.empty() ? "the globals" : path.c_str());
        return 2;
    }
    printf("%s: %zu entries (LuaJIT state 0x%lx, %zu state(s))\n", path.empty() ? "globals" : path.c_str(), variables.size(),
           (unsigned long)state.mainThread, states.size());
    for (const auto& v : variables) {
        printf("  %-32s %-10s %s", v.name.c_str(), v.type.c_str(), v.value.c_str());
        if (v.valueAddress) printf("  (at 0x%lx)", (unsigned long)v.valueAddress);
        printf("\n");
    }
    return 0;
}

// wolfce-cli python <pid> [module]: the modules of a CPython 3 interpreter
// (a Ren'Py game: "store"), or one module's variables (analysis/python_reader).
static int cmd_python(int argc, char** argv) {
    // argv[0] is "python", argv[1] the pid.
    if (argc < 2) { fprintf(stderr, "usage: wolfce-cli python <pid> [module] [--set <name> <value>]\n"); return 1; }
    const char* setName = nullptr;
    const char* setValue = nullptr;
    if (argc >= 6 && !strcmp(argv[3], "--set")) { setName = argv[4]; setValue = argv[5]; }
    else if (argc > 3) { fprintf(stderr, "python: unknown option %s (--set <name> <value>)\n", argv[3]); return 1; }
    LinuxProcessHandle proc(parsePid(argv[1]));
    auto runtime = findPythonRuntime(proc);
    if (!runtime) { fprintf(stderr, "python: no Python interpreter found in this process (Ren'Py 8 and 7, Python 3 and 2.7 games)\n"); return 2; }
    const auto modules = pythonModules(proc, *runtime);
    if (argc < 3) {
        printf("%zu modules (Python %s):\n", modules.size(), runtime->strData == 40 ? "3.12 or later" : "3.11 or earlier");
        for (const auto& m : modules) printf("  %-40s 0x%lx\n", m.name.c_str(), (unsigned long)m.dict);
        return 0;
    }
    for (const auto& m : modules) {
        if (m.name != argv[2]) continue;
        const auto variables = pythonDictVariables(proc, *runtime, m.dict);
        if (setName) {
            for (const auto& v : variables) {
                if (v.name != setName) continue;
                auto done = writePythonFloat(proc, *runtime, v.object, setValue);
                if (!done) { fprintf(stderr, "python: %s not changed: %s\n", setName, done.error().c_str()); return 2; }
                printf("%s.%s is now %s\n", m.name.c_str(), setName, setValue);
                return 0;
            }
            fprintf(stderr, "python: no %s in %s\n", setName, m.name.c_str());
            return 2;
        }
        printf("%s: %zu variables\n", m.name.c_str(), variables.size());
        for (const auto& v : variables) {
            printf("  %-32s %-10s %s", v.name.c_str(), v.type.c_str(), v.value.c_str());
            if (v.valueAddress) printf("  (double at 0x%lx)", (unsigned long)v.valueAddress);
            printf("\n");
        }
        return 0;
    }
    fprintf(stderr, "python: no module named %s\n", argv[2]);
    return 2;
}

// wolfce-cli godot <pid> [--find <class or name>] [--members <node name, id or 0xaddr>] [--list <count>]
static int cmd_godot(int argc, char** argv) {
    // argv[0] is "godot", argv[1] the pid.
    if (argc < 2) { fprintf(stderr, "usage: wolfce-cli godot <pid> [--find <class or node name>] [--members <node name, id or 0xaddr>] [--list <count>]\n"); return 1; }
    const char* target = argv[1];
    const pid_t pid = parsePid(target);
    const char *find = nullptr, *members = nullptr;
    size_t list = 40;
    for (int i = 2; i < argc; ++i) {
        const bool more = i + 1 < argc;
        if (!strcmp(argv[i], "--find") && more) find = argv[++i];
        else if (!strcmp(argv[i], "--members") && more) members = argv[++i];
        else if (!strcmp(argv[i], "--list") && more) list = static_cast<size_t>(parseUInt(argv[++i], "count", 10000000));
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    LinuxProcessHandle proc(pid);
    GodotFindOptions options;
    options.ranges = unrealModuleRanges(proc);
    auto db = findGodotObjectDb(proc, options);
    if (!db && !options.ranges.empty()) {
        fprintf(stderr, "godot: not in the game module, searching all writable memory\n");
        options.ranges.clear();
        db = findGodotObjectDb(proc, options);
    }
    if (!db) { fprintf(stderr, "godot: no ObjectDB found (Godot 3 and 4 games)\n"); return 1; }
    RttiReader rtti(proc);
    auto objects = godotObjects(proc, *db, rtti);
    auto layout = learnGodotLayout(proc, objects, db->major);
    printf("Godot %d ObjectDB 0x%lx (%s 0x%lx, id at +0x%zx), %zu objects\n", db->major, (unsigned long)db->slotsPointer,
           db->major == 3 ? "buckets" : "slots", (unsigned long)db->slotArray, db->idOffset, objects.size());
    printf("layout: node name +0x%zx, script instance +0x%zx, members +0x%zx\n", layout.nodeName,
           layout.scriptInstance, layout.instanceMembers);
    auto label = [&](const GodotObject& o) {
        std::string text = o.className.empty() ? std::string("?") : o.className;
        if (o.isNode)
            if (auto name = godotNodeName(proc, layout, o.address)) text += " \"" + *name + "\"";
        return text;
    };
    if (members) {
        const GodotObject* chosen = nullptr;
        const bool address = !strncmp(members, "0x", 2);
        const uint64_t number = address ? parseAddress(target, members) : 0;
        char* end = nullptr;
        const unsigned long long id = strtoull(members, &end, 10);
        const bool isId = !address && end && *end == 0 && end != members;
        for (const auto& o : objects) {
            if ((address && o.address == number) || (isId && o.id == id)) { chosen = &o; break; }
            if (!address && !isId && o.isNode) {
                auto name = godotNodeName(proc, layout, o.address);
                if (name && *name == members) { chosen = &o; break; }
            }
        }
        if (!chosen) { fprintf(stderr, "godot: no object '%s'\n", members); return 1; }
        printf("0x%lx  %s  id %llu\n", (unsigned long)chosen->address, label(*chosen).c_str(), (unsigned long long)chosen->id);
        auto vars = godotScriptMembers(proc, layout, chosen->address);
        if (vars.empty()) { fprintf(stderr, "godot: no GDScript variables on this object\n"); return 1; }
        // Array items and Dictionary values follow their variable, indented.
        std::function<void(const GodotMember&, int)> show = [&](const GodotMember& m, int depth) {
            const std::string name = std::string(size_t(depth) * 2, ' ') + m.name;
            printf("  %-24s %-10s 0x%lx  %s\n", name.c_str(), m.typeName.c_str(), (unsigned long)m.address, m.value.c_str());
            for (const auto& e : m.elements) show(e, depth + 1);
        };
        for (const auto& m : vars) show(m, 0);
        return 0;
    }
    size_t shown = 0, matched = 0;
    for (const auto& o : objects) {
        const std::string text = label(o);
        if (find && text.find(find) == std::string::npos) continue;
        ++matched;
        if (shown < list) {
            printf("%7u  0x%lx  %s\n", o.slot, (unsigned long)o.address, text.c_str());
            ++shown;
        }
    }
    if (find && !matched) { fprintf(stderr, "godot: no object matching '%s'\n", find); return 1; }
    if (matched > shown) printf("... %zu more (--list)\n", matched - shown);
    return 0;
}

// wolfce-cli unreal <pid> --names <addr> --objects <addr> [--legacy] [--find <name>|--name <index>|--list <n>|--properties <class>]
static int cmd_unreal(int argc, char** argv) {
    // argv[0] is "unreal", argv[1] the pid.
    if (argc < 2) { fprintf(stderr, "usage: wolfce-cli unreal <pid> --names <addr> --objects <addr> [--legacy] "
                                    "[--find <name> | --name <index> | --list <count> | --properties <class or 0xaddr> | --instances <class> | --search <text>]\n"
                                    "       without --names and --objects, both are found in the game module (--module <name>);\n"
                                    "       --all-memory also searches all writable memory (slow; one Proton game crashed soon after it)\n"); return 1; }
    const char* target = argv[1];
    const pid_t pid = parsePid(target);
    const char *names = nullptr, *objects = nullptr, *find = nullptr, *properties = nullptr, *module = nullptr, *instancesOf = nullptr, *search = nullptr;
    std::optional<uint32_t> nameIndex;
    size_t list = 20;
    bool listGiven = false;
    bool legacy = false;
    bool allMemory = false;
    for (int i = 2; i < argc; ++i) {
        const bool more = i + 1 < argc;
        if (!strcmp(argv[i], "--names") && more) names = argv[++i];
        else if (!strcmp(argv[i], "--objects") && more) objects = argv[++i];
        else if (!strcmp(argv[i], "--find") && more) find = argv[++i];
        else if (!strcmp(argv[i], "--search") && more) search = argv[++i];
        else if (!strcmp(argv[i], "--properties") && more) properties = argv[++i];
        else if (!strcmp(argv[i], "--module") && more) module = argv[++i];
        else if (!strcmp(argv[i], "--instances") && more) instancesOf = argv[++i];
        else if (!strcmp(argv[i], "--name") && more) nameIndex = static_cast<uint32_t>(parseUInt(argv[++i], "name index", UINT32_MAX));
        else if (!strcmp(argv[i], "--list") && more) { list = static_cast<size_t>(parseUInt(argv[++i], "count", 10000000)); listGiven = true; }   // big games pass 100,000 objects
        else if (!strcmp(argv[i], "--legacy")) legacy = true;
        else if (!strcmp(argv[i], "--all-memory")) allMemory = true;
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    LinuxProcessHandle proc(pid);
    uintptr_t namesAddress = 0, objectsAddress = 0;
    UnrealLayout layout = legacy ? UnrealLayout::nameArray() : UnrealLayout::namePool();
    if (!names && !objects) {
        // Neither given: look for both in the game module's data and the
        // anonymous memory right after it (its .bss).
        UnrealFindOptions options;
        options.ranges = unrealModuleRanges(proc, module);
        // No module found: empty ranges would mean all writable memory.
        std::optional<UnrealGlobals> found;
        if (!options.ranges.empty() || allMemory) found = findUnrealGlobals(proc, options);
        if (!found && !options.ranges.empty() && allMemory) {
            // Not in the module's image: the tables may sit in memory the
            // loader mapped elsewhere (Wine places some sections apart).
            fprintf(stderr, "unreal: not in the game module, searching all writable memory\n");
            options.ranges.clear();
            found = findUnrealGlobals(proc, options);
        }
        if (!found) {
            fprintf(stderr, "unreal: no GNames and GObjects found; pass --names and --objects (and --legacy before UE 4.23)%s\n",
                    allMemory ? "" : ", or --all-memory to search all writable memory");
            return 1;
        }
        auto version = unrealEngineVersion(proc, unrealModuleRanges(proc, module));
        auto era = refineUnrealLayout(proc, *found, version);
        namesAddress = found->names;
        objectsAddress = found->objects;
        layout = found->layout;
        printf("GNames 0x%lx (%s), GObjects 0x%lx\n", (unsigned long)namesAddress,
               layout.names == UnrealNameTable::NamePool ? "FNamePool" : "TNameEntryArray", (unsigned long)objectsAddress);
        if (version) printf("engine %s\n", version->c_str());
        else if (const auto program = ce::gameProgram(proc.modules()); program && !program->path.empty()) {
            // No branch name in memory (a game built from a release, as Robocop): the program's version resource.
            if (const std::string named = ce::unrealVersionOf(ce::parsePEVersionStrings(program->path)); !named.empty())
                printf("engine %s (from the program's version resource)\n", named.c_str());
        }
        if (era) printf("layout %s\n", era->c_str());
    } else if (!names || (!objects && !nameIndex)) {
        fprintf(stderr, "unreal: --names is needed, and --objects unless only --name is asked (or neither, to find both)\n");
        return 1;
    } else {
        namesAddress = parseAddress(target, names);
        objectsAddress = objects ? parseAddress(target, objects) : 0;
        if (objectsAddress) {   // fit the UStruct offsets to the game, as a found pair is
            UnrealGlobals given{namesAddress, objectsAddress, layout, 0};
            if (auto era = refineUnrealLayout(proc, given)) { layout = given.layout; printf("layout %s\n", era->c_str()); }
        }
    }
    UnrealReader reader(proc, namesAddress, objectsAddress, layout);
    if (nameIndex) {
        auto text = reader.name(*nameIndex);
        if (!text) { fprintf(stderr, "unreal: name %u cannot be read at 0x%lx; check --names (and --legacy)\n",
                             *nameIndex, (unsigned long)namesAddress); return 1; }
        printf("%u %s\n", *nameIndex, text->c_str());
        return 0;
    }
    auto count = reader.objectCount();
    if (!count) { fprintf(stderr, "unreal: no object count at 0x%lx; check --objects\n", (unsigned long)objectsAddress); return 1; }
    printf("objects: %d\n", *count);
    // A class (or script struct) by name, full name or 0x address; by name, one
    // whose own class is Class or ScriptStruct is preferred.
    auto classNamed = [&](const char* text) -> uintptr_t {
        if (!strncmp(text, "0x", 2)) return parseAddress(target, text);
        auto found = reader.findObjects(text, 50);
        for (const auto& item : found)
            if (item.className == "Class" || item.className == "ScriptStruct") return item.address;
        return found.empty() ? 0 : found.front().address;
    };
    if (instancesOf) {
        const uintptr_t classAddress = classNamed(instancesOf);
        if (!classAddress) { fprintf(stderr, "unreal: no class named '%s'\n", instancesOf); return 1; }
        // --list sets how many (64 unless given).
        auto live = reader.instances(classAddress, listGiven ? list : 64);
        for (const auto& item : live) printf("0x%lx  %s\n", (unsigned long)item.address, item.fullName().c_str());
        printf("%zu live object(s)\n", live.size());
        return 0;
    }
    if (properties) {
        const uintptr_t structAddress = classNamed(properties);
        if (!structAddress) { fprintf(stderr, "unreal: no class named '%s'\n", properties); return 1; }
        auto list = reader.properties(structAddress);
        if (list.empty()) { fprintf(stderr, "unreal: no readable property at 0x%lx (is it a class or struct?)\n",
                                    (unsigned long)structAddress); return 1; }
        for (const auto& property : list) {
            const char* type = property.type.c_str();
            if (property.bit >= 0)
                printf("0x%04x bit %d  %-18s %s.%s", property.offset, property.bit, type, property.owner.c_str(), property.name.c_str());
            else
                printf("0x%04x        %-18s %s.%s", property.offset, type, property.owner.c_str(), property.name.c_str());
            if (property.arrayDim > 1) printf("[%d]", property.arrayDim);
            printf("  (%d bytes)", property.elementSize * property.arrayDim);
            if (!property.inner.empty() || !property.target.empty())
                printf("  -> %s", property.displayType().c_str());   // what it points to or holds: "Actor*", "TArray<ItemSlot>"
            printf("\n");
        }
        return 0;
    }
    if (search) {
        // Classes and structs whose name contains the text (--list for more than 50).
        auto found = reader.searchClasses(search, listGiven ? list : 50);
        for (const auto& item : found) printf("0x%lx  %s\n", (unsigned long)item.address, item.fullName().c_str());
        printf("%zu class(es)\n", found.size());
        return 0;
    }
    if (find) {
        auto found = reader.findObjects(find, 50);
        for (const auto& item : found) printf("0x%lx  %s\n", (unsigned long)item.address, item.fullName().c_str());
        if (found.empty()) { fprintf(stderr, "unreal: no object named '%s'\n", find); return 1; }
        return 0;
    }
    size_t shown = 0, unreadable = 0;
    for (int32_t index = 0; index < *count && shown < list; ++index) {
        auto address = reader.objectAt(index);
        if (!address || !*address) continue;
        auto item = reader.object(*address);
        if (!item) { ++unreadable; continue; }
        printf("%7d  0x%lx  %s\n", index, (unsigned long)item->address, item->fullName().c_str());
        ++shown;
    }
    if (!shown) { fprintf(stderr, "unreal: no readable object; check --names, --objects and --legacy\n"); return 1; }
    if (unreadable) printf("(%zu slots without a readable object skipped)\n", unreadable);
    return 0;
}

// wolfce-cli rtti <pid> <address>... [--fields <bytes>]: the C++ class of each
// object from its RTTI, and with --fields the class of every object its
// pointer-sized fields point to (a first look at a structure).
static void printLikelyPlayerClasses(const std::vector<ce::RttiClass>& all);
static int cmd_rtti(const char* target, int argc, char** argv) {
    std::vector<uintptr_t> addresses;
    size_t fields = 0, limit = 0;
    bool classes = false;
    const char *filter = nullptr, *objectsOf = nullptr, *module = nullptr, *valueText = nullptr, *valueType = nullptr, *valueWas = nullptr;
    for (int i = 0; i < argc; ++i) {
        if (!strcmp(argv[i], "--fields") && i + 1 < argc) fields = static_cast<size_t>(parseUInt(argv[++i], "bytes", 0x10000));
        else if (!strcmp(argv[i], "--classes")) { classes = true; if (i + 1 < argc && argv[i + 1][0] != '-') filter = argv[++i]; }
        else if (!strcmp(argv[i], "--objects") && i + 1 < argc) objectsOf = argv[++i];
        else if (!strcmp(argv[i], "--value") && i + 2 < argc) { objectsOf = argv[++i]; valueText = argv[++i]; }
        else if (!strcmp(argv[i], "--was") && i + 1 < argc) valueWas = argv[++i];
        else if (!strcmp(argv[i], "--type") && i + 1 < argc) valueType = argv[++i];
        else if (!strcmp(argv[i], "--module") && i + 1 < argc) module = argv[++i];
        else if (!strcmp(argv[i], "--limit") && i + 1 < argc) limit = static_cast<size_t>(parseUInt(argv[++i], "count", 10000000));
        else if (classes || objectsOf) { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
        else addresses.push_back(parseAddress(target, argv[i]));
    }
    if (classes || objectsOf) {
        // The game's classes by name, or the live objects of one: for games
        // without a reflection system (plain C++ with RTTI).
        LinuxProcessHandle proc(parsePid(target));
        const auto ranges = unrealModuleRanges(proc, module);
        if (ranges.empty()) { fprintf(stderr, "rtti: the game's program was not found among its mappings%s\n", module ? "" : " (name it with --module)"); return 1; }
        const auto all = listRttiClasses(proc, ranges);
        if (all.empty()) { fprintf(stderr, "rtti: no classes with RTTI in the program (built without it, or not C++)\n"); return 1; }
        auto lower = [](std::string text) { std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return char(std::tolower(c)); }); return text; };
        if (classes) {
            const std::string want = filter ? lower(filter) : std::string();
            const size_t most = limit ? limit : (filter ? 200 : 40);
            size_t shown = 0, matching = 0;
            // With a text, the shortest names first: "CS::PlayerIns" before
            // the templates that only mention it.
            std::vector<const RttiClass*> ordered;
            for (const auto& cls : all)
                if (want.empty() || lower(cls.name).find(want) != std::string::npos) ordered.push_back(&cls);
            if (!want.empty())
                std::stable_sort(ordered.begin(), ordered.end(), [](const RttiClass* a, const RttiClass* b) { return a->name.size() < b->name.size(); });
            if (want.empty()) printLikelyPlayerClasses(all);
            for (const RttiClass* entry : ordered) {
                const RttiClass& cls = *entry;
                if (++matching > most) continue;
                printf("0x%lx  %.160s%s", (unsigned long)cls.vtable, cls.name.c_str(), cls.name.size() > 160 ? "..." : "");
                for (size_t i = 0; i < cls.bases.size() && i < 4; ++i) printf("%s%s", i ? ", " : " : ", cls.bases[i].c_str());
                printf("\n");
                ++shown;
            }
            if (matching > shown) printf("  ... %zu more (narrow with --classes <text>, or --limit <count>)\n", matching - shown);
            printf("(%zu of %zu classes)\n", matching, all.size());
            return matching ? 0 : 1;
        }
        // One class: its exact name, or the only one that contains the text.
        const std::string want = lower(objectsOf);
        std::vector<const RttiClass*> matches;
        for (const auto& cls : all) if (lower(cls.name) == want) matches.push_back(&cls);
        if (matches.empty()) for (const auto& cls : all) if (lower(cls.name).find(want) != std::string::npos) matches.push_back(&cls);
        if (matches.empty()) { fprintf(stderr, "rtti: no class named %s (see --classes)\n", objectsOf); return 1; }
        if (matches.size() > 1) {
            fprintf(stderr, "rtti: %zu classes contain \"%s\"; give the whole name:\n", matches.size(), objectsOf);
            for (size_t i = 0; i < matches.size() && i < 12; ++i) fprintf(stderr, "  %s\n", matches[i]->name.c_str());
            return 1;
        }
        const size_t most = limit ? limit : 50;
        // The class's objects, those the program points to first; when it has
        // none of its own, the objects of the classes built on it.
        const RttiObjectSet set = rttiObjectsOfClass(proc, all, *matches[0], ranges, most);
        const auto& objects = set.objects;
        const auto& statics = set.statics;
        if (valueText) {
            // A number the player sees, looked for inside the class's objects and
            // the objects they point to; each place as a path a table can keep.
            if (valueType && !parseValueType(valueType)) { fprintf(stderr, "rtti: unknown type %s (i32, float, double, i64, i16, byte)\n", valueType); return 1; }
            const RttiValueQuery query = rttiValueQuery(valueText, valueType ? valueType : "");
            if (query.encodings.empty() && !query.roundedFloat) { fprintf(stderr, "rtti: %s is not a number of that type\n", valueText); return 1; }
            if (objects.empty()) { fprintf(stderr, "rtti: no live object of %s now\n", matches[0]->name.c_str()); return 1; }
            const auto hits = findValueInObjects(proc, objects, query.encodings, 0x2000, 0x800, limit ? limit : 60, query.roundedFloat);
            printf("%s: %zu object%s%s searched for %s\n", matches[0]->name.c_str(), objects.size(), objects.size() == 1 ? "" : "s",
                   set.fromDerived ? " of the classes built on it" : "", valueText);
            auto printHits = [&](const std::vector<RttiValueHit>& list) {
            for (const auto& hit : list) {
                // The object's base: where the game points to it, else its address now.
                std::string base;
                for (const auto& pointer : statics)
                    if (pointer.object == hit.object && !pointer.module.empty()) {
                        char text[64];
                        snprintf(text, sizeof text, "+%lX", (unsigned long)pointer.offset);
                        base = "[" + pointer.module + text + "]";
                        break;
                    }
                if (base.empty())
                    for (const auto& path : set.paths)
                        if (path.object == hit.object) { base = "[" + rttiPathText(path) + "]"; break; }
                if (base.empty()) { char text[32]; snprintf(text, sizeof text, "0x%lx", (unsigned long)hit.object); base = text; }
                char path[160];
                if (hit.inner) snprintf(path, sizeof path, "[%s+%X]+%X", base.c_str(), hit.offset, hit.innerOffset);
                else snprintf(path, sizeof path, "%s+%X", base.c_str(), hit.offset);
                printf("  0x%lx  %-6s %s%s%s\n", (unsigned long)hit.address(), hit.type.c_str(), path,
                       hit.inner ? "   in its " : "", hit.inner ? hit.innerClass.c_str() : "");
            }
            };
            printHits(hits);
            printf("(%zu place%s%s. A path in [ ] starts where the game's program points to the object: it stays right after a restart."
                   " Change the value in the game and run this again to see which place follows.)\n",
                   hits.size(), hits.size() == 1 ? "" : "s", hits.size() >= (limit ? limit : 60) ? ", more may exist: --limit <count>" : "");
            // --was <the number before>: the places that hold the change itself. A game
            // may keep what it shows as a base and a change beside it, and then no
            // place goes from the old number to the new one.
            if (valueWas) {
                const auto change = rttiValueChange(valueWas, valueText);
                if (!change) { fprintf(stderr, "rtti: --was %s and %s give no change to look for\n", valueWas, valueText); return 1; }
                const RttiValueQuery changeQuery = rttiValueQuery(*change, valueType ? valueType : "");
                const auto changed = findValueInObjects(proc, objects, changeQuery.encodings, 0x2000, 0x800, limit ? limit : 60, changeQuery.roundedFloat);
                printf("The change from %s to %s is %s; %zu place%s hold%s it:\n", valueWas, valueText, change->c_str(), changed.size(),
                       changed.size() == 1 ? "" : "s", changed.size() == 1 ? "s" : "");
                printHits(changed);
                if (!changed.empty())
                    printf("(If no place above went from %s to %s, the game may keep the value as a base and this change beside it:"
                           " change the value again and see which of these follows the change.)\n", valueWas, valueText);
                return hits.empty() && changed.empty() ? 1 : 0;
            }
            return hits.empty() ? 1 : 0;
        }
        printf("%s  vtable 0x%lx\n", matches[0]->name.c_str(), (unsigned long)matches[0]->vtable);
        if (set.fromDerived) printf("No object of %s itself; the objects of the classes built on it:\n", matches[0]->name.c_str());
        // With each object, where the game itself keeps a pointer to it: the
        // address that is the same after a restart.
        for (size_t at = 0; at < objects.size(); ++at) {
            const uintptr_t object = objects[at];
            printf("  0x%lx", (unsigned long)object);
            if (!set.classNames[at].empty()) printf("  %s", set.classNames[at].c_str());
            size_t shown = 0;
            for (const auto& pointer : statics) {
                if (pointer.object != object || shown >= 4) continue;
                if (pointer.module.empty()) printf("%s0x%lx", shown ? ", " : "   <- ", (unsigned long)pointer.address);
                else printf("%s%s+%lX", shown ? ", " : "   <- ", pointer.module.c_str(), (unsigned long)pointer.offset);
                ++shown;
            }
            // No direct pointer: one step through a holder the program points to.
            for (const auto& path : set.paths) {
                if (path.object != object || shown >= 4) continue;
                printf("%s%s", shown ? ", " : "   <- ", rttiPathText(path).c_str());
                if (!path.holderClass.empty()) printf(" (in its %s)", path.holderClass.c_str());
                ++shown;
            }
            printf("\n");
        }
        if (!statics.empty()) printf("(\"<-\": a place in the program that holds the object's address; it stays the same when the game restarts)\n");
        else if (!set.paths.empty())
            printf("(\"<-\": no place in the program holds the address itself; [place]+offset reads it from an object the program points to,"
                   " which stays right after a restart while the game keeps the same layout)\n");
        printf("(%zu object%s%s)\n", objects.size(), objects.size() == 1 ? "" : "s",
               objects.size() >= most ? ", more may exist: --limit <count>" : "");
        return objects.empty() ? 1 : 0;
    }
    if (addresses.empty()) { fprintf(stderr, "Usage: wolfce-cli rtti <pid> <address>... [--fields <bytes>]\n"
                                             "       wolfce-cli rtti <pid> --classes [text] [--module <name>] [--limit <count>]\n"
                                             "       wolfce-cli rtti <pid> --objects <Class> [--module <name>] [--limit <count>]\n"
                                             "       wolfce-cli rtti <pid> --value <Class> <number> [--was <number before>] [--type i32|float|double|...]\n"); return 1; }
    LinuxProcessHandle proc(parsePid(target));
    RttiReader reader(proc);
    const size_t width = proc.pointerWidth() == 4 ? 4 : 8;
    int missing = 0;
    for (uintptr_t address : addresses) {
        auto cls = reader.classOf(address);
        if (!cls) { printf("0x%lx  (no RTTI: not an object with virtual functions)\n", (unsigned long)address); ++missing; continue; }
        printf("0x%lx  %s", (unsigned long)address, cls->name.c_str());
        for (size_t i = 0; i < cls->bases.size(); ++i) printf("%s%s", i ? ", " : " : ", cls->bases[i].c_str());
        if (cls->offset) printf("  (at +0x%x in the complete object)", cls->offset);
        printf("\n");
        for (size_t at = width; at < fields; at += width) {
            uint64_t value = 0;
            auto read = proc.read(address + at, &value, width);
            if (!read || *read != width || !value) continue;
            if (auto field = reader.classOf(static_cast<uintptr_t>(value)))
                printf("  +0x%04zx -> 0x%lx  %s\n", at, (unsigned long)value, field->name.c_str());
        }
    }
    return missing == static_cast<int>(addresses.size()) ? 1 : 0;
}

static int cmd_deref(pid_t pid, int argc, char** argv) {
    // cescan deref <pid> <module+offset> <off1> <off2> ...
    if (argc < 1) { fprintf(stderr, "Usage: cescan deref <pid> <module+offset> [off1] [off2] ...\n"); return 1; }

    LinuxProcessHandle proc(pid);
    PointerPath path;

    // Hex numbers (offsets may be negative); anything else is an error, not 0.
    auto hexNumber = [](const std::string& text, long long& out) {
        errno = 0;
        char* end = nullptr;
        out = std::strtoll(text.c_str(), &end, 16);
        return !text.empty() && end != text.c_str() && *end == '\0' && errno == 0;
    };
    // Parse module+offset; the last '+' splits, so "libstdc++.so.6+10" works.
    std::string base = argv[0];
    auto plus = base.rfind('+');
    long long number = 0;
    if (plus != std::string::npos && plus > 0) {
        path.module = base.substr(0, plus);
        if (!hexNumber(base.substr(plus + 1), number) || number < 0) {
            fprintf(stderr, "deref: bad offset in '%s'\n", argv[0]);
            return 1;
        }
        path.baseOffset = static_cast<uintptr_t>(number);
    } else {
        path.module = base;
        path.baseOffset = 0;
    }

    // Parse offsets
    for (int i = 1; i < argc; ++i) {
        if (!hexNumber(argv[i], number) || number < INT32_MIN || number > INT32_MAX) {
            fprintf(stderr, "deref: '%s' is not a 32-bit hex offset\n", argv[i]);
            return 1;
        }
        path.offsets.push_back(static_cast<int32_t>(number));
    }

    // Find module base
    auto modules = proc.modules();
    for (auto& m : modules) {
        if (m.name == path.module) { path.moduleBase = m.base; break; }
    }

    auto addr = PointerScanner::dereference(proc, path);
    printf("Path: %s\n", path.toString().c_str());
    printf("Result: 0x%lx\n", addr);
    return addr ? 0 : 1;
}

static int cmd_autoasm(pid_t pid, const char* scriptFile, std::optional<unsigned> disableAfter) {
    // Read script
    std::ifstream f(scriptFile);
    if (!f) { fprintf(stderr, "Cannot open: %s\n", scriptFile); return 1; }
    std::string script((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());

    LinuxProcessHandle proc(pid);
    SymbolResolver resolver; resolver.loadProcess(proc);
    LuaEngine engine; engine.setProcess(&proc); engine.setResolver(&resolver);
    AutoAssembler autoAsm;
    autoAsm.setLuaEvaluator([&](const std::string& chunk) { return engine.evalToString(chunk); });

    printf("Executing script on PID %d...\n", pid);
    auto result = autoAsm.execute(proc, script);

    for (auto& msg : result.log)
        printf("  %s\n", msg.c_str());

    if (result.success) {
        printf("SUCCESS: %zu patches, %zu allocations\n",
            result.disableInfo.originals.size(), result.disableInfo.allocs.size());
    } else {
        printf("FAILED: %s\n", result.error.c_str());
        return 1;
    }
    if (disableAfter) {
        catchStopSignals();   // the script is disabled after the wait, also on a hang-up
        for (unsigned elapsed = 0; elapsed < *disableAfter && !g_freezeStop; ++elapsed) sleep(1);
        for (int sig : kStopSignals) signal(sig, SIG_DFL);
        auto disabled = autoAsm.disable(proc, script, result.disableInfo);
        if (!disabled.success) { fprintf(stderr, "Disable failed: %s\n", disabled.error.c_str()); return 1; }
        printf("Disabled: original bytes restored and allocations released\n");
    }
    return 0;
}

// ── Main ──

// Headless Lua runner: runs the SAME LuaEngine the GUI's Lua console uses, so
// everything the Lua API can do (open process, scan, read/write, address list,
// auto-assemble, breakpoints, speedhack, ...) is scriptable and testable from the
// terminal. Scripts open their target with openProcess(pid) themselves.
//   cescan lua <script.lua>     run a file
//   cescan lua -e "<code>"      run a one-liner
//   cescan lua -                run a script from stdin
//   cescan lua                  interactive REPL
static int cmd_lua(int argc, char** argv) {
    // Declare the list + resolver BEFORE the engine so they outlive its teardown.
    SimpleAddressList addressList;
    SymbolResolver resolver;
    LuaEngine engine;
    engine.setAddressList(&addressList);
    engine.setResolver(&resolver);
    // print()/output arrives one message per call without a trailing newline
    // (the GUI console adds line breaks itself); terminate each line here.
    engine.setOutputCallback([](const std::string& s) {
        std::fputs(s.c_str(), stdout);
        std::fputc('\n', stdout);
    });

    auto report = [](const std::string& err) -> int {
        if (!err.empty()) { std::fprintf(stderr, "lua: %s\n", err.c_str()); return 1; }
        return 0;
    };

    // argv here is offset so argv[0] == "lua".
    if (argc >= 2 && !std::strcmp(argv[1], "-e")) {
        if (argc < 3) { std::fprintf(stderr, "cescan lua -e needs a code string\n"); return 1; }
        return report(engine.execute(argv[2]));
    }
    if (argc >= 2 && std::strcmp(argv[1], "-") != 0) {
        return report(engine.executeFile(argv[1]));       // script file
    }
    if (argc >= 2 && !std::strcmp(argv[1], "-")) {
        std::string code((std::istreambuf_iterator<char>(std::cin)),
                         std::istreambuf_iterator<char>());
        return report(engine.execute(code));              // stdin as a script
    }

    // Interactive REPL: try each line as an expression (so `getCEVersion()` prints
    // its value), falling back to a statement (`x = 5`).
    std::fprintf(stderr, "cescan lua REPL (Ctrl+D to exit)\n");
    std::string line;
    while (true) {
        std::fputs("lua> ", stderr);
        if (!std::getline(std::cin, line)) { std::fputs("\n", stderr); break; }
        if (line.empty()) continue;
        // Run the line once: as an expression when it is one, else as a
        // statement. Retrying after a runtime error would run it twice.
        if (engine.compiles("return " + line)) {
            auto val = engine.evalToString("return " + line);
            if (!val) std::fprintf(stderr, "error: %s\n", val.error().c_str());
            else if (!val->empty()) std::printf("%s\n", val->c_str());
        } else {
            std::string err = engine.execute(line);
            if (!err.empty()) std::fprintf(stderr, "error: %s\n", err.c_str());
        }
    }
    return 0;
}

// Load a table of either format; false with a message on stderr.
static bool loadTableOfAnyFormat(const char* path, ce::CheatTable& table, ce::WceExtras& extras) {
    std::string head;
    {
        std::ifstream f(path, std::ios::binary);
        char buf[4096] = {};
        f.read(buf, sizeof buf);
        head.assign(buf, static_cast<size_t>(f.gcount()));
    }
    std::string error;
    if (ce::looksLikeWce(head) ? !ce::loadWce(path, table, extras, &error) : !table.loadAuto(path)) {
        fprintf(stderr, "Cannot read %s%s%s\n", path, error.empty() ? "" : ": ", error.c_str());
        return false;
    }
    return true;
}

static bool saveTableOfAnyFormat(const std::string& path, const ce::CheatTable& table, const ce::WceExtras& extras) {
    std::string low = path, error;
    for (char& ch : low) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    const bool wce = low.size() > 4 && low.compare(low.size() - 4, 4, ".wce") == 0;
    if (wce ? !ce::saveWce(path, table, extras, &error) : !table.save(path)) {
        fprintf(stderr, "Cannot write %s%s%s\n", path.c_str(), error.empty() ? "" : ": ", error.c_str());
        return false;
    }
    return true;
}

// table-versions TABLE: the scripts a table keeps for other game versions
// (core/script_versions.hpp).
// table-versions TABLE --keep OTHER --label TEXT [--current TEXT] --out FILE:
//   TABLE with OTHER's scripts kept as the versions for the game TEXT names
//   (the Steam and the GOG table of one game become one file).
// table-versions TABLE --for PID [--out FILE]: which scripts fit the running
//   game; with --out, the table with those scripts as its own.
static int cmd_table_versions(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli table-versions <table>\n"
                                    "       wolfce-cli table-versions <table> --keep <other table> --label <its game version> [--current <this table's>] --out <file>\n"
                                    "       wolfce-cli table-versions <table> --for <pid> [--out <file>]\n"); return 1; }
    const char *other = nullptr, *label = nullptr, *current = "", *pidText = nullptr;
    std::string out;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--keep") && i + 1 < argc) other = argv[++i];
        else if (!strcmp(argv[i], "--label") && i + 1 < argc) label = argv[++i];
        else if (!strcmp(argv[i], "--current") && i + 1 < argc) current = argv[++i];
        else if (!strcmp(argv[i], "--for") && i + 1 < argc) pidText = argv[++i];
        else if (!strcmp(argv[i], "--out") && i + 1 < argc) out = argv[++i];
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    ce::CheatTable table;
    ce::WceExtras extras;
    if (!loadTableOfAnyFormat(argv[2], table, extras)) return 2;
    if (other) {
        if (!label || out.empty()) { fprintf(stderr, "table-versions: --keep needs --label <game version> and --out <file>\n"); return 1; }
        ce::CheatTable second;
        ce::WceExtras secondExtras;
        if (!loadTableOfAnyFormat(other, second, secondExtras)) return 2;
        const size_t kept = ce::keepScriptVersions(table, second, label, current);
        if (!kept) { printf("No cheat of %s has another script in %s: nothing was written.\n", argv[2], other); return 1; }
        if (!saveTableOfAnyFormat(out, table, extras)) return 2;
        printf("%zu cheat(s) keep a second script, for %s. Wrote %s\n", kept, label, out.c_str());
        return 0;
    }
    if (pidText) {
        ce::os::LinuxProcessHandle proc(parsePid(pidText));
        const auto switched = ce::chooseScriptVersions(proc, table);
        auto shown = [](const std::string& text) { return text.empty() ? std::string("(no label)") : text; };
        for (const auto& change : switched)
            printf("%-40.40s  %s  ->  %s\n", change.cheat.c_str(), shown(change.from).c_str(), shown(change.to).c_str());
        printf("%zu cheat(s) take another of their scripts for this game.\n", switched.size());
        if (!out.empty() && !switched.empty()) {
            if (!saveTableOfAnyFormat(out, table, extras)) return 2;
            printf("Wrote %s\n", out.c_str());
        }
        return 0;
    }
    fputs(ce::scriptVersionsReport(table).c_str(), stdout);
    return 0;
}

// table-check FILE: what in a cheat table would not work in this build, without
// running any of it (scripting/table_check). Functions that only the GUI has
// (forms and controls) are reported here; the GUI's own check knows them.
// table-game-check PID TABLE [--repair OUT]: the game's build and every pattern
// of the table in it; with --repair, a repaired copy (core/table_repair.hpp).
static int cmd_table_game_check(int argc, char** argv) {
    if (argc < 4) { fprintf(stderr, "Usage: wolfce-cli table-game-check <pid> <table> [--repair <out.CT|out.wce> [--keep-old [<label>]]]\n"
                                    "       --keep-old: the repaired copy keeps the scripts it replaced, for the game\n"
                                    "       version they were written for (one table for both versions)\n"); return 1; }
    std::string repairOut, oldLabel;
    bool keepOld = false;
    for (int i = 4; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--repair") && i + 1 < argc) repairOut = argv[++i];
        else if (!std::strcmp(argv[i], "--keep-old")) {
            keepOld = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') oldLabel = argv[++i];
        }
    }
    LinuxProcessHandle proc(parsePid(argv[2]));
    ce::CheatTable table;
    ce::WceExtras extras;
    std::string head;
    {
        std::ifstream f(argv[3], std::ios::binary);
        char buf[4096] = {};
        f.read(buf, sizeof buf);
        head.assign(buf, static_cast<size_t>(f.gcount()));
    }
    std::string error;
    if (ce::looksLikeWce(head) ? !ce::loadWce(argv[3], table, extras, &error) : !table.loadAuto(argv[3])) {
        fprintf(stderr, "Cannot read %s%s%s\n", argv[3], error.empty() ? "" : ": ", error.c_str());
        return 1;
    }
    if (auto build = ce::gameBuild(proc)) {
        const std::string label = build->label();
        printf("Game: %s (%s%sbuild %s)\n", build->program.c_str(), label.c_str(), label.empty() ? "" : ", ", build->id.c_str());
    }
    const auto checks = ce::checkTableInGame(proc, table);
    int found = 0, missing = 0, other = 0, invalid = 0, unreadable = 0;
    for (const auto& c : checks) {
        const char* state = c.otherGame ? "other game" : c.unreadable ? "unreadable" : c.matches < 0 ? "invalid"
                          : c.matches == 0 ? "NOT FOUND" : "found";
        if (c.otherGame) ++other; else if (c.unreadable) ++unreadable; else if (c.matches < 0) ++invalid;
        else if (c.matches == 0) ++missing; else ++found;
        printf("  %-40.40s %-20.20s %-11s %ld\n", c.cheat.c_str(), c.symbol.c_str(), state, c.otherGame ? 0 : c.matches);
        if (!c.suggested.empty())
            printf("      closest place: %d of %d bytes equal, pattern %s\n", c.sameBytes, c.patternBytes, c.suggested.c_str());
    }
    printf("%d found, %d not found, %d for another game or version, %d invalid\n", found, missing, other, invalid);
    if (unreadable)
        printf("%d pattern(s) not checked: the game's memory could not be read (no permission)\n", unreadable);
    const auto broken = ce::brokenCheats(checks);
    for (const auto& name : broken) printf("Broken: %s\n", name.c_str());
    // What a repaired copy would fix, before one is asked for (the Game page says the same).
    if (!broken.empty()) {
        const size_t fixable = ce::repairedBrokenCheats(ce::repairTable(table, checks), broken);
        if (fixable) printf("A repaired copy can fix %zu of the %zu broken cheat(s)%s.\n", fixable, broken.size(),
                            repairOut.empty() ? " (--repair <out> writes it)" : "");
        else printf("None of the %zu broken cheat(s) can be repaired automatically.\n", broken.size());
    }
    for (const auto& c : checks)
        if (c.restoreDiffers)
            printf("Wrong restore: %s writes back %s when switched off, the game has %s\n", c.cheat.c_str(),
                   c.restoreWritten.c_str(), c.gameBytes.c_str());
    if (!repairOut.empty()) {
        auto repair = ce::repairTable(table, checks);
        ce::addPointerRepairs(proc, repair);   // the broken pointer records too
        printf("\n%s", ce::repairReport(repair).c_str());
        if (repair.changes.empty()) { printf("Nothing was written.\n"); return missing ? 2 : 0; }
        if (keepOld) {
            // One table for both versions: the scripts the repair replaced stay, for the game they were written for.
            const auto build = ce::gameBuild(proc);
            const size_t kept = ce::keepScriptVersions(repair.table, table, oldLabel.empty() ? "before the update" : oldLabel,
                                                       build ? build->label() : std::string());
            printf("The copy keeps the earlier script of %zu cheat(s): on the earlier game version it uses those.\n", kept);
        }
        std::string low = repairOut;
        for (char& ch : low) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        const bool wce = low.size() > 4 && low.compare(low.size() - 4, 4, ".wce") == 0;
        if (wce ? !ce::saveWce(repairOut, repair.table, extras, &error) : !repair.table.save(repairOut)) {
            fprintf(stderr, "Cannot write %s%s%s\n", repairOut.c_str(), error.empty() ? "" : ": ", error.c_str());
            return 1;
        }
        printf("Wrote the repaired copy to %s (%zu change(s)). Test each repaired cheat before relying on it.\n",
               repairOut.c_str(), repair.changes.size());
    }
    return missing ? 2 : unreadable ? 3 : 0;
}

// trainer-export TABLE OUT.wce [--title T] [--program P] [--key FILE]: every
// top-level cheat as a Wolf CE trainer, one .wce (core/trainer_export.hpp).
static bool readKeyFile(const std::string& path, ce::sign::SecretKey& secret, std::string& author);
static int cmd_trainer_export(int argc, char** argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: wolfce-cli trainer-export <table> <out.wce> [--title <name>] [--program <game program>] [--key <key file>]\n");
        return 1;
    }
    ce::CheatTable table;
    ce::WceExtras extras;
    std::string head, error;
    {
        std::ifstream f(argv[2], std::ios::binary);
        char buf[4096] = {};
        f.read(buf, sizeof buf);
        head.assign(buf, static_cast<size_t>(f.gcount()));
    }
    if (ce::looksLikeWce(head) ? !ce::loadWce(argv[2], table, extras, &error) : !table.loadAuto(argv[2])) {
        fprintf(stderr, "Cannot read %s%s%s\n", argv[2], error.empty() ? "" : ": ", error.c_str());
        return 1;
    }
    ce::TrainerOptions options;
    std::string keyPath;
    for (int i = 4; i + 1 < argc; i += 2) {
        if (!std::strcmp(argv[i], "--title")) options.title = argv[i + 1];
        else if (!std::strcmp(argv[i], "--program")) options.programs.push_back(argv[i + 1]);
        else if (!std::strcmp(argv[i], "--key")) keyPath = argv[i + 1];
        else { fprintf(stderr, "Unknown option %s\n", argv[i]); return 1; }
    }
    ce::sign::SecretKey secret{};
    if (!keyPath.empty() && !readKeyFile(keyPath, secret, options.author)) {
        fprintf(stderr, "%s is not a Wolf CE signing key\n", keyPath.c_str());
        return 1;
    }
    for (const auto& e : table.entries)
        if (e.parentId < 0) options.cheats.push_back(e.id);
    const auto package = ce::makeTrainer(table, extras, options);
    if (!ce::saveTrainer(argv[3], package, keyPath.empty() ? nullptr : &secret, &error)) { fprintf(stderr, "%s\n", error.c_str()); return 1; }
    printf("Wrote the trainer \"%s\" (%zu record(s)) to %s, %s. Open it in Wolf CE, or with wolfce --trainer.\n",
           package.extras.trainer.title.c_str(), package.table.entries.size(), argv[3], keyPath.empty() ? "not signed" : "signed");
    return 0;
}

// Wolf CE's own trainer runner, next to this program.
static std::string localTrainerRunner() {
    std::error_code ec;
    const auto self = std::filesystem::read_symlink("/proc/self/exe", ec);
    return ec ? std::string() : ce::findTrainerRunner(self.parent_path().string());
}

static bool readKeyFile(const std::string& path, ce::sign::SecretKey& secret, std::string& author) {
    std::ifstream f(path, std::ios::binary);
    std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return text.size() < 4096 && ce::sign::parseKeyText(text, secret, author);
}

// trainer-key new FILE [--author NAME] | trainer-key show FILE: a signing key for trainers.
static int cmd_trainer_key(int argc, char** argv) {
    if (argc < 4 || (std::strcmp(argv[2], "new") != 0 && std::strcmp(argv[2], "show") != 0)) {
        fprintf(stderr, "Usage: wolfce-cli trainer-key new <file> [--author <name>]\n       wolfce-cli trainer-key show <file>\n");
        return 1;
    }
    const std::string path = argv[3];
    if (!std::strcmp(argv[2], "show")) {
        ce::sign::SecretKey secret{};
        std::string author;
        if (!readKeyFile(path, secret, author)) { fprintf(stderr, "%s is not a Wolf CE signing key\n", path.c_str()); return 1; }
        auto pub = ce::sign::publicKeyOf(secret);
        if (!pub) { fprintf(stderr, "This Wolf CE cannot use signing keys (built without OpenSSL)\n"); return 1; }
        printf("Key %s%s%s\n", ce::sign::fingerprint(*pub).c_str(), author.empty() ? "" : ", author ", author.c_str());
        return 0;
    }
    std::string author;
    for (int i = 4; i + 1 < argc; ++i) if (!std::strcmp(argv[i], "--author")) author = argv[i + 1];
    if (std::filesystem::exists(path)) { fprintf(stderr, "%s exists; a key is never overwritten\n", path.c_str()); return 1; }
    std::string error;
    auto pair = ce::sign::generate(&error);
    if (!pair) { fprintf(stderr, "Cannot make a key: %s\n", error.c_str()); return 1; }
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);   // readable by you only
    const std::string text = ce::sign::keyText(pair->secretKey, author);
    if (fd < 0 || ::write(fd, text.data(), text.size()) != static_cast<ssize_t>(text.size())) {
        if (fd >= 0) ::close(fd);
        fprintf(stderr, "Cannot write %s\n", path.c_str());
        return 1;
    }
    ::close(fd);
    printf("Made the signing key %s in %s. Keep it private: whoever has it can sign as you.\n",
           ce::sign::fingerprint(pair->publicKey).c_str(), path.c_str());
    return 0;
}

// Signed releases (core/app_update): the publisher's side.
//   release-key                        the key this build wants on an update
//   release-key KEYFILE                the public key, for packaging/release-key.pub
//   release-sign KEYFILE FILE.sha256.. writes FILE.sha256.sig beside each
//   release-verify PUBLICKEY FILE.sha256..  checks each against its .sig
static bool readSmallFile(const std::string& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), {});
    return out.size() <= 4096;
}
static int cmd_release(int argc, char** argv) {
    const std::string cmd = argv[1];
    if (cmd == "release-key" && argc == 2) {
        const auto read = ce::releaseKeys();
        if (!read) { printf("This build installs no updates: %s\n", read.error().c_str()); return 1; }
        const auto& keys = *read;
        if (keys.empty()) printf("This build has no release key: an update is checked against its SHA-256 alone\n");
        else {
            printf("This build installs only updates signed with %s:\n", keys.size() == 1 ? "this key" : "one of these keys");
            for (const auto& key : keys) printf("  %s\n", ce::sign::toHex(key).c_str());
        }
        return 0;
    }
    if (cmd == "release-key" && argc == 3) {
        ce::sign::SecretKey secret{};
        std::string author;
        if (!readKeyFile(argv[2], secret, author)) { fprintf(stderr, "%s is not a Wolf CE signing key\n", argv[2]); return 1; }
        const auto pub = ce::sign::publicKeyOf(secret);
        if (!pub) { fprintf(stderr, "This Wolf CE cannot use signing keys (built without OpenSSL)\n"); return 1; }
        printf("%s\n", ce::sign::toHex(*pub).c_str());
        return 0;
    }
    if (cmd == "release-sign" && argc >= 4) {
        ce::sign::SecretKey secret{};
        std::string author;
        if (!readKeyFile(argv[2], secret, author)) { fprintf(stderr, "%s is not a Wolf CE signing key\n", argv[2]); return 1; }
        for (int i = 3; i < argc; ++i) {
            const std::string path = argv[i];
            std::string text;
            if (!readSmallFile(path, text) || !ce::parseSha256File(text)) { fprintf(stderr, "%s is not a checksum file\n", path.c_str()); return 1; }
            const auto signature = ce::signChecksum(secret, text);
            if (!signature) { fprintf(stderr, "Cannot sign (built without OpenSSL?)\n"); return 1; }
            std::ofstream out(path + ".sig", std::ios::binary | std::ios::trunc);
            out << *signature;
            if (!out.flush()) { fprintf(stderr, "Cannot write %s.sig\n", path.c_str()); return 1; }
            printf("Signed %s\n", path.c_str());
        }
        return 0;
    }
    if (cmd == "release-verify" && argc >= 4) {
        const auto key = ce::parseReleaseKey(argv[2]);
        if (!key) { fprintf(stderr, "The public key is 64 hex digits\n"); return 1; }
        int bad = 0;
        for (int i = 3; i < argc; ++i) {
            const std::string path = argv[i];
            std::string text, signature;
            std::string name = std::filesystem::path(path).filename().string();
            if (name.size() > 7 && name.ends_with(".sha256")) name.resize(name.size() - 7);
            const bool ok = readSmallFile(path, text) && readSmallFile(path + ".sig", signature) &&
                            ce::checksumSigned(*key, text, signature) && ce::checksumNames(text, name);
            printf("%s: %s\n", path.c_str(), ok ? "signed by this key" : "NOT signed by this key");
            if (!ok) ++bad;
        }
        return bad ? 1 : 0;
    }
    fprintf(stderr, "Usage: wolfce-cli release-key [<key file>]\n"
                    "       wolfce-cli release-sign <key file> <file.sha256>...\n"
                    "       wolfce-cli release-verify <public key> <file.sha256>...\n");
    return 1;
}

// trainer-build TABLE OUT [--title T] [--program P] [--author A] [--key FILE]:
// a program trainer: Wolf CE's runner with the table's cheats as data.
static int cmd_trainer_build(int argc, char** argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: wolfce-cli trainer-build <table> <out> [--title <name>] [--program <game program>] [--key <key file>]\n");
        return 1;
    }
    ce::CheatTable table;
    ce::WceExtras extras;
    std::string head, error;
    {
        std::ifstream f(argv[2], std::ios::binary);
        char buf[4096] = {};
        f.read(buf, sizeof buf);
        head.assign(buf, static_cast<size_t>(f.gcount()));
    }
    if (ce::looksLikeWce(head) ? !ce::loadWce(argv[2], table, extras, &error) : !table.loadAuto(argv[2])) {
        fprintf(stderr, "Cannot read %s%s%s\n", argv[2], error.empty() ? "" : ": ", error.c_str());
        return 1;
    }
    ce::TrainerPackOptions options;
    std::string keyPath;
    for (int i = 4; i + 1 < argc; i += 2) {
        if (!std::strcmp(argv[i], "--title")) options.title = argv[i + 1];
        else if (!std::strcmp(argv[i], "--program")) options.programs.push_back(argv[i + 1]);
        else if (!std::strcmp(argv[i], "--key")) keyPath = argv[i + 1];
        else { fprintf(stderr, "Unknown option %s\n", argv[i]); return 1; }
    }
    ce::sign::SecretKey secret{};
    if (!keyPath.empty() && !readKeyFile(keyPath, secret, options.author)) {
        fprintf(stderr, "%s is not a Wolf CE signing key\n", keyPath.c_str());
        return 1;
    }
    const std::string runner = localTrainerRunner();
    if (runner.empty()) { fprintf(stderr, "Wolf CE's trainer runner (wolfce-trainer-runner) is not next to this program\n"); return 1; }
    char today[16];
    const std::time_t now = std::time(nullptr);
    std::strftime(today, sizeof today, "%Y-%m-%d", std::localtime(&now));
    options.made = today;
#ifdef CECORE_VERSION
    options.wolfce = CECORE_VERSION;
#endif
    std::vector<ce::TrainerCheatSupport> leftOut;
    const auto data = ce::makeTrainerData(table, options, &leftOut);
    if (data.cheats.empty()) { fprintf(stderr, "None of the table's cheats can be done by a program trainer.\n"); }
    for (const auto& s : leftOut) printf("Left out '%s': %s\n", s.name.c_str(), s.reason.c_str());
    if (data.cheats.empty()) return 1;
    if (!ce::packTrainerProgram(runner, data, keyPath.empty() ? nullptr : &secret, argv[3], &error)) {
        fprintf(stderr, "%s\n", error.c_str());
        return 1;
    }
    printf("Wrote %s: %zu cheat(s), %s.\n", argv[3], data.cheats.size(), keyPath.empty() ? "not signed" : "signed");
    return 0;
}

// trainer-verify FILE: what a program trainer is and does, without running it.
static int cmd_trainer_verify(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli trainer-verify <file>\n"); return 1; }
    std::string head;
    {
        std::ifstream f(argv[2], std::ios::binary);
        char buf[4096] = {};
        f.read(buf, sizeof buf);
        head.assign(buf, static_cast<size_t>(f.gcount()));
    }
    if (ce::looksLikeWce(head)) {
        // A Wolf CE trainer (.wce): data for Wolf CE, checked by its signature.
        ce::CheatTable table;
        ce::WceExtras extras;
        std::string error;
        if (!ce::loadWce(argv[2], table, extras, &error)) { printf("Not a valid Wolf CE table: %s\n", error.c_str()); return 1; }
        const auto sig = ce::checkWceSignature(table, extras);
        if (sig.isSigned && !sig.valid) printf("CHANGED AFTER SIGNING: do not open it as a trainer.\n");
        else if (!sig.isSigned) printf("Not signed: anyone could have made or changed it.\n");
        else printf("Signed and unchanged. Open it if you trust the signer.\n");
        printf("\nTitle: %s\n", extras.trainer.title.empty() ? "(a table, not a trainer)" : extras.trainer.title.c_str());
        if (sig.isSigned)
            printf("Signed by key %s%s%s%s\n", sig.fingerprint.c_str(), sig.author.empty() ? "" : ", which calls itself '",
                   sig.author.c_str(), sig.author.empty() ? "" : "'");
        printf("It is a Wolf CE table: it runs inside Wolf CE, whose scripts ask before they run.\n");
        return sig.isSigned && sig.valid ? 0 : 1;
    }
    const auto check = ce::checkTrainerProgram(argv[2], localTrainerRunner());
    printf("%s", ce::trainerCheckReport(check).c_str());
    return ce::trainerLooksGenuine(check) ? 0 : 1;
}

// table-convert IN OUT: read any table Wolf CE opens, write .wce or .CT.
static int cmd_table_convert(int argc, char** argv) {
    if (argc < 4) { fprintf(stderr, "Usage: wolfce-cli table-convert <in> <out.wce|out.CT>\n"); return 1; }
    const std::string in = argv[2], out = argv[3];
    ce::CheatTable table;
    ce::WceExtras extras;
    std::string error;
    std::string head;
    {
        std::ifstream f(in, std::ios::binary);
        char buf[4096] = {};
        f.read(buf, sizeof buf);
        head.assign(buf, static_cast<size_t>(f.gcount()));
    }
    const bool fromWce = ce::looksLikeWce(head);
    if (fromWce ? !ce::loadWce(in, table, extras, &error) : !table.loadAuto(in)) {
        fprintf(stderr, "Cannot read %s%s%s\n", in.c_str(), error.empty() ? "" : ": ", error.c_str());
        return 1;
    }
    auto lower = out;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    bool ok = false;
    if (lower.size() > 4 && lower.compare(lower.size() - 4, 4, ".wce") == 0) ok = ce::saveWce(out, table, extras, &error);
    else if (lower.size() > 3 && lower.compare(lower.size() - 3, 3, ".ct") == 0) ok = table.save(out);
    else { fprintf(stderr, "The output name must end in .wce or .CT\n"); return 1; }
    if (!ok) { fprintf(stderr, "Cannot write %s%s%s\n", out.c_str(), error.empty() ? "" : ": ", error.c_str()); return 1; }
    printf("%s: %zu records -> %s\n", in.c_str(), table.entries.size(), out.c_str());
    return 0;
}

// wolfce-cli table-update-proof <pid> <in.CT> <out.CT>: a copy whose records on
// a fixed "game.exe"+offset base find it again after updates (core/update_proof.hpp).
static int cmd_table_update_proof(int argc, char** argv) {
    if (argc < 5) { fprintf(stderr, "Usage: wolfce-cli table-update-proof <pid> <in.CT> <out.CT>\n"); return 1; }
    const std::string in = argv[3], out = argv[4];
    if (std::filesystem::exists(out) && std::filesystem::equivalent(in, out)) {
        fprintf(stderr, "The copy needs another name: the original table is kept as it is.\n");
        return 1;
    }
    ce::CheatTable table;
    if (!table.loadAuto(in)) { fprintf(stderr, "Cannot read %s\n", in.c_str()); return 1; }
    LinuxProcessHandle proc(parsePid(argv[2]));
    const auto result = ce::makeUpdateProof(proc, table);
    fputs(ce::updateProofReport(result).c_str(), stdout);
    if (result.anchors.empty()) return 1;
    if (!result.table.save(out)) { fprintf(stderr, "Cannot write %s\n", out.c_str()); return 1; }
    printf("\nSaved the update-proof copy as %s\n", out.c_str());
    return 0;
}

// wolfce-cli table-remember-bases <pid> <in.CT> <out.CT>: a copy that keeps the
// game's code that reads each "game.exe"+offset base, so table-game-check --repair can move
// the records after an update (core/base_signatures.hpp).
static int cmd_table_remember_bases(int argc, char** argv) {
    if (argc < 5) { fprintf(stderr, "Usage: wolfce-cli table-remember-bases <pid> <in.CT> <out.CT>\n"); return 1; }
    const std::string in = argv[3], out = argv[4];
    if (std::filesystem::exists(out) && std::filesystem::equivalent(in, out)) {
        fprintf(stderr, "The copy needs another name: the original table is kept as it is.\n");
        return 1;
    }
    ce::CheatTable table;
    if (!table.loadAuto(in)) { fprintf(stderr, "Cannot read %s\n", in.c_str()); return 1; }
    LinuxProcessHandle proc(parsePid(argv[2]));
    const auto result = ce::rememberBaseSignatures(proc, table);
    fputs(ce::rememberBasesReport(result).c_str(), stdout);
    if (result.added.empty()) return 1;
    if (!result.table.save(out)) { fprintf(stderr, "Cannot write %s\n", out.c_str()); return 1; }
    printf("\nSaved the copy as %s\n", out.c_str());
    return 0;
}

// wolfce-cli table-corpus <folder> [--json out.json]: every table in a folder
// checked as table-check does, with a score and the missing Lua functions
// ranked by how many tables call them (scripting/table_corpus). Runs nothing.
static int cmd_table_corpus(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli table-corpus <folder> [--json out.json] [--min-score N]\n"); return 1; }
    const std::string folder = argv[2];
    std::string json;
    int minScore = -1;   // --min-score: exit 3 when a table scores below it (for CI)
    for (int i = 3; i + 1 < argc; ++i) {
        if (!std::strcmp(argv[i], "--json")) json = argv[++i];
        else if (!std::strcmp(argv[i], "--min-score")) minScore = std::atoi(argv[++i]);
    }
    if (!std::filesystem::is_directory(folder)) { fprintf(stderr, "%s is not a folder\n", folder.c_str()); return 1; }
    SimpleAddressList addressList;
    SymbolResolver resolver;
    LuaEngine engine;
    engine.setAddressList(&addressList);
    engine.setResolver(&resolver);
    const auto report = checkTableCorpus(folder, engine.state());
    std::fputs(formatCorpusReport(report).c_str(), stdout);
    if (!json.empty()) {
        std::ofstream out(json);
        out << corpusReportJson(report);
        if (!out) { fprintf(stderr, "Cannot write %s\n", json.c_str()); return 1; }
    }
    if (report.tables.empty()) return 1;
    if (minScore >= 0) {
        int below = 0;
        for (const auto& t : report.tables)
            if (t.score() < minScore) { fprintf(stderr, "%s scores %d %%, below %d %%\n", t.path.c_str(), t.score(), minScore); ++below; }
        if (below) return 3;
    }
    return 0;
}

// wolfce-cli rpgmaker-archive <archive> [--extract <name> --out <file>]
// Lists an RPG Maker XP, VX or VX Ace archive, or takes one file out.
static int cmd_rpgmaker_archive(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli rpgmaker-archive <Game.rgss3a|.rgss2a|.rgssad> [--extract <name> --out <file>]\n"); return 1; }
    std::string name, out;
    for (int i = 3; i < argc; ++i) {
        const bool more = i + 1 < argc;
        if (!strcmp(argv[i], "--extract") && more) name = argv[++i];
        else if (!strcmp(argv[i], "--out") && more) out = argv[++i];
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    std::string error;
    auto archive = openRgssArchive(argv[2], &error);
    if (!archive) { fprintf(stderr, "%s: %s\n", argv[2], error.c_str()); return 2; }
    if (name.empty()) {
        uint64_t total = 0;
        for (const auto& e : archive->entries) {
            printf("%10u  %s\n", e.size, e.name.c_str());
            total += e.size;
        }
        printf("%zu files, %llu bytes (RGSSAD version %d)\n", archive->entries.size(), static_cast<unsigned long long>(total), archive->version);
        return 0;
    }
    if (out.empty()) { fprintf(stderr, "--extract needs --out <file>\n"); return 1; }
    const RgssEntry* e = archive->find(name);
    if (!e) { fprintf(stderr, "No %s in %s\n", name.c_str(), argv[2]); return 2; }
    auto bytes = rgssExtract(*archive, *e);
    if (!bytes) { fprintf(stderr, "Cannot read %s from %s\n", name.c_str(), argv[2]); return 2; }
    std::ofstream o(out, std::ios::binary | std::ios::trunc);
    o << *bytes;
    if (!o) { fprintf(stderr, "Cannot write %s\n", out.c_str()); return 2; }
    printf("Wrote %s (%zu bytes)\n", out.c_str(), bytes->size());
    return 0;
}

// wolfce-cli rpgmaker-save <file> [--get <path>] [--set <path>=<json> ...] [--out <file>] [--game <folder>]
// The summary names variables, switches and items from the game's data
// beside the save, or in --game's folder.
static int cmd_rpgmaker_save(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli rpgmaker-save <file> [--get <path>] [--set <path>=<json> ...] [--out <file>] [--game <folder>]\n"); return 1; }
    const std::string file = argv[2];
    std::vector<std::string> gets, sets;
    std::string out, game;
    for (int i = 3; i < argc; ++i) {
        const bool more = i + 1 < argc;
        if (!strcmp(argv[i], "--game") && more) game = argv[++i];
        else if (!strcmp(argv[i], "--get") && more) gets.push_back(argv[++i]);
        else if (!strcmp(argv[i], "--set") && more) sets.push_back(argv[++i]);
        else if (!strcmp(argv[i], "--out") && more) out = argv[++i];
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    std::string bytes;
    {
        std::ifstream in(file, std::ios::binary);
        if (!in) { fprintf(stderr, "Cannot read %s\n", file.c_str()); return 2; }
        bytes.assign(std::istreambuf_iterator<char>(in), {});
    }
    std::string error;
    auto save = parseRpgMakerSave(bytes, &error);
    if (!save) { fprintf(stderr, "%s: %s\n", file.c_str(), error.c_str()); return 2; }
    for (const auto& path : gets) {
        const auto* v = rpgMakerValue(*save, path);
        printf("%s = %s\n", path.c_str(), v ? json::dump(*v).c_str() : "(none)");
    }
    if (!sets.empty()) {
        if (out.empty()) { fprintf(stderr, "--set needs --out <file> (the same file to change it in place)\n"); return 1; }
        for (const auto& assignment : sets) {
            const auto eq = assignment.find('=');
            if (eq == std::string::npos) { fprintf(stderr, "--set %s: write path=value\n", assignment.c_str()); return 1; }
            if (!setRpgMakerValue(*save, assignment.substr(0, eq), assignment.substr(eq + 1), &error)) {
                fprintf(stderr, "--set %s: %s\n", assignment.c_str(), error.c_str());
                return 1;
            }
        }
        std::error_code ec;
        if (std::filesystem::equivalent(file, out, ec)) {
            // A link left at the copy's name is replaced, not written through.
            if (std::filesystem::is_symlink(std::filesystem::symlink_status(file + ".bak", ec))) std::filesystem::remove(file + ".bak", ec);
            std::filesystem::copy_file(file, file + ".bak", std::filesystem::copy_options::overwrite_existing, ec);
            if (ec) { fprintf(stderr, "Cannot keep a copy as %s.bak\n", file.c_str()); return 2; }
        }
        std::ofstream o(out, std::ios::binary | std::ios::trunc);
        o << writeRpgMakerSave(*save);
        if (!o) { fprintf(stderr, "Cannot write %s\n", out.c_str()); return 2; }
        printf("Wrote %s (%zu changes)\n", out.c_str(), sets.size());
        return 0;
    }
    if (!gets.empty()) return 0;
    const auto s = summarizeRpgMakerSave(*save);
    const std::string format = rpgMakerFormatName(save->format);
    printf("%s %s: %s\n", format.c_str(), save->format == RpgMakerSaveFormat::RubyData ? "file" : "save", file.c_str());
    std::string namesError;
    const auto names = save->format == RpgMakerSaveFormat::RubyData ? std::nullopt
                                                                     : rpgMakerGameNames(game.empty() ? file : game, &namesError);
    if (names) printf("  Game: %s (names from %s)\n", names->title.empty() ? "(no title)" : names->title.c_str(), names->source.c_str());
    else if (!game.empty()) printf("  No names: %s\n", namesError.c_str());
    auto named = [&](const std::vector<std::string>* list, int id) {
        const std::string n = list ? rpgMakerName(*list, id) : std::string();
        return n.empty() ? std::string() : " (" + n + ")";
    };
    if (s.gold) printf("  Gold: %lld\n", static_cast<long long>(*s.gold));
    if (s.mapId) printf("  Map %lld at %lld, %lld\n", static_cast<long long>(*s.mapId), static_cast<long long>(s.playerX.value_or(0)),
                        static_cast<long long>(s.playerY.value_or(0)));
    printf("  Party:");
    for (int id : s.partyMembers) printf(" %d", id);
    printf("\n");
    for (const auto& a : s.actors)
        printf("  Actor %d %s: level %lld, HP %lld, MP %lld (actors._data.%d)\n", a.id, a.name.c_str(), static_cast<long long>(a.level),
               static_cast<long long>(a.hp), static_cast<long long>(a.mp), a.id);
    auto list = [&](const char* title, const char* path, const std::vector<std::pair<int, int64_t>>& items,
                    const std::vector<std::string>* itemNames) {
        if (items.empty()) return;
        printf("  %s (%s.<id>):", title, path);
        for (const auto& [id, n] : items) printf(" %d%s x%lld", id, named(itemNames, id).c_str(), static_cast<long long>(n));
        printf("\n");
    };
    list("Items", "party._items", s.items, names ? &names->items : nullptr);
    list("Weapons", "party._weapons", s.weapons, names ? &names->weapons : nullptr);
    list("Armors", "party._armors", s.armors, names ? &names->armors : nullptr);
    if (!s.variables.empty()) {
        printf("  Variables set (variables._data.<n>):\n");
        for (const auto& [i, text] : s.variables) printf("    %d%s = %s\n", i, named(names ? &names->variables : nullptr, i).c_str(), text.c_str());
    }
    if (!s.switchesOn.empty()) {
        printf("  Switches on (switches._data.<n>):");
        for (int i : s.switchesOn) printf(" %d%s", i, named(names ? &names->switches : nullptr, i).c_str());
        printf("\n");
    }
    return 0;
}

// wolfce-cli inject <pid> <library.so>: dlopen in the target (Lua injectLibrary).
static int cmd_inject(int argc, char** argv) {
    if (argc < 4) { fprintf(stderr, "Usage: wolfce-cli inject <pid> <library.so | library.dll>\n"); return 1; }
    LinuxProcessHandle proc(parsePid(argv[2]));
    if (proc.targetDescription().runtime == TargetRuntime::Wine) {
        // A Windows game: a DLL through LoadLibraryW (a Windows or a Unix path).
        auto loaded = ce::os::wineLoadLibrary(proc.pid(), argv[3]);
        if (!loaded) { fprintf(stderr, "inject: %s\n", loaded.error().c_str()); return 2; }
        printf("Loaded %s (module 0x%lx)\n", argv[3], (unsigned long)*loaded);
        return 0;
    }
    SymbolResolver resolver;
    resolver.loadProcess(proc);
    auto loaded = injectLibrary(proc, resolver, argv[3]);
    if (!loaded) { fprintf(stderr, "inject: %s\n", loaded.error().c_str()); return 2; }
    printf("Loaded %s (handle 0x%lx)\n", argv[3], (unsigned long)*loaded);
    return 0;
}

// wolfce-cli call <pid> <symbol|address> [integer arguments...]: calls a
// function on one of the target's threads and prints what it returns.
// wolfce-cli console-ram <pid> [read <addr> [type] | write <addr> <value> [type]]
static int cmd_console_ram(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli console-ram <pid> [place <console> <console address> <host address>] [read <addr> [u8|u16|u32] | write <addr> <value> [u8|u16|u32] | scan <value> <type> | freeze <addr> <value> <type> [count] | cheat <code> | cht <file>]\n"); return 1; }
    LinuxProcessHandle proc(parsePid(argv[2]));
    std::expected<std::vector<ce::ConsoleRam>, std::string> regions;
    std::vector<char*> placedArgs;
    if (argc >= 7 && !strcmp(argv[3], "place")) {
        // place <console> <console address> <host address> [command...]: for an
        // emulator with no interface to ask, the RAM placed by one known value.
        auto placed = ce::placeConsoleRam(proc, argv[4], std::strtoull(argv[5], nullptr, 0),
                                          static_cast<uintptr_t>(std::strtoull(argv[6], nullptr, 0)));
        if (!placed) { fprintf(stderr, "console-ram: %s\n", placed.error().c_str()); return 2; }
        regions = std::vector<ce::ConsoleRam>{*placed};
        placedArgs.assign(argv, argv + 3);
        placedArgs.insert(placedArgs.end(), argv + 7, argv + argc);
        argc = static_cast<int>(placedArgs.size());
        argv = placedArgs.data();
    } else if (argc >= 4 && !strcmp(argv[3], "place")) {
        fprintf(stderr, "Usage: wolfce-cli console-ram <pid> place <console> <console address> <host address> [command...]\nConsoles:");
        for (const auto& layout : ce::knownConsoleLayouts()) fprintf(stderr, " \"%.*s\"", int(layout.console.size()), layout.console.data());
        fprintf(stderr, "\n");
        return 1;
    } else {
        regions = ce::os::findConsoleRam(proc);
    }
    if (!regions) { fprintf(stderr, "console-ram: %s\n", regions.error().c_str()); return 2; }
    if (argc == 3) {
        for (const auto& r : *regions)
            printf("%s %s: console 0x%llx-0x%llx (%llu KiB) at host 0x%llx, %s%s (%s)\n", r.console.c_str(), r.region.c_str(),
                   (unsigned long long)r.consoleBase, (unsigned long long)(r.consoleBase + r.size - 1),
                   (unsigned long long)(r.size / 1024), (unsigned long long)r.hostBase,
                   r.bigEndianConsole ? "big-endian" : "little-endian",
                   r.swizzle == 3 ? ", 32-bit words in host order" : r.swizzle == 1 ? ", 16-bit words in host order" : "",
                   r.source.c_str());
        return 0;
    }
    const std::string what = argv[3];
    if ((what == "cheat" || what == "cht") && argc == 5) {
        const auto& ram = regions->front();
        std::vector<std::pair<std::string, std::string>> cheats;
        if (what == "cheat") cheats.push_back({"", argv[4]});
        else {
            std::ifstream in(argv[4], std::ios::binary);
            std::string text((std::istreambuf_iterator<char>(in)), {});
            std::string kind;
            auto parsed = ce::parseConsoleCheatFile(text, &kind);   // .cht, .pnach, CWCheat or Dolphin's [Gecko]
            if (!parsed) { fprintf(stderr, "console-ram: %s\n", parsed.error().c_str()); return 2; }
            printf("%s: %zu cheat(s)\n", kind.c_str(), parsed->size());
            for (auto& c : *parsed) cheats.push_back({c.description, c.code});
        }
        int failed = 0;
        for (const auto& [description, code] : cheats) {
            auto writes = ce::parseConsoleCheat(ram.console, code);
            if (!writes) { printf("%s: %s\n", description.empty() ? code.c_str() : description.c_str(), writes.error().c_str()); ++failed; continue; }
            for (const auto& w : *writes) {
                const auto& target = ce::consoleRamAt(*regions, w.address);   // a 32X game: its SDRAM or the 68K RAM
                // A conditional code: applied once here, so only when its condition holds right now.
                if (w.when) {
                    const std::string cond = w.when->text();
                    if (what != "cheat") {
                        printf("%s%swhen %s: ", description.c_str(), description.empty() ? "" : ": ", cond.c_str());
                    } else {
                        const auto current = ce::consoleRamAt(*regions, w.when->address).readValue(proc, w.when->address, w.when->size);
                        if (!current) { fprintf(stderr, "console-ram: reading 0x%llx failed\n", (unsigned long long)w.when->address); return 2; }
                        if (!w.when->holds(*current)) {
                            printf("0x%llx not written: %s does not hold now (it is 0x%llx)\n", (unsigned long long)w.address,
                                   cond.c_str(), (unsigned long long)*current);
                            continue;
                        }
                    }
                }
                if (what == "cheat" && !target.writeValue(proc, w.address, w.size, w.value)) {
                    fprintf(stderr, "console-ram: writing 0x%llx failed\n", (unsigned long long)w.address);
                    return 2;
                }
                const bool prefixed = w.when && what != "cheat";   // the description is already printed
                printf("%s%s0x%llx = 0x%llx (%u byte%s)\n", prefixed ? "" : description.c_str(), prefixed || description.empty() ? "" : ": ",
                       (unsigned long long)w.address, (unsigned long long)w.value, w.size, w.size == 1 ? "" : "s");
            }
        }
        return failed && what == "cheat" ? 2 : 0;
    }
    if (what == "scan" && argc >= 6) {
        // scan <value> <type>: console addresses holding it, as the console sees it.
        const auto query = ce::parseConsoleScanQuery(argv[5], argv[4]);
        if (!query) { fprintf(stderr, "console-ram: %s\n", query.error().c_str()); return 1; }
        size_t total = 0;
        for (const auto& r : *regions) {
            const auto hits = ce::scanConsoleRam(proc, r, *query);
            total += hits.size();
            for (size_t i = 0; i < hits.size() && i < 50; ++i) printf("0x%llx\n", (unsigned long long)hits[i]);
        }
        printf("%zu found\n", total);
        return 0;
    }
    if (what == "trace" && argc >= 5) {
        // trace <addr> [steps] [u8|u16|u32]: break on the emulator's busiest
        // writer of that console value and single-step from there.
        const uint64_t address = std::strtoull(argv[4], nullptr, 0);
        const int steps = argc > 5 ? std::atoi(argv[5]) : 16;
        const std::string type = argc > 6 ? argv[6] : "u32";
        const size_t length = type == "u8" ? 1 : type == "u16" ? 2 : type == "u32" ? 4 : 0;
        if (!length) { fprintf(stderr, "console-ram: type is u8, u16 or u32\n"); return 1; }
        auto trace = ce::os::traceConsoleWriter(proc, ce::consoleRamAt(*regions, address), address, length, steps);
        if (!trace) { fprintf(stderr, "console-ram: %s\n", trace.error().c_str()); return 2; }
        printf("writer 0x%lx  %s (%llu hits in a second)\n", (unsigned long)trace->writer.instructionAddress,
               trace->writer.instructionText.c_str(), (unsigned long long)trace->writer.hitCount);
        for (const auto& step : trace->steps)
            printf("  0x%lx  %-40s %s\n", (unsigned long)step.address, step.instruction.c_str(), step.memoryNote.c_str());
        printf("%zu step(s) traced\n", trace->steps.size());
        return 0;
    }
    if (what == "watch" && argc >= 5) {
        // watch <addr> [seconds] [u8|u16|u32] [access]: the emulator's host
        // instructions that write (or access) that console value.
        const uint64_t address = std::strtoull(argv[4], nullptr, 0);
        const double seconds = argc > 5 ? std::strtod(argv[5], nullptr) : 3.0;
        const std::string type = argc > 6 ? argv[6] : "u32";
        const size_t length = type == "u8" ? 1 : type == "u16" ? 2 : type == "u32" ? 4 : 0;
        const bool accesses = argc > 7 && !strcmp(argv[7], "access");
        if (!length) { fprintf(stderr, "console-ram: type is u8, u16 or u32\n"); return 1; }
        auto writers = ce::os::findConsoleWriters(proc, ce::consoleRamAt(*regions, address), address, length, seconds, accesses);
        if (!writers) { fprintf(stderr, "console-ram: %s\n", writers.error().c_str()); return 2; }
        for (const auto& w : *writers)
            printf("%8llu  0x%lx  %s\n", (unsigned long long)w.hitCount, (unsigned long)w.instructionAddress, w.instructionText.c_str());
        printf("%zu host instruction(s) %s 0x%llx\n", writers->size(), accesses ? "accessed" : "wrote", (unsigned long long)address);
        return 0;
    }
    if ((what == "disasm" && argc >= 5) || (what == "asm" && argc >= 6)) {
        // disasm <addr> [count] [thumb] / asm <addr> "<instructions>" [thumb]:
        // the console's own code, in its CPU.
        const uint64_t address = std::strtoull(argv[4], nullptr, 0);
        const auto& ram = ce::consoleRamAt(*regions, address);
        const bool thumb = !strcmp(argv[argc - 1], "thumb");
        if (what == "asm") {
            auto bytes = ce::assembleConsole(proc, ram, address, argv[5], thumb);
            if (!bytes) { fprintf(stderr, "console-ram: %s\n", bytes.error().c_str()); return 2; }
            printf("0x%llx:", (unsigned long long)address);
            for (unsigned char b : *bytes) printf(" %02x", b);
            printf(" (%zu bytes written)\n", bytes->size());
            return 0;
        }
        const size_t count = argc > 5 && strcmp(argv[5], "thumb") ? std::strtoul(argv[5], nullptr, 0) : 16;
        auto code = ce::disassembleConsole(proc, ram, address, count, thumb);
        if (!code) { fprintf(stderr, "console-ram: %s\n", code.error().c_str()); return 2; }
        for (const auto& ins : *code) {
            std::string hexBytes;
            char b[4];
            for (unsigned char c : ins.bytes) { std::snprintf(b, sizeof b, "%02x", c); hexBytes += b; }
            printf("0x%llx  %-12s %s\n", (unsigned long long)ins.address, hexBytes.c_str(), ins.text.c_str());
        }
        return 0;
    }
    if (what == "pointerscan" && argc >= 5) {
        // pointerscan <addr> [depth] [max offset]: the game's own pointer paths to it.
        const uint64_t target = std::strtoull(argv[4], nullptr, 0);
        const unsigned depth = argc > 5 ? static_cast<unsigned>(std::strtoul(argv[5], nullptr, 0)) : 2;
        const uint64_t maxOffset = argc > 6 ? std::strtoull(argv[6], nullptr, 0) : 0x1000;
        const auto& ram = ce::consoleRamAt(*regions, target);
        if (!ram.containsConsole(target, 1) || !depth || depth > 4) {
            fprintf(stderr, "console-ram: the address must be in the console RAM, the depth 1 to 4\n");
            return 1;
        }
        const auto paths = ce::consolePointerScan(proc, ram, target, depth, maxOffset);
        for (const auto& path : paths) printf("%s\n", ce::formatConsolePointerPath(path).c_str());
        printf("%zu found\n", paths.size());
        return 0;
    }
    if ((what == "pointer" && argc >= 5) || (what == "rescan" && argc >= 6)) {
        // pointer <path>: where it leads now. rescan <file> <addr>: the paths of
        // a file (one per line, as pointerscan prints them) that still lead there.
        const auto& ram = regions->front();
        std::vector<std::string> lines;
        if (what == "pointer") lines.push_back(argv[4]);
        else {
            std::ifstream in(argv[4]);
            for (std::string line; std::getline(in, line) && lines.size() < 1000000;)
                if (!line.empty() && line[0] == '[') lines.push_back(line);
        }
        const uint64_t want = what == "rescan" ? std::strtoull(argv[5], nullptr, 0) : 0;
        size_t kept = 0;
        for (const auto& line : lines) {
            const auto path = ce::parseConsolePointerPath(line);
            if (!path) { fprintf(stderr, "console-ram: not a pointer path: %s\n", line.c_str()); return 1; }
            const auto at = ce::resolveConsolePointerPath(proc, ram, *path);
            if (what == "pointer") {
                if (!at) { fprintf(stderr, "console-ram: a pointer on the path is not into the console RAM\n"); return 2; }
                const auto value = ram.readValue(proc, *at, 4);
                printf("0x%llx", (unsigned long long)*at);
                if (value) printf(" = %llu (0x%llx)", (unsigned long long)*value, (unsigned long long)*value);
                printf("\n");
                return 0;
            }
            if (at && *at == want) { printf("%s\n", line.c_str()); ++kept; }
        }
        printf("%zu kept\n", kept);
        return 0;
    }
    if (what == "freeze" && argc >= 7) {
        // freeze <addr> <value> <type> [count]: write it every 10 ms (count times, else until Ctrl-C).
        const uint64_t address = std::strtoull(argv[4], nullptr, 0), value = std::strtoull(argv[5], nullptr, 0);
        const std::string type = argv[6];
        const size_t length = type == "u8" ? 1 : type == "u16" ? 2 : type == "u32" ? 4 : 0;
        const long count = argc > 7 ? std::strtol(argv[7], nullptr, 0) : -1;
        const ce::ConsoleRam* ram = nullptr;
        for (const auto& r : *regions) if (length && r.containsConsole(address, length)) ram = &r;
        if (!ram) { fprintf(stderr, "console-ram: 0x%llx is outside the console RAM, or the type is not u8, u16 or u32\n", (unsigned long long)address); return 2; }
        for (long i = 0; count < 0 || i < count; ++i) {
            if (!ram->writeValue(proc, address, length, value)) { fprintf(stderr, "console-ram: the write failed\n"); return 2; }
            usleep(10000);
        }
        printf("froze 0x%llx at %s for %ld writes\n", (unsigned long long)address, argv[5], count);
        return 0;
    }
    const bool write = what == "write";
    if ((what != "read" && !write) || argc < (write ? 6 : 5)) { fprintf(stderr, "console-ram: read <addr> [type] or write <addr> <value> [type]\n"); return 1; }
    const uint64_t address = std::strtoull(argv[4], nullptr, 0);
    const std::string type = argc > (write ? 6 : 5) ? argv[write ? 6 : 5] : "u32";
    const size_t length = type == "u8" ? 1 : type == "u16" ? 2 : type == "u32" ? 4 : 0;
    if (!length) { fprintf(stderr, "console-ram: type is u8, u16 or u32\n"); return 1; }
    for (const auto& r : *regions) {
        if (!r.containsConsole(address, length)) continue;
        if (write) {
            if (!r.writeValue(proc, address, length, std::strtoull(argv[5], nullptr, 0))) { fprintf(stderr, "console-ram: the write failed\n"); return 2; }
            printf("wrote %s at console 0x%llx\n", argv[5], (unsigned long long)address);
            return 0;
        }
        const auto value = r.readValue(proc, address, length);
        if (!value) { fprintf(stderr, "console-ram: the read failed or 0x%llx is not aligned for %s\n", (unsigned long long)address, type.c_str()); return 2; }
        printf("%llu (0x%llx)\n", (unsigned long long)*value, (unsigned long long)*value);
        return 0;
    }
    fprintf(stderr, "console-ram: 0x%llx is outside the console RAM, or not aligned for %s\n", (unsigned long long)address, type.c_str());
    return 2;
}

static int cmd_call(int argc, char** argv) {
    if (argc < 4 || argc > 10) { fprintf(stderr, "Usage: wolfce-cli call <pid> <symbol|address> [up to 6 integer arguments]\n"); return 1; }
    LinuxProcessHandle proc(parsePid(argv[2]));
    SymbolResolver resolver;
    resolver.loadProcess(proc);
    uintptr_t function = resolver.lookup(argv[3]);
    if (!function) {
        char* end = nullptr;
        function = static_cast<uintptr_t>(std::strtoull(argv[3], &end, 0));
        if (!end || *end) function = 0;
    }
    if (!function) { fprintf(stderr, "call: no function %s in the target\n", argv[3]); return 2; }
    std::array<uint64_t, 8> arguments{};
    for (int i = 4; i < argc; ++i) arguments[static_cast<size_t>(i - 4)] = std::strtoull(argv[i], nullptr, 0);
    auto result = callFunction(proc, function, arguments, 0, {}, 5000);
    if (!result) { fprintf(stderr, "call: %s\n", result.error().c_str()); return 2; }
    printf("%llu (0x%llx)\n", (unsigned long long)*result, (unsigned long long)*result);
    return 0;
}

// wolfce-cli java <pid> [classes [text] | <command>]: a Java game's JVM (platform/linux/jvm_attach).
static int cmd_java(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli java <pid> [classes [text] | <jcmd command>]\n"); return 1; }
    const pid_t pid = parsePid(argv[2]);
    const std::string what = argc >= 4 ? argv[3] : "VM.version";
    if (what == "classes") {
        auto text = javaCommand(pid, "GC.class_histogram");
        if (!text) { fprintf(stderr, "java: %s\n", text.error().c_str()); return 2; }
        std::string wanted = argc >= 5 ? argv[4] : "";
        std::transform(wanted.begin(), wanted.end(), wanted.begin(), [](unsigned char c) { return char(std::tolower(c)); });
        size_t shown = 0;
        for (const auto& row : parseJavaClassHistogram(*text)) {
            std::string folded = row.name;
            std::transform(folded.begin(), folded.end(), folded.begin(), [](unsigned char c) { return char(std::tolower(c)); });
            if (!wanted.empty() && folded.find(wanted) == std::string::npos) continue;
            printf("%12llu %14llu  %s\n", (unsigned long long)row.instances, (unsigned long long)row.bytes, row.name.c_str());
            if (++shown >= 500 && wanted.empty()) break;
        }
        return 0;
    }
    if (what == "fields" || what == "objects" || what == "set" || what == "freeze" || what == "unfreeze" || what == "frozen") {
        // Wolf CE's helper in the game: loaded by the JVM on request.
        std::vector<std::string> words;
        for (int i = 3; i < argc; ++i) words.push_back(argv[i]);
        const size_t wanted = what == "set" || what == "freeze" ? 5 : what == "unfreeze" ? 4 : what == "frozen" ? 1 : 2;
        if (words.size() < wanted || ((what == "set" || what == "freeze" || what == "unfreeze") && words.size() != wanted)) {
            fprintf(stderr, "Usage: wolfce-cli java <pid> fields <class> | objects <class> [limit] | "
                            "set <class> <tag|static> <field> <value> | freeze <class> <tag|static|all> <field> <value> | "
                            "unfreeze <class> <tag|static|all> <field> | frozen\n");
            return 1;
        }
        auto text = javaAgentRequest(pid, findCompanionLibrary("libwolfce_java_agent.so"), words);
        if (!text) { fprintf(stderr, "java: %s\n", text.error().c_str()); return 2; }
        if (what == "fields") {
            for (const auto& f : parseJavaAgentFields(*text))
                printf("%-24s %-28s %s%s\n", f.name.c_str(), javaTypeName(f.signature).c_str(), f.owner.c_str(), f.isStatic ? " (static)" : "");
        } else if (what == "objects") {
            std::vector<JavaFieldValue> statics;
            const auto objects = parseJavaAgentObjects(*text, &statics);
            for (const auto& f : statics) printf("static %s = %s\n", f.name.c_str(), f.value.c_str());
            for (const auto& o : objects) {
                printf("object %lld\n", o.tag);
                for (const auto& f : o.fields) printf("  %-24s %s\n", f.name.c_str(), f.value.c_str());
            }
        } else {
            printf("%s", text->c_str());
        }
        return 0;
    }
    std::string command = what;
    for (int i = 4; i < argc; ++i) { command += ' '; command += argv[i]; }
    auto text = javaCommand(pid, command);
    if (!text) { fprintf(stderr, "java: %s\n", text.error().c_str()); return 2; }
    fwrite(text->data(), 1, text->size(), stdout);
    return 0;
}

// wolfce-cli pe-info <file> [--imports] [--exports]: what the PE Info window
// shows of a Windows program or DLL, read from its file.
// wolfce-cli red4 <pid> --class <Name> [--file <final.redscripts>] [--own] [--objects]:
// where the fields of a class sit in a running REDengine 4 game (Cyberpunk
// 2077). The names come from the game's script file (found beside the
// program), the offsets from the game's own records in memory.
static int cmd_red4(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli red4 <pid> --class <Name> [--file <final.redscripts>] [--own] [--objects]\n"); return 1; }
    const pid_t pid = parsePid(argv[2]);
    const char *className = nullptr, *file = nullptr;
    bool own = false, objects = false;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--class") && i + 1 < argc) className = argv[++i];
        else if (!strcmp(argv[i], "--file") && i + 1 < argc) file = argv[++i];
        else if (!strcmp(argv[i], "--own")) own = true;
        else if (!strcmp(argv[i], "--objects")) objects = true;
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    if (!className) { fprintf(stderr, "red4: --class <Name> is required (wolfce-cli redscripts <file> lists the classes)\n"); return 1; }
    ce::os::LinuxProcessHandle proc(pid);
    std::string path = file ? file : "";
    if (path.empty())
        for (const auto& module : proc.modules()) {
            if (module.path.empty() || module.path[0] != '/') continue;
            path = ce::redscriptsFileNear(module.path);
            if (!path.empty()) break;
        }
    if (path.empty()) { fprintf(stderr, "red4: no r6/cache/final.redscripts beside the game's program (give it with --file)\n"); return 2; }
    const auto bundle = ce::readRedscriptsFile(path);
    if (!bundle) { fprintf(stderr, "red4: %s: %s\n", path.c_str(), bundle.error().c_str()); return 2; }
    const auto layout = ce::readRed4ClassLayout(proc, *bundle, className, !own);
    if (!layout) { fprintf(stderr, "red4: %s\n", layout.error().c_str()); return 1; }
    printf("%s: class record at 0x%lx, %zu properties (%zu named by the scripts)\n", layout->name.c_str(),
           static_cast<unsigned long>(layout->classAddress), layout->propertyCount, layout->namedByScripts);
    for (const auto& field : layout->fields)
        printf("  +%-6X %-44s %-40s %s\n", field.offset, field.name.c_str(), field.type.c_str(), field.owner == layout->name ? "" : field.owner.c_str());
    for (const auto& base : layout->basesNotFound) printf("  (the record of the base class %s was not found: its fields are not listed)\n", base.c_str());
    printf("(a property record holds its name at +%X and its offset at +%X; the list is at 0x%lx)\n", layout->nameSlot, layout->offsetSlot,
           static_cast<unsigned long>(layout->properties));
    if (objects) {
        // Where the game holds the class record's address: an object keeps
        // one near its start. Shown with the words before it, to see where
        // the object begins.
        // The objects themselves, when the places agree on where an object
        // begins, with the numbers in their named fields.
        const auto live = ce::findRed4Objects(proc, layout->classAddress, ce::unrealModuleRanges(proc), 20);
        size_t alive = 0;
        for (const auto& object : live.objects) alive += object.live ? 1 : 0;
        printf("\n%zu object(s), %zu of them live, among %zu place(s) that hold the class record's address%s\n", live.objects.size(), alive,
               live.places, live.objects.empty() ? " (none begins with a pointer into the program 0x30 before it; is a save loaded?)" : ":");
        size_t shown = 0;
        for (const auto& object : live.objects) {
            printf("  0x%lx  %s, values at 0x%lx\n", static_cast<unsigned long>(object.address),
                   object.live ? "live" : "not live (the class's default object, or one being made)", static_cast<unsigned long>(object.holder));
            if (!object.holder || shown++ >= 3) continue;   // the fields of the first three
            for (const auto& field : layout->fields) {
                if (field.type != "Float" && field.type != "Int32" && field.type != "Uint32" && field.type != "Bool") continue;
                uint32_t raw = 0;
                const uintptr_t at = ce::red4FieldAddress(object, field.offset);
                if (!at || proc.read(at, &raw, 4).value_or(0) != 4) continue;
                float asFloat;
                std::memcpy(&asFloat, &raw, 4);
                if (field.type == "Float") printf("      +%-5X %-40s %g\n", field.offset, field.name.c_str(), static_cast<double>(asFloat));
                else if (field.type == "Bool") printf("      +%-5X %-40s %u\n", field.offset, field.name.c_str(), raw & 0xFF);
                else printf("      +%-5X %-40s %d\n", field.offset, field.name.c_str(), static_cast<int32_t>(raw));
            }
        }
        const auto places = ce::findRed4ClassReferences(proc, layout->classAddress, 40);
        printf("\n%zu place(s) hold the class record's address%s:\n", places.size(), places.size() >= 40 ? " (the first 40)" : "");
        for (uintptr_t place : places) {
            uint64_t before[8] = {};
            const bool read = place >= sizeof(before) && proc.read(place - sizeof(before), before, sizeof(before)).value_or(0) == sizeof(before);
            printf("  0x%lx", static_cast<unsigned long>(place));
            if (read) for (int i = 0; i < 8; ++i) printf(" %s%lx", i == 0 ? " before it: " : "", static_cast<unsigned long>(before[i]));
            printf("\n");
        }
    }
    return 0;
}

// wolfce-cli redscripts <final.redscripts> [text] [--class Name] [--limit N]:
// the classes of a REDengine 4 game (Cyberpunk 2077) from its script
// bundle: names, base classes and fields. The game need not run.
static int cmd_redscripts(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli redscripts <final.redscripts> [text] [--class <Name>] [--limit <count>]\n"
                                    "       (Cyberpunk 2077: r6/cache/final.redscripts in the game's folder)\n"); return 1; }
    const char *filter = nullptr, *className = nullptr;
    size_t limit = 0;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--limit") && i + 1 < argc) limit = static_cast<size_t>(parseUInt(argv[++i], "count", 10000000));
        else if (!strcmp(argv[i], "--class") && i + 1 < argc) className = argv[++i];
        else if (argv[i][0] != '-' && !filter) filter = argv[i];
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    const auto bundle = ce::readRedscriptsFile(argv[2]);
    if (!bundle) { fprintf(stderr, "redscripts: %s\n", bundle.error().c_str()); return 2; }
    auto lower = [](std::string text) { std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return char(std::tolower(c)); }); return text; };
    if (className) {
        const ce::RedscriptClass* cls = ce::findRedscriptClass(*bundle, className);
        if (!cls) { fprintf(stderr, "redscripts: no class named %s\n", className); return 1; }
        const auto chain = ce::redscriptClassChain(*bundle, *cls);
        printf("%s", cls->name.c_str());
        for (size_t i = 1; i < chain.size(); ++i) printf("%s%s", i == 1 ? " : " : ", ", chain[i]->name.c_str());
        printf("\n%s%s%s, %zu functions of its own\n", cls->native ? "in the game's program" : "a script class",
               cls->isStruct ? ", a struct" : "", cls->abstract ? ", abstract" : "", cls->functions.size());
        // Its fields, then those of each base class, nearest first.
        const size_t most = limit ? limit : 400;
        size_t shown = 0, all = 0;
        for (const ce::RedscriptClass* part : chain) {
            all += part->fields.size();
            if (part->fields.empty() || shown >= most) continue;
            printf("\n%s:\n", part->name.c_str());
            for (const auto& field : part->fields) {
                if (shown++ >= most) break;
                printf("  %-40s %s%s\n", field.name.c_str(), field.type.c_str(), field.native ? "  (native)" : "");
            }
        }
        if (all > shown) printf("  ... %zu more (--limit <count>)\n", all - shown);
        printf("(%zu fields with the inherited ones; the file holds names and types, not where a field sits in memory)\n", all);
        return 0;
    }
    const std::string want = filter ? lower(filter) : std::string();
    std::vector<const ce::RedscriptClass*> ordered;
    for (const auto& cls : bundle->classes)
        if (want.empty() || lower(cls.name).find(want) != std::string::npos) ordered.push_back(&cls);
    if (!want.empty())
        std::stable_sort(ordered.begin(), ordered.end(), [](const ce::RedscriptClass* a, const ce::RedscriptClass* b) { return a->name.size() < b->name.size(); });
    else {
        // Without a text: the classes likely to hold the player's state first.
        std::vector<std::string> names;
        for (const auto& cls : bundle->classes) names.push_back(cls.name);
        std::vector<const ce::RedscriptClass*> first;
        for (size_t index : ce::likelyCppPlayerClasses(names, 12)) first.push_back(&bundle->classes[index]);
        if (!first.empty()) {
            printf("Likely to hold the player's state (by name):\n");
            for (const auto* cls : first) printf("%-40s %s%s  (%zu fields)\n", cls->name.c_str(), cls->base.empty() ? "" : ": ", cls->base.c_str(), cls->fields.size());
            printf("\nAll classes, in the file's order:\n");
        }
    }
    const size_t most = limit ? limit : (filter ? 200 : 40);
    for (size_t i = 0; i < ordered.size() && i < most; ++i)
        printf("%-40s %s%s  (%zu fields)\n", ordered[i]->name.c_str(), ordered[i]->base.empty() ? "" : ": ", ordered[i]->base.c_str(), ordered[i]->fields.size());
    if (ordered.size() > most) printf("  ... %zu more (narrow with a text, or --limit <count>)\n", ordered.size() - most);
    printf("(%zu of %zu classes, %zu enums; --class <Name> lists a class's fields)\n", ordered.size(), bundle->classes.size(), bundle->enums);
    return ordered.empty() ? 1 : 0;
}

// Without a text to look for: the classes most likely to hold the player's
// state first, by their names (analysis/unity_player).
static void printLikelyPlayerClasses(const std::vector<ce::RttiClass>& all) {
    std::vector<std::string> names;
    for (const auto& cls : all) names.push_back(cls.name);
    const auto likely = ce::likelyCppPlayerClasses(names, 12);
    if (likely.empty()) return;
    printf("Likely to hold the player's state (by name):\n");
    for (size_t index : likely) {
        printf("0x%lx  %s", (unsigned long)all[index].vtable, all[index].name.c_str());
        for (size_t b = 0; b < all[index].bases.size() && b < 3; ++b) printf("%s%s", b ? ", " : " : ", all[index].bases[b].c_str());
        printf("\n");
    }
    printf("\nAll classes, by name:\n");
}

// wolfce-cli pe-classes <file> [text] [--limit N]: the C++ classes of a
// Windows program from the RTTI in its file, without the game running.
static int cmd_pe_classes(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli pe-classes <program or library file> [text] [--limit <count>]\n"
                                "       (a Windows .exe or .dll, or a Linux program or .so)\n"); return 1; }
    const char* filter = nullptr;
    size_t limit = 0;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--limit") && i + 1 < argc) limit = static_cast<size_t>(parseUInt(argv[++i], "count", 10000000));
        else if (argv[i][0] != '-' && !filter) filter = argv[i];
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    std::string error;
    const auto all = ce::listRttiClassesInFile(argv[2], &error);
    if (all.empty()) { fprintf(stderr, "pe-classes: %s\n", error.c_str()); return 2; }
    auto lower = [](std::string text) { std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return char(std::tolower(c)); }); return text; };
    const std::string want = filter ? lower(filter) : std::string();
    std::vector<const ce::RttiClass*> ordered;
    for (const auto& cls : all)
        if (want.empty() || lower(cls.name).find(want) != std::string::npos) ordered.push_back(&cls);
    if (!want.empty())
        std::stable_sort(ordered.begin(), ordered.end(), [](const ce::RttiClass* a, const ce::RttiClass* b) { return a->name.size() < b->name.size(); });
    const size_t most = limit ? limit : (filter ? 200 : 40);
    if (want.empty()) printLikelyPlayerClasses(all);
    for (size_t i = 0; i < ordered.size() && i < most; ++i) {
        const auto& cls = *ordered[i];
        printf("0x%lx  %.160s%s", (unsigned long)cls.vtable, cls.name.c_str(), cls.name.size() > 160 ? "..." : "");
        for (size_t b = 0; b < cls.bases.size() && b < 4; ++b) printf("%s%s", b ? ", " : " : ", cls.bases[b].c_str());
        printf("\n");
    }
    if (ordered.size() > most) printf("  ... %zu more (narrow with a text, or --limit <count>)\n", ordered.size() - most);
    const bool linuxFile = !all.empty() && all.front().abi == ce::RttiAbi::Itanium;
    // A Linux program built without PIE (ET_EXEC) is read where it loads.
    bool fixedAddress = false;
    if (linuxFile) {
        unsigned char header[18] = {};
        if (FILE* f = fopen(argv[2], "rb")) {
            fixedAddress = fread(header, 1, sizeof header, f) == sizeof header && header[16] == 2 && header[17] == 0;
            fclose(f);
        }
    }
    printf("(%zu of %zu classes; vtable addresses are %s)\n", ordered.size(), all.size(),
           !linuxFile ? "for the program's preferred base"
           : fixedAddress ? "the program's own (built without PIE, it loads there)" : "the file's own plus 0x10000000");
    return ordered.empty() ? 1 : 0;
}

// wolfce-cli decima <program> [text] [--class Name] [--all] [--limit N]: the
// classes of a Decima game from the type records in its program file.
static int cmd_decima(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli decima <program.exe> [text] [--class <Name>] [--all] [--limit <count>]\n"); return 1; }
    const char* filter = nullptr;
    const char* className = nullptr;
    bool inherited = false;
    size_t limit = 0;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--limit") && i + 1 < argc) limit = static_cast<size_t>(parseUInt(argv[++i], "count", 10000000));
        else if (!strcmp(argv[i], "--class") && i + 1 < argc) className = argv[++i];
        else if (!strcmp(argv[i], "--all")) inherited = true;
        else if (argv[i][0] != '-' && !filter) filter = argv[i];
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    std::string error;
    const auto types = ce::readDecimaTypesInPE(argv[2], &error);
    if (types.classes.empty()) { fprintf(stderr, "decima: %s\n", error.c_str()); return 2; }
    auto printHead = [](const ce::DecimaClass& c) {
        printf("0x%lx  %s  size 0x%X", (unsigned long)c.record, c.name.c_str(), c.size);
        for (size_t b = 0; b < c.bases.size(); ++b) printf("%s%s", b ? ", " : " : ", c.bases[b].name.c_str());
        printf("  (%zu fields", c.fields.size());
        if (c.functions) printf(", %u script functions", c.functions);
        printf(")\n");
    };
    if (className) {
        const auto* c = ce::findDecimaClass(types, className);
        if (!c) { fprintf(stderr, "decima: no class named %s (search with a text)\n", className); return 1; }
        printHead(*c);
        for (const auto& b : c->bases) printf("  base +0x%X  %s\n", b.offset, b.name.c_str());
        auto fields = inherited ? ce::decimaAllFields(types, className) : c->fields;
        std::stable_sort(fields.begin(), fields.end(), [](const ce::DecimaField& a, const ce::DecimaField& b) { return a.offset < b.offset; });
        const size_t most = limit ? limit : 1000;
        for (size_t i = 0; i < fields.size() && i < most; ++i)
            printf("  +0x%-5X %-40s %s\n", fields[i].offset, fields[i].name.c_str(), fields[i].type.c_str());
        if (fields.size() > most) printf("  ... %zu more (--limit <count>)\n", fields.size() - most);
        if (!inherited && !c->bases.empty()) printf("(its own fields; --all adds those of its bases)\n");
        return 0;
    }
    auto lower = [](std::string text) { std::transform(text.begin(), text.end(), text.begin(), [](unsigned char ch) { return char(std::tolower(ch)); }); return text; };
    const std::string want = filter ? lower(filter) : std::string();
    std::vector<const ce::DecimaClass*> ordered;
    for (const auto& c : types.classes)
        if (want.empty() || lower(c.name).find(want) != std::string::npos) ordered.push_back(&c);
    std::stable_sort(ordered.begin(), ordered.end(), [&](const ce::DecimaClass* a, const ce::DecimaClass* b) {
        return want.empty() ? a->name < b->name : a->name.size() < b->name.size();
    });
    const size_t most = limit ? limit : (filter ? 200 : 40);
    for (size_t i = 0; i < ordered.size() && i < most; ++i) printHead(*ordered[i]);
    if (ordered.size() > most) printf("  ... %zu more (narrow with a text, or --limit <count>)\n", ordered.size() - most);
    printf("(%zu of %zu classes, %zu with their tables, %zu enums; record addresses are for the program's preferred base)\n",
           ordered.size(), types.classes.size(), types.withTables, types.enums);
    return ordered.empty() ? 1 : 0;
}

// wolfce-cli idtech <program> [text] [--class Name] [--all] [--limit N]: the
// classes of an id Tech 8 game from the type information in its program.
static int cmd_idtech(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli idtech <program.exe> [text] [--class <Name>] [--all] [--limit <count>]\n"); return 1; }
    const char* filter = nullptr;
    const char* className = nullptr;
    bool inherited = false;
    size_t limit = 0;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--limit") && i + 1 < argc) limit = static_cast<size_t>(parseUInt(argv[++i], "count", 10000000));
        else if (!strcmp(argv[i], "--class") && i + 1 < argc) className = argv[++i];
        else if (!strcmp(argv[i], "--all")) inherited = true;
        else if (argv[i][0] != '-' && !filter) filter = argv[i];
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    std::string error;
    const auto types = ce::readIdTechTypesInPE(argv[2], &error);
    if (types.classes.empty()) { fprintf(stderr, "idtech: %s\n", error.c_str()); return 2; }
    auto printHead = [](const ce::IdTechClass& c) {
        printf("0x%lx  %s  size 0x%X%s%s  (%zu variables)\n", (unsigned long)c.record, c.name.c_str(), c.size,
               c.base.empty() ? "" : " : ", c.base.c_str(), c.fields.size());
    };
    if (className) {
        const auto* c = ce::findIdTechClass(types, className);
        if (!c) { fprintf(stderr, "idtech: no class named %s (search with a text)\n", className); return 1; }
        printHead(*c);
        auto fields = inherited ? ce::idTechAllFields(types, className) : c->fields;
        std::stable_sort(fields.begin(), fields.end(), [](const ce::IdTechField& a, const ce::IdTechField& b) { return a.offset < b.offset; });
        const size_t most = limit ? limit : 1000;
        // Bit fields last: the engine sets them through functions, at no given place.
        std::stable_partition(fields.begin(), fields.end(), [](const ce::IdTechField& f) { return !f.bitField; });
        for (size_t i = 0; i < fields.size() && i < most; ++i) {
            if (fields[i].bitField) printf("  bit      ");
            else printf("  +0x%-6X ", fields[i].offset);
            printf("%-36s %s%s%s\n", fields[i].name.c_str(), fields[i].type.c_str(), fields[i].comment.empty() ? "" : "  // ", fields[i].comment.c_str());
        }
        if (fields.size() > most) printf("  ... %zu more (--limit <count>)\n", fields.size() - most);
        if (!inherited && !c->base.empty()) printf("(its own variables; --all adds those of %s and its bases)\n", c->base.c_str());
        return 0;
    }
    auto lower = [](std::string text) { std::transform(text.begin(), text.end(), text.begin(), [](unsigned char ch) { return char(std::tolower(ch)); }); return text; };
    const std::string want = filter ? lower(filter) : std::string();
    std::vector<const ce::IdTechClass*> ordered;
    for (const auto& c : types.classes)
        if (want.empty() || lower(c.name).find(want) != std::string::npos) ordered.push_back(&c);
    std::stable_sort(ordered.begin(), ordered.end(), [&](const ce::IdTechClass* a, const ce::IdTechClass* b) {
        return want.empty() ? a->name < b->name : a->name.size() < b->name.size();
    });
    const size_t most = limit ? limit : (filter ? 200 : 40);
    for (size_t i = 0; i < ordered.size() && i < most; ++i) printHead(*ordered[i]);
    if (ordered.size() > most) printf("  ... %zu more (narrow with a text, or --limit <count>)\n", ordered.size() - most);
    printf("(%zu of %zu classes; record addresses are for the program's preferred base)\n", ordered.size(), types.classes.size());
    return ordered.empty() ? 1 : 0;
}

// wolfce-cli esm <plugin> [text] [--type T,...] [--load-index N] [--language L]
// [--limit N]: a Creation Engine plugin's forms, with their console ids.
static int cmd_esm(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli esm <plugin.esm> [text] [--type WEAP,ALCH,...] [--load-index <hex>] [--language english] [--limit <count>]\n"); return 1; }
    const char* filter = nullptr;
    std::vector<std::string> types;
    std::string language = "english";
    long loadIndex = -1;
    size_t limit = 0;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--limit") && i + 1 < argc) limit = static_cast<size_t>(parseUInt(argv[++i], "count", 10000000));
        else if (!strcmp(argv[i], "--load-index") && i + 1 < argc) loadIndex = static_cast<long>(std::strtoul(argv[++i], nullptr, 16) & 0xFFF);
        else if (!strcmp(argv[i], "--language") && i + 1 < argc) language = argv[++i];
        else if (!strcmp(argv[i], "--type") && i + 1 < argc) {
            std::string list = argv[++i];
            for (size_t at = 0; at <= list.size();) {
                size_t comma = list.find(',', at);
                if (comma == std::string::npos) comma = list.size();
                std::string t = list.substr(at, comma - at);
                std::transform(t.begin(), t.end(), t.begin(), [](unsigned char c) { return char(std::toupper(c)); });
                if (t == "NPC") t = "NPC_";
                if (t.size() != 4) { fprintf(stderr, "esm: a record type has four letters (WEAP, ARMO, ALCH, NPC_): %s\n", t.c_str()); return 1; }
                types.push_back(t);
                at = comma + 1;
            }
        }
        else if (argv[i][0] != '-' && !filter) filter = argv[i];
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    std::string error;
    auto plugin = ce::readBethesdaPlugin(argv[2], types, language, &error);
    if (!plugin) { fprintf(stderr, "esm: %s\n", error.c_str()); return 2; }
    auto lower = [](std::string text) { std::transform(text.begin(), text.end(), text.begin(), [](unsigned char ch) { return char(std::tolower(ch)); }); return text; };
    const std::string want = filter ? lower(filter) : std::string();
    std::vector<const ce::BethesdaForm*> shown;
    for (const auto& form : plugin->forms)
        if (want.empty() || lower(form.editorId).find(want) != std::string::npos || lower(form.name).find(want) != std::string::npos)
            shown.push_back(&form);
    const size_t most = limit ? limit : (filter ? 200 : 40);
    // Own records are at the plugin's load index; a master's keep theirs.
    const uint32_t index = loadIndex >= 0 ? static_cast<uint32_t>(loadIndex) : static_cast<uint32_t>(plugin->masters.size());
    size_t named = 0;
    for (const auto& form : plugin->forms) named += form.name.empty() ? 0 : 1;
    for (size_t i = 0; i < shown.size() && i < most; ++i) {
        const auto& f = *shown[i];
        printf("%08X  %s  %-40s %s", ce::bethesdaConsoleFormId(*plugin, f.formId, index), f.type.c_str(), f.editorId.c_str(), f.name.c_str());
        if (f.value) printf("  = %g", static_cast<double>(*f.value));
        printf("\n");
    }
    if (shown.size() > most) printf("  ... %zu more (narrow with a text, --type, or --limit <count>)\n", shown.size() - most);
    printf("(%zu of %zu forms, %zu named, of %zu records%s", shown.size(), plugin->forms.size(), named, plugin->records,
           plugin->localized && !named ? "; the names are in a strings file that was not found" : "");
    if (!plugin->masters.empty()) {
        printf("; masters:");
        for (const auto& m : plugin->masters) printf(" %s", m.c_str());
    }
    printf(")\n");
    if (!plugin->masters.empty() && loadIndex < 0)
        printf("The ids of this plugin's own records assume it loads at index %02X; give --load-index with its place in the load order.\n", index);
    return shown.empty() ? 1 : 0;
}

// wolfce-cli dotnet-classes <assembly or game folder> [text] [--limit N] [--fields]:
// the classes of a .NET game from its assembly's metadata, without the game running.
static int cmd_dotnet_classes(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli dotnet-classes <assembly or game folder> [text] [--limit <count>] [--fields]\n"
                                "       (Assembly-CSharp.dll of a Unity Mono game, or a MonoGame, FNA or XNA game)\n"); return 1; }
    const char* filter = nullptr;
    size_t limit = 0;
    bool fields = false;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--limit") && i + 1 < argc) limit = static_cast<size_t>(parseUInt(argv[++i], "count", 10000000));
        else if (!strcmp(argv[i], "--fields")) fields = true;
        else if (argv[i][0] != '-' && !filter) filter = argv[i];
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    const std::string path = ce::gameAssemblyInFolder(argv[2]);
    if (path.empty()) {
        std::error_code ec;
        bool il2cpp = std::filesystem::exists(std::filesystem::path(argv[2]) / "GameAssembly.dll", ec);
        fprintf(stderr, "dotnet-classes: no .NET assembly of a game in %s%s\n", argv[2],
                il2cpp ? " (an IL2CPP game: use wolfce-cli il2cpp on its <Name>_Data/il2cpp_data/Metadata/global-metadata.dat)" : "");
        return 2;
    }
    std::string error;
    const auto assembly = ce::readDotnetAssembly(path, &error);
    if (!assembly) { fprintf(stderr, "dotnet-classes: %s: %s\n", path.c_str(), error.c_str()); return 2; }
    printf("%s%s%s (%s), %zu types\n", assembly->name.empty() ? path.c_str() : assembly->name.c_str(),
           assembly->version.empty() ? "" : " ", assembly->version.c_str(), assembly->runtimeVersion.c_str(), assembly->types.size());
    if (path != argv[2]) printf("from %s\n", path.c_str());
    auto lower = [](std::string text) { std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return char(std::tolower(c)); }); return text; };
    auto printType = [&](const ce::DotnetType& type, bool withFields) {
        size_t stored = 0;
        for (const auto& f : type.fields) stored += !f.isStatic && !f.isLiteral && !(type.isEnum && f.name == "value__");
        printf("%s%s%s%s  (%zu instance fields%s)\n", type.isInterface ? "interface " : type.isEnum ? "enum " : type.isValueType ? "struct " : "",
               type.fullName.c_str(), type.base.empty() || type.isEnum || type.isValueType ? "" : " : ",
               type.isEnum || type.isValueType ? "" : type.base.c_str(), stored,
               stored + (type.isEnum ? 1 : 0) >= type.fields.size() ? ""
               : (", " + std::to_string(type.fields.size() - stored - (type.isEnum ? 1 : 0)) + " static or const").c_str());
        if (!withFields) return;
        size_t shown = 0;
        for (const auto& f : type.fields) {
            if (type.isEnum && f.name == "value__") continue;
            if (++shown > 64) { printf("      ... %zu more\n", type.fields.size() - 64); break; }
            printf("      %s%s %s\n", f.isLiteral ? "const " : f.isStatic ? "static " : "", f.type.c_str(), f.name.c_str());
        }
    };
    const std::string want = filter ? lower(filter) : std::string();
    std::vector<const ce::DotnetType*> ordered;
    for (const auto& type : assembly->types)
        if (want.empty() || lower(type.fullName).find(want) != std::string::npos) ordered.push_back(&type);
    if (!want.empty())
        std::stable_sort(ordered.begin(), ordered.end(), [](const ce::DotnetType* a, const ce::DotnetType* b) { return a->fullName.size() < b->fullName.size(); });
    if (want.empty()) {
        std::vector<std::string> names;
        for (const auto& type : assembly->types) names.push_back(type.isInterface || type.isEnum ? std::string() : type.fullName);
        const auto likely = ce::likelyPlayerClasses(names, 10);
        if (!likely.empty()) {
            printf("\nLikely to hold the player's state:\n");
            for (size_t index : likely) printType(assembly->types[index], true);
        }
        printf("\nAll classes, in the file's order:\n");
    }
    const size_t most = limit ? limit : (filter ? 200 : 40);
    const bool withFields = fields || (filter && ordered.size() <= 5);
    for (size_t i = 0; i < ordered.size() && i < most; ++i) printType(*ordered[i], withFields);
    if (ordered.size() > most) printf("  ... %zu more (narrow with a text, or --limit <count>)\n", ordered.size() - most);
    return ordered.empty() ? 1 : 0;
}

static int cmd_pe_info(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli pe-info <program or DLL file> [--imports] [--exports]\n"); return 1; }
    bool listImports = false, listExports = false;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--imports")) listImports = true;
        else if (!strcmp(argv[i], "--exports")) listExports = true;
        else { fprintf(stderr, "Unknown option %s\n", argv[i]); return 1; }
    }
    std::ifstream f(argv[2], std::ios::binary);
    if (!f) { fprintf(stderr, "pe-info: cannot open %s\n", argv[2]); return 1; }
    std::vector<uint8_t> head(65536);
    f.read(reinterpret_cast<char*>(head.data()), static_cast<std::streamsize>(head.size()));
    head.resize(static_cast<size_t>(std::max<std::streamsize>(f.gcount(), 0)));
    const auto info = ce::parsePEHeaderInfo(head);
    if (!info) { fprintf(stderr, "pe-info: %s is not a Windows program or DLL (no PE header)\n", argv[2]); return 2; }
    const char* machine = info->machine == 0x8664 ? "x86-64" : info->machine == 0x14c ? "i386"
                        : info->machine == 0xaa64 ? "ARM64" : "other";
    printf("%s, %s\n", info->pe32Plus ? "PE32+" : "PE32", machine);
    printf("Image base: 0x%llx   Entry point: 0x%x   Size of image: 0x%x\n",
           static_cast<unsigned long long>(info->imageBase), info->entryPoint, info->sizeOfImage);
    const std::time_t linked = static_cast<std::time_t>(info->timestamp);
    std::tm day {};
    char text[32] = "";
    if (linked >= 946684800 && linked <= std::time(nullptr) + 86400 && gmtime_r(&linked, &day))
        std::strftime(text, sizeof text, " (%Y-%m-%d %H:%M UTC)", &day);
    printf("Time stamp: 0x%08x%s\n", info->timestamp, text);
    const auto version = ce::parsePEVersionInfo(argv[2]);
    const auto& strings = version.strings;
    if (version.hasFileVersion) printf("File version: %u.%u.%u.%u\n", version.major, version.minor, version.release, version.build);
    if (!strings.empty()) {
        printf("Version:\n");
        for (const auto& [key, value] : strings) printf("  %s: %s\n", key.c_str(), value.c_str());
        if (const std::string unreal = ce::unrealVersionOf(strings); !unreal.empty()) printf("  Engine: %s\n", unreal.c_str());
    }
    printf("Sections:\n");
    for (const auto& s : info->sections)
        printf("  %-8s rva 0x%08x  size 0x%08x  %c%c%c\n", s.name.c_str(), s.rva, s.virtualSize,
               s.characteristics & 0x40000000 ? 'R' : '-', s.characteristics & 0x80000000 ? 'W' : '-',
               s.characteristics & 0x20000000 ? 'X' : '-');
    const auto imports = ce::parsePEImports(argv[2]);
    const auto exports = ce::parsePEExports(argv[2]);
    std::set<std::string> dlls;
    for (const auto& i : imports) dlls.insert(i.dll);
    printf("Imports: %zu function(s) from %zu DLL(s)%s\n", imports.size(), dlls.size(), listImports || imports.empty() ? "" : " (--imports lists them)");
    if (listImports)
        for (const auto& i : imports)
            printf("  %s  %s  (IAT 0x%llx)\n", i.dll.c_str(), i.name.empty() ? ("#" + std::to_string(i.ordinal)).c_str() : i.name.c_str(),
                   static_cast<unsigned long long>(i.iatRva));
    printf("Exports: %zu%s\n", exports.size(), listExports || exports.empty() ? "" : " (--exports lists them)");
    if (listExports)
        for (const auto& e : exports)
            printf("  0x%08llx  %s%s%s\n", static_cast<unsigned long long>(e.rva),
                   e.name.empty() ? ("#" + std::to_string(e.ordinal)).c_str() : e.name.c_str(),
                   e.forward.empty() ? "" : " -> ", e.forward.c_str());
    return 0;
}

// wolfce-cli re-engine <pid | program file> [--find <text>] [--type <name or index>]:
// the RE Engine type database (analysis/re_engine), and the classes and fields it names.
static int cmd_re_engine(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli re-engine <pid | game program file> [--find <text>] [--type <name or index>]\n"); return 1; }
    std::string findText, typeText;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--find") && i + 1 < argc) findText = argv[++i];
        else if (!strcmp(argv[i], "--type") && i + 1 < argc) typeText = argv[++i];
        else { fprintf(stderr, "Unknown option %s\n", argv[i]); return 1; }
    }
    std::error_code ec;
    const bool isFile = std::filesystem::is_regular_file(argv[2], ec);
    std::unique_ptr<LinuxProcessHandle> proc;
    std::ifstream file;
    ReDbRead read;
    uint64_t address = 0;
    if (isFile) {
        const auto at = findReTypeDbInFile(argv[2]);
        if (!at) { fprintf(stderr, "re-engine: no RE Engine type database (TDB) in this file\n"); return 2; }
        printf("TDB at file offset 0x%llx\n", static_cast<unsigned long long>(*at));
        file.open(argv[2], std::ios::binary);
        const uint64_t base = *at;
        read = [&file, base](uint64_t offset, void* out, size_t size) {
            file.clear();
            file.seekg(static_cast<std::streamoff>(base + offset));
            file.read(static_cast<char*>(out), static_cast<std::streamsize>(size));
            return static_cast<size_t>(file.gcount()) == size;
        };
    } else {
        proc = std::make_unique<LinuxProcessHandle>(parsePid(argv[2]));
        const auto found = findReTypeDatabases(*proc);
        if (found.empty()) { fprintf(stderr, "re-engine: no RE Engine type database (TDB) in this process\n"); return 2; }
        for (const auto& c : found) {
            printf("TDB version %u at 0x%lx%s%s, counts", c.version, (unsigned long)c.address, c.region.empty() ? "" : " in ",
                   c.region.c_str());
            for (uint32_t n : c.counts) printf(" %u", n);
            printf("\n");
        }
        address = found.front().address;
        LinuxProcessHandle* p = proc.get();
        read = [p, address](uint64_t offset, void* out, size_t size) {
            auto got = p->read(address + offset, out, size);
            return got && *got == size;
        };
    }
    if (!isFile && findText.empty() && typeText.empty()) return 0;
    auto db = ReTypeDatabase::open(read, address);
    if (!db) { fprintf(stderr, "re-engine: %s\n", db.error().c_str()); return 2; }
    printf("Version %u: %u types, %u fields\n", db->version(), db->typeCount(), db->fieldCount());
    if (!findText.empty())
        for (uint32_t index : db->find(findText))
            if (auto t = db->type(index)) printf("  %-7u %s  (%u field(s))\n", t->index, t->name.c_str(), t->fieldCount);
    if (!typeText.empty()) {
        uint32_t index = 0;
        char* end = nullptr;
        const unsigned long number = std::strtoul(typeText.c_str(), &end, 10);
        if (end && *end == '\0') index = static_cast<uint32_t>(number);
        else if (auto hits = db->find(typeText, 1); !hits.empty()) index = hits.front();
        const auto t = db->type(index);
        if (!t) { fprintf(stderr, "re-engine: no type '%s'\n", typeText.c_str()); return 2; }
        const auto parent = db->type(t->parent);
        printf("%s (type %u)%s%s, %u byte(s) of fields\n", t->name.c_str(), t->index, parent ? " : " : "",
               parent ? parent->name.c_str() : "", t->fieldBytes);
        // What an object holds, with the base classes' fields; then the class's statics.
        for (const auto& of : db->objectFields(index)) {
            const auto ft = db->type(of.field.type);
            const auto owner = of.owner == index ? std::nullopt : db->type(of.owner);
            printf("  +0x%-5x %-32s %-36s %s\n", of.field.offset, of.field.name.c_str(), ft ? ft->name.c_str() : "?",
                   owner ? owner->name.c_str() : "");
        }
        for (const auto& f : db->fields(index)) {
            const auto ft = db->type(f.type);
            if (f.isStatic) printf("  static  %-32s %s\n", f.name.c_str(), ft ? ft->name.c_str() : "?");
        }
    }
    return 0;
}

// wolfce-cli gamemaker-data <data.win>: what a GameMaker game's data file names.
static int cmd_gamemaker_data(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "Usage: wolfce-cli gamemaker-data <data.win | game.unx>\n"); return 1; }
    std::string bytes;
    {
        std::ifstream in(argv[2], std::ios::binary);
        if (!in) { fprintf(stderr, "Cannot read %s\n", argv[2]); return 2; }
        bytes.assign(std::istreambuf_iterator<char>(in), {});
    }
    std::string error;
    auto data = parseGameMakerData(bytes, &error);
    if (!data) { fprintf(stderr, "%s: %s\n", argv[2], error.c_str()); return 2; }
    printf("%s (%s), version %u.%u.%u.%u, bytecode %u%s\n", data->displayName.empty() ? data->name.c_str() : data->displayName.c_str(),
           data->name.c_str(), data->major, data->minor, data->release, data->build, data->bytecodeVersion,
           data->compiled ? ", compiled (YYC)" : "");
    auto list = [](const char* title, const std::vector<std::string>& names) {
        printf("%s (%zu):", title, names.size());
        for (size_t i = 0; i < names.size() && i < 200; ++i) printf(" %s", names[i].c_str());
        if (names.size() > 200) printf(" ... and %zu more", names.size() - 200);
        printf("\n");
    };
    list("Objects", data->objects);
    list("Rooms", data->rooms);
    list("Scripts", data->scripts);
    list("Global variables", gameMakerGlobals(*data));
    list("Instance variables", gameMakerInstanceVariables(*data));
    return 0;
}

// wolfce-cli lua-check <file.lua>: a Lua script's syntax error and the
// functions it calls that this build lacks, by line; nothing runs.
// Shared tables (core/table_catalog): the review a table gets before it is
// listed, the index of a tables repository, and a search in an index.
static std::optional<std::string> readWholeFile(const std::string& path, size_t most) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::string bytes;
    char buffer[65536];
    while (in.read(buffer, sizeof(buffer)) || in.gcount() > 0) {
        bytes.append(buffer, static_cast<size_t>(in.gcount()));
        if (bytes.size() > most) return std::nullopt;
    }
    return bytes;
}

// table-review FILE [--json]: 0 clean, 1 held for a person, 2 not read.
static int cmd_table_review(int argc, char** argv) {
    if (argc < 3) { std::fprintf(stderr, "Usage: wolfce-cli table-review <table> [--json]\n"); return 2; }
    const bool asJson = argc > 3 && !strcmp(argv[3], "--json");
    const auto bytes = readWholeFile(argv[2], kSharedTableMaxBytes + 1);
    if (!bytes) { std::fprintf(stderr, "Cannot read %s (or it is larger than a shared table may be)\n", argv[2]); return 2; }
    TableReview review = reviewTableBytes(*bytes);
    CheatTable table;
    // A file that is not text is not parsed: the review of its bytes says why.
    if (review.clean() || bytes->size() <= kSharedTableMaxBytes) {
        if (table.loadAuto(argv[2])) review = reviewSharedTable(table, *bytes);
        else review.findings.push_back({"format", "the file", "It does not load as a table."});
    }
    if (asJson) std::printf("%s\n", tableReviewJson(review).c_str());
    else std::fputs(formatTableReview(review, std::string("Review of ") + argv[2]).c_str(), stdout);
    return review.clean() ? 0 : 1;
}

// table-catalog DIR [--approved FILE]: the index of a tables repository on
// stdout. DIR/tables/<game folder>/game.json names the game ("game",
// "steam_app_id", "processes", and per table "tables": {"x.CT": {"title",
// "author", "game_version"}}); every .CT and .wce beside it is reviewed. A
// table the review holds is listed only when its SHA-256 is in the approved
// file (one per line, a person looked at it). Returns 1 when a table was
// left out.
static int cmd_table_catalog(int argc, char** argv) {
    if (argc < 3) { std::fprintf(stderr, "Usage: wolfce-cli table-catalog <repository folder> [--approved <file>]\n"); return 2; }
    namespace fs = std::filesystem;
    const fs::path root = argv[2];
    std::set<std::string> approved;
    if (argc > 4 && !strcmp(argv[3], "--approved")) {
        std::ifstream in(argv[4]);
        for (std::string line; std::getline(in, line);) {
            std::string hex;
            for (const char c : line) {
                if (!std::isxdigit(static_cast<unsigned char>(c))) break;
                hex += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
            if (hex.size() == 64) approved.insert(hex);
        }
    }
    std::error_code ec;
    std::vector<fs::path> folders;
    for (fs::directory_iterator it(root / "tables", ec), end; !ec && it != end; it.increment(ec))
        if (it->is_directory(ec) && !it->is_symlink(ec)) folders.push_back(it->path());
    std::sort(folders.begin(), folders.end());
    TableCatalog catalog;
    int left = 0;
    for (const auto& folder : folders) {
        const auto meta = readWholeFile((folder / "game.json").string(), 1u << 20);
        json::Value game;
        if (!meta || !json::parse(*meta, game) || !game.isObject() || game.getString("game").value_or("").empty()) {
            std::fprintf(stderr, "%s: no game.json that names the game; its tables are left out\n", folder.filename().c_str());
            ++left;
            continue;
        }
        std::vector<fs::path> files;
        for (fs::directory_iterator it(folder, ec), end; !ec && it != end; it.increment(ec))
            if (it->is_regular_file(ec) && !it->is_symlink(ec)) files.push_back(it->path());
        std::sort(files.begin(), files.end());
        for (const auto& file : files) {
            const std::string relative = "tables/" + folder.filename().string() + "/" + file.filename().string();
            if (file.filename() == "game.json") continue;
            if (!catalogPathAllowed(relative)) {
                std::fprintf(stderr, "%s: not a table name a catalog may list; left out\n", relative.c_str());
                ++left;
                continue;
            }
            const auto bytes = readWholeFile(file.string(), kSharedTableMaxBytes + 1);
            CheatTable table;
            if (!bytes || !table.loadAuto(file.string())) {
                std::fprintf(stderr, "%s: does not load as a table; left out\n", relative.c_str());
                ++left;
                continue;
            }
            CatalogEntry entry = catalogEntryFor(table, *bytes, relative);
            const TableReview review = reviewSharedTable(table, *bytes);
            if (!review.clean() && !approved.count(entry.sha256)) {
                std::fputs(formatTableReview(review, relative + ": left out").c_str(), stderr);
                ++left;
                continue;
            }
            entry.game = *game.getString("game");
            if (const auto app = game.getInt("steam_app_id"); app && *app > 0) entry.steamAppId = static_cast<uint64_t>(*app);
            if (const json::Value* list = game.get("processes"); list && list->isArray())
                for (const auto& name : list->arrayValue)
                    if (name.isString() && !name.stringValue.empty()) entry.processes.push_back(name.stringValue);
            if (const json::Value* tables = game.get("tables"); tables && tables->isObject())
                if (const json::Value* own = tables->get(file.filename().string()); own && own->isObject()) {
                    if (const auto v = own->getString("title"); v && !v->empty()) entry.title = *v;
                    if (const auto v = own->getString("author"); v && !v->empty()) entry.author = *v;
                    if (const auto v = own->getString("game_version"); v && !v->empty()) entry.gameVersion = *v;
                }
            // The day the file last changed (a checkout sets it from the commit).
            const auto changed = fs::last_write_time(file, ec);
            if (!ec) {
                const auto system = std::chrono::clock_cast<std::chrono::system_clock>(changed);
                const std::time_t when = std::chrono::system_clock::to_time_t(system);
                std::tm day{};
                gmtime_r(&when, &day);
                char text[16];
                std::strftime(text, sizeof(text), "%Y-%m-%d", &day);
                entry.updated = text;
            }
            catalog.entries.push_back(std::move(entry));
        }
    }
    const std::string index = writeTableCatalog(catalog);
    // What is written must read back: an index this build would refuse is not published.
    if (const auto back = parseTableCatalog(index); !back) {
        std::fprintf(stderr, "The index would not be read back: %s\n", back.error().c_str());
        return 2;
    }
    std::printf("%s\n", index.c_str());
    std::fprintf(stderr, "%zu table(s) listed, %d left out\n", catalog.entries.size(), left);
    return left ? 1 : 0;
}

// table-search INDEX [words...] [--process NAME]: the entries of an index file that match.
static int cmd_table_search(int argc, char** argv) {
    if (argc < 3) { std::fprintf(stderr, "Usage: wolfce-cli table-search <index.json> [words...] [--process <name>]\n"); return 2; }
    const auto bytes = readWholeFile(argv[2], kTableCatalogMaxBytes + 1);
    if (!bytes) { std::fprintf(stderr, "Cannot read %s\n", argv[2]); return 2; }
    const auto catalog = parseTableCatalog(*bytes);
    if (!catalog) { std::fprintf(stderr, "%s: %s\n", argv[2], catalog.error().c_str()); return 2; }
    std::string query, process;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--process") && i + 1 < argc) process = argv[++i];
        else query += (query.empty() ? "" : " ") + std::string(argv[i]);
    }
    const auto found = searchTableCatalog(*catalog, query, process);
    for (const CatalogEntry* e : found)
        std::printf("%-28s %-44s %3d cheat(s)  %s  %s\n", e->game.substr(0, 28).c_str(), e->title.substr(0, 44).c_str(), e->cheats,
                    e->updated.c_str(), e->file.c_str());
    std::printf("%zu of %zu table(s)\n", found.size(), catalog->entries.size());
    return found.empty() ? 1 : 0;
}

static int cmd_lua_check(int argc, char** argv) {
    if (argc < 3) { std::fprintf(stderr, "Usage: wolfce-cli lua-check <file.lua>\n"); return 1; }
    std::ifstream in(argv[2], std::ios::binary);
    if (!in) { std::fprintf(stderr, "Cannot read %s\n", argv[2]); return 2; }
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (text.size() > (size_t(16) << 20)) { std::fprintf(stderr, "%s is too large for a script\n", argv[2]); return 2; }
    SimpleAddressList addressList;
    SymbolResolver resolver;
    LuaEngine engine;
    engine.setAddressList(&addressList);
    engine.setResolver(&resolver);
    const auto findings = checkLuaScript(text, engine.state());
    for (const auto& f : findings)
        std::printf("%s:%d: %s\n", argv[2], f.line,
                    f.kind == "syntax" ? f.detail.c_str() : (f.detail + " is not a function in this build (or only in the GUI)").c_str());
    if (findings.empty()) std::printf("%s: no syntax error; every function it calls is in this build\n", argv[2]);
    return findings.empty() ? 0 : 1;
}

// A new game profile from the names of a game's files (core/game_profile).
static int cmd_game_profile(int argc, char** argv) {
    std::string name;
    uint32_t steam = 0;
    bool save = false;
    for (int i = 3; i < argc; ++i) {
        if (!strcmp(argv[i], "--name") && i + 1 < argc) name = argv[++i];
        else if (!strcmp(argv[i], "--steam") && i + 1 < argc) steam = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        else if (!strcmp(argv[i], "--save")) save = true;
        else { std::fprintf(stderr, "Unknown option %s\n", argv[i]); return 2; }
    }
    std::error_code ec;
    if (!std::filesystem::is_directory(argv[2], ec)) { std::fprintf(stderr, "%s is not a folder\n", argv[2]); return 2; }
    const GameProfile profile = profileFromFolder(argv[2], name, steam);
    std::printf("%s\n", writeGameProfile(profile).c_str());
    if (profile.engine.empty()) std::fprintf(stderr, "The engine is not one Wolf CE knows by its files.\n");
    if (save) {
        auto written = saveGameProfile(defaultProfilesFolder(), profile);
        if (!written) { std::fprintf(stderr, "Could not save: %s\n", written.error().c_str()); return 1; }
        std::fprintf(stderr, "Saved as %s\n", written->c_str());
    }
    return 0;
}

static int cmd_table_check(int argc, char** argv) {
    CheatTable table;
    if (!table.loadAuto(argv[2])) { std::fprintf(stderr, "Could not load the table %s\n", argv[2]); return 2; }
    SimpleAddressList addressList;
    SymbolResolver resolver;
    LuaEngine engine;
    engine.setAddressList(&addressList);
    engine.setResolver(&resolver);
    const auto report = checkTable(table, engine.state());
    std::fputs(formatTableCheckReport(report, std::string("Table check: ") + argv[2]).c_str(), stdout);
    if (!report.ok())
        std::fputs("\nForm and control functions (createForm, createButton, ...) exist only in the GUI:"
                   " use Table > Check table compatibility there for the full picture.\n", stdout);
    (void)argc;
    return report.ok() ? 0 : 1;
}

// aobcheck PID FILE: every aobscan pattern of a table against the running
// game, how often it matches, and for one that does not, the Proton form of
// the pattern (core/proton_patterns) and whether that matches. Reads only.
static int cmd_aobcheck(int argc, char** argv) {
    (void)argc;
    const pid_t pid = static_cast<pid_t>(std::strtol(argv[2], nullptr, 10));
    CheatTable table;
    if (!table.loadAuto(argv[3])) { std::fprintf(stderr, "Could not load the table %s\n", argv[3]); return 2; }
    LinuxProcessHandle proc(pid);
    const std::string hint = uncompiledCodeHint(pid);
    int failing = 0, total = 0;
    for (const auto& c : checkTablePatterns(proc, table)) {
        ++total;
        std::printf("%-40s %-28s %s\n", c.description.substr(0, 40).c_str(), c.symbol.c_str(),
                    c.matches < 0 ? "invalid pattern" : (std::to_string(c.matches) + " match(es)").c_str());
        if (c.matches != 0) continue;
        ++failing;
        if (!c.proton.pattern.empty()) {
            std::printf("    Proton form (%ld match(es)): %s\n", c.protonMatches, c.proton.pattern.c_str());
            for (const auto& change : c.proton.changes) std::printf("      - %s\n", change.c_str());
        }
    }
    std::printf("\n%d of %d patterns found nothing.\n", failing, total);
    if (failing && !hint.empty()) std::printf("%s\n", hint.substr(1).c_str());
    return failing ? 1 : 0;
}

// Offline browse of a Unity IL2CPP `global-metadata.dat`: recovers the class
// layout (assembly image -> class namespace.name -> field names) without a live
// process. Field byte OFFSETS and field TYPE names are not in the metadata (they
// live in GameAssembly.so), so this lists names/grouping only. Doubles as the
// harness for validating the version-specific table layout against a real file.
// Try to find the GameAssembly binary next to a metadata file. Layout:
// <Game>/GameAssembly.{so,dll} with metadata at <Game>/<X>_Data/il2cpp_data/
// Metadata/global-metadata.dat, so the game root is three parents up.
static std::string autoLocateGameAssembly(const std::string& metaPath) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path root = fs::path(metaPath).parent_path().parent_path().parent_path().parent_path();
    for (const char* n : {"GameAssembly.so", "GameAssembly.dll", "libil2cpp.so"}) {
        fs::path c = root / n;
        if (fs::is_regular_file(c, ec)) return c.string();
    }
    return {};
}

static int cmd_il2cpp(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: cescan il2cpp <global-metadata.dat> [--class <substr>] "
                        "[--fields] [--methods] [--object <class>] [--binary <GameAssembly>]\n");
        return 1;
    }
    const char* path = nullptr;
    pid_t pidArg = 0;
    std::string filter, binaryPath, objectClass;
    bool showFields = false, showMethods = false;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--pid") && i + 1 < argc) pidArg = parsePid(argv[++i]);
        else if (!strcmp(argv[i], "--class") && i + 1 < argc) filter = argv[++i];
        else if (!strcmp(argv[i], "--fields")) showFields = true;
        else if (!strcmp(argv[i], "--methods")) showMethods = true;
        else if (!strcmp(argv[i], "--binary") && i + 1 < argc) binaryPath = argv[++i];
        else if (!strcmp(argv[i], "--object") && i + 1 < argc) objectClass = argv[++i];
        else if (argv[i][0] != '-' && !path) path = argv[i];   // positional metadata file
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }   // a typo, not ignored
    }

    // --pid: resolve directly from a running Unity game. Auto-locates the metadata and
    // GameAssembly from its maps (through the sandbox root for Proton/Flatpak), so the
    // user needn't hunt for the files. Offsets are always resolved here.
    if (pidArg > 0) {
        LinuxProcessHandle proc(pidArg);
        ce::Il2CppBinaryLayout layout = ce::resolveIl2CppForProcess(proc);
        if (!layout.ok) { fprintf(stderr, "cescan il2cpp --pid: %s\n", layout.error.c_str()); return 1; }
        printf("IL2CPP resolved from pid %d: %zu classes\n", pidArg, layout.classes.size());

        if (!objectClass.empty()) {
            std::string full;
            for (const auto& c : layout.classes)
                if (c.fullName() == objectClass || c.name == objectClass) { full = c.fullName(); break; }
            if (full.empty())
                for (const auto& c : layout.classes)
                    if (c.fullName().find(objectClass) != std::string::npos) { full = c.fullName(); break; }
            if (full.empty()) { fprintf(stderr, "cescan il2cpp --object: class '%s' not found\n", objectClass.c_str()); return 1; }
            auto fields = ce::il2cppObjectFieldLayout(layout, full);
            printf("\nobject layout of %s (%zu instance fields, incl. inherited):\n", full.c_str(), fields.size());
            for (const auto& f : fields) {
                std::string from = (f.declaringType != full) ? ("  <- " + f.declaringType) : "";
                printf("  +0x%-5x %-24s %s%s\n", f.offset, f.typeName.c_str(), f.name.c_str(), from.c_str());
            }
            return 0;
        }

        size_t matched = 0, printed = 0; const size_t kCap = 200;
        for (const auto& c : layout.classes) {
            std::string full = c.fullName();
            if (!filter.empty() && full.find(filter) == std::string::npos) continue;
            ++matched; if (printed >= kCap) continue;
            printf("  %s  (%zu fields)\n", full.c_str(), c.fields.size());
            if (showFields)
                for (const auto& rf : c.fields) {
                    const char* kind = rf.isConst ? "const" : (rf.isStatic ? "static" : "");
                    printf("      +0x%-5x %-24s %-26s %s\n", rf.offset, rf.typeName.c_str(),
                           rf.name.c_str(), kind);
                }
            if (showMethods)
                for (const auto& m : c.methods)
                    printf("      method +0x%-8lx %s\n", (unsigned long)m.rva, m.name.c_str());
            ++printed;
        }
        if (matched > printed) printf("  ... %zu more (narrow with --class <substr>)\n", matched - printed);
        printf("(%zu matching class%s)\n", matched, matched == 1 ? "" : "es");
        return 0;
    }

    if (!path) { fprintf(stderr, "cescan il2cpp: need a global-metadata.dat path or --pid <pid>\n"); return 1; }
    std::ifstream in(path, std::ios::binary);
    if (!in) { fprintf(stderr, "cescan il2cpp: cannot open %s\n", path); return 1; }
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(in)),
                             std::istreambuf_iterator<char>());
    if (!isIl2CppMetadata(buf.data(), buf.size())) {
        fprintf(stderr, "cescan il2cpp: %s is not a global-metadata.dat (bad magic)\n", path);
        return 1;
    }
    auto md = parseIl2CppMetadata(buf.data(), buf.size());
    if (!md) { fprintf(stderr, "cescan il2cpp: failed to parse %s\n", path); return 1; }

    printf("global-metadata.dat: version %d, %zu names, %zu string literals\n",
           md->version, md->strings.size(), md->stringLiterals.size());
    if (!md->tablesDecoded) {
        printf("type/field tables: not decoded (metadata version %d has no known layout here;\n"
               "supported: 27-31). The names above are still available.\n", md->version);
        if (md->version > 31)
            printf("note: version %d is newer than this build knows; even the names may be "
                   "unreliable (the header layout can differ).\n", md->version);
        return 0;
    }

    printf("type/field tables: %zu types across %zu images\n",
           md->types.size(), md->images.size());

    // Resolve field byte offsets from the GameAssembly binary if we can find one.
    if (binaryPath.empty()) binaryPath = autoLocateGameAssembly(path);
    ce::Il2CppBinaryLayout layout;
    if (!binaryPath.empty()) {
        layout = ce::resolveIl2CppLayout(*md, binaryPath);
        if (layout.ok)
            printf("field offsets: resolved from %s\n", binaryPath.c_str());
        else
            printf("field offsets: unavailable (%s)\n", layout.error.c_str());
    } else {
        printf("field offsets: no GameAssembly binary found (pass --binary <path>)\n");
    }
    const bool haveOffsets = layout.ok && layout.classes.size() == md->types.size();

    // --object: print one class's COMPLETE instance layout (own + inherited).
    if (!objectClass.empty()) {
        if (!haveOffsets) {
            fprintf(stderr, "cescan il2cpp --object: needs the GameAssembly binary (pass --binary)\n");
            return 1;
        }
        std::string full;
        for (const auto& c : layout.classes) if (c.fullName() == objectClass) { full = objectClass; break; }
        if (full.empty())
            for (const auto& c : layout.classes) if (c.name == objectClass) { full = c.fullName(); break; }
        if (full.empty())
            for (const auto& c : layout.classes)
                if (c.fullName().find(objectClass) != std::string::npos) { full = c.fullName(); break; }
        if (full.empty()) { fprintf(stderr, "cescan il2cpp --object: class '%s' not found\n", objectClass.c_str()); return 1; }
        auto fields = ce::il2cppObjectFieldLayout(layout, full);
        printf("\nobject layout of %s (%zu instance fields, incl. inherited):\n", full.c_str(), fields.size());
        for (const auto& f : fields) {
            std::string from = (f.declaringType != full) ? ("  <- " + f.declaringType) : "";
            printf("  +0x%-5x %-24s %s%s\n", f.offset, f.typeName.c_str(), f.name.c_str(), from.c_str());
        }
        return 0;
    }

    printf("\nclasses%s%s:\n",
           filter.empty() ? " (add --class <substr> to filter, --fields to list fields)" : "",
           haveOffsets ? "" : " (offsets need the GameAssembly binary)");
    size_t matched = 0, printed = 0;
    const size_t kCap = 200;
    for (size_t ti = 0; ti < md->types.size(); ++ti) {
        const auto& t = md->types[ti];
        std::string full = t.fullName();
        if (!filter.empty() && full.find(filter) == std::string::npos) continue;
        ++matched;
        if (printed >= kCap) continue;
        printf("  %s  (%zu fields)\n", full.c_str(), t.fields.size());
        if (showFields) {
            for (size_t fi = 0; fi < t.fields.size(); ++fi) {
                if (haveOffsets) {
                    const auto& rf = layout.classes[ti].fields[fi];
                    const char* kind = rf.isConst ? "const" : (rf.isStatic ? "static" : "");
                    printf("      +0x%-5x %-24s %-26s %s\n", rf.offset, rf.typeName.c_str(),
                           rf.name.c_str(), kind);
                } else {
                    printf("      %s\n", t.fields[fi].name.c_str());
                }
            }
        }
        // Methods (resolved from the binary in the same pass as field offsets).
        if (showMethods && haveOffsets) {
            const auto& methods = layout.classes[ti].methods;
            for (const auto& m : methods)
                printf("      method +0x%-8lx %s\n", (unsigned long)m.rva, m.name.c_str());
            if (methods.empty())
                printf("      (no methods with a compiled body)\n");
        }
        ++printed;
    }
    if (matched > printed)
        printf("  ... %zu more (narrow with --class <substr>)\n", matched - printed);
    printf("(%zu matching class%s)\n", matched, matched == 1 ? "" : "es");
    return 0;
}

// Generate a unique AOB signature for a code address (portable across restarts).
static int cmd_signature(pid_t pid, uintptr_t addr, size_t maxBytes) {
    LinuxProcessHandle proc(pid);
    auto sig = ce::makeSignature(proc, addr, maxBytes);
    if (sig.pattern.empty()) {
        fprintf(stderr, "cescan signature: cannot build one at 0x%lx (unreadable/out of range)\n",
                (unsigned long)addr);
        return 1;
    }
    printf("%s\n", sig.pattern.c_str());
    const char* verdict =
        sig.incomplete ? "uniqueness NOT verified (part of the module could not be read)"
        : !sig.unique  ? "NOT unique within maxbytes (raise it)"
        : sig.moduleWide ? "unique in its module (not checked process-wide)"
                         : "unique in its memory region (not checked process-wide)";
    fprintf(stderr, "# %zu bytes, %s\n", sig.length, verdict);
    return 0;
}

// cescan analyze <pid> <what> [args] [--module <name>]
// Surfaces the static reverse-engineering toolkit (the same cecore functions the
// GUI and Lua use) from the shell. `what` is one of: strings, statics, caves
// [minSize], functions, xrefs <addr>, asm "<instruction>".
static int cmd_analyze(pid_t pid, int argc, char** argv) {
    if (argc < 1) {
        fprintf(stderr, "usage: cescan analyze <pid> <strings|statics|caves|functions|"
                        "xrefs <addr>|asm \"<insn>\"> [--module <name>]\n");
        return 1;
    }
    const char* what = argv[0];

    // Pull an optional --module <name> out of the tail; the rest are positionals.
    std::string modName;
    std::vector<const char*> pos;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--module")) {
            if (i + 1 >= argc) { fprintf(stderr, "cescan analyze: --module needs a name\n"); return 1; }
            modName = argv[++i];
        } else if (argv[i][0] == '-' && argv[i][1] == '-') {
            fprintf(stderr, "cescan analyze: unknown option %s\n", argv[i]); return 1;
        } else pos.push_back(argv[i]);
    }

    LinuxProcessHandle proc(pid);
    if (auto problem = ce::memoryAccessProblem(proc)) {   // nothing found is not "no strings"
        fprintf(stderr, "cescan analyze: %s\n", problem->c_str());
        return 1;
    }
    auto mods = proc.modules();
    if (mods.empty()) { fprintf(stderr, "cescan analyze: no modules for pid %d\n", pid); return 1; }
    const ce::ModuleInfo* mod = nullptr;
    if (!modName.empty()) {
        for (auto& m : mods) if (m.name == modName) { mod = &m; break; }
        if (!mod) { fprintf(stderr, "cescan analyze: module '%s' not found\n", modName.c_str()); return 1; }
    } else {
        mod = &mods.front();   // main executable is enumerated first
    }

    const auto machineArch = ce::disassemblerArchFor(proc, mod->base);
    if (!machineArch) { fprintf(stderr, "cescan analyze: %s\n", machineArch.error().c_str()); return 1; }
    ce::CodeAnalyzer an(*machineArch);
    if (!strcmp(what, "strings")) {
        for (const auto& r : an.findReferencedStrings(proc, *mod))
            printf("0x%lx  %s\n", (unsigned long)r.target, r.text.c_str());
    } else if (!strcmp(what, "statics")) {
        for (const auto& s : an.findStatics(proc, *mod))
            printf("0x%lx  %zu refs\n", (unsigned long)s.address, s.references);
    } else if (!strcmp(what, "caves")) {
        size_t minSize = !pos.empty() ? (size_t)parseUInt(pos[0], "minimum size", 1u << 20) : 16;
        for (const auto& c : an.findCodeCaves(proc, *mod, minSize))
            printf("0x%lx  %zu bytes\n", (unsigned long)c.address, c.size);
    } else if (!strcmp(what, "functions")) {
        for (const auto& f : an.enumerateFunctions(proc, *mod))
            printf("0x%lx  %zu refs\n", (unsigned long)f.address, f.references);
    } else if (!strcmp(what, "xrefs")) {
        if (pos.empty()) { fprintf(stderr, "cescan analyze xrefs: need <addr>\n"); return 1; }
        // Any address form (module+offset too), like every other address argument.
        const std::string target_pid = std::to_string(pid);
        uintptr_t target = parseAddress(target_pid.c_str(), pos[0]);
        for (const auto& r : an.findReferencesTo(proc, *mod, target))
            printf("0x%lx  %s\n", (unsigned long)r.address, r.text.c_str());
    } else if (!strcmp(what, "asm")) {
        if (pos.empty()) { fprintf(stderr, "cescan analyze asm: need \"<instruction>\"\n"); return 1; }
        for (const auto& r : an.findAssemblyPattern(proc, *mod, pos[0]))
            printf("0x%lx  %s\n", (unsigned long)r.address, r.text.c_str());
    } else {
        fprintf(stderr, "cescan analyze: unknown '%s'\n", what);
        return 1;
    }
    fprintf(stderr, "# module %s @ 0x%lx\n", mod->name.c_str(), (unsigned long)mod->base);
    return 0;
}


static int cmd_gdb(int argc,char** argv) {
    if (argc<5) {usage();return 1;}
    const auto port=static_cast<uint16_t>(parseUInt(argv[3],"GDB port",65535));
    if (!port) {fprintf(stderr,"GDB port must be positive\n");return 1;}
    GdbProcessOptions options;std::vector<std::string> args;
    std::optional<ValueType> scanType;
    bool verify=false;
    auto badArguments=[](){fprintf(stderr,"Invalid GDB arguments; use 'cescan gdb --help'\n");return 1;};
    for (int i=4;i<argc;++i) {
        if (!std::strcmp(argv[i],"--le") || !std::strcmp(argv[i],"--be")) {
            const auto order=!std::strcmp(argv[i],"--le") ? ByteOrder::Little : ByteOrder::Big;
            if (options.byteOrder!=ByteOrder::Unknown && options.byteOrder!=order) {fprintf(stderr,"Conflicting byte orders\n");return 1;}
            options.byteOrder=order;
        } else if (!std::strcmp(argv[i],"--width") && i+1<argc) {
            const auto width=static_cast<uint8_t>(parseUInt(argv[++i],"pointer width",8));
            if (width!=4 && width!=8) {fprintf(stderr,"Pointer width must be 4 or 8\n");return 1;}
            if (options.pointerWidth && options.pointerWidth!=width) {fprintf(stderr,"Conflicting pointer widths\n");return 1;}
            options.pointerWidth=width;
        } else if (!std::strcmp(argv[i],"--verify")) {
            verify=true;
        } else if (!std::strcmp(argv[i],"--type") && i+1<argc) {
            if (scanType) return badArguments();
            scanType=parseValueType(argv[++i]);
            if (!scanType) {fprintf(stderr,"Unknown scan type\n");return 1;}
        } else args.emplace_back(argv[i]);
    }
    if (args.empty()) return badArguments();
    const auto& operation=args[0];
    if (scanType && operation!="scan") return badArguments();
    if (verify && operation!="write") return badArguments();
    uintptr_t address=0;size_t size=0;ScanConfig config;
    std::vector<uint8_t> bytes;
    if (operation=="info") {if (args.size()!=1) return badArguments();}
    else if (operation=="step") {
        if (args.size()>2) return badArguments();
        size=args.size()==2 ? static_cast<size_t>(parseUInt(args[1].c_str(),"step count",1000)) : 1;
        if (!size) return badArguments();
    }
    else if (operation=="reg") {if (args.size()!=2 && args.size()!=3) return badArguments();}
    else if (operation=="read" || operation=="disasm") {
        if (args.size()!=3) return badArguments();
        address=static_cast<uintptr_t>(parseUInt(args[1].c_str(),"guest address",UINTPTR_MAX));
        size=static_cast<size_t>(parseUInt(args[2].c_str(),"read size or instruction count",operation=="read" ? (16u<<20) : 65536));
    } else if (operation=="write" || operation=="asm") {
        if (args.size()!=3 || args[2].empty()) return badArguments();
        address=static_cast<uintptr_t>(parseUInt(args[1].c_str(),"guest address",UINTPTR_MAX));
    } else if (operation=="scan") {
        if (args.size()!=4) return badArguments();
        address=static_cast<uintptr_t>(parseUInt(args[1].c_str(),"scan address",UINTPTR_MAX));
        size=static_cast<size_t>(parseUInt(args[2].c_str(),"scan size",UINTPTR_MAX));
        if (!size || size>UINTPTR_MAX-address) {fprintf(stderr,"Invalid guest scan range\n");return 1;}
        config.valueType=scanType.value_or(ValueType::ByteArray);
        if (config.valueType==ValueType::ByteArray) {
            if (!config.parseAOB(args[3])) {fprintf(stderr,"Invalid guest scan pattern\n");return 1;}
        } else if (config.valueType==ValueType::String || config.valueType==ValueType::UnicodeString) {
            if (args[3].empty()) return badArguments();
            config.stringValue=args[3];
        } else if (config.valueType==ValueType::Float || config.valueType==ValueType::Double) {
            char* end=nullptr;errno=0;config.floatValue=std::strtod(args[3].c_str(),&end);
            if (end==args[3].c_str() || *end || (errno==ERANGE && (config.floatValue==0 || !std::isfinite(config.floatValue)))) {fprintf(stderr,"Invalid guest scan number\n");return 1;}
        } else if (config.valueType==ValueType::Byte || config.valueType==ValueType::Int16 ||
                   config.valueType==ValueType::Int32 || config.valueType==ValueType::Int64 || config.valueType==ValueType::Pointer) {
            bool valid=false;config.intValue=parseIntegerScalar(args[3],false,valid);
            if (!valid) {fprintf(stderr,"Invalid guest scan integer\n");return 1;}
        } else {fprintf(stderr,"Guest CLI scans support numeric, pointer, string, unicode and aob types\n");return 1;}
        options.regions.push_back({address,size,MemProt::ReadWrite,MemType::Private,MemState::Committed,{}});
        config.compareType=ScanCompare::Exact;config.alignment=1;
        config.startAddress=address;config.stopAddress=address+size-1;
    } else if (operation=="pointerscan") {
        // pointerscan <target> <range start> <range size> [depth] [max offset]:
        // pointer paths to target from pointers stored in that guest range
        // (a guest has no modules, so the bases are plain addresses).
        if (args.size()<4 || args.size()>6) return badArguments();
        address=static_cast<uintptr_t>(parseUInt(args[1].c_str(),"target address",UINTPTR_MAX));
        const auto start=static_cast<uintptr_t>(parseUInt(args[2].c_str(),"range start",UINTPTR_MAX));
        size=static_cast<size_t>(parseUInt(args[3].c_str(),"range size",64u<<20));
        if (!size || size>UINTPTR_MAX-start) {fprintf(stderr,"Invalid guest range\n");return 1;}
        options.regions.push_back({start,size,MemProt::ReadWrite,MemType::Private,MemState::Committed,{}});
    } else {fprintf(stderr,"Unknown GDB operation '%s'\n",operation.c_str());return 1;}
    if (operation=="write" || (operation=="reg" && args.size()==3)) {
        const auto& text=args[2];
        if (text.empty() || text.size()%2 || text.size()>(32u<<20)) {fprintf(stderr,"Expected hexadecimal byte pairs\n");return 1;}
        auto nibble=[](char c)->int {if (c>='0' && c<='9') return c-'0';if (c>='a' && c<='f') return c-'a'+10;if (c>='A' && c<='F') return c-'A'+10;return -1;};
        for (size_t i=0;i<text.size();i+=2) {
            int a=nibble(text[i]),b=nibble(text[i+1]);if (a<0 || b<0) {fprintf(stderr,"Invalid hexadecimal bytes\n");return 1;}
            bytes.push_back(static_cast<uint8_t>((a<<4)|b));
        }
    }
    auto opened=GdbProcessHandle::connect(argv[2],port,options);
    if (!opened) {fprintf(stderr,"GDB: %s\n",opened.error().c_str());return 1;}
    auto& process=**opened;
    if (operation=="info") {
        const auto description=process.targetDescription();const auto& target=process.registerDescription();
        if (!description.live) {fprintf(stderr,"GDB: %s\n",process.lastTransportError().c_str());return 1;}
        printf("transport=GDB architecture=%s pointerWidth=%u byteOrder=%s abi=%s registers=%zu\n",
            target.architecture.c_str(),description.program.pointerWidth,byteOrderName(description.program.byteOrder),
            targetAbiName(description.program.abi),target.registers.size());return 0;
    }
    if (operation=="step") {
        // One instruction at a time on the stopped CPU (RSP "s"); each step's stop reply is checked.
        for (size_t i=0;i<size;++i) {
            auto stop=process.remoteCommand("s");
            if (!stop) {fprintf(stderr,"GDB step: %s\n",stop.error().c_str());return 1;}
            if (stop->empty() || (stop->front()!='S' && stop->front()!='T')) {fprintf(stderr,"GDB step: unexpected reply %s\n",stop->c_str());return 1;}
        }
        auto pc=process.readRegister("pc");
        if (!pc) {fprintf(stderr,"%s\n",pc.error().c_str());return 1;}
        printf("stepped %zu, pc=",size);for (uint8_t byte:*pc) printf("%02x",byte);puts("");
        return 0;
    }
    if (operation=="reg") {
        if (args.size()==3) {auto result=process.writeRegister(args[1],bytes);if (!result) {fprintf(stderr,"%s\n",result.error().c_str());return 1;}}
        auto result=process.readRegister(args[1]);if (!result) {fprintf(stderr,"%s\n",result.error().c_str());return 1;}
        printf("%s=",args[1].c_str());for (uint8_t byte:*result) printf("%02x",byte);puts("");return 0;
    }
    if (operation=="write") {
        auto result=process.write(address,bytes.data(),bytes.size());
        if (!result || *result!=bytes.size()) {fprintf(stderr,"Incomplete GDB write (%zu of %zu bytes): %s\n",result ? *result : 0,bytes.size(),process.lastTransportError().c_str());return 1;}
        printf("Wrote %zu bytes\n",*result);
        if (verify) {
            // The guest's memory as it is now: the bytes written, or the write did not take.
            std::vector<uint8_t> back(bytes.size());
            auto read=process.read(address,back.data(),back.size());
            if (!read || *read!=back.size()) {fprintf(stderr,"GDB: the written bytes cannot be read back: %s\n",process.lastTransportError().c_str());return 1;}
            printf("Read back ");for (uint8_t byte:back) printf("%02x",byte);puts("");
            if (back!=bytes) {fprintf(stderr,"GDB: the guest kept other bytes than were written\n");return 1;}
        }
        return 0;
    }
    if (operation=="pointerscan") {
        PointerScanConfig pointers;
        pointers.targetAddress=address;
        pointers.maxDepth=args.size()>4 ? static_cast<int>(parseUInt(args[4].c_str(),"depth",kPointerScanMaxDepth)) : 2;
        pointers.maxOffset=args.size()>5 ? static_cast<int>(parseUInt(args[5].c_str(),"max offset",kPointerScanMaxOffset)) : 256;
        pointers.staticOnly=false;
        if (pointers.maxDepth<1) {fprintf(stderr,"Depth must be at least 1\n");return 1;}
        PointerScanner scanner;
        const auto paths=scanner.scan(process,pointers);
        if (!process.targetDescription().live) {fprintf(stderr,"Guest pointer scan failed or disconnected\n");return 1;}
        size_t shown=0;
        for (const auto& path:paths) {
            if (++shown>100) break;
            printf("%s -> 0x%lx\n",path.toString().c_str(),static_cast<unsigned long>(PointerScanner::dereference(process,path)));
        }
        printf("Found %zu paths\n",paths.size());
        return 0;
    }
    if (operation=="scan") {
        try {
            MemoryScanner scanner(1);auto result=scanner.firstScan(process,config);
            if (result.hasWriteError() || !process.targetDescription().live) {fprintf(stderr,"Guest scan failed or disconnected\n");return 1;}
            printf("Found %zu matches\n",result.count());
            ValueIoOptions display;display.byteOrder=result.byteOrder();display.pointerWidth=result.pointerWidth();
            std::vector<uint8_t> value(result.valueSize());
            for (size_t i=0;i<result.count();++i) {
                printf("0x%lx",static_cast<unsigned long>(result.address(i)));
                if (scanType) {
                    result.value(i,value.data(),value.size());
                    auto text=decodeTypedValue(config.valueType,value,display);
                    printf(" = %s",text ? text->c_str() : "??");
                }
                puts("");
            }
            return 0;
        } catch (const std::exception& error) {fprintf(stderr,"Guest scan: %s\n",error.what());return 1;}
    }
    if (operation=="asm") {
        // Assembled for the guest CPU at that address, written, then read back
        // and decoded, so what landed in guest memory is what was asked for.
        auto architecture=disassemblerArchFor(process,address);
        if (!architecture) {fprintf(stderr,"Guest instruction architecture is unavailable\n");return 1;}
        auto keystone=ce::assemblerArchFor(*architecture);
        if (!keystone) {fprintf(stderr,"asm: %s\n",keystone.error().c_str());return 1;}
        std::vector<uint8_t> code;
        try {
            Assembler assembler(*keystone);
            auto assembled=assembler.assemble(args[2],address);
            if (!assembled) {fprintf(stderr,"asm: %s\n",assembled.error().c_str());return 1;}
            code=std::move(*assembled);
        } catch (const std::exception& error) {fprintf(stderr,"asm: %s\n",error.what());return 1;}
        if (code.empty()) {fprintf(stderr,"asm: no bytes\n");return 1;}
        auto written=process.write(address,code.data(),code.size());
        if (!written || *written!=code.size()) {fprintf(stderr,"Incomplete GDB write (%zu of %zu bytes): %s\n",written ? *written : 0,code.size(),process.lastTransportError().c_str());return 1;}
        std::vector<uint8_t> back(code.size());
        auto read=process.read(address,back.data(),back.size());
        if (!read || *read!=back.size() || back!=code) {fprintf(stderr,"asm: the guest does not read back what was written\n");return 1;}
        Disassembler decoder(*architecture);
        for (const auto& instruction:decoder.disassemble(address,{back.data(),back.size()},16))
            printf("0x%lx  %s %s\n",static_cast<unsigned long>(instruction.address),instruction.mnemonic.c_str(),instruction.operands.c_str());
        return 0;
    }
    if (operation=="disasm") {
        auto architecture=disassemblerArchFor(process,address);
        if (!architecture) {fprintf(stderr,"Guest instruction architecture is unavailable\n");return 1;}
        bytes.resize(size*16);auto read=process.read(address,bytes.data(),bytes.size());
        if (!read) {fprintf(stderr,"%s\n",process.lastTransportError().c_str());return 1;}
        Disassembler decoder(*architecture);auto instructions=decoder.disassemble(address,{bytes.data(),*read},size);
        for (const auto& instruction:instructions) printf("0x%lx  %s %s\n",static_cast<unsigned long>(instruction.address),instruction.mnemonic.c_str(),instruction.operands.c_str());
        return instructions.empty() && size ? 1 : 0;
    }
    bytes.resize(size);auto read=process.read(address,bytes.data(),bytes.size());
    if (!read) {fprintf(stderr,"%s\n",process.lastTransportError().c_str());return 1;}
    for (size_t i=0;i<*read;++i) printf("%02x",bytes[i]);
    puts("");
    return *read==size ? 0 : 1;
}

// mcp: the Model Context Protocol server on stdin and stdout.
static int mcpCommand(int argc, char** argv) {
    // Model Context Protocol server on stdin/stdout for AI agents (Claude Code,
    // Claude Desktop, ...). Writes to the game stay off unless asked for.
    ce::AgentSessionOptions options;
    for (int i = 2; i < argc; ++i) {
        if (!strcmp(argv[i], "--allow-writes")) options.allowWrites = true;
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); return 1; }
    }
    options.stopRequested = [] { return g_freezeStop != 0; };   // a running watch ends on SIGTERM
    // stdout carries the protocol. Keep a private copy of it for responses and
    // point the ordinary stdout at stderr, so stray library output can never
    // corrupt the message stream.
    // The copy is written directly: reopening it by path fails when the
    // client's stdio is a socket, as Node-based clients use.
    fflush(stdout);
    const int protocolFd = dup(STDOUT_FILENO);
    if (protocolFd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0) { perror("mcp"); return 1; }
    FdOutputBuffer protocolBuffer(protocolFd);
    std::ostream protocol(&protocolBuffer);
    fprintf(stderr, "wolfce-cli mcp: serving Wolf CE tools on stdin/stdout (writes %s)\n",
            options.allowWrites ? "enabled" : "disabled");
    // End cleanly on SIGINT/SIGTERM or when the client goes away, so the
    // session's destructor undoes the scripts it enabled. Without
    // SA_RESTART a signal also ends a read waiting for the next request.
    signal(SIGPIPE, SIG_IGN);
    g_freezeStop = 0;
    struct sigaction stopAction {};
    stopAction.sa_handler = onFreezeSignal;
    sigemptyset(&stopAction.sa_mask);
    for (int sig : kStopSignals) sigaction(sig, &stopAction, nullptr);
    ce::AgentSession session(options);
    return ce::runMcpServer(std::cin, protocol, session, CECORE_VERSION, [] { return g_freezeStop != 0; });
}

// read: read typed values or bytes at an address.
static int readCommand(int argc, char** argv) {
    // Cap the requested size so an adversarial/typo'd argument can't trigger
    // an uncaught std::bad_alloc that terminates the process. 256 MB ceiling.
    constexpr unsigned long long kMaxReadSize = 256ull * 1024 * 1024;
    size_t size = 64;
    const char* typeStr = nullptr;
    ce::ValueCodec codec;
    bool bigEndian = false;
    std::string encoding = "UTF-8";
    std::optional<ByteOrder> byteOrder;
    int i = 4;
    // Optional positional [size] (only if it isn't the --type flag), then --type.
    if (argc >= 5 && argv[4][0] != '-') {
        size = static_cast<size_t>(parseUInt(argv[4], "read size", kMaxReadSize));
        i = 5;
    }
    for (; i < argc; ++i) {
        if (!strcmp(argv[i], "--type") && i + 1 < argc) typeStr = argv[++i];
        else if (!strcmp(argv[i], "--be")) { bigEndian = true; byteOrder = ByteOrder::Big; }
        else if (!strcmp(argv[i], "--le")) { bigEndian = false; byteOrder = ByteOrder::Little; }
        else if (!strcmp(argv[i], "--encoding") && i + 1 < argc) encoding = argv[++i];
        else if (!strcmp(argv[i], "--codec") && i + 1 < argc) {
            auto c = ce::ValueCodec::parse(argv[++i]);
            if (!c) { fprintf(stderr, "Invalid --codec (use xor:0xKEY, add:N, rol:N, ror:N)\n"); return 1; }
            codec = *c;
        }
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    return cmd_read(parsePid(argv[2]), parseAddress(argv[2], argv[3]), size, typeStr, codec, bigEndian, encoding, byteOrder);
}

// write: write a typed value, optionally checking it stays.
static int writeCommand(int argc, char** argv) {
    ValueType vt = ValueType::Int32;
    ce::ValueCodec codec;
    bool bigEndian = false, terminate = false;
    std::string encoding = "UTF-8";
    std::optional<ByteOrder> byteOrder;
    int verifyMs = 0, findWriterSecs = 0;
    for (int i = 5; i < argc; ++i) {
        if (!strcmp(argv[i], "--type") && i + 1 < argc) vt = parseType(argv[++i]);
        else if (!strcmp(argv[i], "--be")) { bigEndian = true; byteOrder = ByteOrder::Big; }
        else if (!strcmp(argv[i], "--le")) { bigEndian = false; byteOrder = ByteOrder::Little; }
        else if (!strcmp(argv[i], "--terminate")) terminate = true;
        else if (!strcmp(argv[i], "--encoding") && i + 1 < argc) encoding = argv[++i];
        else if (!strcmp(argv[i], "--codec") && i + 1 < argc) {
            auto c = ce::ValueCodec::parse(argv[++i]);
            if (!c) { fprintf(stderr, "Invalid --codec (use xor:0xKEY, add:N, rol:N, ror:N)\n"); return 1; }
            codec = *c;
        }
        else if (!strcmp(argv[i], "--verify")) verifyMs = 200;
        else if (!strcmp(argv[i], "--verify-ms") && i + 1 < argc)
            verifyMs = static_cast<int>(parseUInt(argv[++i], "duration", INT_MAX));
        else if (!strcmp(argv[i], "--find-writer")) findWriterSecs = 5;
        else if (!strcmp(argv[i], "--find-writer-secs") && i + 1 < argc)
            findWriterSecs = static_cast<int>(parseUInt(argv[++i], "duration", 86400));
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    return cmd_write(parsePid(argv[2]), parseAddress(argv[2], argv[3]), argv[4], vt,
                     codec, verifyMs, findWriterSecs, bigEndian, terminate, encoding, byteOrder);
}

// freeze: hold a value at an address for a while.
static int freezeCommand(int argc, char** argv) {
    ValueType vt = ValueType::Int32;
    ce::ValueCodec codec;
    bool bigEndian = false, terminate = false, isSigned = true;
    std::string encoding = "UTF-8";
    std::optional<ByteOrder> byteOrder;
    unsigned interval = 100; size_t maxCycles = 0;
    ce::FreezeMode mode = ce::FreezeMode::Normal;
    for (int i = 5; i < argc; ++i) {
        if (!strcmp(argv[i], "--type") && i + 1 < argc) {
            const char* type = argv[++i]; vt = parseType(type);
            isSigned = !(std::tolower(static_cast<unsigned char>(type[0])) == 'u' && std::isdigit(static_cast<unsigned char>(type[1])));
        }
        else if (!strcmp(argv[i], "--be")) { bigEndian = true; byteOrder = ByteOrder::Big; }
        else if (!strcmp(argv[i], "--le")) { bigEndian = false; byteOrder = ByteOrder::Little; }
        else if (!strcmp(argv[i], "--terminate")) terminate = true;
        else if (!strcmp(argv[i], "--encoding") && i + 1 < argc) encoding = argv[++i];
        else if (!strcmp(argv[i], "--codec") && i + 1 < argc) {
            auto c = ce::ValueCodec::parse(argv[++i]);
            if (!c) { fprintf(stderr, "Invalid --codec (use xor:0xKEY, add:N, rol:N, ror:N)\n"); return 1; }
            codec = *c;
        }
        else if (!strcmp(argv[i], "--count") && i + 1 < argc)
            maxCycles = parseUInt(argv[++i], "freeze count", SIZE_MAX);
        else if (!strcmp(argv[i], "--interval") && i + 1 < argc)
            interval = static_cast<unsigned>(parseUInt(argv[++i], "interval", UINT_MAX));
        else if (!strcmp(argv[i], "--mode") && i + 1 < argc) {
            const char* m = argv[++i];
            if (!strcmp(m, "normal")) mode = ce::FreezeMode::Normal;
            else if (!strcmp(m, "floor")) mode = ce::FreezeMode::NeverDecrease;
            else if (!strcmp(m, "ceil"))  mode = ce::FreezeMode::NeverIncrease;
            else { fprintf(stderr, "freeze: --mode must be normal|floor|ceil\n"); return 1; }
        }
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    if (interval < 1) interval = 1;
    return cmd_freeze(parsePid(argv[2]), parseAddress(argv[2], argv[3]), argv[4], vt, codec, interval, mode, bigEndian, maxCycles, terminate, encoding, isSigned, byteOrder, argv[3]);
}

// watch: report the code that writes (or accesses) an address.
// trace <pid> <addr> [steps] / break <pid> <addr>: a breakpoint on the
// instruction at addr; the first thread that reaches it is single-stepped
// `steps` times (break: stopped once, its registers printed), then the
// program runs on. Waits up to --timeout seconds for a thread to get there.
static int cmd_trace(pid_t pid, uintptr_t address, int steps, int timeoutSec, bool breakOnly) {
    LinuxProcessHandle proc(pid);
    uint8_t probe = 0;
    // As in watch: a read that was not permitted says nothing about the address or its
    // protection; the attach below gives the real reason then.
    bool refused = false;
    if (auto readable = proc.read(address, &probe, 1); !readable || *readable != 1) {
        refused = !readable && (readable.error() == std::errc::operation_not_permitted ||
                                readable.error() == std::errc::permission_denied);
        if (!refused) {
            fprintf(stderr, "0x%lx is not mapped in process %d: no thread can run there\n", (unsigned long)address, pid);
            return 2;
        }
    }
    if (auto region = proc.queryRegion(address); !refused && (!region || !(region->protection & MemProt::Exec))) {
        fprintf(stderr, "0x%lx is not code in process %d (not executable)\n", (unsigned long)address, pid);
        return 2;
    }
    if (auto reason = ce::unsupportedTargetOperation(proc, ce::TargetFeature::Trace)) {
        fprintf(stderr, "%s\n", reason->c_str());
        return 2;
    }
    ce::os::LinuxDebugger dbg;
    ce::TraceConfig config;
    config.startAddress = address;
    config.maxSteps = breakOnly ? 1 : steps;
    ce::Tracer tracer;
    tracer.prepare();
    std::atomic<bool> done{false};
    std::vector<ce::TraceEntry> entries;
    std::thread worker([&] { entries = tracer.trace(proc, dbg, config); done = true; });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSec);
    bool announced = false;
    while (!done && std::chrono::steady_clock::now() < deadline) {
        if (!announced && tracer.ready()) {
            printf("%s at 0x%lx set; waiting for a thread to run it (up to %d s)\n", breakOnly ? "breakpoint" : "trace",
                   (unsigned long)address, timeoutSec);
            fflush(stdout);
            announced = true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    const bool timedOut = !done;
    if (timedOut) tracer.cancel();
    worker.join();
    if (entries.empty()) {
        if (tracer.lastError()) {
            fprintf(stderr, "%s\n", ce::targetOperationError(proc, ce::TargetFeature::Trace, tracer.lastError()).c_str());
            return 2;
        }
        fprintf(stderr, "no thread reached 0x%lx within %d s\n", (unsigned long)address, timeoutSec);
        return 3;
    }
    if (breakOnly) {
        const auto& c = entries.front().context;
        printf("stopped at 0x%lx  %s\n", (unsigned long)c.instructionPointer(), entries.front().instruction.c_str());
        if (c.hasArmRegisters()) {
            for (int i = 0; i < 8; ++i) printf("  x%-2d %016llx%s", i, (unsigned long long)c.x[i], i % 4 == 3 ? "\n" : "");
            printf("  sp  %016llx  pc  %016llx\n", (unsigned long long)c.sp, (unsigned long long)c.pc);
        } else {
            printf("  rax %016llx  rbx %016llx  rcx %016llx  rdx %016llx\n", (unsigned long long)c.rax,
                   (unsigned long long)c.rbx, (unsigned long long)c.rcx, (unsigned long long)c.rdx);
            printf("  rsi %016llx  rdi %016llx  rbp %016llx  rsp %016llx\n", (unsigned long long)c.rsi,
                   (unsigned long long)c.rdi, (unsigned long long)c.rbp, (unsigned long long)c.rsp);
            printf("  rip %016llx  rflags %08llx\n", (unsigned long long)c.rip, (unsigned long long)c.rflags);
        }
        printf("the program runs on\n");
        return 0;
    }
    for (const auto& e : entries)
        printf("0x%lx  %s%s%s\n", (unsigned long)e.address, e.instruction.c_str(), e.memoryNote.empty() ? "" : "  ",
               e.memoryNote.c_str());
    printf("%zu step(s) traced from 0x%lx\n", entries.size(), (unsigned long)address);
    if (entries.size() < static_cast<size_t>(steps) && tracer.lastError())
        printf("the trace ended early: %s\n", ce::targetOperationError(proc, ce::TargetFeature::Trace, tracer.lastError()).c_str());
    return 0;
}

static int traceCommand(int argc, char** argv, bool breakOnly) {
    int steps = 16, timeout = 30;
    int i = 4;
    if (!breakOnly && i < argc && argv[i][0] != '-') steps = (int)parseUInt(argv[i++], "steps", 100000);
    for (; i < argc; ++i) {
        if (!strcmp(argv[i], "--timeout") && i + 1 < argc) timeout = (int)parseUInt(argv[++i], "timeout", 86400);
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    if (steps < 1) { fprintf(stderr, "trace: steps must be at least 1\n"); return 1; }
    if (timeout < 1) timeout = 1;
    return cmd_trace(parsePid(argv[2]), parseAddress(argv[2], argv[3]), steps, timeout, breakOnly);
}

static int watchCommand(int argc, char** argv) {
    bool writesOnly = true, showRegs = false; int watchSize = 4, duration = 10, mode = 0;
    for (int i = 4; i < argc; ++i) {
        if (!strcmp(argv[i], "--access")) writesOnly = false;
        else if (!strcmp(argv[i], "--writes")) writesOnly = true;
        else if (!strcmp(argv[i], "--regs")) showRegs = true;
        else if (!strcmp(argv[i], "--size") && i + 1 < argc) watchSize = (int)parseUInt(argv[++i], "size", 8);
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc) duration = (int)parseUInt(argv[++i], "duration", 86400);
        else if (!strcmp(argv[i], "--mode") && i + 1 < argc) {
            const char* m = argv[++i];
            if (!strcmp(m, "hw")) mode = 1;
            else if (!strcmp(m, "sw")) mode = 2;
            else if (!strcmp(m, "st")) mode = 3;
            else { fprintf(stderr, "watch: --mode must be hw|sw|st\n"); return 1; }
        }
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
    }
    if (watchSize != 1 && watchSize != 2 && watchSize != 4 && watchSize != 8) {
        fprintf(stderr, "watch: --size must be 1, 2, 4 or 8\n");
        return 1;
    }
    if (duration < 1) duration = 1;
    return cmd_watch(parsePid(argv[2]), parseAddress(argv[2], argv[3]),
                     writesOnly, watchSize, duration, mode, showRegs);
}

int main(int argc, char** argv) {
    ce::scrubSecureEnvironment();   // before anything loads plugins (core/secure_exec.hpp)
    // Force the C locale so atof()/strtod() on scan values always use a '.'
    // decimal separator. cescan never calls setlocale(LC_ALL, "") so it is in the
    // C locale already, but pin it explicitly: this environment runs
    // LC_NUMERIC=tr_TR.UTF-8 (comma decimal), and a future dependency that
    // activates the environment locale would otherwise silently parse "3.14" as 3.
    std::setlocale(LC_ALL, "C");

    // Diagnostics: `CE_LOG=debug cescan …` (or per-category `CE_LOG=ptrace:trace`)
    // and `CE_LOG_FILE=/path` turn on cecore's logging with no rebuild.
    ce::log::initFromEnv();

    if (argc < 2) { usage(); return 1; }

    const char* cmd = argv[1];
    if (argc == 3 && (!std::strcmp(argv[2], "--help") || !std::strcmp(argv[2], "-h"))) { usage(); return 0; }

    if (!strcmp(cmd, "--version") || !strcmp(cmd, "-v") || !strcmp(cmd, "version")) {
        printf("wolfce-cli (Wolf CE) %s\n", CECORE_VERSION);
        return 0;
    }

    if (!strcmp(cmd, "table-check") && argc >= 3) return cmd_table_check(argc, argv);
    if (!strcmp(cmd, "table-versions")) return cmd_table_versions(argc, argv);
    if (!strcmp(cmd, "table-review")) return cmd_table_review(argc, argv);
    if (!strcmp(cmd, "table-catalog")) return cmd_table_catalog(argc, argv);
    if (!strcmp(cmd, "table-search")) return cmd_table_search(argc, argv);
    if (!strcmp(cmd, "game-profile") && argc >= 3) return cmd_game_profile(argc, argv);
    if (!strcmp(cmd, "table-corpus")) return cmd_table_corpus(argc, argv);
    if (!strcmp(cmd, "rpgmaker-save")) return cmd_rpgmaker_save(argc, argv);
    if (!strcmp(cmd, "rpgmaker-archive")) return cmd_rpgmaker_archive(argc, argv);
    if (!strcmp(cmd, "gamemaker-data")) return cmd_gamemaker_data(argc, argv);
    if (!strcmp(cmd, "re-engine")) return cmd_re_engine(argc, argv);
    if (!strcmp(cmd, "pe-info")) return cmd_pe_info(argc, argv);
    if (!strcmp(cmd, "pe-classes")) return cmd_pe_classes(argc, argv);
    if (!strcmp(cmd, "decima")) return cmd_decima(argc, argv);
    if (!strcmp(cmd, "idtech")) return cmd_idtech(argc, argv);
    if (!strcmp(cmd, "esm")) return cmd_esm(argc, argv);
    if (!strcmp(cmd, "dotnet-classes")) return cmd_dotnet_classes(argc, argv);
    if (!strcmp(cmd, "redscripts")) return cmd_redscripts(argc, argv);
    if (!strcmp(cmd, "red4")) return cmd_red4(argc, argv);
    if (!strcmp(cmd, "java")) return cmd_java(argc, argv);
    if (!strcmp(cmd, "lua-check")) return cmd_lua_check(argc, argv);
    if (!strcmp(cmd, "inject")) return cmd_inject(argc, argv);
    if (!strcmp(cmd, "call")) return cmd_call(argc, argv);
    if (!strcmp(cmd, "console-ram")) return cmd_console_ram(argc, argv);
    if (!strcmp(cmd, "table-convert")) return cmd_table_convert(argc, argv);
    if (!strcmp(cmd, "table-update-proof")) return cmd_table_update_proof(argc, argv);
    if (!strcmp(cmd, "table-remember-bases")) return cmd_table_remember_bases(argc, argv);
    if (!strcmp(cmd, "table-game-check")) return cmd_table_game_check(argc, argv);
    if (!strcmp(cmd, "trainer-export")) return cmd_trainer_export(argc, argv);
    if (!strcmp(cmd, "trainer-key")) return cmd_trainer_key(argc, argv);
    if (!strcmp(cmd, "trainer-build")) return cmd_trainer_build(argc, argv);
    if (!strncmp(cmd, "release-", 8)) return cmd_release(argc, argv);
    if (!strcmp(cmd, "trainer-verify")) return cmd_trainer_verify(argc, argv);
    if (!strcmp(cmd, "aobcheck") && argc >= 4) return cmd_aobcheck(argc, argv);
    if (!strcmp(cmd, "gdb")) return cmd_gdb(argc,argv);
    if (!strcmp(cmd, "mcp")) return mcpCommand(argc, argv);
    if (!strcmp(cmd, "server") || !strcmp(cmd, "ceserver")) {
        // The Wolf CE server: local processes for Wolf CE or Cheat Engine over the
        // ceserver protocol. Loopback only: the protocol has no password and grants
        // full memory access, so reach it remotely through an SSH tunnel.
        unsigned port = 52736;
        for (int i = 2; i < argc; ++i) {
            if (!strcmp(argv[i], "--port") && i + 1 < argc) port = static_cast<unsigned>(parseUInt(argv[++i], "port", 65535));
            else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
        }
        ce::os::CeserverServer server;
        const auto bound = server.start(static_cast<uint16_t>(port));
        if (!bound) { fprintf(stderr, "server: could not listen on 127.0.0.1:%u\n", port); return 1; }
        printf("Wolf CE server listening on 127.0.0.1:%u (Ctrl-C to stop); only this machine can connect\n", bound);
        fflush(stdout);
        g_freezeStop = 0;
        catchStopSignals();
        const struct timespec tick{0, 200 * 1000000L};
        while (!g_freezeStop && server.running()) nanosleep(&tick, nullptr);
        server.stop();
        return 0;
    }

    if (!strcmp(cmd, "list")) {
        return cmd_list();
    }
    else if (!strcmp(cmd, "regions") && argc >= 3) {
        return cmd_regions(parsePid(argv[2]));
    }
    else if (!strcmp(cmd, "modules") && argc >= 3) {
        return cmd_modules(parsePid(argv[2]));
    }
    else if (!strcmp(cmd, "symbols") && argc >= 3) {
        std::string filter;
        bool all = false;
        for (int i = 3; i < argc; ++i) {
            if (!strcmp(argv[i], "--all")) all = true;
            else if (filter.empty() && argv[i][0] != '-') filter = argv[i];
            else { fprintf(stderr, "Unknown or repeated option: %s\n", argv[i]); return 1; }
        }
        return cmd_symbols(parsePid(argv[2]), filter, all);
    }
    else if (!strcmp(cmd, "info") && argc >= 3) {
        return cmd_info(parsePid(argv[2]));
    }
    else if (!strcmp(cmd, "tree") && argc >= 3) {
        return cmd_tree(parsePid(argv[2]));
    }
    else if (!strcmp(cmd, "guest-scan") && argc >= 4) {
        ValueType vt = ValueType::Int32; bool be = false; size_t align = 0;
        GsOp op = GsOp::ExactFirst; ce::GuestCompare cmp = ce::GuestCompare::Changed;
        const char* val = nullptr;
        for (int i = 3; i < argc; ++i) {
            if (!strcmp(argv[i], "--type") && i + 1 < argc) vt = parseType(argv[++i]);
            else if (!strcmp(argv[i], "--be")) be = true;
            else if (!strcmp(argv[i], "--align") && i + 1 < argc)
                align = static_cast<size_t>(parseUInt(argv[++i], "alignment", 4096));
            else if (!strcmp(argv[i], "--unknown")) op = GsOp::UnknownFirst;
            else if (!strcmp(argv[i], "--next")) op = GsOp::ExactNext;
            else if (!strcmp(argv[i], "--changed"))   { op = GsOp::Compare; cmp = ce::GuestCompare::Changed; }
            else if (!strcmp(argv[i], "--unchanged")) { op = GsOp::Compare; cmp = ce::GuestCompare::Unchanged; }
            else if (!strcmp(argv[i], "--increased")) { op = GsOp::Compare; cmp = ce::GuestCompare::Increased; }
            else if (!strcmp(argv[i], "--decreased")) { op = GsOp::Compare; cmp = ce::GuestCompare::Decreased; }
            else if (!strncmp(argv[i], "--", 2) || val) {   // an unknown option, or a second value
                fprintf(stderr, "Unknown or extra argument: %s\n", argv[i]); return 1;
            }
            else val = argv[i];   // the one positional after the pid is the value
        }
        if ((op == GsOp::ExactFirst || op == GsOp::ExactNext) && !val) {
            fprintf(stderr, "guest-scan: missing <value>\n"); return 1;
        }
        return cmd_guest_scan(parsePid(argv[2]), val, vt, be, align, op, cmp);
    }
    else if (!strcmp(cmd, "guest-write") && argc >= 5) {
        ValueType vt = ValueType::Int32; bool be = false, typeSet = false, beSet = false;
        for (int i = 5; i < argc; ++i) {
            if (!strcmp(argv[i], "--type") && i + 1 < argc) { vt = parseType(argv[++i]); typeSet = true; }
            else if (!strcmp(argv[i], "--be")) { be = true; beSet = true; }
            else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
        }
        return cmd_guest_write(parsePid(argv[2]), parseUInt(argv[3], "guest address", UINT64_MAX), argv[4],
                               vt, be, typeSet, beSet);
    }
    else if (!strcmp(cmd, "read") && argc >= 4) return readCommand(argc, argv);
    else if (!strcmp(cmd, "write") && argc >= 5) return writeCommand(argc, argv);
    else if (!strcmp(cmd, "freeze") && argc >= 5) return freezeCommand(argc, argv);
    else if (!strcmp(cmd, "accessed") && argc >= 4) {
        int duration = 4;
        for (int i = 4; i < argc; ++i) {
            if (!strcmp(argv[i], "--duration") && i + 1 < argc) duration = (int)parseUInt(argv[++i], "duration", 600);
            else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
        }
        return cmd_accessed(parsePid(argv[2]), parseAddress(argv[2], argv[3]), std::max(duration, 1));
    }
    else if (!strcmp(cmd, "watch") && argc >= 4) return watchCommand(argc, argv);
    else if (!strcmp(cmd, "trace") && argc >= 4) return traceCommand(argc, argv, false);
    else if (!strcmp(cmd, "break") && argc >= 4) return traceCommand(argc, argv, true);
    else if (!strcmp(cmd, "disasm") && argc >= 4) {
        // Bound count before the buffer's count*15 multiply (which would otherwise
        // overflow/throw on huge or negative input).
        constexpr unsigned long long kMaxDisasmCount = 100000;
        const pid_t pid = parsePid(argv[2]);
        const uintptr_t addr = parseAddress(argv[2], argv[3]);
        size_t count = 20;
        const char* archStr = nullptr;
        for (int i = 4; i < argc; ++i) {
            if (!strcmp(argv[i], "--arch") && i + 1 < argc) archStr = argv[++i];
            else if (argv[i][0] != '-') count = static_cast<size_t>(parseUInt(argv[i], "disasm count", kMaxDisasmCount));
            else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
        }
        Arch arch = Arch::X86_64;
        if (archStr) {
            auto a = parseArch(archStr);
            if (!a) { fprintf(stderr, "disasm: --arch must be x86-32|x86-64|arm32|arm64\n"); return 1; }
            arch = *a;
        } else {
            auto detected = autoDisasmArch(pid, addr);
            if (!detected) { fprintf(stderr, "disasm: %s\n", detected.error().c_str()); return 1; }
            arch = *detected;
        }
        return cmd_disasm(pid, addr, count, arch);
    }
    else if (!strcmp(cmd, "asm") && argc >= 3) {
        Arch arch = Arch::X86_64;
        uintptr_t origin = 0;
        for (int i = 3; i < argc; ++i) {
            if (!strcmp(argv[i], "--arch") && i + 1 < argc) {
                auto a = parseArch(argv[++i]);
                if (!a) { fprintf(stderr, "asm: --arch must be x86-32|x86-64|arm32|arm64\n"); return 1; }
                arch = *a;
            } else if (!strcmp(argv[i], "--origin") && i + 1 < argc) {
                origin = static_cast<uintptr_t>(parseUInt(argv[++i], "assembly origin", UINTPTR_MAX));
            } else {
                fprintf(stderr, "asm: unknown or incomplete option: %s\n", argv[i]);
                return 1;
            }
        }
        return cmd_asm(argv[2], arch, origin);
    }
    else if (!strcmp(cmd, "scan") && argc >= 3) {
        pid_t pid = parsePid(argv[2]);
        return cmd_scan(pid, argc - 2, argv + 2);
    }
    else if (!strcmp(cmd, "pointerscan") && argc >= 4) {
        pid_t pid = parsePid(argv[2]);
        uintptr_t target = parseAddress(argv[2], argv[3]);
        // The work grows as fanout^depth: deeper or wider scans do not finish.
        bool staticOnly = true;
        std::vector<char*> positional;
        for (int i = 4; i < argc; ++i) {
            if (!strcmp(argv[i], "--all")) staticOnly = false;
            else positional.push_back(argv[i]);
        }
        int depth = positional.size() >= 1 ? static_cast<int>(parseUInt(positional[0], "depth", ce::kPointerScanMaxDepth)) : 4;
        int offset = positional.size() >= 2 ? static_cast<int>(parseUInt(positional[1], "offset", ce::kPointerScanMaxOffset)) : 2048;
        if (depth < 1) { fprintf(stderr, "pointerscan: depth must be at least 1\n"); return 1; }
        return cmd_pointerscan(pid, target, depth, offset, staticOnly);
    }
    else if (!strcmp(cmd, "pointermap")) {
        return cmd_pointermap(argc, argv);
    }
    else if (!strcmp(cmd, "rtti") && argc >= 4) {
        return cmd_rtti(argv[2], argc - 3, argv + 3);
    }
    else if (!strcmp(cmd, "deref") && argc >= 4) {
        return cmd_deref(parsePid(argv[2]), argc - 3, argv + 3);
    }
    else if (!strcmp(cmd, "autoasm") && argc >= 4) {
        std::optional<unsigned> disableAfter;
        for (int i = 4; i < argc; ++i) {
            if (!strcmp(argv[i], "--disable-after") && i + 1 < argc)
                disableAfter = static_cast<unsigned>(parseUInt(argv[++i], "disable delay", UINT_MAX));
            else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); return 1; }
        }
        return cmd_autoasm(parsePid(argv[2]), argv[3], disableAfter);
    }
    else if (!strcmp(cmd, "lua")) {
        return cmd_lua(argc - 1, argv + 1);
    }
    else if (!strcmp(cmd, "godot") && argc >= 3) {
        return cmd_godot(argc - 1, argv + 1);
    }
    else if (!strcmp(cmd, "luajit") && argc >= 3) {
        return cmd_luajit(argc - 1, argv + 1);
    }
    else if (!strcmp(cmd, "python") && argc >= 3) {
        return cmd_python(argc - 1, argv + 1);
    }
    else if (!strcmp(cmd, "unreal") && argc >= 3) {
        return cmd_unreal(argc - 1, argv + 1);
    }
    else if (!strcmp(cmd, "il2cpp") && argc >= 3) {
        return cmd_il2cpp(argc - 1, argv + 1);
    }
    else if (!strcmp(cmd, "signature") && argc >= 4) {
        size_t maxBytes = (argc >= 5) ? (size_t)parseUInt(argv[4], "maxbytes", 1024) : 64;
        return cmd_signature(parsePid(argv[2]), parseAddress(argv[2], argv[3]), maxBytes);
    }
    else if (!strcmp(cmd, "analyze") && argc >= 4) {
        return cmd_analyze(parsePid(argv[2]), argc - 3, argv + 3);
    }
    else if (!strcmp(cmd, "help") || !strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {
        usage();
        return 0;
    }
    else {
        // A known command that matched no branch is missing arguments.
        static const char* const known[] = {"accessed", "analyze", "asm", "autoasm", "break", "ceserver", "deref", "disasm",
            "freeze", "gdb", "godot", "guest-scan", "guest-write", "il2cpp", "info", "list", "lua", "luajit", "mcp", "modules",
            "pointerscan", "python", "read", "regions", "scan", "signature", "symbols", "trace", "tree", "unreal", "watch", "write"};
        const bool isKnown = std::any_of(std::begin(known), std::end(known), [&](const char* name) { return !strcmp(cmd, name); });
        if (isKnown) fprintf(stderr, "Missing arguments for '%s'; see the usage below.\n", cmd);
        else fprintf(stderr, "Unknown command: %s\n", cmd);
        usage();
        return 1;
    }
}
