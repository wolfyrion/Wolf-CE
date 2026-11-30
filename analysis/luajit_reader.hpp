#pragma once
/// Reading a running LuaJIT 2.1 state's globals and tables (64-bit, GC64:
/// LÖVE, Defold and other games that run their logic in LuaJIT). Lua games
/// keep their variables in globals or in tables reached from them
/// ("player.skin_tone"); a number lives in its table's slot, so writing the
/// slot changes the game's value in place.
///
/// No symbols are needed. LuaJIT allocates its main lua_State and its
/// global_State together (GG_State), so the main thread is an object whose
/// type byte (9 bytes in) says thread and whose link to the global state
/// (16 bytes in) points just past itself, and the global state links back to
/// it (mainthref). The thread's env (72 bytes in) is the globals table.
/// A value (TValue) is a double unless its top 17 bits tag another type;
/// strings keep their length 20 bytes in (16 in LuaJIT before 2.1's string
/// hashing change), told apart by the globals' "_G" key.

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ce {

class ProcessHandle;

struct LuaJitState {
    uintptr_t mainThread = 0;   // the main lua_State
    uintptr_t global = 0;       // its global_State
    uintptr_t globals = 0;      // the globals table (_G)
    size_t strLenOffset = 20;   // a string's length: 20, or 16 in older LuaJIT 2.1
    size_t globalCount = 0;     // the globals table's entries, to pick the game's own state
};

struct LuaFindOptions {
    /// Address ranges [begin, end) to search. Empty: every readable,
    /// writable mapping without a file, smallest first.
    std::vector<std::pair<uintptr_t, uintptr_t>> ranges;
    size_t maxBytes = size_t(1) << 30;
    size_t maxStates = 8;
};

struct LuaVariable {
    std::string name;            // a string key as it is, a number key as "[3]"
    std::string type;            // "number", "string", "boolean", "table", "function", "userdata", ...
    std::string value;           // numbers, strings (up to 256 bytes) and booleans as text; "table: 0x..." for a table
    uintptr_t table = 0;         // the table, for a table value
    uintptr_t valueAddress = 0;  // the value's slot (8 bytes) for a number or a boolean; 0 for the others
};

/// The LuaJIT main states in the process, the one with the most globals
/// first (a game's own state before small helper states).
std::vector<LuaJitState> findLuaJitStates(ProcessHandle& process, const LuaFindOptions& options = {});

/// A table's entries with string or number keys, hash part and array part,
/// up to `limit`. Empty when `table` does not read as a table.
std::vector<LuaVariable> luaTableVariables(ProcessHandle& process, const LuaJitState& state, uintptr_t table,
                                           size_t limit = 65536);

/// The table at a dotted path from the globals ("" is the globals, "player",
/// "game.player"); nothing when a step is missing or not a table.
std::optional<uintptr_t> luaTableAt(ProcessHandle& process, const LuaJitState& state, std::string_view path);

/// A string object's text, up to `maxLength` bytes; nothing when it does not read as one.
std::optional<std::string> luaString(ProcessHandle& process, const LuaJitState& state, uintptr_t object,
                                     size_t maxLength = 256);

/// Writes a value into a number or boolean slot (LuaVariable::valueAddress):
/// a number for a number ("0.25", "99999"), true or false for a boolean. The
/// slot must still hold that type.
std::expected<void, std::string> writeLuaValue(ProcessHandle& process, uintptr_t slot, std::string_view text);

/// A TValue's 64 bits as LuaVariable's type and value (for tests and fuzzing).
std::pair<std::string, std::string> luaValueText(uint64_t bits);

}  // namespace ce
