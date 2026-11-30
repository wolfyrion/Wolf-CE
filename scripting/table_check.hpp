#pragma once
/// Table compatibility check: reads a cheat table without running any of it
/// and reports what would stop it working here. Each Lua chunk (the table's
/// script, each record's script and each {$lua} block of an Auto Assembler
/// record) is compiled, never run; its calls of global functions are checked
/// against a Lua state that holds the bindings of this build; and each name
/// it looks up with getAddress must be registered somewhere in the table.
#include "core/ct_file.hpp"

#include <string>
#include <vector>

struct lua_State;

namespace ce {

struct TableCheckIssue {
    // NeedsUnsafeLua: a function Wolf CE turns off unless it was started with
    // WOLFCE_LUA_ALLOW_UNSAFE=1 (dofile, loadfile): not missing, held back.
    // AutoAssemblerSyntax: an [ENABLE] or [DISABLE] section that fails the
    // Auto Assembler's syntax check (as CE's, without a game: the code is
    // parsed, not assembled, and nothing is written).
    enum class Kind { LuaSyntax, MissingFunction, UnregisteredSymbol, UnsafeScript, NeedsUnsafeLua, AutoAssemblerSyntax };
    Kind kind = Kind::LuaSyntax;
    int entryId = -1;          // -1: the table's own Lua script
    std::string entry;         // record description
    std::string detail;        // the error, the function or the symbol
};

struct TableCheckReport {
    size_t records = 0;        // records in the table
    size_t scriptRecords = 0;  // records with an Auto Assembler or Lua script
    size_t luaChunks = 0;      // Lua chunks compiled
    size_t enableSections = 0;   // Auto Assembler [ENABLE] parts checked (a script without sections: the whole)
    size_t disableSections = 0;  // and [DISABLE] parts
    std::vector<TableCheckIssue> issues;
    bool ok() const { return issues.empty(); }
};

/// Check `table`. `L` provides the global functions this build has (the GUI
/// passes its engine, which also has the form and control functions); it is
/// only read and used to compile, nothing in the table runs.
TableCheckReport checkTable(const CheatTable& table, lua_State* L);

/// One script's findings with their lines, for an editor (Lua Studio): a
/// syntax error ("syntax", the line Lua gives) and each global function it
/// calls that this build does not have ("missing", its first call). Nothing
/// runs; `L` is only read and used to compile.
struct LuaScriptFinding {
    int line = 0;
    std::string kind;
    std::string detail;
};
std::vector<LuaScriptFinding> checkLuaScript(const std::string& text, lua_State* L);

/// Plain-text report for the CLI and the GUI.
std::string formatTableCheckReport(const TableCheckReport& report, const std::string& title);

} // namespace ce
