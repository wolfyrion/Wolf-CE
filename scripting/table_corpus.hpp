#pragma once
/// A folder of cheat tables checked at once, without a game: each table is
/// loaded and checked as Table > Check Table Compatibility does (its Lua
/// compiled, the functions it calls looked up, its symbols and unsafe calls
/// listed), and the folder gets a score and a list of the missing functions
/// ranked by how many tables call them, which is the order to add them in.
/// Nothing in a table runs.
#include "scripting/table_check.hpp"

#include <cstddef>
#include <map>
#include <string>
#include <vector>

struct lua_State;

namespace ce {

struct CorpusTable {
    std::string path;           // relative to the folder
    bool loaded = false;
    std::string loadError;
    TableCheckReport report;
    size_t issues(TableCheckIssue::Kind kind) const;
    /// [ENABLE] and [DISABLE] sections that fail the Auto Assembler's syntax check.
    size_t failedSections(const char* section) const;
    /// The table's score, 0 to 100: the share of its checks that pass, where
    /// the checks are each Auto Assembler [ENABLE] and [DISABLE] section
    /// (syntax check) and each Lua chunk (compiles, calls functions this
    /// build has, looks up symbols the table registers). 0 when it cannot be
    /// read; 100 for a table with nothing to check.
    int score() const;
};

struct CorpusReport {
    std::string folder;
    std::vector<CorpusTable> tables;
    /// Missing function -> the number of tables that call it, most first in ranked().
    std::map<std::string, size_t> missingFunctions;
    size_t loaded() const;
    size_t clean() const;          // loaded with no issue
    int score() const;             // the mean of the tables' scores, 0 with no table
    std::vector<std::pair<std::string, size_t>> ranked() const;
};

/// Every .CT, .ct, .CETRAINER (without a password), .json and .wce file under
/// `folder` (subfolders too), at most `maxTables`, in path order. `L` gives
/// the functions this build has (checkTable).
CorpusReport checkTableCorpus(const std::string& folder, lua_State* L, size_t maxTables = 5000);

/// Plain text: one line per table, then the totals and the missing functions.
std::string formatCorpusReport(const CorpusReport& report, size_t topFunctions = 30);
/// The same as JSON, for CI and comparing two builds.
std::string corpusReportJson(const CorpusReport& report);

} // namespace ce
