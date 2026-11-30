#pragma once
/// A repaired copy of a table after a game update, made from the table's
/// check in the running game (core/game_build.hpp):
/// - a pattern that no longer finds its code takes the pattern of the closest
///   place, when every byte that changed is outside the bytes the cheat
///   overwrites. Otherwise the script's own copy of the game's instructions is
///   out of date too, so the cheat is listed for a fix by hand instead;
/// - [DISABLE] bytes that differ from the game's own are replaced by the
///   game's bytes, so switching the cheat off puts the game's code back.
/// The original table is not changed; every change is listed for review.

#include "core/ct_file.hpp"
#include "core/game_build.hpp"

#include <optional>
#include <string>
#include <vector>

namespace ce {

struct TableRepairChange {
    int recordId = 0;
    std::string cheat;
    std::string what;            // "pattern", "restore", "pointer" (core/pointer_table_repair) or "signature" (core/base_signatures)
    std::string place;           // the aobscan's name, or the [DISABLE] label
    std::string before, after;   // the pattern or the bytes, as text
};

struct TableRepair {
    CheatTable table;                         // the repaired copy
    std::vector<TableRepairChange> changes;
    std::vector<std::string> needsHandFix;    // one sentence per cheat it could not fix safely
};

TableRepair repairTable(const CheatTable& table, const std::vector<BuildPatternCheck>& checks);

/// How many of the `broken` cheats (ce::brokenCheats) the repair gave a new
/// pattern, and none of whose patterns it left for a fix by hand: what
/// "N of them can be repaired" counts.
size_t repairedBrokenCheats(const TableRepair& repair, const std::vector<std::string>& broken);

/// The script with the pattern of the aobscan named `symbol` replaced (in
/// every aobscan of that name outside comments). Nothing when there is none.
std::optional<std::string> replaceScriptPattern(const std::string& script, const std::string& symbol,
                                                const std::string& pattern);

/// The script with the db lines after "place:" in [DISABLE] replaced by one
/// "db" line of `hexBytes`. Nothing when there is no such place.
std::optional<std::string> replaceDisableBytes(const std::string& script, const std::string& place,
                                               const std::string& hexBytes);

/// A report of the repair as plain text, for review before saving.
std::string repairReport(const TableRepair& repair);

} // namespace ce
