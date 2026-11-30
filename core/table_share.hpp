#pragma once
/// A copy of a table to give to other people: every cheat starts off, the
/// sharer's favorites are left out, and the sharer's home folder is taken out
/// of the table's notes and names. Scripts are code, so they are not changed;
/// a script that names the home folder or the login name is listed instead.
/// The game version results stay in, so the copy says what it was checked
/// against, and shareSummary() gives a short text to post with it.

#include "core/ct_file.hpp"
#include "core/wce_file.hpp"

#include <string>
#include <vector>

namespace ce {

struct ShareOptions {
    std::string home;   // the sharer's home folder, "/home/wolf"
    std::string user;   // the sharer's login name
};

struct SharedTable {
    CheatTable table;
    WceExtras extras;
    std::vector<std::string> changed;    // what the copy leaves out or changes, one sentence each
    std::vector<std::string> warnings;   // personal details left in scripts, one sentence each
};

SharedTable shareableTable(const CheatTable& table, const WceExtras& extras, const ShareOptions& options);

/// A few lines to post with the table: its name and cheats, and the game
/// versions it was checked against with what they found.
std::string shareSummary(const CheatTable& table, const WceExtras& extras, const std::string& title);

} // namespace ce
