#pragma once
/// Where to look for Cheat Engine tables for a game: search links on the
/// sites the table community uses, for the user to open in a browser.
/// Wolf CE only builds the links; it downloads and hosts nothing.

#include <string>
#include <vector>

namespace ce {

struct TableSearchLink {
    std::string site;   // "FearLess Cheat Engine forum"
    std::string url;    // the search, with the game's name in it
};

/// A game's name as people search for it: a Steam title as it is, or a
/// program name without its folder, extension and engine suffixes
/// ("Sandfall-Win64-Shipping.exe" -> "Sandfall"), with '_' and '-' as spaces.
std::string tableSearchName(const std::string& titleOrProgram);

/// The searches for `game` (a name from tableSearchName): the FearLess forum,
/// GitHub (files with the .CT extension) and a web search. Empty for an
/// empty name.
std::vector<TableSearchLink> tableSearchLinks(const std::string& game);

/// `text` for a URL query: unreserved characters as they are, spaces as '+',
/// everything else (UTF-8 bytes included) as %XX.
std::string urlQueryEncode(const std::string& text);

} // namespace ce
