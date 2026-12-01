#pragma once
/// Shared tables: the review a table gets before it is listed for other
/// people, and the catalog (an index file in a public repository) that the
/// "Browse Shared Tables" window searches. Qt-free and without a network: the
/// caller fetches the bytes, this decides what they may be.
///
/// The review reads a table without running it and flags what a cheat table
/// has no need for: starting programs, writing files, the network, code
/// that hides what it does, and embedded binary files. A flagged table is
/// not refused by itself; it waits for a person. Everything here treats its
/// input as untrusted: sizes are capped and nothing is executed.

#include "core/ct_file.hpp"

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

namespace ce {

/// The largest table a catalog lists (text only; real tables are far smaller).
inline constexpr size_t kSharedTableMaxBytes = 4u << 20;
/// The largest catalog index read, and the most entries taken from one.
inline constexpr size_t kTableCatalogMaxBytes = 8u << 20;
inline constexpr size_t kTableCatalogMaxEntries = 20000;

struct TableReviewFinding {
    std::string kind;     // "shell", "file", "network", "library", "obfuscated", "binary", "size", "format"
    std::string where;    // "table Lua script", "cheat 'Infinite health'", "the file"
    std::string detail;   // one sentence: what was found
};

struct TableReview {
    std::vector<TableReviewFinding> findings;
    int cheats = 0;        // records that are not group headers
    int scripts = 0;       // Auto Assembler scripts
    int luaScripts = 0;    // Lua scripts (the table's, records', {$lua} blocks)
    bool clean() const { return findings.empty(); }
};

/// Reviews the file's bytes (size, text only, no embedded files) without
/// parsing them as a table.
TableReview reviewTableBytes(std::string_view bytes);
/// Reviews a loaded table's scripts alone (a table not yet saved).
TableReview reviewTableScripts(const CheatTable& table);
/// Reviews a loaded table's scripts and `bytes`, the file it came from.
TableReview reviewSharedTable(const CheatTable& table, std::string_view bytes);
/// One Lua chunk or one Auto Assembler script, as the review reads it.
std::vector<TableReviewFinding> reviewLua(std::string_view code, const std::string& where);
std::vector<TableReviewFinding> reviewAutoAssembler(std::string_view script, const std::string& where);
/// The review as text ("clean" or one line per finding) and as JSON.
std::string formatTableReview(const TableReview& review, const std::string& title);
std::string tableReviewJson(const TableReview& review);

struct CatalogEntry {
    std::string file;       // path in the repository: "tables/hollow-knight/hollow-knight.CT"
    std::string game;       // "Hollow Knight"
    std::string title;      // what the table does, one line
    std::string author;
    std::string gameVersion;
    std::string updated;    // "2026-12-01"
    std::string sha256;     // of the file, 64 hex digits
    std::vector<std::string> processes;   // "hollow_knight.x86_64", "hollow_knight.exe"
    uint64_t steamAppId = 0;
    uint64_t size = 0;
    int cheats = 0;
};

struct TableCatalog {
    int version = 1;
    std::vector<CatalogEntry> entries;
};

/// Reads an index. Refuses one that is too large, is not version 1, or holds
/// an entry whose file path could leave the repository or whose checksum is
/// not 64 hex digits; unknown fields are ignored.
std::expected<TableCatalog, std::string> parseTableCatalog(std::string_view json);
std::string writeTableCatalog(const TableCatalog& catalog);

/// A path a catalog may name: relative, under "tables/", plain characters,
/// ending in .CT or .wce, no "..".
bool catalogPathAllowed(std::string_view path);

/// The game that is open, as far as it is known: the names its program goes
/// by, its Steam app ID and its title.
struct RunningGame {
    std::vector<std::string> processes;
    uint64_t steamAppId = 0;
    std::string title;
    bool known() const { return !processes.empty() || steamAppId != 0 || !title.empty(); }
};
/// Whether an entry is for that game: the same Steam app ID, one of its
/// process names (a Windows game with or without ".exe", any case), or the
/// same title when letters and digits alone are compared.
bool catalogEntryIsFor(const CatalogEntry& entry, const RunningGame& game);

/// The entries that match: every word of `query` in the game, the title or
/// the author (case-insensitive), and when `process` is given, the entries
/// for that process first. An empty query with a process lists that game's.
std::vector<const CatalogEntry*> searchTableCatalog(const TableCatalog& catalog, std::string_view query,
                                                    std::string_view process = {});
/// The same for a running game known by more than a process name.
std::vector<const CatalogEntry*> searchTableCatalog(const TableCatalog& catalog, std::string_view query, const RunningGame& game);

/// Where the catalog lives: "owner/name" of a GitHub repository and a branch.
struct CatalogSource {
    std::string repository = "wolfyrion/Wolf-CE-tables";
    std::string branch = "main";
};
/// "owner/name" with GitHub's characters only.
bool catalogRepositoryAllowed(std::string_view repository);
/// https://raw.githubusercontent.com/<repository>/<branch>/index.json and a file's address.
/// Empty when the repository, the branch or the path is not allowed.
std::string catalogIndexUrl(const CatalogSource& source);
std::string catalogFileUrl(const CatalogSource& source, const CatalogEntry& entry);
/// Only https://raw.githubusercontent.com/<repository>/... of this source is asked.
bool catalogUrlAllowed(const CatalogSource& source, std::string_view url);

/// A downloaded table against its entry: the size, the SHA-256 and the
/// review of its bytes. The error says which did not hold.
std::expected<void, std::string> checkDownloadedTable(const CatalogEntry& entry, std::string_view bytes);
/// A file name for the tables folder, from the entry ("Hollow Knight - infinite health.CT").
std::string catalogDownloadName(const CatalogEntry& entry);

/// The entry of a table for an index: its checksum, size and counts filled
/// in, the game and author from the table, the title from the file's name.
/// `file` is its path in the repository.
CatalogEntry catalogEntryFor(const CheatTable& table, std::string_view bytes, const std::string& file);

} // namespace ce
