#pragma once
/// Checking a table against the game version that is running. A game update
/// moves or changes the code a table's scripts look for, so its aobscan
/// patterns stop matching. Wolf CE fingerprints the game's program file and,
/// when the fingerprint is new, checks every pattern of the table at once,
/// fast: an aobscanmodule pattern only in the module it names, a plain aobscan
/// only in executable memory. Only memory is read.

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ce {

class ProcessHandle;
struct CheatTable;
struct ModuleInfo;

/// The game's own program among its modules: for a Windows game under Wine
/// or Proton its .exe (not Wine's own programs), otherwise the first module.
std::optional<ModuleInfo> gameProgram(const std::vector<ModuleInfo>& modules);

/// Whether a process name (as /proc lists it, cut to 15 characters, or a
/// file name) is a helper that runs beside a game with its Steam app ID: an
/// engine's crash reporter (Unreal's CrashReportClient.exe, which starts when
/// the game dies) or Proton's accessibility bridge xalia.exe. Neither is
/// ever taken for the game.
bool isGameHelperProcess(const std::string& name);

struct GameBuild {
    std::string program;   // "Remnant-Win64-Shipping.exe"
    std::string id;        // changes when the program file changes
    std::string version;   // a Windows program's own version ("2.7.2.0"); empty when it names none
    std::string built;     // the day a Windows program was linked ("2024-06-20"); empty when not known

    /// For messages: "version 2.7.2.0, built 2024-06-20", one of the two, or "".
    std::string label() const;
};

/// A game version as part of a file name ("Game (2.7.2.0).wce"): letters,
/// digits, dots, dashes, underscores and single spaces, at most 40
/// characters; "" when nothing of it is left.
std::string versionForFileName(const std::string& version);

/// What is known of one table for a game: the build it was last checked
/// on (GameBuild::id) and how many of its cheats did not find their code
/// there (-1: never checked).
struct TableBuildRecord {
    std::string checkedBuild;
    int broken = -1;
};
/// Which of a game's tables to open for the running build: `preferred`,
/// unless that one is known to be broken on this build and another was
/// checked on this build with every cheat finding its code (a repaired
/// copy made after a game update). Then the first such table.
size_t tableForBuild(const std::vector<TableBuildRecord>& tables, size_t preferred, const std::string& build);

/// A game's version among the strings of its program's version resource:
/// the product version, else the file version. Not an engine's branch name
/// ("++UE4+Release-4.27-CL-0", "Dev-CL-0") and not an empty "0.0.0.0".
std::string gameVersionOf(const std::vector<std::pair<std::string, std::string>>& versionStrings);

/// The running game's build: its program's name, file size, modification time
/// and a hash of the file's first 64 KiB (a Windows .exe's header holds its
/// build time). Empty when the program file cannot be read.
std::optional<GameBuild> gameBuild(ProcessHandle& proc);

/// One pattern of a table's scripts, checked in the running game.
struct BuildPatternCheck {
    int recordId = 0;
    std::string cheat;        // the record's description
    std::string symbol;       // the aobscan's name
    std::string module;       // the module an aobscanmodule names, or empty
    std::string pattern;
    long matches = 0;         // -1: not a valid pattern
    bool otherGame = false;   // its module is not in this game: not checked
    bool unreadable = false;  // none of the memory it searches could be read: not checked
    uintptr_t address = 0;    // the first match
    /// The script's [DISABLE] writes bytes back here that differ from the
    /// game's (checked when the pattern matched once and the script is off).
    bool restoreDiffers = false;
    std::string restoreWritten, gameBytes;   // hex, for the message
    std::string restorePlace;                // the [DISABLE] label those bytes follow

    /// For a pattern that found nothing: the one place in the same memory that
    /// is closest to it (most of its bytes equal), written as a pattern that
    /// finds that place once. Empty when there is no clear closest place.
    std::string suggested;
    uintptr_t suggestedAt = 0;
    std::vector<int> changedBytes;   // positions in the pattern whose byte differs there
    int sameBytes = 0, patternBytes = 0;   // equal and specified (not ??) bytes of the pattern
};

/// The closest place to a pattern in a block of memory, for patterns that do
/// not match exactly: at least 60% of its specified bytes (and at most 16
/// different), and strictly closer than any other place. Places are found
/// through runs of four specified bytes of the pattern that are still equal.
struct NearMatch {
    size_t offset = 0;
    int same = 0, specified = 0;
    std::vector<int> changed;
};
std::optional<NearMatch> nearestMatch(const uint8_t* data, size_t size, const std::vector<uint8_t>& pattern,
                                      const std::vector<uint8_t>& mask);

/// Where a [DISABLE] label is from an aobscan's name: "inject" is 0 from
/// "INJECT", "inject+1A" is 0x1A. Nothing for another name.
std::optional<uintptr_t> placeOffset(const std::string& place, const std::string& symbol);

/// A pattern as text: "48 8B ?? 05", with "4?" and "?8" for half bytes.
std::string formatPattern(const std::vector<uint8_t>& bytes, const std::vector<uint8_t>& mask);

/// Every aobscan, aobscanmodule and aobscanregion pattern of the table, checked
/// as described above. `progress(done, total)` returning false stops early.
/// When no memory could be read at all (no permission), every check says unreadable.
std::vector<BuildPatternCheck> checkTableInGame(ProcessHandle& proc, const CheatTable& table,
                                                const std::function<bool(size_t, size_t)>& progress = {});

/// The cheats whose [DISABLE] would write back other bytes than the game's.
std::vector<std::string> wrongRestoreCheats(const std::vector<BuildPatternCheck>& checks);

/// The cheats with a pattern that found nothing (each named once, in table order);
/// a pattern whose memory could not be read is not counted.
std::vector<std::string> brokenCheats(const std::vector<BuildPatternCheck>& checks);

} // namespace ce
