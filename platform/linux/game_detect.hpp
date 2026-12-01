#pragma once
/// Which game a process belongs to: Steam (with the game's name from the
/// Steam library), Proton and Wine prefixes, read from the process's
/// environment. Used by the process list so a game shows by its name rather
/// than as "wine64-preloader" or a launcher binary. Reads only; never attaches.
#include <map>
#include <optional>
#include <string>
#include <sys/types.h>
#include <vector>

namespace ce::os {

struct GameInfo {
    std::string title;      // the game's name when known (Steam library), else empty
    std::string appId;      // Steam app ID, or empty
    std::string launcher;   // "Steam", or empty
    bool proton = false;    // runs under Proton
    bool wine = false;      // runs under Wine (Proton included)
    std::string prefix;     // the Wine or Proton prefix
    /// "Elden Ring · Steam · Proton": the parts that are known.
    std::string label() const;
};

/// The game a process belongs to, from its environment; nullopt when it is
/// not a Steam, Proton or Wine process or the environment cannot be read.
std::optional<GameInfo> detectGame(pid_t pid);
/// The names a process's program goes by: the file it runs, the first word
/// of its command line (a Windows game's "Game.exe" under Wine) and the
/// kernel's short name. Without folders, no doubles, empty when it is gone.
std::vector<std::string> processProgramNames(pid_t pid);
/// Whether Wine (or Proton) runs the process: its program is Wine's, or it
/// maps Wine's ntdll. Steam gives native games its compatibility variables too.
bool runsUnderWine(pid_t pid);

/// Another trainer that is active in the process ("Aurora (Cheat Happens)",
/// "WeMod"...), or empty. Two trainers changing one game can crash it, so
/// Wolf CE says so and does not pick such a game up by itself. (The runs
/// that started this, Robocop: Rogue City with Aurora on 29 Nov 2026, ended
/// the same way with Wolf CE closed: Aurora's own trouble with that game.) Reads the process's maps and the command lines
/// of its parents (a trainer that starts the game loads its module some
/// seconds later). Detection only, to warn: nothing is hidden or changed.
std::string otherTrainerIn(pid_t pid);
/// The same from text already read (tests use these): one maps line or one
/// command line at a time. Empty when it names no known trainer.
std::string otherTrainerNamedBy(const std::string& mapsLineOrCommandLine);

/// The same from an environment already read (tests use this). `steamName`
/// gives a name for an app ID, empty when unknown.
std::optional<GameInfo> gameFromEnvironment(const std::map<std::string, std::string>& env,
                                            std::string (*steamName)(const std::string& appId));

/// Steam library folders listed in a libraryfolders.vdf file.
std::vector<std::string> steamLibraryFolders(const std::string& libraryFoldersVdf);
/// The "name" of an appmanifest_<id>.acf file, empty when there is none.
std::string steamManifestName(const std::string& acfPath);
/// A Steam game's name from the user's Steam libraries (cached), or empty.
std::string steamGameName(const std::string& appId);

} // namespace ce::os
