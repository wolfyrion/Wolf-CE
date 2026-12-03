#pragma once
/// Game profiles: what Wolf CE knows about modding one game's look, as a
/// small JSON file people can share ("format": "wolfce-game-profile").
///
/// A profile names the game (its executables, Steam app id), its engine,
/// where in the game the look can be changed (for Spot What Changed), whether
/// it has online play guarded by anti-cheat (Wolf CE then warns, and never
/// works around it), the mod loaders and tools people use for it, and the
/// look fields found so far by engine class and field name, so the
/// Appearance Finder searches those first in the next game version too.
/// Profiles for games nobody checked here ship with "status": "untested".
///
/// Profile files are untrusted input: sizes are capped and every member is
/// checked; unknown members are ignored so newer files still load.

#include "analysis/appearance.hpp"
#include "core/json.hpp"

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ce {

class ProcessHandle;

/// A look field by name: the engine's class (its own name, without the
/// namespace or package) and the field, and which part of the look it is.
struct ProfileLook {
    std::string part;        // hair, skin, eyes, face, body, outfit, color, preset
    std::string label;       // "Hair colour"
    std::string className;   // "CharacterAppearance"
    std::string field;       // "hairColor"
    std::string note;
};

/// A mod loader, a tool or a mod people use with the game.
struct ProfileTool {
    std::string name;        // "SMAPI"
    std::string kind;        // loader, tool, mod, editor
    std::string note;
};

struct GameProfile {
    std::string id;                     // "stardew-valley": file name and key
    std::string name;                   // "Stardew Valley"
    std::string engine;                 // "Unity (Mono)", ".NET (MonoGame)", "Unreal Engine 4"...
    std::string status = "untested";    // "tested" once someone checked it on the game
    std::vector<std::string> executables;   // file names, any case ("eldenring.exe")
    std::vector<uint32_t> steamIds;
    std::string antiCheat;              // empty: none known; else what guards online play
    std::string offline;                // how to keep to offline play
    std::string whereToChange;          // the place in the game where the look can be changed
    /// "names" (the Appearance Finder by name works on this engine),
    /// "changes" (use Spot What Changed), or "both".
    std::string finder = "changes";
    std::vector<ProfileLook> looks;
    std::vector<ProfileTool> tools;
    std::vector<std::string> notes;

    bool tested() const { return status == "tested"; }
    bool hasAntiCheat() const { return !antiCheat.empty(); }
};

/// Largest profile file read.
inline constexpr size_t kMaxProfileBytes = 256 * 1024;

std::expected<GameProfile, std::string> parseGameProfile(const std::string& text);
/// The profile as JSON, members in a fixed order.
std::string writeGameProfile(const GameProfile& profile);

/// The profiles that come with Wolf CE.
const std::vector<GameProfile>& builtinGameProfiles();

/// The profile whose executables include `executable` (a file name or a
/// path; any case), or nullptr.
const GameProfile* matchGameProfile(const std::vector<GameProfile>& profiles, std::string_view executable);

/// The profile of the game in `proc`: its executable, or under Wine and
/// Proton a mapped .exe, matched by file name.
const GameProfile* matchGameProfile(const std::vector<GameProfile>& profiles, ProcessHandle& proc);
// The match points into the list: a temporary list would leave it dangling
// (the Appearance Finder crashed on that in 2.2.11).
const GameProfile* matchGameProfile(std::vector<GameProfile>&& profiles, std::string_view executable) = delete;
const GameProfile* matchGameProfile(std::vector<GameProfile>&& profiles, ProcessHandle& proc) = delete;

/// ~/.local/share/WolfCE/profiles ($XDG_DATA_HOME/WolfCE/profiles), where the
/// user's and shared profiles go. Not created here.
std::string defaultProfilesFolder();

/// A found field as a profile look, to share: its class's own name and field name.
ProfileLook profileLookOf(const LookField& field);

/// The profile's looks as hints for findLooks.
std::vector<LookHint> profileHints(const GameProfile& profile);

/// The warning to show before anything else when the profile has online
/// anti-cheat; empty when it has none.
std::string antiCheatWarning(const GameProfile& profile);

/// The profiles in `folder` (*.json files, the newest version of an id
/// wins over a built-in one), with a message per file that did not load.
std::vector<GameProfile> loadGameProfiles(const std::string& folder, std::vector<std::string>* problems = nullptr);
/// The built-in profiles with those of `folder` in their place where the id is the same.
std::vector<GameProfile> allGameProfiles(const std::string& folder, std::vector<std::string>* problems = nullptr);
/// Writes the profile to `folder`/<id>.json (the folder is made).
std::expected<std::string, std::string> saveGameProfile(const std::string& folder, const GameProfile& profile);
/// Adds `looks` to the profile, replacing one with the same class and field.
void mergeProfileLooks(GameProfile& profile, const std::vector<ProfileLook>& looks);

/// "elden-ring" from "Elden Ring".
std::string profileIdOf(std::string_view name);

/// What the names of a game's files tell, without opening any of them: the
/// engine, the game's programs, and an anti-cheat that is installed with it.
/// At most kMaxFolderEntries names are looked at, five folders deep, and
/// links are not followed.
struct GameFolderFacts {
    std::string engine;                     // "Unity (IL2CPP)", "Unreal Engine", "RE Engine"...; empty when not known
    std::vector<std::string> executables;   // file names, the game's own first
    std::string antiCheat;                  // "Easy Anti-Cheat", "BattlEye"...; empty when none is found
    std::string finder = "changes";         // "names" where the Appearance Finder reads the engine by name
    /// C++ classes named in the main program's file (its RTTI); 0 when it was
    /// not read (an engine was already known, or it is no Windows program).
    size_t cppClasses = 0;
};
inline constexpr size_t kMaxFolderEntries = 20000;
GameFolderFacts gameFolderFacts(const std::string& folder);
/// The folder a game is installed in, from the path of its program: the
/// folder under steamapps/common, else the program's own folder (an Unreal
/// game's Binaries/Win64 three levels up).
/// The engine a C++ game's class names tell ("FromSoftware engine",
/// "REDengine 3", "Creation Engine", "id Tech", "Decima"), "C++ (class names
/// in the program)" for another game with at least 200 of them, else empty.
/// `names` are the readable names ("CS::PlayerIns").
std::string engineFromCppClassNames(const std::vector<std::string>& names);

std::string gameFolderOf(const std::string& programPath);
/// A new, untested profile from those facts. `name` may be empty (the folder's name is used).
GameProfile profileFromFolder(const std::string& folder, const std::string& name, uint32_t steamId = 0);
/// A picture of the game among its own files, for a game outside Steam: a
/// console dump's sce_sys/icon0.png, a cover, icon, logo or banner file, the
/// icon a GOG, Unity, Ren'Py or Godot game ships, or an .ico or .png named
/// like the program. `folders` are looked at in order (the program's folder
/// first); only names are read, and the path of the first hit is returned.
std::string gameFolderPicture(const std::vector<std::string>& folders, const std::string& programName);
/// The same for an open game: its folder from its program, its name and
/// Steam id from Steam where it runs from there. Nothing when no program of
/// the game can be told from the system's own.
std::optional<GameProfile> profileFromProcess(ProcessHandle& proc);

} // namespace ce
