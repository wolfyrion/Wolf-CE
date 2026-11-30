#pragma once
/// Which of a Unity game's classes most likely hold the player's state
/// (health, money, position): ranked by name alone, so it costs nothing and
/// runs before any class is opened. "PlayerData", "PlayerStats", "Hero" and
/// "HeroController" rank first; menus, input, cameras, sounds and effects
/// that merely mention the player are left out.

#include <string>
#include <string_view>
#include <vector>

namespace ce {

/// The words of a name, lower case, split at case changes, digits and
/// anything that is not a letter or digit: "PlayerHUDView_2" gives
/// {"player", "hud", "view", "2"}, so "ui" never matches inside "Guild".
std::vector<std::string> nameWords(std::string_view name);

/// How strongly a class name ("Ns.Class", "Outer/Inner", Java's
/// "pkg.Outer$Inner") suggests the player's state; 0 when it does not at all.
/// Also used for Java games' classes.
int playerClassScore(std::string_view fullName);

/// The indexes into `fullNames` of the classes with a score above 0, best
/// first (ties keep their order), at most `limit` of them.
std::vector<size_t> likelyPlayerClasses(const std::vector<std::string>& fullNames, size_t limit = 20);

/// The same for the classes of a C++ game read from its RTTI
/// ("CS::PlayerIns", "idPlayer", "CR4Player"): the namespaces are "::", the
/// classes of middleware a game ships with (Havok's hkbCharacterData,
/// Scaleform, CRI, Wwise, the C++ library) and template names are left out,
/// and FromSoftware's "...Ins" (an instance in the world) counts as a class
/// that keeps state.
int cppPlayerClassScore(std::string_view fullName);
/// The indexes into `fullNames` with a cppPlayerClassScore above 0, best
/// first (ties: the shorter name), at most `limit`.
std::vector<size_t> likelyCppPlayerClasses(const std::vector<std::string>& fullNames, size_t limit = 20);

} // namespace ce
