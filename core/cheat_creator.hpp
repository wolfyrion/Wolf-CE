#pragma once
/// The one-box cheat creator: the user describes a cheat ("infinite
/// health", "9999 gold") and the AI Assistant makes it with the agent tools,
/// asking the user one short question at a time (what the game shows, to
/// change the value in the game, whether the cheat works). Every change to
/// the game still waits for the user's Allow. This builds the request the
/// model gets; the panel shows the user only the short wish.

#include <string>
#include <vector>

namespace ce {

/// Quick picks for the cheat box.
std::vector<std::string> cheatCreatorSuggestions();

/// The wish as it is shown and named: one line, trimmed, at most 120
/// characters, quotes and control characters dropped. Empty when nothing is left.
std::string cleanCheatWish(const std::string& wish);

/// The cheat's name in the table: the wish's first sentence ("Meat stays at
/// 500" from "Meat stays at 500. The Meat shown in the game is now 36."),
/// cut at a word to at most 40 characters. Empty when the wish is empty.
std::string cheatCreatorName(const std::string& wish);

/// The message for the model: make the cheat `wish` for `game` (may be
/// empty) step by step, then add it as a record named after the wish.
/// Empty when the wish is empty.
std::string cheatCreatorRequest(const std::string& wish, const std::string& game);

} // namespace ce
