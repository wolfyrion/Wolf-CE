#pragma once
/// Checks of an Auto Assembler script for mistakes that change a game for
/// good, read from the script without running it:
/// - the game's own instructions that a hook moved into its code cave never
///   run (a jmp before them skips them and nothing jumps to them), so
///   enabling the script changes what the game does;
/// - [DISABLE] writes back a different number of bytes than [ENABLE]
///   overwrote at the same place.
/// With the game running, disableRestores() also lets a caller compare the
/// bytes [DISABLE] writes back with the game's own (core/game_build.hpp).

#include <cstdint>
#include <string>
#include <vector>

namespace ce {

/// Plain sentences, one per problem found; empty when none.
std::vector<std::string> scriptSafetyWarnings(const std::string& script);

/// What [DISABLE] writes back: each "place:" followed by db bytes.
struct ScriptRestore {
    std::string place;            // as written: a symbol, an aobscan name or an address
    std::vector<uint8_t> bytes;
};
std::vector<ScriptRestore> disableRestores(const std::string& script);
/// What [ENABLE] writes in place as db bytes (a patch without a code cave).
/// The game holding exactly these bytes means the script is on.
std::vector<ScriptRestore> enablePatches(const std::string& script);

} // namespace ce
