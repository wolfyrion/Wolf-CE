#pragma once
/// A GameMaker game's data file (data.win, game.unx on Linux, game.ios),
/// read for the names a cheat needs: the game's name and version, its
/// objects, rooms and scripts, and the variables its code uses (global ones
/// apart). The groundwork for naming GameMaker values in memory; nothing is
/// changed.
///
/// The file is IFF: "FORM", its size, then chunks (a four-letter name and a
/// size each: GEN8, OBJT, ROOM, SCPT, VARI, FUNC, STRG, ...). A name is the
/// absolute file offset of its text in STRG, right after the text's 32-bit
/// length. OBJT, ROOM and SCPT are pointer lists (a count, then the offset
/// of each entry, whose first word is its name). VARI (bytecode 15 and
/// later) has three counts, then 20 bytes per variable: name, instance type
/// (-5 global, -1 self, -7 local), id, occurrences and the first use.
/// Untrusted: every offset is checked against the file.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ce {

struct GameMakerVariable {
    std::string name;
    int32_t instanceType = 0;   // -5 global, -1 self (an instance variable), -7 local, -16 builtin
    int32_t id = 0;
    uint32_t occurrences = 0;
};

struct GameMakerData {
    std::string name, displayName, fileName;
    uint32_t major = 0, minor = 0, release = 0, build = 0;
    uint8_t bytecodeVersion = 0;
    uint32_t gameId = 0;
    std::vector<std::string> chunks;              // in file order
    std::vector<std::string> objects, rooms, scripts, functions;
    std::vector<GameMakerVariable> variables;     // VARI, in file order
    bool compiled = false;                        // YYC: no bytecode in CODE
};

/// Reads a data.win from its bytes; the error says why it cannot.
std::optional<GameMakerData> parseGameMakerData(const std::string& bytes, std::string* error = nullptr);

/// The global variables (instance type -5), sorted and without repeats.
std::vector<std::string> gameMakerGlobals(const GameMakerData& data);
/// The instance variables (instance type -1).
std::vector<std::string> gameMakerInstanceVariables(const GameMakerData& data);

}  // namespace ce
