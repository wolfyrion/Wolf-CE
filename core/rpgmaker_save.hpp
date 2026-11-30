#pragma once
/// RPG Maker MV and MZ save files, read and changed without the game.
///
/// MV (www/save/file1.rpgsave): the save's JSON, compressed by LZString
/// (compressToBase64) as one line of Base64 text. MZ (save/file1.rmmzsave):
/// the JSON deflated by pako (zlib), written as a "binary string", so each
/// byte above 0x7F is stored as two UTF-8 bytes; raw zlib files are read
/// too. The JSON is JsonEx's: objects carry their class as "@" and repeated
/// objects "@c"/"@r" ids; it is kept as it is, and numbers keep their text.
///
/// The contents (system, switches, variables, actors, party, map, player)
/// are read into a summary (gold, items, party members, variables,
/// switches) and changed by path ("party._gold", "variables._data.12",
/// "actors._data.1._hp"). Files are untrusted: sizes are capped.

#include "core/json.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ce {

/// LZString's compressToBase64 and decompressFromBase64 over UTF-8 text
/// (LZString works on UTF-16 code units, as JavaScript strings are).
std::string lzStringCompressToBase64(const std::string& utf8);
std::optional<std::string> lzStringDecompressFromBase64(const std::string& base64, size_t maxSize = size_t(64) << 20);

enum class RpgMakerSaveFormat { MV, MZ, MZRawZlib };

struct RpgMakerSave {
    RpgMakerSaveFormat format = RpgMakerSaveFormat::MV;
    json::Value contents;
};

struct RpgMakerActor {
    int id = 0;
    std::string name;
    int64_t level = 0, hp = 0, mp = 0, tp = 0;
};

struct RpgMakerSummary {
    std::optional<int64_t> gold;
    std::vector<std::pair<int, int64_t>> items, weapons, armors;   // id, count
    std::vector<int> partyMembers;                                 // actor ids
    std::vector<RpgMakerActor> actors;                             // those in the save
    std::vector<std::pair<int, std::string>> variables;            // index, JSON text, the set ones
    std::vector<int> switchesOn;
    std::optional<int64_t> mapId, playerX, playerY, steps, playtimeFrames;
};

/// Reads a save from its bytes; the error says why it cannot.
std::optional<RpgMakerSave> parseRpgMakerSave(const std::string& bytes, std::string* error = nullptr);
/// The bytes of `save` in its format.
std::string writeRpgMakerSave(const RpgMakerSave& save);

RpgMakerSummary summarizeRpgMakerSave(const RpgMakerSave& save);

/// The value at a dotted path ("party._gold", "variables._data.12"):
/// object members by name, array elements by index.
const json::Value* rpgMakerValue(const RpgMakerSave& save, const std::string& path);
/// Sets the value at `path` to `jsonText` ("9999", "true", "\"Harold\"").
/// Array elements past the end are added (as null before it), as RPG Maker
/// grows its variable and switch arrays. False and why when the path does
/// not lead to a value of a container, or the text is not JSON.
bool setRpgMakerValue(RpgMakerSave& save, const std::string& path, const std::string& jsonText, std::string* error = nullptr);

}  // namespace ce
