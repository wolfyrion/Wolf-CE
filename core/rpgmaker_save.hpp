#pragma once
/// RPG Maker save files, read and changed without the game.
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
///
/// RPG Maker XP (Save1.rxdata), VX (Save1.rvdata) and VX Ace
/// (Save01.rvdata2) saves are Ruby Marshal data (core/ruby_marshal). They
/// are read into the same kind of contents: an object's instance variables
/// are named with "_" for Ruby's "@" (@gold is "_gold"), as MV names them,
/// so the paths above work there too; its class is "@class", a hash's keys
/// are their text, and an object written twice is shown in each place.
/// The game's own data files (Actors.rvdata2...) read as "RPG Maker data",
/// one part per dump ("0.1._name"). A change is written into the Ruby data
/// itself, which is written again byte for byte apart from it: numbers,
/// true, false and nil can be set where those are (and added to arrays and
/// to hashes with number keys), floats and strings where they already are.

#include "core/json.hpp"
#include "core/ruby_marshal.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ce {

/// LZString's compressToBase64 and decompressFromBase64 over UTF-8 text
/// (LZString works on UTF-16 code units, as JavaScript strings are).
std::string lzStringCompressToBase64(const std::string& utf8);
std::optional<std::string> lzStringDecompressFromBase64(const std::string& base64, size_t maxSize = size_t(64) << 20);

enum class RpgMakerSaveFormat { MV, MZ, MZRawZlib, XP, VX, VXAce, RubyData };

struct RpgMakerSave {
    RpgMakerSaveFormat format = RpgMakerSaveFormat::MV;
    json::Value contents;
    std::optional<RubyData> ruby;   ///< XP, VX, VX Ace and RubyData: the file itself
};

/// "RPG Maker MV", "RPG Maker VX Ace", "RPG Maker data (Ruby)"; with
/// `shortName` "MV", "VX Ace", "data".
std::string rpgMakerFormatName(RpgMakerSaveFormat format, bool shortName = false);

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

/// The game's own names for the numbers of its saves, from its data
/// files: System (title, variables, switches), Items, Weapons, Armors and
/// Actors. Each list is indexed by id ("" where the game has no name).
struct RpgMakerNames {
    std::string title;
    std::string source;   ///< the folder or archive the names came from
    std::vector<std::string> variables, switches, items, weapons, armors, actors;
};

/// The names for a save file (or a game folder): MV's www/data and MZ's
/// data (the JSON files beside the save folder), and XP, VX and VX Ace's
/// Data folder or, when the game is packed, its Game.rgssad, .rgss2a or
/// .rgss3a. Nothing when no System file is found.
std::optional<RpgMakerNames> rpgMakerGameNames(const std::string& saveOrFolder, std::string* error = nullptr);
/// `names[id]`, or "" when there is none.
std::string rpgMakerName(const std::vector<std::string>& names, int id);

/// The value at a dotted path ("party._gold", "variables._data.12"):
/// object members by name, array elements by index.
const json::Value* rpgMakerValue(const RpgMakerSave& save, const std::string& path);
/// Sets the value at `path` to `jsonText` ("9999", "true", "\"Harold\"").
/// Array elements past the end are added (as null before it), as RPG Maker
/// grows its variable and switch arrays. False and why when the path does
/// not lead to a value of a container, or the text is not JSON.
bool setRpgMakerValue(RpgMakerSave& save, const std::string& path, const std::string& jsonText, std::string* error = nullptr);

}  // namespace ce
