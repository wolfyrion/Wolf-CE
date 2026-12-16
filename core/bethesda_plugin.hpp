#pragma once
/// Creation Engine game data (Skyrim Special Edition, Fallout 4): the
/// plugins (.esm, .esp, .esl) list the game's items, spells, perks, people
/// and global values as records, each with its form id and editor name, and
/// usually its name in the game. The console's commands take the form id
/// (`player.additem 0001397E 1`), so this is where an item's id is found
/// without the game running.
///
/// A plugin: a TES4 header record, then groups ("GRUP", 24 bytes: size,
/// label, kind) of records (24 bytes: type, data size, flags, form id), each
/// made of fields (type, 16-bit size; "XXXX" gives the next field a 32-bit
/// size). A record with flag 0x40000 keeps its fields compressed (zlib, after
/// their size). A localized plugin (header flag 0x80) names things by number:
/// the text is in its strings file (`Strings/skyrim_english.strings`), loose
/// or in one of the game's archives (BSA version 104 or 105).
///
/// The files are untrusted input: sizes are checked against the file, a
/// compressed record is inflated to at most 16 MiB, and the numbers of
/// records and strings are capped.

#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace ce {

struct BethesdaForm {
    std::string type;        // "WEAP", "ALCH", "GLOB"
    uint32_t formId = 0;     // as the file has it (its top byte is the master's index)
    std::string editorId;    // "IronSword"
    std::string name;        // "Iron Sword", when the record has one and it could be read
    uint32_t nameString = 0; // a localized plugin's string id of the name, else 0
    std::optional<float> value;   // a GLOB's value
};

struct BethesdaPlugin {
    bool localized = false;
    bool master = false;
    bool light = false;
    float version = 0;                 // the header's version (1.70 Skyrim SE, 0.95 Fallout 4)
    std::vector<std::string> masters;  // in order: index 0 is the first master
    std::vector<BethesdaForm> forms;
    size_t records = 0;                // all records seen, of every type
};

/// The record types read: items, spells, perks, people, globals and quests.
/// `types` (four letters each) narrows them; empty is all of the default.
std::optional<BethesdaPlugin> parseBethesdaPlugin(std::span<const uint8_t> file, const std::vector<std::string>& types = {},
                                                  std::string* error = nullptr);

/// A .strings file: id to text. (.dlstrings and .ilstrings have a length
/// before each text; `lengths` reads those.)
std::map<uint32_t, std::string> parseBethesdaStrings(std::span<const uint8_t> file, bool lengths = false);

/// One file out of a BSA archive (version 104 or 105), by its path inside
/// ("strings/skyrim_english.strings", any case and either slash). Only files
/// kept uncompressed are read (the strings files are).
std::optional<std::vector<uint8_t>> readBsaFile(const std::string& archive, const std::string& inside, std::string* error = nullptr);

/// The plugin at `path` with names filled in: a localized plugin's strings
/// are looked for beside it (Strings/), then in every .bsa of its folder.
/// `language` is the strings files' language ("english").
std::optional<BethesdaPlugin> readBethesdaPlugin(const std::string& path, const std::vector<std::string>& types = {},
                                                 const std::string& language = "english", std::string* error = nullptr);

/// The form id as the game's console takes it when the plugin is loaded at
/// `loadIndex` (Skyrim.esm is 00): the master's index byte is replaced.
uint32_t bethesdaConsoleFormId(const BethesdaPlugin& plugin, uint32_t formId, uint32_t loadIndex);

/// A readable name for a record type: "WEAP" is "weapon".
std::string bethesdaTypeName(const std::string& type);

} // namespace ce
