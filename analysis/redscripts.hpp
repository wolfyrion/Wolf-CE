#pragma once
/// REDengine 4 scripts (Cyberpunk 2077): the compiled script bundle
/// `r6/cache/final.redscripts` names every class the game's scripts know,
/// its base class, its fields with their types and its functions. The game's
/// program has no C++ class names (it is built without RTTI), so this file
/// is where "PlayerPuppet" and its 149 fields can be read, without the game
/// running. It holds names and types only: where a field sits in memory is
/// decided when the game runs and is not in the file.
///
/// The file is untrusted input: every offset and count is checked against
/// the file's size, and the numbers of classes, fields and functions are
/// capped.

#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace ce {

struct RedscriptField {
    std::string name;      // "m_mountedVehicle"
    std::string type;      // "wref:VehicleObject", "Float", "array:ref:gameObject"
    bool native = false;   // declared by the game's program, not by a script
};

struct RedscriptClass {
    std::string name;      // "PlayerPuppet"
    std::string base;      // "ScriptedPuppet"; empty for a root class
    bool native = false;   // the class itself lives in the game's program
    bool isStruct = false;
    bool abstract = false;
    std::vector<RedscriptField> fields;     // its own, not the inherited ones
    std::vector<std::string> functions;     // its own, as the bundle names them ("IsPlayer;")
};

struct RedscriptBundle {
    uint32_t version = 0;
    size_t names = 0, definitions = 0, enums = 0;
    std::vector<RedscriptClass> classes;    // in the file's order
};

inline constexpr size_t kMaxRedscriptBytes = size_t(512) << 20;

/// Parse a bundle's bytes. An error names what is wrong ("not a redscripts
/// file", "the definitions table lies outside the file").
std::expected<RedscriptBundle, std::string> parseRedscripts(std::span<const uint8_t> file);
/// Read and parse a file of at most kMaxRedscriptBytes.
std::expected<RedscriptBundle, std::string> readRedscriptsFile(const std::string& path);

/// The bundle of the game whose program (or any file of it) is at
/// `programPath`: `r6/cache/final.redscripts` in that file's folder or one of
/// the four above it (Cyberpunk's program is in bin/x64). Empty when there
/// is none.
std::string redscriptsFileNear(const std::string& programPath);

/// The class named `name` (exactly, any case), or nullptr.
const RedscriptClass* findRedscriptClass(const RedscriptBundle& bundle, const std::string& name);
/// `cls` and its base classes, nearest first, at most 64 (a broken file's
/// loop of bases ends there).
std::vector<const RedscriptClass*> redscriptClassChain(const RedscriptBundle& bundle, const RedscriptClass& cls);

} // namespace ce
