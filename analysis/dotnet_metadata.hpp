#pragma once
/// The classes of a .NET assembly read from its file (ECMA-335 metadata):
/// a Unity Mono game's Assembly-CSharp.dll, or the program of a game made
/// with MonoGame, FNA or XNA. Names, base classes and fields with their
/// types, without the game running. The file is untrusted: every offset is
/// checked, and the counts are capped.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ce {

struct DotnetField {
    std::string name;
    std::string type;          // "int", "float", "string", "List<Item>", "Player", "int[]"
    bool isStatic = false;
    bool isLiteral = false;    // a const: no storage in an object
};

struct DotnetType {
    std::string ns;            // "" for the global namespace and for nested classes
    std::string name;          // "PlayerData"; a generic one without "`1"
    std::string fullName;      // "Game.PlayerData", "Game.Outer/Inner"
    std::string base;          // "MonoBehaviour", "Game.Unit"; "" when none
    uint32_t flags = 0;        // TypeAttributes
    bool isInterface = false;
    bool isValueType = false;  // a struct (base System.ValueType)
    bool isEnum = false;       // base System.Enum
    std::vector<DotnetField> fields;
};

struct DotnetAssembly {
    std::string name;            // "Assembly-CSharp"
    std::string version;         // "1.0.0.0"
    std::string runtimeVersion;  // the metadata's own, "v4.0.30319"
    std::vector<DotnetType> types;   // in the order of the file, without <Module>
};

/// Reads the metadata of a .NET assembly held in memory. nullopt (and the
/// reason in `error`) for a file that is not one or that is cut short.
std::optional<DotnetAssembly> parseDotnetAssembly(const uint8_t* data, size_t size, std::string* error = nullptr);
/// The same from a file of at most 512 MiB.
std::optional<DotnetAssembly> readDotnetAssembly(const std::string& path, std::string* error = nullptr);

/// The assembly that holds a game's own classes, from its folder: a Unity
/// Mono game's <Name>_Data/Managed/Assembly-CSharp.dll, else the one .exe or
/// .dll in the folder that is a .NET assembly and is not a library a game
/// ships with (MonoGame, FNA, Steamworks.NET...). "" when there is none.
std::string gameAssemblyInFolder(const std::string& folder);

} // namespace ce
