#pragma once
/// Parse a Windows PE module's export table.
///
/// Proton/Wine games map their real DLLs as PE images (GameAssembly.dll,
/// UnityPlayer.dll, ...), whose exported functions live in the PE export
/// directory rather than an ELF symbol table. This resolves those names to RVAs
/// so a script can, e.g., call the il2cpp_* runtime API GameAssembly.dll exports.
/// Runtime address = the module's mapped base + rva.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace ce {

struct PEExport {
    std::string name;      ///< exported name ("" for an ordinal-only export)
    uint32_t    ordinal = 0;   ///< export ordinal (Base-relative, as in the PE)
    uint64_t    rva = 0;   ///< function RVA (0 when forwarded)
    std::string forward;   ///< "OTHERDLL.func" if this export forwards, else empty
};

/// Parse the export directory of the PE at `path`. Returns [] if the file is not
/// a PE32/PE32+ image or exports nothing. Named exports come first, in name
/// order. Bounds-checked against the file (untrusted input).
std::vector<PEExport> parsePEExports(const std::string& path);

/// Convenience: the RVA of a single named export, or 0 if absent or forwarded.
uint64_t peExportRva(const std::string& path, const std::string& name);

struct PEImport {
    std::string dll;       ///< the DLL this function is imported from
    std::string name;      ///< imported name ("" for an ordinal import)
    uint32_t    ordinal = 0;   ///< ordinal (only when imported by ordinal)
    uint64_t    iatRva = 0;///< RVA of this import's IAT slot (an IAT-hook target)
};

/// Parse the import table of the PE at `path`: every function the module imports,
/// with the RVA of its IAT slot (module base + iatRva is a live IAT-hook point).
/// Bounds-checked; returns [] if not a PE or nothing is imported.
std::vector<PEImport> parsePEImports(const std::string& path);

struct PESection {
    std::string name;
    uint32_t rva = 0, virtualSize = 0, rawOffset = 0, rawSize = 0, characteristics = 0;
};

/// The headers Cheat Engine's PE Info window lists: the COFF and optional
/// header fields, the data directories (rva, size) and the section table.
struct PEHeaderInfo {
    bool pe32Plus = false;
    uint16_t machine = 0, characteristics = 0, subsystem = 0, dllCharacteristics = 0;
    uint32_t timestamp = 0, entryPoint = 0, sizeOfImage = 0, sizeOfHeaders = 0, checksum = 0;
    uint64_t imageBase = 0;
    std::vector<std::pair<uint32_t, uint32_t>> directories;
    std::vector<PESection> sections;
};

/// Parse the headers at the start of a PE image: a file's first bytes or a
/// loaded module's header page read from memory. Bounds-checked; nullopt when
/// `image` does not start with a PE32/PE32+ header.
std::optional<PEHeaderInfo> parsePEHeaderInfo(std::span<const uint8_t> image);

struct PERelocation {
    uint32_t rva = 0;   ///< the address the loader patches, relative to the image
    uint8_t type = 0;   ///< IMAGE_REL_BASED_* (3 HIGHLOW, 10 DIR64, ...)
};

/// The base relocations of the PE at `path` (DataDirectory[5]), at most
/// `limit` of them; ABSOLUTE padding entries are skipped.
std::vector<PERelocation> parsePERelocations(const std::string& path, size_t limit = 100000);

/// The strings of the PE's version resource (RT_VERSION, its first string
/// table): "ProductName", "ProductVersion", "FileVersion", "CompanyName"...
/// as UTF-8, at most 64 of them, each value at most 256 characters. Empty
/// when the file is not a PE or has no version resource. Bounds-checked.
std::vector<std::pair<std::string, std::string>> parsePEVersionStrings(const std::string& path);

/// The whole version resource: the fixed file version (four numbers, as in
/// "2.7.2.0", when the resource has its VS_FIXEDFILEINFO) and the strings.
struct PEVersionInfo {
    bool hasFileVersion = false;
    uint16_t major = 0, minor = 0, release = 0, build = 0;
    std::vector<std::pair<std::string, std::string>> strings;
};
PEVersionInfo parsePEVersionInfo(const std::string& path);

/// "Unreal Engine 4.27" or "Unreal Engine 5.5" from the version strings Unreal
/// writes into a game's program ("++UE4+Release-4.27-CL-0", or product name
/// "Unreal Engine" with version "5.2.0"); "" when they do not say.
std::string unrealVersionOf(const std::vector<std::pair<std::string, std::string>>& versionStrings);
/// The same from the whole resource: the strings first, then the fixed file
/// version when it is one of Unreal's (4.0 to 4.27, 5.0 to 5.9), which
/// Unreal writes there and licensee builds keep when their strings name the
/// studio's own stream. Only call it on a program known to be Unreal's.
std::string unrealVersionOfProgram(const PEVersionInfo& info);
/// "Unreal Engine 4.18" from the build name Unreal keeps in a program as
/// text ("++UE4+Release-4.18", ASCII or UTF-16), for a game whose version
/// resource names only itself (Ace Combat 7, Stellar Blade), or from the
/// engine version string ("4.11.1-0+UE4": Days Gone). Reads the file
/// in blocks; "" for a file over `maxBytes` or without that text.
std::string unrealVersionInProgramText(const std::string& path, uint64_t maxBytes = uint64_t(1) << 30);

} // namespace ce
