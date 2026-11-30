#pragma once
/// Finding an Unreal Engine game's GNames and GObjects without addresses.
///
/// Both are globals in the game's writable data, so instead of code
/// signatures (which change with every engine version and compiler) this
/// looks for their shape, which does not:
///   - FNamePool (UE 4.23+, 5): Blocks[0] points at "None" followed by
///     "ByteProperty", the first two hardcoded names of every UE build.
///   - TNameEntryArray (before 4.23): chunk 0's entries 0 and 1 are the same
///     two names.
///   - FUObjectArray: a plausible element count, and object 0 is the package
///     /Script/CoreUObject, the first object every UE process creates.
///
/// Only memory is read. Bounded: at most `maxBytes` of the given ranges are
/// scanned, and every candidate is checked through UnrealReader.

#include <atomic>
#include "analysis/unreal_reader.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ce {

class ProcessHandle;

struct UnrealGlobals {
    uintptr_t names = 0;       // FNamePool or TNameEntryArray
    uintptr_t objects = 0;     // FUObjectArray (GUObjectArray)
    UnrealLayout layout;       // namePool() or nameArray(), as found
    int32_t objectCount = 0;
    std::string layoutEra;     // set by refineUnrealLayout, e.g. "UE 4.25+ / 5 UStruct, FProperty"
};

struct UnrealFindOptions {
    /// Address ranges [begin, end) to search, such as the game module's
    /// image and the anonymous memory right after it (its .bss). Empty:
    /// every writable region of the process.
    std::vector<std::pair<uintptr_t, uintptr_t>> ranges;
    size_t maxBytes = size_t(1) << 30;
    /// Set by another thread to stop the search early (it then finds nothing).
    const std::atomic<bool>* cancel = nullptr;
};

/// The game module's image plus the anonymous memory right after it (where
/// its .bss usually is): `module` names it (a file name or a path suffix);
/// otherwise the process's executable, or under Wine and Proton the largest
/// mapped .exe (a "-Shipping.exe" first). Empty when there is none, which
/// means every writable region to findUnrealGlobals.
std::vector<std::pair<uintptr_t, uintptr_t>> unrealModuleRanges(ProcessHandle& process, const char* module = nullptr);

/// The engine's branch string compiled into the game, such as
/// "++UE4+Release-4.27" or "++UE5+Release-5.3" (UTF-16, as Unreal's TCHAR):
/// the first one in the readable memory of `ranges` (the game module, from
/// unrealModuleRanges), or of every readable image region when `ranges` is
/// empty. Nothing when the game was built from a renamed branch.
std::optional<std::string> unrealEngineVersion(ProcessHandle& process,
                                               const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges,
                                               size_t maxBytes = size_t(512) << 20);

/// "++UE4+Release-4.22" or "++UE5+Release-5.3-CL-123": {4, 22}, {5, 3}; nothing for other strings.
std::optional<std::pair<int, int>> parseUnrealVersion(const std::string& branch);

/// Fits globals.layout's UStruct and property offsets to the game: where
/// SuperStruct is (after FStructBaseChain since 4.22) and whether properties
/// are FFields (4.25+) or UProperty objects. It reads Class Struct, whose
/// SuperStruct is always Field, and the properties of Class Actor. When the
/// game cannot tell (a stripped or unusual build), `version` (the engine's
/// branch string) decides. Returns what it chose, for the user: "UE 4.22 to
/// 4.24 UStruct, UProperty", or nothing when it left the layout as it was.
std::optional<std::string> refineUnrealLayout(ProcessHandle& process, UnrealGlobals& globals,
                                              const std::optional<std::string>& version = std::nullopt);

/// The game module's image and the memory right after it; with
/// `searchAllMemory`, then every writable region if the tables are not there
/// (Wine places some sections apart). That second search reads up to a
/// gigabyte of the game and takes up to a minute; Remnant: From the Ashes
/// (UE 4.22, Proton) crashed twice soon after it, so it only runs when the
/// user asks for it.
std::optional<UnrealGlobals> findUnrealGlobalsInGame(ProcessHandle& process, const char* module = nullptr,
                                                     bool searchAllMemory = false);

/// GNames and GObjects of the Unreal game in `process`, or nothing when the
/// ranges hold no table that checks out. GObjects is searched only once
/// GNames is found (its check reads names).
std::optional<UnrealGlobals> findUnrealGlobals(ProcessHandle& process, const UnrealFindOptions& options = {});

} // namespace ce
