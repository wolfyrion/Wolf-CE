#pragma once
/// REDengine 4 at run time (Cyberpunk 2077): where a class's fields sit in
/// memory. The script bundle (analysis/redscripts) names the classes and
/// their fields but holds no offsets; the running game keeps, for every
/// class, a record with the class's name and a list of its properties, each
/// with the property's name and its offset in the object. Names are stored
/// as 64-bit FNV-1a hashes of their text (the engine's CName).
///
/// Nothing here assumes where the game's program keeps these records. The
/// class record is found by the hash of its name in the game's memory, and
/// accepted only when a list beside it leads to records that carry the
/// hashes of the fields the script bundle names for that class. So a game
/// update that moves things is either still read correctly or refused.
///
/// Game memory is untrusted input: every read is bounded and every count
/// capped.

#include "analysis/redscripts.hpp"
#include "platform/process_api.hpp"

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ce {

/// The engine's name hash: 64-bit FNV-1a of the text ("PlayerPuppet" is
/// 0xCEBECAE898E55B86).
uint64_t red4NameHash(std::string_view name);

struct Red4Field {
    std::string name;        // "m_mountedVehicle"; "#<hash>" for a property the script bundle does not name
    std::string type;        // from the script bundle; empty when it does not name the property
    std::string owner;       // the class of the chain that declares it
    uint32_t offset = 0;     // where the value sits, as the game's property record says
    uintptr_t record = 0;    // the property record in the game
};

struct Red4ClassLayout {
    std::string name;
    uintptr_t nameAddress = 0;      // where the class record holds the hash of its name
    uintptr_t classAddress = 0;     // the start of the class record (the pointer to the game's program before the name)
    uintptr_t properties = 0;       // the list of property records
    size_t propertyCount = 0;       // entries read from it
    size_t namedByScripts = 0;      // of them, those the script bundle names
    uint32_t nameSlot = 0;          // where a property record holds its name
    uint32_t offsetSlot = 0;        // and its offset
    std::vector<Red4Field> fields;  // by offset; the class's own, then (with `inherited`) its bases'
    std::vector<std::string> basesNotFound;   // base classes whose record was not found or not accepted
};

/// The layout of the class named `className` (a class of `bundle`) in the
/// running game. With `inherited`, the fields of its base classes too. An
/// error says what was missing ("no class named X in the script file", "the
/// class's name was not found in the game's memory: is a save loaded?").
std::expected<Red4ClassLayout, std::string> readRed4ClassLayout(ProcessHandle& process, const RedscriptBundle& bundle,
                                                                const std::string& className, bool inherited = true);

/// Where the game's memory holds a pointer to `classAddress` (at most
/// `limit`): an object of the class holds one near its start.
std::vector<uintptr_t> findRed4ClassReferences(ProcessHandle& process, uintptr_t classAddress, size_t limit = 200);

struct Red4Objects {
    uint32_t classSlot = 0;             // where an object holds the pointer to its class record
    std::vector<uintptr_t> objects;     // where each object begins
};

/// The live objects of the class whose record is at `classAddress`. An
/// object begins with a pointer into the game's program (its vtable, in one
/// of `programRanges`) and holds the class record's address a few words in.
/// Which word is not assumed: it is the distance, of at most 0x80 bytes,
/// at which most places that hold the class's address have such a pointer
/// before them. Empty when no distance fits at least half of the places.
/// The records of derived classes, which hold the class's address too, are
/// not objects: they begin with the same word as the class record.
Red4Objects findRed4Objects(ProcessHandle& process, uintptr_t classAddress,
                            const std::vector<std::pair<uintptr_t, uintptr_t>>& programRanges, size_t limit = 200);

} // namespace ce
