#pragma once
/// RE Engine (Capcom: Resident Evil 2, 3, 4, Village, Monster Hunter Rise and
/// Wilds, Street Fighter 6, Dragon's Dogma 2), first step: finding the
/// engine's type database in a running game. Every RE Engine game loads one
/// ("TDB" and a format version, then the counts of its types, methods and
/// fields and pointers to their tables); it names every class and field the
/// game has, as global-metadata.dat does for Unity. This step finds it and
/// says its version and how big it looks; reading the types out of it is the
/// next one (their layout differs by version and needs a real game to check).
///
/// Read only. Untrusted: a candidate is only a "TDB" word followed by a
/// version in range and header words that look like counts, so the answer
/// says how sure it is.

#include "platform/process_api.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ce {

struct ReTypeDbCandidate {
    uintptr_t address = 0;
    uint32_t version = 0;
    /// The header's words after the version that read as counts (between 16
    /// and 10 million): types, methods, fields and the like.
    std::vector<uint32_t> counts;
    std::string region;   // the mapping it is in: a module's name, or "[heap]" / "" for private memory
};

/// The header at `bytes` (at least 64 of them): the version and the count
/// words, or nothing when it is not a type database header.
std::optional<ReTypeDbCandidate> parseReTypeDbHeader(const uint8_t* bytes, size_t size);

/// The type database candidates in the game's memory, best first (more
/// count words, then private memory before a module's file copy), at most
/// `limit`.
std::vector<ReTypeDbCandidate> findReTypeDatabases(ProcessHandle& proc, size_t limit = 8);

// ── Reading the types (format version 71: Street Fighter 6, Resident Evil 4,
//    Monster Hunter Rise: Sunbreak) ──

/// Reads `size` bytes at `offset` from the database's "TDB" word; false when
/// they cannot be read.
using ReDbRead = std::function<bool(uint64_t offset, void* out, size_t size)>;

struct ReTypeInfo {
    uint32_t index = 0;
    std::string name;          // with its namespace and the types it is declared in: "app.Player.State"
    uint32_t parent = 0;       // 0: none
    uint32_t fieldBytes = 0;   // what its own instance fields take
    uint32_t fieldCount = 0;
};

struct ReFieldInfo {
    std::string name;
    uint32_t type = 0;         // the field's type, an index into the database
    uint32_t offset = 0;       // from the start of the object's own fields
    bool isStatic = false;
};

/// A type database with its tables loaded (25 MiB for Street Fighter 6).
/// Untrusted input: every count is capped, every index and string offset is
/// checked, and a type's name is built over at most 16 enclosing types.
class ReTypeDatabase {
public:
    /// `address` is where the database sits in the game's memory (its tables
    /// are absolute pointers there once the game has started); 0 for a file,
    /// where they are offsets from the "TDB" word.
    static std::expected<ReTypeDatabase, std::string> open(const ReDbRead& read, uint64_t address = 0);

    uint32_t version() const { return version_; }
    uint32_t typeCount() const { return typeCount_; }
    uint32_t fieldCount() const { return fieldCount_; }
    std::optional<ReTypeInfo> type(uint32_t index) const;
    std::vector<ReFieldInfo> fields(uint32_t index) const;
    /// What an object of the type holds: its instance fields and those of
    /// its base classes, by offset (the offsets of all of them count from
    /// the same place, where the object's fields start). At most 4096.
    struct ObjectField {
        ReFieldInfo field;
        uint32_t owner = 0;    // the class of the chain that declares it
    };
    std::vector<ObjectField> objectFields(uint32_t index) const;
    /// The type and its base classes, nearest first, at most 64.
    std::vector<uint32_t> chain(uint32_t index) const;
    /// Types whose full name contains `text` (any case), at most `limit`; an
    /// exact match comes first.
    std::vector<uint32_t> find(std::string_view text, size_t limit = 50) const;

private:
    std::string text(uint32_t offset) const;
    std::string fullName(uint32_t index, int depth) const;
    uint32_t version_ = 0, typeCount_ = 0, fieldCount_ = 0, typeImplCount_ = 0, fieldImplCount_ = 0;
    std::vector<uint8_t> types_, typeImpls_, fields_, fieldImpls_, strings_;
};

/// The type database of a game's program file, loaded. An error says what
/// was missing ("no RE Engine type database (TDB) in this file").
std::expected<ReTypeDatabase, std::string> openReTypeDatabaseFile(const std::string& path);
/// The type database of a running game, from its memory; `where` gets its
/// address there.
std::expected<ReTypeDatabase, std::string> openReTypeDatabase(ProcessHandle& proc, uintptr_t* where = nullptr);

/// Where a type database starts in a file (a game's program): the offset of
/// its "TDB" word, or nothing. The file is read in pieces, never whole.
std::optional<uint64_t> findReTypeDbInFile(const std::string& path);

} // namespace ce
