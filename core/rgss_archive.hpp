#pragma once
/// RPG Maker XP, VX and VX Ace archives (Game.rgssad, Game.rgss2a,
/// Game.rgss3a): the game's Data, Graphics and Audio files packed into one
/// file, each byte changed by a running key so they cannot be read as they
/// are. Wolf CE lists them and takes a file out, to read the game's own
/// data (the names of its variables, switches, items) with its saves.
///
/// Version 1 (XP and VX): the key starts at 0xDEADCAFE and runs through the
/// whole index, each file's name, size and data following its entry.
/// Version 3 (VX Ace): the key is in the header, and an index of offsets,
/// sizes, each file's own key and name comes first.
///
/// Only the index is read when an archive is opened; a file's bytes are
/// read when it is taken out. Files are untrusted: the index's counts and
/// lengths are capped and every file must lie inside the archive.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ce {

struct RgssEntry {
    std::string name;      ///< as stored, with "\" between folders ("Data\System.rvdata2")
    uint64_t offset = 0;
    uint32_t size = 0;
    uint32_t key = 0;      ///< the key of the file's first four bytes
};

struct RgssArchive {
    int version = 0;       ///< 1 or 3
    std::string path;      ///< empty when read from bytes
    std::vector<RgssEntry> entries;

    /// The entry whose name is `name`, with "/" or "\" and any case; nullptr when none.
    const RgssEntry* find(const std::string& name) const;
};

/// The index of an archive held in memory.
std::optional<RgssArchive> parseRgssArchive(const std::string& bytes, std::string* error = nullptr);
/// The index of an archive file (the file is not read whole).
std::optional<RgssArchive> openRgssArchive(const std::string& path, std::string* error = nullptr);

/// A file of the archive: from `bytes` (parseRgssArchive) or from the
/// archive's file (openRgssArchive). Nothing when it cannot be read.
std::optional<std::string> rgssExtract(const RgssEntry& entry, const std::string& bytes);
std::optional<std::string> rgssExtract(const RgssArchive& archive, const RgssEntry& entry);

}  // namespace ce
