#pragma once
/// ROM patches as fan translations, hacks and fixes come: IPS and BPS.
/// Applying one makes a patched copy of a game's ROM (or any file); the
/// original is never changed. Patch files are untrusted: every offset and
/// length is checked against the sizes, output is capped, and a BPS patch's
/// checksums (of the source, the result and the patch itself) must match.

#include <cstdint>
#include <expected>
#include <string>
#include <vector>

namespace ce {

enum class RomPatchFormat { Unknown, Ips, Bps };

/// The format from the patch's first bytes ("PATCH", "BPS1").
RomPatchFormat romPatchFormat(const std::vector<uint8_t>& patch);

/// Largest file a patch may produce (IPS can name offsets up to 16 MiB, BPS
/// any size: capped here).
inline constexpr size_t kMaxPatchedSize = size_t(512) << 20;

struct RomPatchResult {
    std::vector<uint8_t> data;
    RomPatchFormat format = RomPatchFormat::Unknown;
    std::string note;   // "IPS, 12 records", "BPS, metadata: ..."
};

/// Applies `patch` to `source`. BPS: the source must be the one the patch
/// was made for (its CRC32 is checked) unless `ignoreSourceChecksum`.
std::expected<RomPatchResult, std::string> applyRomPatch(const std::vector<uint8_t>& source, const std::vector<uint8_t>& patch,
                                                         bool ignoreSourceChecksum = false);

/// CRC-32 (the zlib and BPS one).
uint32_t crc32Of(const uint8_t* data, size_t size, uint32_t crc = 0);

/// Applies the patch file at `patchPath` to `sourcePath` and writes the
/// result to `outputPath` (never the source itself). The note on success.
std::expected<std::string, std::string> applyRomPatchFiles(const std::string& sourcePath, const std::string& patchPath,
                                                           const std::string& outputPath, bool ignoreSourceChecksum = false);

} // namespace ce
