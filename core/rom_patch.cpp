#include "core/rom_patch.hpp"

#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace ce {

namespace {

constexpr size_t kMaxPatchFile = size_t(256) << 20;

std::expected<std::vector<uint8_t>, std::string> readFile(const std::string& path, size_t limit) {
    std::error_code ec;
    const auto size = std::filesystem::file_size(path, ec);
    if (ec) return std::unexpected("cannot read " + path);
    if (size > limit) return std::unexpected(path + " is too large");
    std::ifstream in(path, std::ios::binary);
    std::vector<uint8_t> data(static_cast<size_t>(size));
    if (!in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size())))
        return std::unexpected("cannot read " + path);
    return data;
}

std::expected<RomPatchResult, std::string> applyIps(const std::vector<uint8_t>& source, const std::vector<uint8_t>& patch) {
    RomPatchResult out;
    out.format = RomPatchFormat::Ips;
    out.data = source;
    size_t at = 5, records = 0;
    auto need = [&](size_t n) { return at + n <= patch.size(); };
    for (;;) {
        if (!need(3)) return std::unexpected("the IPS patch ends without EOF");
        if (std::memcmp(patch.data() + at, "EOF", 3) == 0) {
            at += 3;
            break;
        }
        const size_t offset = size_t(patch[at]) << 16 | size_t(patch[at + 1]) << 8 | patch[at + 2];
        at += 3;
        if (!need(2)) return std::unexpected("an IPS record is cut short");
        size_t length = size_t(patch[at]) << 8 | patch[at + 1];
        at += 2;
        bool rle = false;
        uint8_t fill = 0;
        if (length == 0) {
            if (!need(3)) return std::unexpected("an IPS run is cut short");
            length = size_t(patch[at]) << 8 | patch[at + 1];
            fill = patch[at + 2];
            at += 3;
            rle = true;
        } else if (!need(length)) {
            return std::unexpected("an IPS record is cut short");
        }
        if (offset + length > kMaxPatchedSize) return std::unexpected("the IPS patch writes past the size limit");
        if (length == 0) { ++records; continue; }   // an empty run: nothing to write
        if (out.data.size() < offset + length) out.data.resize(offset + length, 0);
        if (rle) std::memset(out.data.data() + offset, fill, length);
        else {
            std::memcpy(out.data.data() + offset, patch.data() + at, length);
            at += length;
        }
        ++records;
    }
    // An optional 3-byte size after EOF truncates the result.
    if (at + 3 == patch.size()) {
        const size_t size = size_t(patch[at]) << 16 | size_t(patch[at + 1]) << 8 | patch[at + 2];
        if (size <= out.data.size()) out.data.resize(size);
    }
    out.note = "IPS, " + std::to_string(records) + " record(s)";
    return out;
}

// BPS numbers: 7 bits a byte, the last byte has bit 7 set, each further byte
// adds one more (so every number has one encoding).
bool bpsNumber(const std::vector<uint8_t>& patch, size_t& at, size_t end, uint64_t& value) {
    value = 0;
    uint64_t shift = 1;
    for (int i = 0; i < 10; ++i) {
        if (at >= end) return false;
        const uint8_t x = patch[at++];
        value += (x & 0x7f) * shift;
        if (x & 0x80) return true;
        shift <<= 7;
        value += shift;
    }
    return false;
}

uint32_t le32(const uint8_t* p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }

std::expected<RomPatchResult, std::string> applyBps(const std::vector<uint8_t>& source, const std::vector<uint8_t>& patch,
                                                    bool ignoreSourceChecksum) {
    if (patch.size() < 4 + 3 + 12) return std::unexpected("the BPS patch is too short");
    const size_t end = patch.size() - 12;
    const uint32_t sourceCrc = le32(patch.data() + end), targetCrc = le32(patch.data() + end + 4),
                   patchCrc = le32(patch.data() + end + 8);
    if (crc32Of(patch.data(), patch.size() - 4) != patchCrc) return std::unexpected("the BPS patch is damaged (its checksum is wrong)");
    size_t at = 4;
    uint64_t sourceSize = 0, targetSize = 0, metadataSize = 0;
    if (!bpsNumber(patch, at, end, sourceSize) || !bpsNumber(patch, at, end, targetSize) || !bpsNumber(patch, at, end, metadataSize))
        return std::unexpected("the BPS header is damaged");
    if (targetSize > kMaxPatchedSize) return std::unexpected("the BPS result would be larger than 512 MiB");
    if (metadataSize > end - at) return std::unexpected("the BPS metadata is cut short");
    RomPatchResult out;
    out.format = RomPatchFormat::Bps;
    std::string metadata(reinterpret_cast<const char*>(patch.data() + at), static_cast<size_t>(metadataSize));
    at += static_cast<size_t>(metadataSize);
    if (!ignoreSourceChecksum) {
        if (source.size() != sourceSize) return std::unexpected("this patch is for another file (its size differs)");
        if (crc32Of(source.data(), source.size()) != sourceCrc) return std::unexpected("this patch is for another file (its checksum differs)");
    }
    out.data.assign(static_cast<size_t>(targetSize), 0);
    size_t output = 0;
    int64_t sourceRelative = 0, targetRelative = 0;
    while (at < end) {
        uint64_t data = 0;
        if (!bpsNumber(patch, at, end, data)) return std::unexpected("a BPS action is damaged");
        const unsigned command = data & 3;
        const uint64_t length = (data >> 2) + 1;
        if (length > out.data.size() - output) return std::unexpected("a BPS action writes past the result");
        const size_t n = static_cast<size_t>(length);
        switch (command) {
            case 0:   // SourceRead
                if (output + n > source.size()) return std::unexpected("a BPS action reads past the source");
                std::memcpy(out.data.data() + output, source.data() + output, n);
                break;
            case 1:   // TargetRead
                if (n > end - at) return std::unexpected("a BPS action is cut short");
                std::memcpy(out.data.data() + output, patch.data() + at, n);
                at += n;
                break;
            case 2:
            case 3: {   // SourceCopy, TargetCopy
                uint64_t raw = 0;
                if (!bpsNumber(patch, at, end, raw)) return std::unexpected("a BPS action is damaged");
                const int64_t delta = (raw & 1 ? -1 : 1) * static_cast<int64_t>(raw >> 1);
                int64_t& base = command == 2 ? sourceRelative : targetRelative;
                base += delta;
                if (command == 2) {
                    if (base < 0 || static_cast<uint64_t>(base) + n > source.size())
                        return std::unexpected("a BPS action reads past the source");
                    std::memcpy(out.data.data() + output, source.data() + base, n);
                } else {
                    // May overlap what it writes: byte by byte, as the format means.
                    if (base < 0 || static_cast<uint64_t>(base) >= output) return std::unexpected("a BPS action reads ahead of the result");
                    for (size_t i = 0; i < n; ++i) out.data[output + i] = out.data[static_cast<size_t>(base) + i];
                }
                base += static_cast<int64_t>(n);
                break;
            }
        }
        output += n;
    }
    if (crc32Of(out.data.data(), out.data.size()) != targetCrc) return std::unexpected("the patched file's checksum is wrong");
    out.note = "BPS";
    if (!metadata.empty()) out.note += ", metadata: " + metadata.substr(0, 200);
    return out;
}

} // namespace

uint32_t crc32Of(const uint8_t* data, size_t size, uint32_t crc) {
    static const auto table = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = c & 1 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        return t;
    }();
    crc = ~crc;
    for (size_t i = 0; i < size; ++i) crc = table[(crc ^ data[i]) & 0xff] ^ (crc >> 8);
    return ~crc;
}

RomPatchFormat romPatchFormat(const std::vector<uint8_t>& patch) {
    if (patch.size() >= 8 && std::memcmp(patch.data(), "PATCH", 5) == 0) return RomPatchFormat::Ips;
    if (patch.size() >= 4 && std::memcmp(patch.data(), "BPS1", 4) == 0) return RomPatchFormat::Bps;
    return RomPatchFormat::Unknown;
}

std::expected<RomPatchResult, std::string> applyRomPatch(const std::vector<uint8_t>& source, const std::vector<uint8_t>& patch,
                                                         bool ignoreSourceChecksum) {
    switch (romPatchFormat(patch)) {
        case RomPatchFormat::Ips: return applyIps(source, patch);
        case RomPatchFormat::Bps: return applyBps(source, patch, ignoreSourceChecksum);
        default: return std::unexpected("not an IPS or BPS patch");
    }
}

std::expected<std::string, std::string> applyRomPatchFiles(const std::string& sourcePath, const std::string& patchPath,
                                                           const std::string& outputPath, bool ignoreSourceChecksum) {
    std::error_code ec;
    if (std::filesystem::equivalent(sourcePath, outputPath, ec)) return std::unexpected("write the patched copy to another file");
    auto source = readFile(sourcePath, kMaxPatchedSize);
    if (!source) return std::unexpected(source.error());
    auto patch = readFile(patchPath, kMaxPatchFile);
    if (!patch) return std::unexpected(patch.error());
    auto result = applyRomPatch(*source, *patch, ignoreSourceChecksum);
    if (!result) return std::unexpected(result.error());
    const std::string tmp = outputPath + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out.write(reinterpret_cast<const char*>(result->data.data()), static_cast<std::streamsize>(result->data.size())) || !out.flush())
            return std::unexpected("cannot write " + outputPath);
    }
    std::filesystem::rename(tmp, outputPath, ec);
    if (ec) return std::unexpected("cannot write " + outputPath + ": " + ec.message());
    return result->note;
}

} // namespace ce
