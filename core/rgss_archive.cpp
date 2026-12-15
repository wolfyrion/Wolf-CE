#include "core/rgss_archive.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>

namespace ce {

namespace {

constexpr size_t kMaxEntries = 200000;
constexpr uint32_t kMaxName = 4096;
constexpr const char kMagic[] = "RGSSAD";

// Reads at an offset, from memory or from a file.
struct Source {
    const std::string* mem = nullptr;
    std::ifstream* file = nullptr;
    uint64_t size = 0;

    bool read(uint64_t offset, size_t n, char* out) const {
        if (offset > size || n > size - offset) return false;
        if (mem) { std::memcpy(out, mem->data() + offset, n); return true; }
        file->clear();
        file->seekg(static_cast<std::streamoff>(offset));
        file->read(out, static_cast<std::streamsize>(n));
        return file->good() || (file->eof() && file->gcount() == static_cast<std::streamsize>(n));
    }
    bool u32(uint64_t offset, uint32_t& out) const {
        unsigned char b[4];
        if (!read(offset, 4, reinterpret_cast<char*>(b))) return false;
        out = uint32_t(b[0]) | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 | uint32_t(b[3]) << 24;
        return true;
    }
};

uint32_t next(uint32_t key) { return key * 7 + 3; }

std::optional<RgssArchive> parse(const Source& src, std::string* error) {
    auto fail = [&](const std::string& why) -> std::optional<RgssArchive> {
        if (error) *error = why;
        return std::nullopt;
    };
    char head[8];
    if (!src.read(0, 8, head) || std::memcmp(head, kMagic, 6) != 0 || head[6] != 0)
        return fail("not an RPG Maker archive (no RGSSAD header)");
    RgssArchive archive;
    archive.version = static_cast<unsigned char>(head[7]);
    uint64_t pos = 8;
    if (archive.version == 1) {
        uint32_t key = 0xDEADCAFE;
        while (pos < src.size) {
            if (archive.entries.size() >= kMaxEntries) return fail("more than 200000 files");
            uint32_t nameLen;
            if (!src.u32(pos, nameLen)) return fail("the index ends early");
            nameLen ^= key;
            key = next(key);
            pos += 4;
            if (nameLen == 0 || nameLen > kMaxName) return fail("a file name of " + std::to_string(nameLen) + " bytes");
            RgssEntry e;
            e.name.resize(nameLen);
            if (!src.read(pos, nameLen, e.name.data())) return fail("the index ends early");
            for (auto& c : e.name) {
                c = char(uint8_t(c) ^ (key & 0xff));
                key = next(key);
            }
            pos += nameLen;
            if (!src.u32(pos, e.size)) return fail("the index ends early");
            e.size ^= key;
            key = next(key);
            pos += 4;
            e.offset = pos;
            e.key = key;
            if (e.size > src.size - pos) return fail("a file past the end of the archive: " + e.name);
            pos += e.size;
            archive.entries.push_back(std::move(e));
        }
        return archive;
    }
    if (archive.version == 3) {
        uint32_t key;
        if (!src.u32(8, key)) return fail("the header ends early");
        key = key * 9 + 3;
        pos = 12;
        while (true) {
            if (archive.entries.size() >= kMaxEntries) return fail("more than 200000 files");
            uint32_t v[4];
            for (int i = 0; i < 4; ++i)
                if (!src.u32(pos + 4 * uint64_t(i), v[i])) return fail("the index ends early");
            pos += 16;
            RgssEntry e;
            e.offset = v[0] ^ key;
            if (e.offset == 0) break;
            e.size = v[1] ^ key;
            e.key = v[2] ^ key;
            const uint32_t nameLen = v[3] ^ key;
            if (nameLen == 0 || nameLen > kMaxName) return fail("a file name of " + std::to_string(nameLen) + " bytes");
            e.name.resize(nameLen);
            if (!src.read(pos, nameLen, e.name.data())) return fail("the index ends early");
            for (size_t i = 0; i < e.name.size(); ++i) e.name[i] = char(uint8_t(e.name[i]) ^ ((key >> (8 * (i % 4))) & 0xff));
            pos += nameLen;
            if (e.offset > src.size || e.size > src.size - e.offset) return fail("a file past the end of the archive: " + e.name);
            archive.entries.push_back(std::move(e));
        }
        return archive;
    }
    return fail("an RPG Maker archive of version " + std::to_string(archive.version) + " (1 and 3 are read)");
}

std::optional<std::string> extract(const Source& src, const RgssEntry& e) {
    std::string out(e.size, '\0');
    if (!src.read(e.offset, e.size, out.data())) return std::nullopt;
    uint32_t key = e.key;
    for (size_t i = 0; i < out.size(); i += 4) {
        for (size_t j = 0; j < 4 && i + j < out.size(); ++j) out[i + j] = char(uint8_t(out[i + j]) ^ ((key >> (8 * j)) & 0xff));
        key = next(key);
    }
    return out;
}

std::string folded(const std::string& name) {
    std::string out = name;
    for (auto& c : out) c = c == '/' ? '\\' : char(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

}  // namespace

const RgssEntry* RgssArchive::find(const std::string& name) const {
    const std::string want = folded(name);
    for (const auto& e : entries)
        if (folded(e.name) == want) return &e;
    return nullptr;
}

std::optional<RgssArchive> parseRgssArchive(const std::string& bytes, std::string* error) {
    Source src;
    src.mem = &bytes;
    src.size = bytes.size();
    return parse(src, error);
}

std::optional<RgssArchive> openRgssArchive(const std::string& path, std::string* error) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) {
        if (error) *error = "cannot read " + path;
        return std::nullopt;
    }
    Source src;
    src.file = &file;
    src.size = static_cast<uint64_t>(file.tellg());
    auto archive = parse(src, error);
    if (archive) archive->path = path;
    return archive;
}

std::optional<std::string> rgssExtract(const RgssEntry& entry, const std::string& bytes) {
    Source src;
    src.mem = &bytes;
    src.size = bytes.size();
    return extract(src, entry);
}

std::optional<std::string> rgssExtract(const RgssArchive& archive, const RgssEntry& entry) {
    if (archive.path.empty()) return std::nullopt;
    std::ifstream file(archive.path, std::ios::binary | std::ios::ate);
    if (!file) return std::nullopt;
    Source src;
    src.file = &file;
    src.size = static_cast<uint64_t>(file.tellg());
    return extract(src, entry);
}

}  // namespace ce
