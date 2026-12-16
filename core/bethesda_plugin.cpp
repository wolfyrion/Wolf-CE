#include "core/bethesda_plugin.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>

#ifdef CECORE_HAVE_ZLIB
#include <zlib.h>
#endif

namespace ce {

namespace {

constexpr size_t kMaxForms = 2000000;
constexpr size_t kMaxInflated = size_t(16) << 20;
constexpr size_t kMaxStrings = 2000000;
constexpr uint64_t kMaxFile = uint64_t(2) << 30;

uint32_t le32(std::span<const uint8_t> d, size_t at) {
    uint32_t v = 0;
    if (at + 4 <= d.size()) std::memcpy(&v, d.data() + at, 4);
    return v;
}
uint16_t le16(std::span<const uint8_t> d, size_t at) {
    uint16_t v = 0;
    if (at + 2 <= d.size()) std::memcpy(&v, d.data() + at, 2);
    return v;
}
std::string tag(std::span<const uint8_t> d, size_t at) {
    if (at + 4 > d.size()) return {};
    return std::string(reinterpret_cast<const char*>(d.data() + at), 4);
}

/// A field's text, up to its first zero, printable only (else empty).
std::string fieldText(std::span<const uint8_t> d) {
    std::string out;
    for (uint8_t c : d) {
        if (!c) break;
        if (c < 0x20 && c != '\t') return {};
        out.push_back(static_cast<char>(c));
        if (out.size() > 512) break;
    }
    return out;
}

const std::vector<std::string>& defaultTypes() {
    static const std::vector<std::string> types = {"WEAP", "ARMO", "AMMO", "ALCH", "INGR", "MISC", "BOOK", "KEYM", "SLGM",
                                                   "SCRL", "SPEL", "PERK", "NPC_", "GLOB", "QUST", "SHOU", "LVLI", "COBJ"};
    return types;
}

std::optional<std::vector<uint8_t>> inflateRecord(std::span<const uint8_t> data) {
#ifdef CECORE_HAVE_ZLIB
    if (data.size() < 4) return std::nullopt;
    const uint32_t size = le32(data, 0);
    if (!size || size > kMaxInflated) return std::nullopt;
    std::vector<uint8_t> out(size);
    uLongf length = size;
    if (uncompress(out.data(), &length, data.data() + 4, static_cast<uLong>(data.size() - 4)) != Z_OK || length != size) return std::nullopt;
    return out;
#else
    (void)data;
    return std::nullopt;
#endif
}

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return s;
}

std::optional<std::vector<uint8_t>> readWhole(const std::string& path, uint64_t most) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) return std::nullopt;
    const auto size = std::filesystem::file_size(path, ec);
    if (ec || size > most) return std::nullopt;
    std::ifstream in(path, std::ios::binary);
    std::vector<uint8_t> bytes(static_cast<size_t>(size));
    if (!in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()))) return std::nullopt;
    return bytes;
}

} // namespace

std::string bethesdaTypeName(const std::string& type) {
    static const std::map<std::string, std::string> names = {
        {"WEAP", "weapon"}, {"ARMO", "armor"}, {"AMMO", "ammunition"}, {"ALCH", "potion or food"}, {"INGR", "ingredient"},
        {"MISC", "item"}, {"BOOK", "book"}, {"KEYM", "key"}, {"SLGM", "soul gem"}, {"SCRL", "scroll"}, {"SPEL", "spell"},
        {"PERK", "perk"}, {"NPC_", "character"}, {"GLOB", "global value"}, {"QUST", "quest"}, {"SHOU", "shout"},
        {"LVLI", "leveled item list"}, {"COBJ", "crafting recipe"}};
    auto it = names.find(type);
    return it == names.end() ? type : it->second;
}

std::optional<BethesdaPlugin> parseBethesdaPlugin(std::span<const uint8_t> d, const std::vector<std::string>& wanted, std::string* error) {
    auto fail = [&](const std::string& why) { if (error) *error = why; return std::optional<BethesdaPlugin>{}; };
    if (d.size() < 24 || tag(d, 0) != "TES4") return fail("not a Creation Engine plugin (no TES4 header)");
    const std::set<std::string> types(wanted.empty() ? defaultTypes().begin() : wanted.begin(), wanted.empty() ? defaultTypes().end() : wanted.end());
    BethesdaPlugin plugin;
    const uint32_t headerSize = le32(d, 4), headerFlags = le32(d, 8);
    if (uint64_t(24) + headerSize > d.size()) return fail("the header record is cut short");
    plugin.master = headerFlags & 0x1;
    plugin.localized = headerFlags & 0x80;
    plugin.light = headerFlags & 0x200;
    // Header fields: HEDR (version), MAST (each master's file name).
    for (size_t at = 24; at + 6 <= 24 + size_t(headerSize);) {
        const std::string type = tag(d, at);
        const uint16_t size = le16(d, at + 4);
        if (at + 6 + size > 24 + size_t(headerSize)) break;
        auto field = d.subspan(at + 6, size);
        if (type == "HEDR" && size >= 4) std::memcpy(&plugin.version, field.data(), 4);
        else if (type == "MAST" && plugin.masters.size() < 255) plugin.masters.push_back(fieldText(field));
        at += 6 + size;
    }
    // The records, walked through the groups.
    std::vector<size_t> ends;   // group ends, innermost last
    size_t at = 24 + headerSize;
    while (at + 24 <= d.size()) {
        while (!ends.empty() && at >= ends.back()) ends.pop_back();
        const std::string type = tag(d, at);
        const uint32_t size = le32(d, at + 4);
        if (type == "GRUP") {
            if (size < 24 || at + size > d.size()) return fail("a group runs past the end of the file");
            // A top group of a type not wanted is skipped whole.
            if (ends.empty() && le32(d, at + 12) == 0 && !types.count(tag(d, at + 8))) { at += size; continue; }
            ends.push_back(at + size);
            at += 24;
            continue;
        }
        if (uint64_t(at) + 24 + size > d.size()) return fail("a record runs past the end of the file");
        ++plugin.records;
        const uint32_t flags = le32(d, at + 8), formId = le32(d, at + 12);
        if (types.count(type) && plugin.forms.size() < kMaxForms) {
            std::span<const uint8_t> fields = d.subspan(at + 24, size);
            std::optional<std::vector<uint8_t>> inflated;
            if (flags & 0x40000) {
                inflated = inflateRecord(fields);
                fields = inflated ? std::span<const uint8_t>(*inflated) : std::span<const uint8_t>();
            }
            BethesdaForm form;
            form.type = type;
            form.formId = formId;
            uint32_t bigSize = 0;
            for (size_t f = 0; f + 6 <= fields.size();) {
                const std::string ft = tag(fields, f);
                uint32_t fs = le16(fields, f + 4);
                if (bigSize) { fs = bigSize; bigSize = 0; }
                if (f + 6 + fs > fields.size()) break;
                auto value = fields.subspan(f + 6, fs);
                if (ft == "XXXX" && fs == 4) bigSize = le32(value, 0);
                else if (ft == "EDID") form.editorId = fieldText(value);
                else if (ft == "FULL" && form.name.empty() && !form.nameString) {
                    if (plugin.localized && fs == 4) form.nameString = le32(value, 0);
                    else form.name = fieldText(value);
                } else if (type == "GLOB" && ft == "FLTV" && fs == 4) {
                    float v;
                    std::memcpy(&v, value.data(), 4);
                    form.value = v;
                }
                f += 6 + fs;
            }
            plugin.forms.push_back(std::move(form));
        }
        at += 24 + size;
    }
    return plugin;
}

std::map<uint32_t, std::string> parseBethesdaStrings(std::span<const uint8_t> d, bool lengths) {
    std::map<uint32_t, std::string> out;
    if (d.size() < 8) return out;
    const uint32_t count = le32(d, 0), dataSize = le32(d, 4);
    const uint64_t dataStart = 8 + uint64_t(count) * 8;
    if (count > kMaxStrings || dataStart + dataSize > d.size()) return out;
    auto data = d.subspan(static_cast<size_t>(dataStart), dataSize);
    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t id = le32(d, 8 + size_t(i) * 8), offset = le32(d, 12 + size_t(i) * 8);
        if (offset >= data.size()) continue;
        if (lengths) {
            const uint32_t length = le32(data, offset);
            if (uint64_t(offset) + 4 + length > data.size()) continue;
            out[id] = fieldText(data.subspan(offset + 4, length));
        } else {
            out[id] = fieldText(data.subspan(offset));
        }
    }
    return out;
}

std::optional<std::vector<uint8_t>> readBsaFile(const std::string& archive, const std::string& inside, std::string* error) {
    auto fail = [&](const std::string& why) { if (error) *error = why; return std::optional<std::vector<uint8_t>>{}; };
    std::ifstream in(archive, std::ios::binary);
    if (!in) return fail("the archive cannot be opened");
    auto readAt = [&](uint64_t at, size_t n) {
        std::vector<uint8_t> bytes(n);
        in.clear();
        in.seekg(static_cast<std::streamoff>(at));
        if (!in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(n))) bytes.clear();
        return bytes;
    };
    const auto header = readAt(0, 36);
    if (header.size() != 36 || std::memcmp(header.data(), "BSA\0", 4) != 0) return fail("not a BSA archive");
    const uint32_t version = le32(header, 4), folderOffset = le32(header, 8), flags = le32(header, 12);
    const uint32_t folders = le32(header, 16), files = le32(header, 20), folderNames = le32(header, 24), fileNames = le32(header, 28);
    if (version != 104 && version != 105) return fail("BSA version " + std::to_string(version) + " (104 and 105 are read)");
    if (!(flags & 0x1) || !(flags & 0x2)) return fail("the archive keeps no file names");
    if (folders > 100000 || files > 1000000 || folderNames > (64u << 20) || fileNames > (64u << 20)) return fail("the archive's counts are out of range");
    const size_t folderRecord = version == 105 ? 24 : 16;
    // Folder records, then each folder's name and file records, then the file names.
    const auto records = readAt(folderOffset, size_t(folders) * folderRecord);
    if (records.size() != size_t(folders) * folderRecord) return fail("the folder list is cut short");
    const uint64_t blocks = uint64_t(folderOffset) + uint64_t(folders) * folderRecord;
    const uint64_t blocksSize = uint64_t(folderNames) + uint64_t(folders) + uint64_t(files) * 16;
    if (blocksSize > (256u << 20)) return fail("the archive's file list is too large");
    const auto list = readAt(blocks, static_cast<size_t>(blocksSize));
    const auto names = readAt(blocks + blocksSize, fileNames);
    if (list.size() != blocksSize || names.size() != fileNames) return fail("the archive's file list is cut short");
    std::string want = lower(inside);
    std::replace(want.begin(), want.end(), '/', '\\');
    size_t at = 0, nameAt = 0;
    for (uint32_t f = 0; f < folders; ++f) {
        const uint32_t count = le32(records, size_t(f) * folderRecord + 8);
        if (at >= list.size()) return fail("the archive's file list is cut short");
        const uint8_t length = list[at];
        if (at + 1 + length > list.size()) return fail("a folder name runs past the list");
        std::string folder = lower(fieldText(std::span<const uint8_t>(list).subspan(at + 1, length)));
        at += 1 + length;
        for (uint32_t i = 0; i < count; ++i) {
            if (at + 16 > list.size()) return fail("a file record runs past the list");
            const uint32_t size = le32(list, at + 8), offset = le32(list, at + 12);
            at += 16;
            std::string file;
            while (nameAt < names.size() && names[nameAt]) file.push_back(static_cast<char>(names[nameAt++]));
            ++nameAt;
            if (lower(folder + "\\" + file) != want) continue;
            const bool compressed = ((flags & 0x4) != 0) != ((size & 0x40000000) != 0);
            if (compressed) return fail(inside + " is compressed in the archive (not read)");
            uint32_t length2 = size & 0x3FFFFFFF;
            uint64_t start = offset;
            if (flags & 0x100) {   // each file's data begins with its full name
                const auto n = readAt(start, 1);
                if (n.size() != 1 || n[0] + 1u > length2) return fail("a file's name runs past its data");
                start += 1 + n[0];
                length2 -= 1 + n[0];
            }
            if (length2 > (512u << 20)) return fail("the file is larger than 512 MiB");
            auto bytes = readAt(start, length2);
            if (bytes.size() != length2) return fail("the file's data is cut short");
            return bytes;
        }
    }
    return fail(inside + " is not in the archive");
}

std::optional<BethesdaPlugin> readBethesdaPlugin(const std::string& path, const std::vector<std::string>& types,
                                                 const std::string& language, std::string* error) {
    auto bytes = readWhole(path, kMaxFile);
    if (!bytes) { if (error) *error = "the file cannot be read (or is larger than 2 GiB)"; return std::nullopt; }
    auto plugin = parseBethesdaPlugin(*bytes, types, error);
    if (!plugin || !plugin->localized) return plugin;
    bytes.reset();
    const std::filesystem::path file(path);
    const std::string inside = "strings/" + lower(file.stem().string()) + "_" + lower(language) + ".strings";
    std::optional<std::vector<uint8_t>> strings;
    std::error_code ec;
    const auto folder = file.parent_path();
    // Loose files first (any case), then the archives beside the plugin.
    for (const auto& entry : std::filesystem::directory_iterator(folder / "Strings", ec))
        if (lower(entry.path().filename().string()) == inside.substr(8)) { strings = readWhole(entry.path().string(), 512u << 20); break; }
    if (!strings) {
        std::vector<std::string> archives;
        for (const auto& entry : std::filesystem::directory_iterator(folder, ec))
            if (lower(entry.path().extension().string()) == ".bsa") archives.push_back(entry.path().string());
        std::sort(archives.begin(), archives.end());
        // The plugin's own archives first ("Skyrim - Interface.bsa" for Skyrim.esm).
        std::stable_partition(archives.begin(), archives.end(), [&](const std::string& a) {
            return lower(std::filesystem::path(a).filename().string()).rfind(lower(file.stem().string()), 0) == 0;
        });
        for (const auto& archive : archives)
            if ((strings = readBsaFile(archive, inside))) break;
    }
    if (strings) {
        const auto table = parseBethesdaStrings(*strings);
        for (auto& form : plugin->forms)
            if (form.nameString)
                if (auto it = table.find(form.nameString); it != table.end()) form.name = it->second;
    }
    return plugin;
}

uint32_t bethesdaConsoleFormId(const BethesdaPlugin& plugin, uint32_t formId, uint32_t loadIndex) {
    const uint32_t index = formId >> 24;
    if (index < plugin.masters.size()) return formId;   // a master's record: the master's own index
    if (plugin.light) return 0xFE000000u | ((loadIndex & 0xFFF) << 12) | (formId & 0xFFF);
    return ((loadIndex & 0xFF) << 24) | (formId & 0xFFFFFF);
}

} // namespace ce
