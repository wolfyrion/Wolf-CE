#include "analysis/pe_exports.hpp"
#include "core/regular_file.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <set>
#include <optional>

namespace ce {

namespace {

// A minimal PE reader: enough to map RVAs to file offsets and reach the export
// directory. All reads are bounds-checked against the loaded buffer.
struct Pe {
    MappedFile buf;
    struct Sec { uint32_t rva, vsize, fileOff, fileSize; };
    std::vector<Sec> secs;
    uint32_t headerSize = 0;

    bool inRange(size_t o, size_t n) const { return o + n <= buf.size() && o + n >= o; }
    uint16_t u16(size_t o) const { uint16_t v = 0; std::memcpy(&v, buf.data() + o, 2); return v; }
    uint32_t u32(size_t o) const { uint32_t v = 0; std::memcpy(&v, buf.data() + o, 4); return v; }

    std::optional<size_t> rvaToOff(uint64_t rva, size_t n = 1) const {
        if (rva > UINT32_MAX || n > uint64_t(UINT32_MAX) + 1 - rva) return std::nullopt;
        if (rva < headerSize && n <= headerSize - rva && inRange(rva, n))
            return static_cast<size_t>(rva);
        for (const auto& s : secs)
            if (rva >= s.rva && rva - s.rva < std::max(s.vsize, s.fileSize)) {
                uint32_t d = rva - s.rva;
                if (d < s.fileSize && n <= s.fileSize - d) {
                    size_t off = static_cast<size_t>(s.fileOff) + d;
                    if (inRange(off, n)) return off;
                }
                return std::nullopt;
            }
        return std::nullopt;
    }
    std::optional<uint32_t> u32AtRva(uint64_t rva) const {
        auto o = rvaToOff(rva, 4); if (!o) return std::nullopt; return u32(*o);
    }
    std::optional<uint16_t> u16AtRva(uint64_t rva) const {
        auto o = rvaToOff(rva, 2); if (!o) return std::nullopt; return u16(*o);
    }
    // File offset of rva and how many bytes follow it in the same raw extent.
    std::optional<std::pair<size_t, size_t>> rvaSpan(uint64_t rva) const {
        if (rva > UINT32_MAX) return std::nullopt;
        if (rva < headerSize && rva < buf.size())
            return std::pair<size_t, size_t>{static_cast<size_t>(rva),
                                             std::min<size_t>(headerSize - rva, buf.size() - rva)};
        for (const auto& s : secs)
            if (rva >= s.rva && rva - s.rva < std::max(s.vsize, s.fileSize)) {
                const uint32_t d = rva - s.rva;
                const size_t off = static_cast<size_t>(s.fileOff) + d;
                if (d >= s.fileSize || off >= buf.size()) return std::nullopt;
                return std::pair<size_t, size_t>{off, std::min<size_t>(s.fileSize - d, buf.size() - off)};
            }
        return std::nullopt;
    }
    std::string cstrAtRva(uint64_t rva, size_t maxLen = 512) const {
        // The whole string, with its NUL, must lie in one mapped raw extent.
        const auto span = rvaSpan(rva);
        if (!span) return {};
        const char* start = reinterpret_cast<const char*>(buf.data()) + span->first;
        const size_t limit = std::min(maxLen, span->second);
        const void* end = std::memchr(start, '\0', limit);
        return end ? std::string(start, static_cast<const char*>(end)) : std::string();
    }
};

// Loaded PE headers: the DataDirectory entries we care about + whether it's PE32+.
struct PeDirs {
    bool     pe64 = false;
    uint32_t exportRva = 0, exportSize = 0;   // DataDirectory[0]
    uint32_t importRva = 0, importSize = 0;   // DataDirectory[1]
    uint32_t resourceRva = 0, resourceSize = 0;   // DataDirectory[2]
    uint32_t relocRva = 0, relocSize = 0;     // DataDirectory[5]
};

// Load headers + section table + `dirs`. Returns false if not a valid PE.
bool loadPe(Pe& pe, PeDirs& dirs) {
    const auto& b = pe.buf;
    if (b.size() < 0x40 || b[0] != 'M' || b[1] != 'Z') return false;
    uint32_t e = pe.u32(0x3C);
    if (!pe.inRange(e, 24) || std::memcmp(b.data() + e, "PE\0\0", 4) != 0) return false;
    size_t coff = e + 4;
    if (!pe.inRange(coff, 20)) return false;
    uint16_t nSec = pe.u16(coff + 2);
    uint16_t optSize = pe.u16(coff + 16);
    size_t opt = coff + 20;
    if (!pe.inRange(opt, optSize) || optSize < 0x18) return false;
    uint16_t magic = pe.u16(opt);
    size_t dataDir;
    if (magic == 0x20B) { dirs.pe64 = true; dataDir = opt + 0x70; }   // PE32+
    else if (magic == 0x10B) { dataDir = opt + 0x60; }               // PE32
    else return false;
    size_t directoryOffset = dataDir - opt;
    if (optSize < directoryOffset) return false;
    uint32_t directoryCount = pe.u32(dataDir - 4);
    if (directoryCount > (optSize - directoryOffset) / 8) return false;
    pe.headerSize = pe.u32(opt + 0x3c);
    if (pe.headerSize > b.size()) return false;
    if (directoryCount > 0) {
        dirs.exportRva = pe.u32(dataDir);
        dirs.exportSize = pe.u32(dataDir + 4);
    }
    if (directoryCount > 1) {
        dirs.importRva = pe.u32(dataDir + 8);
        dirs.importSize = pe.u32(dataDir + 12);
    }
    if (directoryCount > 2) {
        dirs.resourceRva = pe.u32(dataDir + 16);
        dirs.resourceSize = pe.u32(dataDir + 20);
    }
    if (directoryCount > 5) {
        dirs.relocRva = pe.u32(dataDir + 40);
        dirs.relocSize = pe.u32(dataDir + 44);
    }

    size_t secTbl = opt + optSize;
    // Windows loads at most 96 sections; more only makes every lookup slower.
    if (nSec > 96) return false;
    if (!pe.inRange(secTbl, static_cast<size_t>(nSec) * 40)) return false;
    for (uint16_t k = 0; k < nSec; ++k) {
        size_t so = secTbl + static_cast<size_t>(k) * 40;
        Pe::Sec s;
        s.vsize = pe.u32(so + 8);
        s.rva = pe.u32(so + 12);
        s.fileSize = pe.u32(so + 16);
        s.fileOff = pe.u32(so + 20);
        if (!pe.inRange(s.fileOff, s.fileSize) ||
            uint64_t(s.rva) + std::max(s.vsize, s.fileSize) > uint64_t(UINT32_MAX) + 1)
            return false;
        pe.secs.push_back(s);
    }
    return !pe.secs.empty();
}

} // namespace

std::vector<PEExport> parsePEExports(const std::string& path) {
    std::vector<PEExport> out;
    Pe pe;
    if (!pe.buf.open(path)) return out;
    PeDirs dirs;
    if (!loadPe(pe, dirs) || dirs.exportRva == 0) return out;
    const uint32_t edRva = dirs.exportRva, edSize = dirs.exportSize;

    if (edSize < 40 || uint64_t(edRva) + edSize > uint64_t(UINT32_MAX) + 1) return out;
    auto o = pe.rvaToOff(edRva, 40);
    if (!o) return out;
    const size_t ed = *o;
    // IMAGE_EXPORT_DIRECTORY fields.
    const uint32_t base = pe.u32(ed + 0x10);
    const uint32_t nFuncs = pe.u32(ed + 0x14);
    const uint32_t nNames = pe.u32(ed + 0x18);
    const uint32_t addrFuncs = pe.u32(ed + 0x1C);
    const uint32_t addrNames = pe.u32(ed + 0x20);
    const uint32_t addrOrds = pe.u32(ed + 0x24);
    if (nFuncs > 1'000'000 || nNames > 1'000'000) return out;   // sanity

    out.reserve(nNames);
    for (uint32_t i = 0; i < nNames; ++i) {
        auto nameRva = pe.u32AtRva(uint64_t(addrNames) + i * 4);
        auto ord = pe.u16AtRva(uint64_t(addrOrds) + i * 2);
        if (!nameRva || !ord) break;
        if (*ord >= nFuncs) continue;
        auto funcRva = pe.u32AtRva(uint64_t(addrFuncs) + *ord * 4);
        if (!funcRva || !*funcRva || *ord > UINT32_MAX - base) continue;

        PEExport ex;
        ex.name = pe.cstrAtRva(*nameRva);
        if (ex.name.empty()) continue;
        ex.ordinal = base + *ord;
        // A function RVA inside the export directory region is a forwarder string.
        if (*funcRva >= edRva && *funcRva - edRva < edSize) {
            ex.forward = pe.cstrAtRva(*funcRva, std::min<size_t>(512, edSize - (*funcRva - edRva)));
            if (ex.forward.empty()) continue;
        } else
            ex.rva = *funcRva;
        out.push_back(std::move(ex));
    }
    return out;
}

uint64_t peExportRva(const std::string& path, const std::string& name) {
    for (const auto& e : parsePEExports(path))
        if (e.name == name) return e.rva;
    return 0;
}

std::vector<PEImport> parsePEImports(const std::string& path) {
    std::vector<PEImport> out;
    Pe pe;
    if (!pe.buf.open(path)) return out;
    PeDirs dirs;
    if (!loadPe(pe, dirs) || dirs.importRva == 0) return out;
    const uint64_t hiBit = dirs.pe64 ? 0x8000000000000000ull : 0x80000000ull;
    const uint32_t thunkSize = dirs.pe64 ? 8 : 4;

    // Import directory: a null-terminated array of IMAGE_IMPORT_DESCRIPTOR (20B).
    //   +0x00 OriginalFirstThunk (ILT rva)  +0x0C Name (dll name rva)  +0x10 FirstThunk (IAT rva)
    if (uint64_t(dirs.importRva) + dirs.importSize > uint64_t(UINT32_MAX) + 1) return out;
    // Descriptors may all share one lookup table: read each table once, and
    // stop at a total no real module comes near.
    constexpr size_t kMaxImports = 1'000'000;
    std::set<uint32_t> seenTables;
    for (uint32_t d = 0; d < std::min<uint32_t>(4096, dirs.importSize / 20) && out.size() < kMaxImports; ++d) {
        uint64_t base = uint64_t(dirs.importRva) + d * 20;
        if (!pe.rvaToOff(base, 20)) break;
        auto oft = pe.u32AtRva(base + 0x00);
        auto nameRva = pe.u32AtRva(base + 0x0C);
        auto ft = pe.u32AtRva(base + 0x10);
        if (!oft || !nameRva || !ft) break;
        if (*oft == 0 && *nameRva == 0 && *ft == 0) break;   // terminator
        std::string dll = pe.cstrAtRva(*nameRva);
        if (dll.empty() || *ft == 0) continue;
        uint32_t iltRva = *oft ? *oft : *ft;                 // ILT preferred; else IAT
        if (!seenTables.insert(iltRva).second) continue;
        for (uint32_t i = 0; i < 100000 && out.size() < kMaxImports; ++i) {
            uint64_t thunk = 0;
            if (dirs.pe64) { auto t = pe.rvaToOff(uint64_t(iltRva) + i * 8, 8); if (!t) break;
                             std::memcpy(&thunk, pe.buf.data() + *t, 8); }
            else           { auto t = pe.u32AtRva(uint64_t(iltRva) + i * 4); if (!t) break; thunk = *t; }
            if (thunk == 0) break;                           // end of this DLL's thunks
            PEImport im;
            im.dll = dll;
            uint64_t iat = uint64_t(*ft) + i * thunkSize;
            if (iat > UINT32_MAX) break;
            im.iatRva = static_cast<uint32_t>(iat);
            if (thunk & hiBit) {
                im.ordinal = static_cast<uint32_t>(thunk & 0xFFFF);
            } else {
                if (thunk > UINT32_MAX - 2 || !pe.u16AtRva(thunk)) break;
                im.name = pe.cstrAtRva(thunk + 2);
                if (im.name.empty()) break;
            }
            out.push_back(std::move(im));
        }
    }
    return out;
}

std::optional<PEHeaderInfo> parsePEHeaderInfo(std::span<const uint8_t> image) {
    auto has = [&](size_t offset, size_t size) { return offset <= image.size() && size <= image.size() - offset; };
    auto u16 = [&](size_t offset) { uint16_t v = 0; std::memcpy(&v, image.data() + offset, 2); return v; };
    auto u32 = [&](size_t offset) { uint32_t v = 0; std::memcpy(&v, image.data() + offset, 4); return v; };
    auto u64 = [&](size_t offset) { uint64_t v = 0; std::memcpy(&v, image.data() + offset, 8); return v; };
    if (!has(0, 0x40) || image[0] != 'M' || image[1] != 'Z') return std::nullopt;
    const size_t pe = u32(0x3c);
    if (!has(pe, 24) || std::memcmp(image.data() + pe, "PE\0\0", 4) != 0) return std::nullopt;
    PEHeaderInfo info;
    const size_t coff = pe + 4;
    info.machine = u16(coff);
    const uint16_t sectionCount = u16(coff + 2);
    info.timestamp = u32(coff + 4);
    const uint16_t optionalSize = u16(coff + 16);
    info.characteristics = u16(coff + 18);
    const size_t optional = coff + 20;
    if (!has(optional, optionalSize) || optionalSize < 0x60) return std::nullopt;
    const uint16_t magic = u16(optional);
    if (magic != 0x10b && magic != 0x20b) return std::nullopt;
    info.pe32Plus = magic == 0x20b;
    info.entryPoint = u32(optional + 16);
    info.imageBase = info.pe32Plus ? u64(optional + 24) : u32(optional + 28);
    info.sizeOfImage = u32(optional + 56);
    info.sizeOfHeaders = u32(optional + 60);
    info.checksum = u32(optional + 64);
    info.subsystem = u16(optional + 68);
    info.dllCharacteristics = u16(optional + 70);
    const size_t directoryStart = optional + (info.pe32Plus ? 0x70 : 0x60);
    if (directoryStart - optional > optionalSize) return std::nullopt;
    const uint32_t declared = u32(directoryStart - 4);
    const size_t directories = std::min<size_t>({declared, 16, (optional + optionalSize - directoryStart) / 8});
    for (size_t i = 0; i < directories; ++i)
        info.directories.emplace_back(u32(directoryStart + i * 8), u32(directoryStart + i * 8 + 4));
    const size_t table = optional + optionalSize;
    if (sectionCount > 96 || !has(table, static_cast<size_t>(sectionCount) * 40)) return std::nullopt;
    for (uint16_t k = 0; k < sectionCount; ++k) {
        const size_t at = table + static_cast<size_t>(k) * 40;
        PESection section;
        const char* name = reinterpret_cast<const char*>(image.data() + at);
        section.name.assign(name, strnlen(name, 8));
        section.virtualSize = u32(at + 8);
        section.rva = u32(at + 12);
        section.rawSize = u32(at + 16);
        section.rawOffset = u32(at + 20);
        section.characteristics = u32(at + 36);
        info.sections.push_back(std::move(section));
    }
    return info;
}

std::vector<PERelocation> parsePERelocations(const std::string& path, size_t limit) {
    std::vector<PERelocation> out;
    Pe pe;
    if (!pe.buf.open(path)) return out;
    PeDirs dirs;
    if (!loadPe(pe, dirs) || dirs.relocRva == 0 || dirs.relocSize < 8) return out;
    // IMAGE_BASE_RELOCATION blocks: page rva, block size, then 16-bit entries
    // (type in the top 4 bits, page offset in the low 12).
    uint64_t at = dirs.relocRva;
    const uint64_t end = uint64_t(dirs.relocRva) + dirs.relocSize;
    while (at + 8 <= end && out.size() < limit) {
        const auto page = pe.u32AtRva(at);
        const auto blockSize = pe.u32AtRva(at + 4);
        if (!page || !blockSize || *blockSize < 8 || at + *blockSize > end) break;
        for (uint64_t entry = at + 8; entry + 2 <= at + *blockSize && out.size() < limit; entry += 2) {
            const auto value = pe.u16AtRva(entry);
            if (!value) return out;
            const uint8_t type = static_cast<uint8_t>(*value >> 12);
            if (type == 0) continue;   // IMAGE_REL_BASED_ABSOLUTE: padding
            out.push_back({*page + (*value & 0xfffu), type});
        }
        at += *blockSize;
    }
    return out;
}

namespace {

// UTF-16LE to UTF-8, up to a NUL or `units` code units; unpaired surrogates become '?'.
std::string utf16At(const uint8_t* p, size_t units, size_t maxChars) {
    std::string out;
    size_t chars = 0;
    for (size_t i = 0; i < units && chars < maxChars; ++i, ++chars) {
        uint32_t c = uint32_t(p[i * 2]) | uint32_t(p[i * 2 + 1]) << 8;
        if (c == 0) break;
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < units) {
            const uint32_t low = uint32_t(p[i * 2 + 2]) | uint32_t(p[i * 2 + 3]) << 8;
            if (low >= 0xDC00 && low <= 0xDFFF) { c = 0x10000 + ((c - 0xD800) << 10) + (low - 0xDC00); ++i; }
            else c = '?';
        } else if (c >= 0xD800 && c <= 0xDFFF) c = '?';
        if (c < 0x80) out += char(c);
        else if (c < 0x800) { out += char(0xC0 | c >> 6); out += char(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) { out += char(0xE0 | c >> 12); out += char(0x80 | ((c >> 6) & 0x3F)); out += char(0x80 | (c & 0x3F)); }
        else { out += char(0xF0 | c >> 18); out += char(0x80 | ((c >> 12) & 0x3F)); out += char(0x80 | ((c >> 6) & 0x3F)); out += char(0x80 | (c & 0x3F)); }
    }
    return out;
}

// One node of a version resource: u16 length, u16 value length, u16 type, a
// UTF-16 key, padding to 4 bytes, the value, padding, then child nodes.
// Depth 0 is VS_VERSION_INFO, 1 StringFileInfo, 2 a string table, 3 a string.
void versionNode(const uint8_t* base, size_t size, size_t at, int depth,
                 std::vector<std::pair<std::string, std::string>>& out, PEVersionInfo* info = nullptr) {
    constexpr size_t kMaxStrings = 64;
    if (at > size || size - at < 6 || out.size() >= kMaxStrings) return;
    auto u16 = [&](size_t o) { return size_t(base[o]) | size_t(base[o + 1]) << 8; };
    const size_t length = u16(at), valueLength = u16(at + 2), type = u16(at + 4);
    if (length < 6 || length > size - at) return;
    const size_t end = at + length;
    size_t pos = at + 6;
    const std::string key = utf16At(base + pos, (end - pos) / 2, 64);
    while (pos + 2 <= end && (base[pos] || base[pos + 1])) pos += 2;
    pos += 2;
    pos = (pos + 3) & ~size_t(3);
    if (pos > end) return;
    if (depth == 3) {
        // A string's value length counts UTF-16 units; some linkers write bytes. Stay inside the node.
        const size_t units = std::min(valueLength, (end - pos) / 2);
        if (!key.empty()) out.emplace_back(key, utf16At(base + pos, units, 256));
        return;
    }
    if (depth == 0) {
        const size_t valueBytes = type == 1 ? valueLength * 2 : valueLength;
        if (valueBytes > end - pos) return;
        // VS_FIXEDFILEINFO: its signature, a structure version, then the file version as two dwords.
        if (info && valueBytes >= 16) {
            auto u32 = [&](size_t o) { return uint32_t(base[o]) | uint32_t(base[o + 1]) << 8 | uint32_t(base[o + 2]) << 16 | uint32_t(base[o + 3]) << 24; };
            if (u32(pos) == 0xFEEF04BDu) {
                const uint32_t high = u32(pos + 8), low = u32(pos + 12);
                info->hasFileVersion = true;
                info->major = uint16_t(high >> 16); info->minor = uint16_t(high);
                info->release = uint16_t(low >> 16); info->build = uint16_t(low);
            }
        }
        pos = (pos + valueBytes + 3) & ~size_t(3);
    } else if (depth == 1 && key != "StringFileInfo") return;
    bool first = true;
    while (pos <= end && end - pos >= 6 && out.size() < kMaxStrings) {
        const size_t childLength = u16(pos);
        if (childLength < 6 || childLength > end - pos) break;
        // Only the first string table: the others repeat it in other languages.
        if (depth != 1 || first) versionNode(base, end, pos, depth + 1, out);
        first = false;
        pos = (pos + childLength + 3) & ~size_t(3);
    }
}

} // namespace

std::vector<std::pair<std::string, std::string>> parsePEVersionStrings(const std::string& path) {
    return parsePEVersionInfo(path).strings;
}

PEVersionInfo parsePEVersionInfo(const std::string& path) {
    PEVersionInfo info;
    auto& out = info.strings;
    Pe pe;
    if (!pe.buf.open(path)) return info;
    PeDirs dirs;
    if (!loadPe(pe, dirs) || dirs.resourceRva == 0 || dirs.resourceSize < 16) return info;
    // Three directory levels: type (16 is RT_VERSION), name, language. Each is a
    // 16-byte header (named and id entry counts at +12 and +14) and 8-byte
    // entries {name or id, offset}; the top bit of the offset marks a directory.
    // Offsets count from the start of the resources.
    auto entryOf = [&](uint32_t directory, std::optional<uint32_t> wantedId) -> std::optional<uint32_t> {
        if (directory > dirs.resourceSize || dirs.resourceSize - directory < 16) return std::nullopt;
        const uint64_t at = uint64_t(dirs.resourceRva) + directory;
        const auto named = pe.u16AtRva(at + 12), ids = pe.u16AtRva(at + 14);
        if (!named || !ids) return std::nullopt;
        const uint32_t count = uint32_t(*named) + *ids;
        for (uint32_t i = 0; i < count; ++i) {
            const uint64_t entry = at + 16 + uint64_t(i) * 8;
            if (entry + 8 > uint64_t(dirs.resourceRva) + dirs.resourceSize) return std::nullopt;
            const auto id = pe.u32AtRva(entry), offset = pe.u32AtRva(entry + 4);
            if (!id || !offset) return std::nullopt;
            if (!wantedId || *id == *wantedId) return *offset;
        }
        return std::nullopt;
    };
    constexpr uint32_t kDirectory = 0x80000000u;
    const auto type = entryOf(0, 16);
    if (!type || !(*type & kDirectory)) return info;
    const auto name = entryOf(*type & ~kDirectory, std::nullopt);
    if (!name || !(*name & kDirectory)) return info;
    const auto language = entryOf(*name & ~kDirectory, std::nullopt);
    if (!language || (*language & kDirectory)) return info;
    if (*language > dirs.resourceSize || dirs.resourceSize - *language < 16) return info;
    const auto dataRva = pe.u32AtRva(uint64_t(dirs.resourceRva) + *language);
    const auto dataSize = pe.u32AtRva(uint64_t(dirs.resourceRva) + *language + 4);
    // A version resource is a few kilobytes; one page of megabytes is not one.
    if (!dataRva || !dataSize || *dataSize < 6 || *dataSize > (1u << 20)) return info;
    const auto offset = pe.rvaToOff(*dataRva, *dataSize);
    if (!offset) return info;
    versionNode(pe.buf.data() + *offset, *dataSize, 0, 0, out, &info);
    return info;
}

std::string unrealVersionOf(const std::vector<std::pair<std::string, std::string>>& versionStrings) {
    auto valueOf = [&](const char* key) {
        for (const auto& [k, v] : versionStrings) if (k == key) return v;
        return std::string();
    };
    // "4.27" from text starting with digits, a dot and digits; "" otherwise.
    auto majorMinor = [](const std::string& text) {
        size_t i = 0;
        while (i < text.size() && std::isdigit(static_cast<unsigned char>(text[i]))) ++i;
        if (i == 0 || i > 2 || i + 1 >= text.size() || text[i] != '.') return std::string();
        size_t j = i + 1;
        while (j < text.size() && std::isdigit(static_cast<unsigned char>(text[j]))) ++j;
        if (j == i + 1 || j - i - 1 > 2) return std::string();
        return text.substr(0, j);
    };
    const std::string product = valueOf("ProductVersion");
    for (const char* major : {"4", "5"}) {
        const std::string tag = std::string("+UE") + major + "+";
        const size_t at = product.find(tag);
        if (at == std::string::npos) continue;
        const size_t release = product.find("Release-", at);
        const std::string version = release == std::string::npos ? "" : majorMinor(product.substr(release + 8));
        return "Unreal Engine " + (version.rfind(major, 0) == 0 ? version : std::string(major));
    }
    if (valueOf("ProductName") == "Unreal Engine") {
        const std::string version = majorMinor(product);
        if (version.rfind("4.", 0) == 0 || version.rfind("5.", 0) == 0) return "Unreal Engine " + version;
    }
    return {};
}

std::string unrealVersionInProgramText(const std::string& path, uint64_t maxBytes) {
    std::ifstream in;
    uint64_t size = 0;
    if (!openRegularFile(in, path, &size) || size > maxBytes) return {};
    // Unreal keeps its build name ("++UE4+Release-4.18") in the program as
    // text, in ASCII or UTF-16. Read in blocks that overlap by more than the
    // longest text looked for, so none is cut at a block's end.
    const std::string ascii[] = {"++UE4+Release-", "++UE5+Release-"};
    auto wide = [](const std::string& text) { std::string w; for (char c : text) { w += c; w += '\0'; } return w; };
    const std::string utf16[] = {wide(ascii[0]), wide(ascii[1])};
    constexpr size_t kBlock = size_t(4) << 20, kOverlap = 64;
    std::string block(kBlock + kOverlap, '\0');
    size_t kept = 0;
    while (in) {
        in.read(block.data() + kept, static_cast<std::streamsize>(kBlock));
        const size_t have = kept + static_cast<size_t>(in.gcount());
        if (have == kept) break;
        const std::string_view view(block.data(), have);
        for (int i = 0; i < 2; ++i) {
            for (const bool isWide : {false, true}) {
                const std::string& needle = isWide ? utf16[i] : ascii[i];
                for (size_t at = view.find(needle); at != std::string_view::npos && at + needle.size() + 12 <= have;
                     at = view.find(needle, at + 1)) {
                    std::string text = ascii[i];
                    for (size_t j = at + needle.size(); j < have && text.size() < ascii[i].size() + 8; j += isWide ? 2 : 1) {
                        const char c = view[j];
                        if (!std::isdigit(static_cast<unsigned char>(c)) && c != '.') break;
                        text += c;
                    }
                    if (text.size() == ascii[i].size()) continue;   // no number after this one
                    if (std::string version = unrealVersionOf({{"ProductVersion", text}}); !version.empty()) return version;
                }
            }
        }
        // The engine version as FEngineVersion writes it, a string of its own
        // ("4.11.1-0+UE4" in Days Gone, whose build name is the studio's):
        // major.minor.patch-changelist, then "+" and the branch.
        for (const char major : {'4', '5'}) {
            for (const bool isWide : {false, true}) {
                const size_t unit = isWide ? 2 : 1;
                std::string needle = std::string("+UE") + major;
                if (isWide) needle = wide(needle);
                for (size_t at = view.find(needle); at != std::string_view::npos; at = view.find(needle, at + 1)) {
                    // The branch ends the string (NUL), or "+Release-" follows.
                    const size_t after = at + needle.size();
                    if (after + unit > have || (view[after] != '\0' && view[after] != '+')) continue;
                    // Back over the "+" of an empty branch prefix ("+++UE5"),
                    // then over the version text to the NUL before it.
                    size_t from = at;
                    for (int plus = 0; plus < 2 && from >= unit && view[from - unit] == '+' &&
                                       (!isWide || view[from - unit + 1] == '\0'); ++plus)
                        from -= unit;
                    std::string text;
                    while (from >= unit && text.size() < 24) {
                        const char c = view[from - unit];
                        if (isWide && view[from - unit + 1] != '\0') break;
                        if (!std::isdigit(static_cast<unsigned char>(c)) && c != '.' && c != '-') break;
                        text.insert(text.begin(), c);
                        from -= unit;
                    }
                    if (from < unit || view[from - unit] != '\0' || (isWide && view[from - 1] != '\0')) continue;
                    // major.minor.patch-changelist, the major the branch's.
                    const size_t dot1 = text.find('.'), dot2 = text.find('.', dot1 + 1), dash = text.find('-');
                    if (dot1 != 1 || text[0] != major || dot2 == std::string::npos || dash == std::string::npos ||
                        !(dot1 + 1 < dot2 && dot2 - dot1 <= 3 && dot2 + 1 < dash && dash + 1 < text.size()) ||
                        text.find_first_not_of("0123456789", dash + 1) != std::string::npos ||
                        text.find_first_not_of("0123456789", dot2 + 1) != dash)
                        continue;
                    const int minor = std::stoi(text.substr(dot1 + 1, dot2 - dot1 - 1));
                    if ((major == '4' && minor <= 27) || (major == '5' && minor <= 9))
                        return std::string("Unreal Engine ") + major + "." + std::to_string(minor);
                }
            }
        }
        const size_t carry = std::min(kOverlap, have);
        std::memmove(block.data(), block.data() + have - carry, carry);
        kept = carry;
    }
    return {};
}

std::string unrealVersionOfProgram(const PEVersionInfo& info) {
    if (std::string named = unrealVersionOf(info.strings); !named.empty()) return named;
    // Unreal's resource script fills the fixed file version with the engine's
    // own (FILEVERSION ENGINE_MAJOR, ENGINE_MINOR, ENGINE_PATCH, 0), and a
    // licensee's branch keeps it when its product version names the studio's
    // stream instead (Expedition 33: 5.4.4.0 beside "++streams+ProjectW-...").
    // A game that writes its own version there (Days Gone 1.36, Stellar Blade
    // 1.5) is not an engine version: only 4.0 to 4.27 and 5.0 to 5.9 are.
    if (info.hasFileVersion && ((info.major == 4 && info.minor <= 27) || (info.major == 5 && info.minor <= 9)))
        return "Unreal Engine " + std::to_string(info.major) + "." + std::to_string(info.minor);
    return {};
}

} // namespace ce
