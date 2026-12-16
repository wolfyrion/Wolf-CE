#include "analysis/decima_types.hpp"

#include "analysis/pe_exports.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <functional>
#include <unordered_map>
#include <unordered_set>

namespace ce {

namespace {

constexpr uint64_t kMaxImage = uint64_t(1) << 30;
constexpr size_t kMaxClasses = 200000;
constexpr size_t kMaxName = 256;
constexpr uint32_t kWritable = 0x80000000u, kExecutable = 0x20000000u;

struct Image {
    uint64_t base = 0;
    std::vector<uint8_t> bytes;

    bool has(uint64_t va, size_t n) const {
        return va >= base && va - base <= bytes.size() && bytes.size() - (va - base) >= n;
    }
    uint64_t u64(uint64_t va) const {
        uint64_t v = 0;
        if (has(va, 8)) std::memcpy(&v, bytes.data() + (va - base), 8);
        return v;
    }
    uint32_t u32(uint64_t va) const {
        uint32_t v = 0;
        if (has(va, 4)) std::memcpy(&v, bytes.data() + (va - base), 4);
        return v;
    }
    uint16_t u16(uint64_t va) const {
        uint16_t v = 0;
        if (has(va, 2)) std::memcpy(&v, bytes.data() + (va - base), 2);
        return v;
    }
    uint8_t u8(uint64_t va) const { return has(va, 1) ? bytes[va - base] : 0; }

    /// A printable name of 1 to 255 characters at `va`, or empty.
    std::string name(uint64_t va) const {
        if (!has(va, 1)) return {};
        const size_t at = static_cast<size_t>(va - base);
        const size_t end = std::min(bytes.size(), at + kMaxName);
        std::string out;
        for (size_t i = at; i < end; ++i) {
            const uint8_t c = bytes[i];
            if (!c) return out;
            if (c < 0x20 || c > 0x7E) return {};
            out.push_back(static_cast<char>(c));
        }
        return {};
    }
};

bool identifierLike(const std::string& s) {
    if (s.empty()) return false;
    for (char c : s)
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == ':' || c == '<' || c == '>' || c == ' ' || c == ','))
            return false;
    return !std::isdigit(static_cast<unsigned char>(s[0]));
}

class TypeNames {
public:
    explicit TypeNames(const Image& image) : image_(image) {}

    std::string of(uint64_t record, int depth = 0) {
        if (!record) return {};
        if (auto it = cache_.find(record); it != cache_.end()) return it->second;
        std::string out = "?";
        if (depth < 6 && image_.has(record, 0x40)) {
            switch (image_.u8(record + 4)) {
            case 0: case 3: case 5: {
                auto n = image_.name(image_.u64(record + 0x10));
                if (identifierLike(n)) out = n;
                break;
            }
            case 4: {
                auto n = image_.name(image_.u64(record + 0x38));
                if (identifierLike(n)) out = n;
                break;
            }
            case 1: case 2: {
                const uint64_t info = image_.u64(record + 0x10);
                auto outer = image_.name(image_.u64(info));
                auto inner = of(image_.u64(record + 8), depth + 1);
                if (identifierLike(outer)) out = outer + "<" + (inner.empty() ? "?" : inner) + ">";
                break;
            }
            default: break;
            }
        }
        cache_.emplace(record, out);
        return out;
    }

private:
    const Image& image_;
    std::unordered_map<uint64_t, std::string> cache_;
};

} // namespace

DecimaTypes readDecimaTypesInPE(const std::string& path, std::string* error) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const auto end = file ? file.tellg() : std::ifstream::pos_type(-1);
    if (!file || end <= 0 || static_cast<uint64_t>(end) > kMaxImage) {
        if (error) *error = !file ? "the file cannot be opened" : "the file is empty or larger than 1 GiB";
        return {};
    }
    std::vector<uint8_t> raw(static_cast<size_t>(end));
    file.seekg(0);
    if (!file.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()))) {
        if (error) *error = "the file cannot be read";
        return {};
    }
    return readDecimaTypesInPEBytes(raw, error);
}

DecimaTypes readDecimaTypesInPEBytes(std::span<const uint8_t> raw, std::string* error) {
    auto fail = [&](const char* why) { if (error) *error = why; return DecimaTypes{}; };
    if (raw.empty() || raw.size() > kMaxImage) return fail("the file is empty or larger than 1 GiB");
    auto header = parsePEHeaderInfo(raw.first(std::min<size_t>(raw.size(), 0x10000)));
    if (!header) return fail("not a Windows program (no PE header)");
    if (!header->pe32Plus) return fail("not a 64-bit program (Decima's records are read in 64-bit programs only)");
    uint64_t size = header->sizeOfImage;
    for (const auto& section : header->sections)
        size = std::max<uint64_t>(size, uint64_t(section.rva) + std::max(section.virtualSize, section.rawSize));
    if (!size || size > kMaxImage) return fail("the program's image is larger than 1 GiB");
    Image image;
    image.base = header->imageBase;
    if (image.base + size < image.base) return fail("the program's image base is out of range");
    image.bytes.assign(static_cast<size_t>(size), 0);
    for (const auto& section : header->sections) {
        if (section.rawOffset >= raw.size() || section.rva >= image.bytes.size()) continue;
        size_t count = std::min<size_t>(section.rawSize, raw.size() - section.rawOffset);
        if (section.virtualSize) count = std::min<size_t>(count, section.virtualSize);
        count = std::min<size_t>(count, image.bytes.size() - section.rva);
        std::memcpy(image.bytes.data() + section.rva, raw.data() + section.rawOffset, count);
    }
    auto sectionSpan = [&](const PESection& s) {
        const uint64_t start = s.rva;
        uint64_t length = std::min<uint64_t>(s.virtualSize ? s.virtualSize : s.rawSize, s.rawSize ? s.rawSize : s.virtualSize);
        if (start >= image.bytes.size()) length = 0;
        length = std::min<uint64_t>(length, image.bytes.size() - std::min<uint64_t>(start, image.bytes.size()));
        return std::pair<uint64_t, uint64_t>{start, length};
    };

    // 1. Class records in the writable data.
    DecimaTypes out;
    std::unordered_map<uint64_t, size_t> byRecord;
    for (const auto& section : header->sections) {
        if (!(section.characteristics & kWritable)) continue;
        auto [start, length] = sectionSpan(section);
        for (uint64_t at = start; at + 0x80 <= start + length && out.classes.size() < kMaxClasses; at += 8) {
            const uint64_t va = image.base + at;
            if (image.u32(va) != 0xFFFFFFFFu) continue;
            const uint8_t kind = image.u8(va + 4);
            if (kind == 3 || kind == 5) {
                if (identifierLike(image.name(image.u64(va + 0x10)))) ++out.enums;
                continue;
            }
            if (kind != 4) continue;
            const uint32_t objectSize = image.u32(va + 0x10);
            if (objectSize > (1u << 28)) continue;
            auto name = image.name(image.u64(va + 0x38));
            if (!identifierLike(name)) continue;
            DecimaClass c;
            c.name = std::move(name);
            c.record = va;
            c.size = objectSize;
            c.functions = image.u8(va + 7);
            byRecord.emplace(va, out.classes.size());
            out.classes.push_back(std::move(c));
        }
    }
    if (out.classes.empty()) return fail("no Decima type records in the program");

    // 2. The functions that fill a class's table pointers: a load of a
    //    pointer from the data followed by its store into the class record,
    //    through the same register (mov reg,[rip+a]; mov [rip+b],reg).
    std::unordered_map<size_t, std::pair<uint64_t, uint64_t>> tables;   // class -> bases, fields
    for (const auto& section : header->sections) {
        if (!(section.characteristics & kExecutable)) continue;
        auto [start, length] = sectionSpan(section);
        const uint8_t* code = image.bytes.data() + start;
        for (uint64_t i = 0; i + 14 <= length; ++i) {
            const uint8_t rex = code[i];
            if ((rex != 0x48 && rex != 0x4C) || code[i + 1] != 0x8B || (code[i + 2] & 0xC7) != 0x05) continue;
            if (code[i + 7] != rex || code[i + 8] != 0x89 || code[i + 9] != code[i + 2]) continue;
            int32_t from = 0, to = 0;
            std::memcpy(&from, code + i + 3, 4);
            std::memcpy(&to, code + i + 10, 4);
            const uint64_t here = image.base + start + i;
            const uint64_t source = here + 7 + static_cast<int64_t>(from);
            const uint64_t slot = here + 14 + static_cast<int64_t>(to);
            for (uint64_t field : {uint64_t(0x58), uint64_t(0x60)}) {
                auto it = byRecord.find(slot - field);
                if (it == byRecord.end()) continue;
                auto& t = tables[it->second];
                (field == 0x58 ? t.first : t.second) = image.u64(source);
            }
        }
    }

    // 3. Bases and fields.
    TypeNames types(image);
    for (auto& [index, t] : tables) {
        auto& c = out.classes[index];
        const uint8_t baseCount = image.u8(c.record + 5), fieldCount = image.u8(c.record + 6);
        bool any = false;
        if (t.first && image.has(t.first, size_t(baseCount) * 0x10)) {
            for (uint8_t b = 0; b < baseCount; ++b) {
                const uint64_t entry = t.first + uint64_t(b) * 0x10;
                auto n = types.of(image.u64(entry));
                if (n.empty()) continue;
                c.bases.push_back({n, image.u32(entry + 8)});
            }
            any = true;
        }
        if (t.second && image.has(t.second, size_t(fieldCount) * 0x38)) {
            for (uint8_t f = 0; f < fieldCount; ++f) {
                const uint64_t entry = t.second + uint64_t(f) * 0x38;
                const uint64_t type = image.u64(entry);
                auto n = image.name(image.u64(entry + 0x10));
                // An entry without a type is a heading ("category") in the
                // engine's editor, not a field.
                if (!type || !identifierLike(n)) continue;
                c.fields.push_back({n, types.of(type), image.u16(entry + 8)});
            }
            any = true;
        }
        if (any) ++out.withTables;
    }
    return out;
}

const DecimaClass* findDecimaClass(const DecimaTypes& types, const std::string& name) {
    for (const auto& c : types.classes)
        if (c.name == name) return &c;
    return nullptr;
}

std::vector<DecimaField> decimaAllFields(const DecimaTypes& types, const std::string& name) {
    std::unordered_map<std::string, const DecimaClass*> byName;
    for (const auto& c : types.classes) byName.emplace(c.name, &c);
    std::vector<DecimaField> out;
    std::unordered_set<std::string> seen;
    std::function<void(const std::string&, uint32_t, int)> walk = [&](const std::string& n, uint32_t at, int depth) {
        auto it = byName.find(n);
        if (it == byName.end() || depth > 32 || !seen.insert(n).second || out.size() > 100000) return;
        for (const auto& b : it->second->bases) walk(b.name, at + b.offset, depth + 1);
        for (const auto& f : it->second->fields) out.push_back({f.name, f.type, at + f.offset});
    };
    walk(name, 0, 0);
    return out;
}

} // namespace ce
