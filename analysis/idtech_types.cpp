#include "analysis/idtech_types.hpp"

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
constexpr size_t kMaxFields = 4000;
constexpr size_t kMaxName = 600;
constexpr uint32_t kExecutable = 0x20000000u, kReadable = 0x40000000u;
constexpr uint64_t kRecord = 0x58, kVariable = 0x58;

struct Image {
    uint64_t base = 0;
    std::vector<uint8_t> bytes;
    bool has(uint64_t va, size_t n) const {
        return va >= base && va - base <= bytes.size() && bytes.size() - (va - base) >= n;
    }
    uint64_t u64(uint64_t va) const { uint64_t v = 0; if (has(va, 8)) std::memcpy(&v, bytes.data() + (va - base), 8); return v; }
    uint32_t u32(uint64_t va) const { uint32_t v = 0; if (has(va, 4)) std::memcpy(&v, bytes.data() + (va - base), 4); return v; }
    /// A printable text of 0 to 599 characters at `va`; `ok` false when
    /// there is none.
    std::string text(uint64_t va, bool& ok) const {
        ok = false;
        if (!has(va, 1)) return {};
        const size_t at = static_cast<size_t>(va - base), end = std::min(bytes.size(), at + kMaxName);
        std::string out;
        for (size_t i = at; i < end; ++i) {
            const uint8_t c = bytes[i];
            if (!c) { ok = true; return out; }
            if (c < 0x20 || c > 0x7E) return {};
            out.push_back(static_cast<char>(c));
        }
        return {};
    }
};

bool typeNameLike(const std::string& s) {
    if (s.empty() || std::isdigit(static_cast<unsigned char>(s[0]))) return false;
    for (char c : s)
        if (!(std::isalnum(static_cast<unsigned char>(c)) || std::strchr("_:<>, *&[]-", c))) return false;
    return true;
}

} // namespace

IdTechTypes readIdTechTypesInPE(const std::string& path, std::string* error) {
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
    return readIdTechTypesInPEBytes(raw, error);
}

IdTechTypes readIdTechTypesInPEBytes(std::span<const uint8_t> raw, std::string* error) {
    auto fail = [&](const char* why) { if (error) *error = why; return IdTechTypes{}; };
    if (raw.empty() || raw.size() > kMaxImage) return fail("the file is empty or larger than 1 GiB");
    auto header = parsePEHeaderInfo(raw.first(std::min<size_t>(raw.size(), 0x10000)));
    if (!header) return fail("not a Windows program (no PE header)");
    if (!header->pe32Plus) return fail("not a 64-bit program");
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

    IdTechTypes out;
    std::unordered_set<std::string> seen;
    for (const auto& section : header->sections) {
        if ((section.characteristics & kExecutable) || !(section.characteristics & kReadable)) continue;
        const uint64_t start = section.rva;
        if (start >= image.bytes.size()) continue;
        const uint64_t length = std::min<uint64_t>(std::min(section.virtualSize ? section.virtualSize : section.rawSize, section.rawSize),
                                                   image.bytes.size() - start);
        for (uint64_t at = start; at + kRecord <= start + length && out.classes.size() < kMaxClasses; at += 8) {
            const uint64_t va = image.base + at;
            if (image.u32(va + 0x10) != 0xFFFFFFFFu) continue;
            bool ok = false;
            std::string name = image.text(image.u64(va), ok);
            if (!ok || !typeNameLike(name)) continue;
            const uint64_t baseName = image.u64(va + 8);
            std::string base;
            if (baseName) {
                base = image.text(baseName, ok);
                if (!ok || !typeNameLike(base)) continue;
            }
            const uint32_t objectSize = image.u32(va + 0x18);
            if (objectSize > (1u << 28)) continue;
            const uint64_t variables = image.u64(va + 0x28);
            if (variables && !image.has(variables, kVariable)) continue;
            IdTechClass c;
            for (uint64_t v = variables; v && c.fields.size() < kMaxFields && image.has(v, kVariable); v += kVariable) {
                const uint64_t fieldName = image.u64(v + 0x10);
                if (!fieldName) break;
                bool nameOk = false, typeOk = false, partOk = true;
                std::string n = image.text(fieldName, nameOk);
                std::string t = image.text(image.u64(v), typeOk);
                std::string part;
                if (const uint64_t p = image.u64(v + 8)) part = image.text(p, partOk);
                // A variable whose texts do not read is left out; the list goes on.
                if (!nameOk || n.empty() || !typeOk || t.empty() || !partOk) continue;
                IdTechField f;
                f.name = std::move(n);
                f.type = t + part;
                f.offset = image.u32(v + 0x18);
                f.size = image.u32(v + 0x1C);
                if (f.size == 0xFFFFFFFFu) { f.bitField = true; f.offset = 0; f.size = 0; }
                bool commentOk = false;
                if (const uint64_t comment = image.u64(v + 0x30)) {
                    std::string text = image.text(comment, commentOk);
                    if (commentOk) f.comment = std::move(text);
                }
                c.fields.push_back(std::move(f));
            }
            if (!seen.insert(name).second) continue;
            c.name = std::move(name);
            c.base = std::move(base);
            c.record = va;
            c.size = objectSize;
            out.classes.push_back(std::move(c));
        }
    }
    if (out.classes.empty())
        return fail("no id Tech type information in the program (DOOM: The Dark Ages has it; The Great Circle does not)");
    return out;
}

const IdTechClass* findIdTechClass(const IdTechTypes& types, const std::string& name) {
    for (const auto& c : types.classes)
        if (c.name == name) return &c;
    return nullptr;
}

std::vector<IdTechField> idTechAllFields(const IdTechTypes& types, const std::string& name) {
    std::unordered_map<std::string, const IdTechClass*> byName;
    for (const auto& c : types.classes) byName.emplace(c.name, &c);
    std::vector<const IdTechClass*> chain;
    std::unordered_set<std::string> seen;
    for (std::string at = name; !at.empty() && chain.size() < 64 && seen.insert(at).second;) {
        auto it = byName.find(at);
        if (it == byName.end()) break;
        chain.push_back(it->second);
        at = it->second->base;
    }
    std::vector<IdTechField> out;
    for (auto it = chain.rbegin(); it != chain.rend(); ++it)
        for (const auto& f : (*it)->fields) {
            if (out.size() >= 100000) return out;
            out.push_back(f);
        }
    return out;
}

} // namespace ce
