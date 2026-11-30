#include "analysis/redscripts.hpp"

#include <filesystem>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <unordered_map>

namespace ce {

namespace {
constexpr size_t kMaxNames = 4'000'000, kMaxDefinitions = 4'000'000, kMaxMembers = 20000, kMaxNameLength = 1024;
constexpr size_t kDefinitionSize = 20;

struct Reader {
    std::span<const uint8_t> file;
    bool has(uint64_t offset, uint64_t size) const { return offset <= file.size() && file.size() - offset >= size; }
    uint32_t u32(uint64_t offset) const { uint32_t v = 0; if (has(offset, 4)) std::memcpy(&v, file.data() + offset, 4); return v; }
    uint16_t u16(uint64_t offset) const { uint16_t v = 0; if (has(offset, 2)) std::memcpy(&v, file.data() + offset, 2); return v; }
    uint8_t u8(uint64_t offset) const { return has(offset, 1) ? file[offset] : 0; }
};

struct Definition { uint32_t name, parent, offset, size; uint8_t kind; };
enum : uint8_t { kType = 0, kClass = 1, kEnum = 3, kFunction = 5, kField = 8 };
} // namespace

std::expected<RedscriptBundle, std::string> parseRedscripts(std::span<const uint8_t> file) {
    const Reader in{file};
    if (file.size() < 0x74 || std::memcmp(file.data(), "REDS", 4) != 0) return std::unexpected("not a redscripts file (no REDS header)");
    RedscriptBundle bundle;
    bundle.version = in.u32(4);
    if (in.u32(0x1C) < 5 || in.u32(0x1C) > 16) return std::unexpected("a redscripts file of a layout that is not read");
    // The tables: [0] the text of all names, [1] where each name starts in
    // it, [4] the definitions. Each: offset, count, checksum.
    const uint64_t textAt = in.u32(0x20), textSize = in.u32(0x24);
    const uint64_t namesAt = in.u32(0x2C), nameCount = in.u32(0x30);
    const uint64_t definitionsAt = in.u32(0x50), definitionCount = in.u32(0x54);
    if (!in.has(textAt, textSize) || !textSize) return std::unexpected("the name text lies outside the file");
    if (nameCount > kMaxNames || !in.has(namesAt, nameCount * 4)) return std::unexpected("the name table lies outside the file");
    if (definitionCount > kMaxDefinitions || !in.has(definitionsAt, definitionCount * kDefinitionSize))
        return std::unexpected("the definitions table lies outside the file");
    bundle.names = static_cast<size_t>(nameCount);
    bundle.definitions = static_cast<size_t>(definitionCount);
    auto name = [&](uint32_t index) -> std::string {
        if (index >= nameCount) return {};
        const uint64_t start = in.u32(namesAt + uint64_t(index) * 4);
        if (start >= textSize) return {};
        const char* text = reinterpret_cast<const char*>(file.data() + textAt + start);
        const size_t length = strnlen(text, static_cast<size_t>(std::min<uint64_t>(textSize - start, kMaxNameLength)));
        std::string out(text, length);
        // Names are identifiers and type spellings: anything else is shown as '?'.
        for (char& c : out) if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) >= 0x7f) c = '?';
        return out;
    };
    auto definition = [&](uint32_t index) -> Definition {
        const uint64_t at = definitionsAt + uint64_t(index) * kDefinitionSize;
        return {in.u32(at), in.u32(at + 4), in.u32(at + 8), in.u32(at + 12), in.u8(at + 16)};
    };
    // A list of definition indexes in a class's body: a count, then the indexes.
    auto list = [&](uint64_t& at, uint64_t end, std::vector<uint32_t>& out) -> bool {
        if (at + 4 > end) return false;
        const uint32_t count = in.u32(at);
        at += 4;
        if (count > kMaxMembers || at + uint64_t(count) * 4 > end) return false;
        out.resize(count);
        for (uint32_t i = 0; i < count; ++i) out[i] = in.u32(at + uint64_t(i) * 4);
        at += uint64_t(count) * 4;
        return true;
    };
    for (uint32_t index = 0; index < definitionCount; ++index) {
        const Definition def = definition(index);
        if (def.kind == kEnum) { ++bundle.enums; continue; }
        if (def.kind != kClass) continue;
        // A class: visibility (1 byte), flags (2), base class (4), then the
        // lists its flags announce: functions, fields, overrides.
        if (def.size < 7 || !in.has(def.offset, def.size)) return std::unexpected("a class definition lies outside the file");
        RedscriptClass cls;
        cls.name = name(def.name);
        if (cls.name.empty()) continue;
        const uint16_t flags = in.u16(uint64_t(def.offset) + 1);
        cls.native = flags & 1;
        cls.abstract = flags & 2;
        cls.isStruct = flags & 8;
        if (const uint32_t base = in.u32(uint64_t(def.offset) + 3); base && base < definitionCount && base != index) {
            const Definition parent = definition(base);
            if (parent.kind == kClass) cls.base = name(parent.name);
        }
        uint64_t at = uint64_t(def.offset) + 7;
        const uint64_t end = uint64_t(def.offset) + def.size;
        std::vector<uint32_t> functions, fields;
        if ((flags & 0x10) && !list(at, end, functions)) return std::unexpected("a class's list of functions is cut off");
        if ((flags & 0x20) && !list(at, end, fields)) return std::unexpected("a class's list of fields is cut off");
        for (uint32_t member : functions) {
            if (member >= definitionCount) continue;
            const Definition function = definition(member);
            if (function.kind == kFunction) cls.functions.push_back(name(function.name));
        }
        for (uint32_t member : fields) {
            if (member >= definitionCount) continue;
            const Definition field = definition(member);
            // A field: visibility (1 byte), its type's definition (4), flags (2).
            if (field.kind != kField || field.size < 7 || !in.has(field.offset, 7)) continue;
            RedscriptField out;
            out.name = name(field.name);
            if (const uint32_t type = in.u32(uint64_t(field.offset) + 1); type < definitionCount) {
                const Definition typeDefinition = definition(type);
                if (typeDefinition.kind == kType || typeDefinition.kind == kClass || typeDefinition.kind == kEnum) out.type = name(typeDefinition.name);
            }
            out.native = in.u16(uint64_t(field.offset) + 5) & 1;
            cls.fields.push_back(std::move(out));
        }
        bundle.classes.push_back(std::move(cls));
    }
    if (bundle.classes.empty()) return std::unexpected("the file names no classes");
    return bundle;
}

std::expected<RedscriptBundle, std::string> readRedscriptsFile(const std::string& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) return std::unexpected("the file cannot be opened");
    const auto end = file.tellg();
    if (end <= 0 || static_cast<uint64_t>(end) > kMaxRedscriptBytes) return std::unexpected("the file is empty or larger than 512 MiB");
    std::vector<uint8_t> bytes(static_cast<size_t>(end));
    file.seekg(0);
    if (!file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()))) return std::unexpected("the file cannot be read");
    return parseRedscripts(bytes);
}

const RedscriptClass* findRedscriptClass(const RedscriptBundle& bundle, const std::string& name) {
    auto same = [](const std::string& a, const std::string& b) {
        return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](unsigned char x, unsigned char y) {
            return std::tolower(x) == std::tolower(y); });
    };
    for (const auto& cls : bundle.classes) if (cls.name == name) return &cls;
    for (const auto& cls : bundle.classes) if (same(cls.name, name)) return &cls;
    return nullptr;
}

std::vector<const RedscriptClass*> redscriptClassChain(const RedscriptBundle& bundle, const RedscriptClass& cls) {
    std::unordered_map<std::string, const RedscriptClass*> byName;
    for (const auto& each : bundle.classes) byName.emplace(each.name, &each);
    std::vector<const RedscriptClass*> chain{&cls};
    while (chain.size() < 64 && !chain.back()->base.empty()) {
        auto it = byName.find(chain.back()->base);
        if (it == byName.end() || std::find(chain.begin(), chain.end(), it->second) != chain.end()) break;
        chain.push_back(it->second);
    }
    return chain;
}

std::string redscriptsFileNear(const std::string& programPath) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path dir = fs::path(programPath).lexically_normal().parent_path();
    for (int up = 0; up < 5 && !dir.empty(); ++up) {
        const fs::path file = dir / "r6" / "cache" / "final.redscripts";
        if (fs::is_regular_file(file, ec)) return file.string();
        if (!dir.has_parent_path() || dir.parent_path() == dir) break;
        dir = dir.parent_path();
    }
    return {};
}

} // namespace ce
