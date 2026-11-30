#include "core/gamemaker_data.hpp"

#include <algorithm>
#include <cstring>
#include <map>
#include <set>

namespace ce {

namespace {

constexpr size_t kMaxFile = size_t(2) << 30;   // data.win files reach a few hundred MiB
constexpr size_t kMaxList = 1u << 20;

struct Reader {
    const std::string& bytes;
    std::optional<uint32_t> u32(size_t at) const {
        if (at > bytes.size() || bytes.size() - at < 4) return std::nullopt;
        uint32_t v;
        std::memcpy(&v, bytes.data() + at, 4);
        return v;
    }
    std::optional<uint8_t> u8(size_t at) const {
        if (at >= bytes.size()) return std::nullopt;
        return static_cast<uint8_t>(bytes[at]);
    }
    // The text at a string offset: its 32-bit length is just before it.
    std::string text(uint32_t at) const {
        if (at < 4 || at > bytes.size()) return {};
        auto length = u32(at - 4);
        if (!length || *length > (1u << 20) || bytes.size() - at < *length) return {};
        std::string out = bytes.substr(at, *length);
        // Some writers leave the length as zero: then read up to the NUL.
        if (*length == 0) {
            const size_t end = bytes.find('\0', at);
            if (end != std::string::npos && end - at < 4096) out = bytes.substr(at, end - at);
        }
        return out;
    }
};

struct Chunk { std::string name; size_t data = 0, size = 0; };

// A pointer list's entries' names (each entry's first word).
std::vector<std::string> pointerListNames(const Reader& r, const Chunk& chunk) {
    std::vector<std::string> out;
    auto count = r.u32(chunk.data);
    if (!count || *count > kMaxList || static_cast<size_t>(*count) * 4 + 4 > chunk.size) return out;
    for (uint32_t i = 0; i < *count; ++i) {
        auto entry = r.u32(chunk.data + 4 + size_t(i) * 4);
        if (!entry || *entry == 0) continue;   // a deleted asset
        auto name = r.u32(*entry);
        if (name) out.push_back(r.text(*name));
    }
    return out;
}

}  // namespace

std::optional<GameMakerData> parseGameMakerData(const std::string& bytes, std::string* error) {
    auto fail = [&](const char* why) -> std::optional<GameMakerData> { if (error) *error = why; return std::nullopt; };
    if (bytes.size() > kMaxFile) return fail("the file is larger than 2 GiB");
    Reader r{bytes};
    if (bytes.size() < 8 || bytes.compare(0, 4, "FORM") != 0) return fail("not a GameMaker data file (no FORM header)");
    const size_t formEnd = std::min<size_t>(bytes.size(), size_t(8) + r.u32(4).value_or(0));
    std::map<std::string, Chunk> chunks;
    GameMakerData data;
    for (size_t at = 8; at + 8 <= formEnd;) {
        Chunk c;
        c.name = bytes.substr(at, 4);
        if (!std::all_of(c.name.begin(), c.name.end(), [](char ch) { return (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9'); }))
            return fail("a damaged chunk header");
        c.size = r.u32(at + 4).value_or(0);
        c.data = at + 8;
        if (c.size > formEnd - c.data) return fail("a chunk runs past the end of the file");
        data.chunks.push_back(c.name);
        chunks.emplace(c.name, c);
        at = c.data + c.size;
    }
    if (!chunks.count("GEN8")) return fail("no GEN8 chunk: not a GameMaker data file");
    const Chunk& gen = chunks["GEN8"];
    if (gen.size < 104) return fail("GEN8 is too short");
    data.bytecodeVersion = r.u8(gen.data + 1).value_or(0);
    data.fileName = r.text(r.u32(gen.data + 4).value_or(0));
    data.gameId = r.u32(gen.data + 20).value_or(0);
    data.name = r.text(r.u32(gen.data + 40).value_or(0));
    data.major = r.u32(gen.data + 44).value_or(0);
    data.minor = r.u32(gen.data + 48).value_or(0);
    data.release = r.u32(gen.data + 52).value_or(0);
    data.build = r.u32(gen.data + 56).value_or(0);
    data.displayName = r.text(r.u32(gen.data + 100).value_or(0));
    if (auto it = chunks.find("OBJT"); it != chunks.end()) data.objects = pointerListNames(r, it->second);
    if (auto it = chunks.find("ROOM"); it != chunks.end()) data.rooms = pointerListNames(r, it->second);
    if (auto it = chunks.find("SCPT"); it != chunks.end()) data.scripts = pointerListNames(r, it->second);
    if (auto it = chunks.find("VARI"); it != chunks.end() && data.bytecodeVersion >= 15 && it->second.size >= 12) {
        const Chunk& v = it->second;
        const size_t count = std::min<size_t>((v.size - 12) / 20, kMaxList);
        for (size_t i = 0; i < count; ++i) {
            const size_t at = v.data + 12 + i * 20;
            GameMakerVariable var;
            var.name = r.text(r.u32(at).value_or(0));
            var.instanceType = static_cast<int32_t>(r.u32(at + 4).value_or(0));
            var.id = static_cast<int32_t>(r.u32(at + 8).value_or(0));
            var.occurrences = r.u32(at + 12).value_or(0);
            if (!var.name.empty()) data.variables.push_back(std::move(var));
        }
    }
    if (auto it = chunks.find("FUNC"); it != chunks.end() && data.bytecodeVersion >= 15) {
        const Chunk& f = it->second;
        auto count = r.u32(f.data);
        if (count && *count <= kMaxList && size_t(*count) * 12 + 4 <= f.size)
            for (uint32_t i = 0; i < *count; ++i) {
                auto name = r.text(r.u32(f.data + 4 + size_t(i) * 12).value_or(0));
                if (!name.empty()) data.functions.push_back(std::move(name));
            }
    }
    auto code = chunks.find("CODE");
    data.compiled = code == chunks.end() || code->second.size == 0;
    return data;
}

namespace {
std::vector<std::string> namesOfType(const GameMakerData& data, int32_t type) {
    std::set<std::string> names;
    for (const auto& v : data.variables) if (v.instanceType == type) names.insert(v.name);
    return {names.begin(), names.end()};
}
}  // namespace

std::vector<std::string> gameMakerGlobals(const GameMakerData& data) { return namesOfType(data, -5); }
std::vector<std::string> gameMakerInstanceVariables(const GameMakerData& data) { return namesOfType(data, -1); }

}  // namespace ce
