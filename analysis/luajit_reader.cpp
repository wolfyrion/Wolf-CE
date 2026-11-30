#include "analysis/luajit_reader.hpp"

#include "platform/process_api.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <set>

namespace ce {

namespace {

// GC64 layouts (lj_obj.h, LuaJIT 2.1 on 64-bit): every object starts with
// nextgc (8 bytes), marked and its type (gct, 9 bytes in).
constexpr size_t kGct = 9;
constexpr uint8_t kGctString = 4, kGctThread = 6, kGctTable = 11;
// lua_State
constexpr size_t kThreadGlobal = 16, kThreadEnv = 72;
// GCtab
constexpr size_t kTableArray = 16, kTableNode = 40, kTableAsize = 48, kTableHmask = 52;
// Node: value, key, next
constexpr size_t kNodeSize = 24;
// GCstr: the text follows the 24-byte header
constexpr size_t kStringData = 24;
constexpr size_t kChunk = size_t(1) << 20;
constexpr uint32_t kMaxTableSlots = 1u << 24;

// itype: the arithmetic shift of the TValue by 47, as LuaJIT's GC64 does.
constexpr uint32_t itype(uint64_t bits) { return static_cast<uint32_t>(static_cast<int64_t>(bits) >> 47); }
constexpr uint32_t kNil = ~0u, kFalse = ~1u, kTrue = ~2u, kLightUd = ~3u, kStr = ~4u, kUpval = ~5u, kThread = ~6u,
                   kProto = ~7u, kFunc = ~8u, kTrace = ~9u, kCdata = ~10u, kTab = ~11u, kUdata = ~12u, kNumx = ~13u;
constexpr uint64_t kGcMask = (uint64_t(1) << 47) - 1;
constexpr bool isNumber(uint64_t bits) { return itype(bits) < kNumx; }
constexpr uint64_t primitive(uint32_t type) { return ~(uint64_t(~type) << 47); }

template <typename T>
std::optional<T> readValue(ProcessHandle& p, uintptr_t at) {
    T value{};
    auto got = p.read(at, &value, sizeof value);
    if (!got || *got != sizeof value) return std::nullopt;
    return value;
}

std::optional<uint8_t> gctOf(ProcessHandle& p, uintptr_t object) {
    if (!object || (object & 7)) return std::nullopt;
    return readValue<uint8_t>(p, object + kGct);
}

std::vector<std::pair<uintptr_t, uintptr_t>> scanRanges(ProcessHandle& p, const LuaFindOptions& options) {
    if (!options.ranges.empty()) return options.ranges;
    // LuaJIT's allocator takes its memory with mmap (no file); the main
    // state is in its first chunk, so small mappings come first and a game's
    // large buffers (textures, audio) last.
    std::vector<std::pair<uintptr_t, uintptr_t>> out;
    for (const auto& region : p.queryRegions())
        if (region.state == MemState::Committed && (region.protection & MemProt::Read) && (region.protection & MemProt::Write) &&
            (region.path.empty() || region.path[0] == '['))
            out.emplace_back(region.base, region.base + region.size);
    std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.second - a.first < b.second - b.first; });
    return out;
}

std::string numberText(double v) {
    if (std::isfinite(v) && v == std::floor(v) && std::fabs(v) < 9.007199254740992e15) {
        char buffer[32];
        std::snprintf(buffer, sizeof buffer, "%lld", static_cast<long long>(v));
        return buffer;
    }
    char buffer[64];
    auto done = std::to_chars(buffer, buffer + sizeof buffer, v);
    return std::string(buffer, done.ptr);
}

std::string hexText(uintptr_t v) {
    char buffer[32];
    std::snprintf(buffer, sizeof buffer, "0x%lx", static_cast<unsigned long>(v));
    return buffer;
}

// The number of entries in a table, or nothing when it does not read as one.
std::optional<size_t> tableCount(ProcessHandle& p, uintptr_t table) {
    if (gctOf(p, table) != kGctTable) return std::nullopt;
    auto asize = readValue<uint32_t>(p, table + kTableAsize);
    auto hmask = readValue<uint32_t>(p, table + kTableHmask);
    if (!asize || !hmask || *asize > kMaxTableSlots || *hmask >= kMaxTableSlots) return std::nullopt;
    return static_cast<size_t>(*asize) + *hmask + 1;
}

// The globals' "_G" key tells where a string keeps its length.
std::optional<size_t> learnStringLength(ProcessHandle& p, uintptr_t globals) {
    auto node = readValue<uint64_t>(p, globals + kTableNode);
    auto hmask = readValue<uint32_t>(p, globals + kTableHmask);
    if (!node || !hmask || *hmask >= kMaxTableSlots) return std::nullopt;
    const size_t slots = static_cast<size_t>(*hmask) + 1;
    std::vector<uint64_t> nodes(std::min<size_t>(slots, 1u << 16) * 3);
    auto got = p.read(*node, nodes.data(), nodes.size() * 8);
    if (!got) return std::nullopt;
    for (size_t i = 0; i + 2 < *got / 8; i += 3) {
        const uint64_t value = nodes[i], key = nodes[i + 1];
        if (itype(value) != kTab || (value & kGcMask) != globals || itype(key) != kStr) continue;
        const uintptr_t s = key & kGcMask;
        for (size_t offset : {size_t(20), size_t(16)}) {
            char text[3] = {};
            auto len = readValue<uint32_t>(p, s + offset);
            auto read = p.read(s + kStringData, text, 3);
            if (len == 2u && read && *read == 3 && text[0] == '_' && text[1] == 'G' && text[2] == 0) return offset;
        }
    }
    return std::nullopt;
}

// The main state whose lua_State is at `thread`, when it reads as one.
std::optional<LuaJitState> mainStateAt(ProcessHandle& p, uintptr_t thread, uintptr_t global) {
    if (gctOf(p, thread) != kGctThread) return std::nullopt;
    // global_State links back to its main thread (mainthref), within its first KiB.
    uint64_t words[128] = {};
    auto got = p.read(global, words, sizeof words);
    if (!got || *got < 256) return std::nullopt;
    bool links = false;
    for (size_t i = 0; i < *got / 8 && !links; ++i) links = words[i] == thread;
    if (!links) return std::nullopt;
    auto env = readValue<uint64_t>(p, thread + kThreadEnv);
    if (!env) return std::nullopt;
    auto count = tableCount(p, static_cast<uintptr_t>(*env));
    if (!count) return std::nullopt;
    auto length = learnStringLength(p, static_cast<uintptr_t>(*env));
    if (!length) return std::nullopt;
    LuaJitState state;
    state.mainThread = thread;
    state.global = global;
    state.globals = static_cast<uintptr_t>(*env);
    state.strLenOffset = *length;
    state.globalCount = *count;
    return state;
}

}  // namespace

std::pair<std::string, std::string> luaValueText(uint64_t bits) {
    if (isNumber(bits)) {
        double v;
        std::memcpy(&v, &bits, sizeof v);
        return {"number", numberText(v)};
    }
    switch (itype(bits)) {
        case kNil: return {"nil", "nil"};
        case kFalse: return {"boolean", "false"};
        case kTrue: return {"boolean", "true"};
        case kLightUd: return {"lightuserdata", hexText(bits & kGcMask)};
        case kStr: return {"string", ""};
        case kUpval: return {"upvalue", ""};
        case kThread: return {"thread", "thread: " + hexText(bits & kGcMask)};
        case kProto: return {"proto", ""};
        case kFunc: return {"function", "function: " + hexText(bits & kGcMask)};
        case kTrace: return {"trace", ""};
        case kCdata: return {"cdata", "cdata: " + hexText(bits & kGcMask)};
        case kTab: return {"table", "table: " + hexText(bits & kGcMask)};
        case kUdata: return {"userdata", "userdata: " + hexText(bits & kGcMask)};
        default: return {"unknown", ""};
    }
}

std::optional<std::string> luaString(ProcessHandle& p, const LuaJitState& state, uintptr_t object, size_t maxLength) {
    if (gctOf(p, object) != kGctString) return std::nullopt;
    auto len = readValue<uint32_t>(p, object + state.strLenOffset);
    if (!len || *len > (1u << 30)) return std::nullopt;
    const size_t want = std::min<size_t>(*len, maxLength);
    std::string text(want, '\0');
    if (want) {
        auto got = p.read(object + kStringData, text.data(), want);
        if (!got || *got != want) return std::nullopt;
    }
    return text;
}

std::vector<LuaJitState> findLuaJitStates(ProcessHandle& process, const LuaFindOptions& options) {
    std::vector<LuaJitState> out;
    std::set<uintptr_t> seen;
    std::vector<uint64_t> buffer(kChunk / 8);
    size_t scanned = 0;
    for (auto [begin, end] : scanRanges(process, options)) {
        begin = (begin + 7) & ~uintptr_t(7);
        for (uintptr_t at = begin; at < end && scanned < options.maxBytes && out.size() < options.maxStates;) {
            const size_t want = std::min<size_t>({kChunk, end - at, options.maxBytes - scanned}) & ~size_t(7);
            if (want == 0) break;
            auto r = process.read(at, buffer.data(), want);
            if (!r || *r < 32) { at += want; scanned += want; continue; }
            const size_t words = *r / 8;
            for (size_t i = 0; i + 2 < words; ++i) {
                // GG_State: the main lua_State, then its global_State right after it.
                const uintptr_t thread = at + i * 8;
                const uint64_t global = buffer[i + kThreadGlobal / 8];
                if (global < thread + 88 || global > thread + 256 || (global & 7)) continue;
                if (((buffer[i + 1] >> 8) & 0xff) != kGctThread) continue;
                if (seen.count(thread)) continue;
                if (auto state = mainStateAt(process, thread, static_cast<uintptr_t>(global))) {
                    seen.insert(thread);
                    out.push_back(*state);
                }
            }
            // Overlap the next chunk by a few words so a state across the edge is still seen.
            const size_t step = words > 4 ? (words - 3) * 8 : words * 8;
            at += step;
            scanned += step;
        }
    }
    std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.globalCount > b.globalCount; });
    return out;
}

std::vector<LuaVariable> luaTableVariables(ProcessHandle& p, const LuaJitState& state, uintptr_t table, size_t limit) {
    std::vector<LuaVariable> out;
    if (!tableCount(p, table)) return out;
    auto variable = [&](std::string name, uint64_t bits, uintptr_t slot) {
        LuaVariable v;
        v.name = std::move(name);
        std::tie(v.type, v.value) = luaValueText(bits);
        if (v.type == "number" || v.type == "boolean") v.valueAddress = slot;
        if (v.type == "table") v.table = static_cast<uintptr_t>(bits & kGcMask);
        if (v.type == "string") v.value = luaString(p, state, static_cast<uintptr_t>(bits & kGcMask)).value_or("");
        out.push_back(std::move(v));
    };
    // The array part: keys 0 to asize - 1 (Lua's 1-based arrays leave 0 unused).
    const auto array = readValue<uint64_t>(p, table + kTableArray);
    const auto asize = readValue<uint32_t>(p, table + kTableAsize);
    if (array && asize && *array && *asize) {
        std::vector<uint64_t> slots(std::min<size_t>(*asize, limit));
        if (auto got = p.read(*array, slots.data(), slots.size() * 8); got)
            for (size_t i = 0; i < *got / 8 && out.size() < limit; ++i)
                if (itype(slots[i]) != kNil || isNumber(slots[i]))
                    variable("[" + std::to_string(i) + "]", slots[i], static_cast<uintptr_t>(*array + i * 8));
    }
    // The hash part.
    const auto node = readValue<uint64_t>(p, table + kTableNode);
    const auto hmask = readValue<uint32_t>(p, table + kTableHmask);
    if (!node || !hmask || !*node) return out;
    const size_t total = static_cast<size_t>(*hmask) + 1;
    std::vector<uint64_t> nodes;
    for (size_t first = 0; first < total && out.size() < limit; first += 4096) {
        const size_t count = std::min<size_t>(4096, total - first);
        nodes.assign(count * 3, 0);
        auto got = p.read(*node + first * kNodeSize, nodes.data(), nodes.size() * 8);
        if (!got) break;
        for (size_t i = 0; i < *got / kNodeSize && out.size() < limit; ++i) {
            const uint64_t value = nodes[i * 3], key = nodes[i * 3 + 1];
            if (!isNumber(value) && itype(value) == kNil) continue;
            const uintptr_t slot = static_cast<uintptr_t>(*node + (first + i) * kNodeSize);
            if (itype(key) == kStr && !isNumber(key)) {
                if (auto name = luaString(p, state, static_cast<uintptr_t>(key & kGcMask), 1024)) variable(*name, value, slot);
            } else if (isNumber(key)) {
                double k;
                std::memcpy(&k, &key, sizeof k);
                variable("[" + numberText(k) + "]", value, slot);
            }
        }
    }
    return out;
}

std::optional<uintptr_t> luaTableAt(ProcessHandle& p, const LuaJitState& state, std::string_view path) {
    uintptr_t table = state.globals;
    while (!path.empty()) {
        const size_t dot = path.find('.');
        const std::string_view step = path.substr(0, dot);
        path = dot == std::string_view::npos ? std::string_view() : path.substr(dot + 1);
        uintptr_t next = 0;
        for (const auto& v : luaTableVariables(p, state, table))
            if (v.name == step && v.table) { next = v.table; break; }
        if (!next) return std::nullopt;
        table = next;
    }
    return table;
}

std::expected<void, std::string> writeLuaValue(ProcessHandle& p, uintptr_t slot, std::string_view text) {
    auto now = readValue<uint64_t>(p, slot);
    if (!now) return std::unexpected("the value cannot be read (the table may have grown and moved it: refresh and try again)");
    uint64_t bits = 0;
    if (isNumber(*now)) {
        double v = 0;
        auto parsed = std::from_chars(text.data(), text.data() + text.size(), v);
        if (parsed.ec != std::errc() || parsed.ptr != text.data() + text.size() || !std::isfinite(v))
            return std::unexpected("a number is needed");
        std::memcpy(&bits, &v, sizeof bits);
    } else if (itype(*now) == kTrue || itype(*now) == kFalse) {
        if (text == "true") bits = primitive(kTrue);
        else if (text == "false") bits = primitive(kFalse);
        else return std::unexpected("true or false is needed");
    } else {
        return std::unexpected("only numbers and booleans can be changed in place");
    }
    auto written = p.write(slot, &bits, sizeof bits);
    if (!written || *written != sizeof bits) return std::unexpected("the value cannot be written");
    return {};
}

}  // namespace ce
