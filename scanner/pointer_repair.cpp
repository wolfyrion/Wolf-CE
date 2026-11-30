#include "scanner/pointer_repair.hpp"

#include <cctype>

#include <algorithm>

namespace ce {

std::vector<PointerRepairCandidate>
findShiftedPointerPaths(const PointerMap& current, const PointerPath& broken,
                        const std::vector<std::pair<const PointerMap*, uintptr_t>>& sessions,
                        const PointerRepairOptions& options) {
    std::vector<PointerRepairCandidate> out;
    if (broken.offsets.empty() || broken.module.empty() || !options.maxCandidates) return out;
    auto module = current.module(broken.module);
    if (!module || !module->size) return out;

    // The slots of the module within the window around the old base offset.
    const uintptr_t old = broken.baseOffset;
    const uintptr_t lowOffset = old > options.window ? old - options.window : 0;
    const uintptr_t highOffset = std::min<uintptr_t>(module->size, old > UINTPTR_MAX - options.window - 1
                                                                       ? UINTPTR_MAX : old + options.window + 1);
    if (lowOffset >= highOffset) return out;
    const auto slots = current.locationsIn(module->base + lowOffset, module->base + highOffset, options.maxExamined);

    for (uintptr_t slot : slots) {
        PointerPath path = broken;
        path.moduleBase = module->base;
        path.baseOffset = slot - module->base;
        const uintptr_t address = current.resolve(path);
        if (!address) continue;
        PointerRepairCandidate candidate;
        candidate.baseShift = static_cast<intptr_t>(path.baseOffset - old);
        candidate.address = address;
        candidate.plausible = options.plausible && options.plausible(address);
        for (const auto& [map, target] : sessions)
            if (map && target && map->resolve(path) == target) ++candidate.sessions;
        candidate.path = std::move(path);
        out.push_back(std::move(candidate));
    }

    auto distance = [](intptr_t shift) { return shift < 0 ? uintptr_t(0) - uintptr_t(shift) : uintptr_t(shift); };
    std::stable_sort(out.begin(), out.end(), [&](const PointerRepairCandidate& a, const PointerRepairCandidate& b) {
        if (a.plausible != b.plausible) return a.plausible;
        if (a.sessions != b.sessions) return a.sessions > b.sessions;
        return distance(a.baseShift) < distance(b.baseShift);
    });
    if (out.size() > options.maxCandidates) out.resize(options.maxCandidates);
    return out;
}

std::optional<PointerPath> pointerPathFromExpression(const std::string& expression) {
    std::string text;   // without spaces, except in a quoted module name
    bool quoted = false;
    for (char c : expression) {
        if (c == '"') quoted = !quoted;
        if (quoted || !std::isspace(static_cast<unsigned char>(c))) text += c;
    }
    size_t at = 0, depth = 0;
    while (at < text.size() && text[at] == '[') { ++depth; ++at; }
    if (!depth) return std::nullopt;
    // A hex number at `at` (with or without 0x); false when there is none.
    auto hexNumber = [&](uint64_t& value) {
        if (text.compare(at, 2, "0x") == 0 || text.compare(at, 2, "0X") == 0) at += 2;
        const size_t begin = at;
        value = 0;
        while (at < text.size() && std::isxdigit(static_cast<unsigned char>(text[at]))) {
            if (at - begin >= 16) return false;
            const char c = static_cast<char>(std::tolower(static_cast<unsigned char>(text[at])));
            value = value * 16 + static_cast<uint64_t>(c <= '9' ? c - '0' : c - 'a' + 10);
            ++at;
        }
        return at > begin;
    };
    PointerPath path{};
    // The base: module+offset, the module quoted when it has to be.
    if (at < text.size() && text[at] == '"') {
        const size_t close = text.find('"', at + 1);
        if (close == std::string::npos) return std::nullopt;
        path.module = text.substr(at + 1, close - at - 1);
        at = close + 1;
    } else {
        const size_t plus = text.find('+', at), bracket = text.find(']', at);
        if (plus == std::string::npos || (bracket != std::string::npos && bracket < plus)) return std::nullopt;
        path.module = text.substr(at, plus - at);
        at = plus;
    }
    if (path.module.empty() || at >= text.size() || text[at] != '+') return std::nullopt;
    // A module name is printable text without quotes or brackets.
    for (unsigned char c : path.module)
        if (c < 0x20 || c == 0x7F || c == '"' || c == '[' || c == ']') return std::nullopt;
    ++at;
    uint64_t base = 0;
    if (!hexNumber(base)) return std::nullopt;
    path.baseOffset = static_cast<uintptr_t>(base);
    for (size_t level = 0; level < depth; ++level) {
        if (at >= text.size() || text[at] != ']') return std::nullopt;
        ++at;
        int64_t offset = 0;
        if (at < text.size() && (text[at] == '+' || text[at] == '-')) {
            const bool negative = text[at] == '-';
            ++at;
            uint64_t value = 0;
            if (!hexNumber(value) || value > 0x80000000ULL || (!negative && value > 0x7FFFFFFFULL)) return std::nullopt;
            offset = negative ? -static_cast<int64_t>(value) : static_cast<int64_t>(value);
        }
        path.offsets.push_back(static_cast<int32_t>(offset));
    }
    if (at != text.size()) return std::nullopt;
    return path;
}

} // namespace ce
