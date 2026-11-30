#include "core/v8_values.hpp"

#include "scanner/writable_walk.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>

namespace ce {

std::optional<uint64_t> encodeV8Smi(int64_t value, V8SmiLayout layout) {
    if (layout == V8SmiLayout::Compressed) {
        if (value < -(int64_t(1) << 30) || value >= (int64_t(1) << 30)) return std::nullopt;
        return static_cast<uint64_t>(static_cast<uint32_t>(static_cast<int32_t>(value) * 2));
    }
    if (value < INT32_MIN || value > INT32_MAX) return std::nullopt;
    return static_cast<uint64_t>(static_cast<uint32_t>(static_cast<int32_t>(value))) << 32;
}

std::optional<int64_t> decodeV8Smi(const uint8_t* bytes, V8SmiLayout layout) {
    if (layout == V8SmiLayout::Compressed) {
        int32_t word = 0;
        std::memcpy(&word, bytes, 4);
        if (word & 1) return std::nullopt;   // a tagged pointer
        return static_cast<int64_t>(word >> 1);
    }
    uint64_t word = 0;
    std::memcpy(&word, bytes, 8);
    if (word & 0xffffffffu) return std::nullopt;
    return static_cast<int64_t>(static_cast<int32_t>(word >> 32));
}

void findV8SmisIn(const uint8_t* bytes, size_t size, uintptr_t base, int64_t value, size_t limit,
                  std::vector<V8SmiPlace>& out) {
    const auto compressed = encodeV8Smi(value, V8SmiLayout::Compressed);
    const auto full = encodeV8Smi(value, V8SmiLayout::Full);
    const uint32_t small = compressed ? static_cast<uint32_t>(*compressed) : 0;
    for (size_t at = 0; at + 4 <= size && out.size() < limit; at += 4) {
        uint32_t word = 0;
        std::memcpy(&word, bytes + at, 4);
        if (compressed && word == small) out.push_back({base + at, V8SmiLayout::Compressed});
        if (full && ((base + at) & 7) == 0 && at + 8 <= size) {
            uint64_t wide = 0;
            std::memcpy(&wide, bytes + at, 8);
            if (wide == *full && out.size() < limit) out.push_back({base + at, V8SmiLayout::Full});
        }
    }
}

std::vector<V8SmiPlace> findV8Smis(ProcessHandle& proc, int64_t value, size_t limit) {
    if (value == 0 || limit == 0) return {};
    if (!encodeV8Smi(value, V8SmiLayout::Compressed) && !encodeV8Smi(value, V8SmiLayout::Full)) return {};
    std::vector<std::vector<V8SmiPlace>> perWorker(writableWalkWorkers());
    std::atomic<size_t> total{0};
    // 4 extra bytes finish a Full slot that starts in the piece's last word.
    walkWritableMemory(proc, size_t(4) << 20, 4, [&](size_t worker, uintptr_t at, const uint8_t* bytes, size_t size) {
        auto& mine = perWorker[worker];
        const size_t before = mine.size();
        findV8SmisIn(bytes, size, at, value, limit, mine);
        // A slot starting in the overlap belongs to the next piece.
        while (mine.size() > before && mine.back().address >= at + (size_t(4) << 20)) mine.pop_back();
        return (total += mine.size() - before) < limit;
    });
    std::vector<V8SmiPlace> found;
    for (auto& part : perWorker) found.insert(found.end(), part.begin(), part.end());
    std::sort(found.begin(), found.end(), [](const V8SmiPlace& a, const V8SmiPlace& b) {
        return a.address != b.address ? a.address < b.address : a.layout < b.layout;
    });
    found.erase(std::unique(found.begin(), found.end()), found.end());
    if (found.size() > limit) found.resize(limit);
    return found;
}

std::optional<int64_t> readV8Smi(ProcessHandle& proc, const V8SmiPlace& place) {
    uint8_t bytes[8] = {};
    const size_t size = v8SmiSlotBytes(place.layout);
    auto got = proc.read(place.address, bytes, size);
    if (!got || *got != size) return std::nullopt;
    return decodeV8Smi(bytes, place.layout);
}

std::vector<V8SmiPlace> refineV8Smis(ProcessHandle& proc, const std::vector<V8SmiPlace>& places, int64_t value) {
    std::vector<V8SmiPlace> kept;
    for (const auto& place : places)
        if (auto now = readV8Smi(proc, place); now && *now == value) kept.push_back(place);
    return kept;
}

bool writeV8Smi(ProcessHandle& proc, const V8SmiPlace& place, int64_t value) {
    auto encoded = encodeV8Smi(value, place.layout);
    if (!encoded) return false;
    const size_t size = v8SmiSlotBytes(place.layout);
    auto wrote = proc.write(place.address, &*encoded, size);   // little-endian: the low bytes first
    return wrote && *wrote == size;
}

} // namespace ce
