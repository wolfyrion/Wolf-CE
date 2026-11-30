#include "core/gamemaker_values.hpp"

#include "scanner/writable_walk.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstring>

namespace ce {

namespace {
constexpr size_t kRValueBytes = 16;
constexpr uint32_t kKindMask = 0x00ffffff;
// RValue flags are a few bits (enumerable, configurable, writable, owned).
constexpr uint32_t kMaxFlags = 0xff;
}

bool gameMakerRealMatches(const uint8_t* bytes, double value, double tolerance) {
    double real = 0;
    uint32_t flags = 0, kind = 0;
    std::memcpy(&real, bytes, 8);
    std::memcpy(&flags, bytes + 8, 4);
    std::memcpy(&kind, bytes + 12, 4);
    if ((kind & kKindMask) != static_cast<uint32_t>(GameMakerKind::Real) || flags > kMaxFlags) return false;
    if (!std::isfinite(real)) return false;
    return tolerance > 0 ? std::fabs(real - value) <= tolerance : real == value;
}

void findGameMakerRealsIn(const uint8_t* bytes, size_t size, uintptr_t base, double value, double tolerance,
                          size_t limit, std::vector<uintptr_t>& out) {
    if (size < kRValueBytes) return;
    for (size_t at = 0; at + kRValueBytes <= size && out.size() < limit; at += 8)
        if (gameMakerRealMatches(bytes + at, value, tolerance)) out.push_back(base + at);
}

std::vector<uintptr_t> findGameMakerReals(ProcessHandle& proc, double value, double tolerance, size_t limit) {
    if (!std::isfinite(value) || (value == 0 && tolerance <= 0) || limit == 0) return {};
    if (tolerance < 0 || !std::isfinite(tolerance)) tolerance = 0;
    // Each piece is read with 8 bytes of the next one, which finish an
    // RValue that starts in the piece's last word.
    std::vector<std::vector<uintptr_t>> perWorker(writableWalkWorkers());
    std::atomic<size_t> total{0};
    walkWritableMemory(proc, size_t(4) << 20, kRValueBytes - 8,
                       [&](size_t worker, uintptr_t at, const uint8_t* bytes, size_t size) {
        auto& mine = perWorker[worker];
        const size_t before = mine.size();
        findGameMakerRealsIn(bytes, size, at, value, tolerance, limit, mine);
        return (total += mine.size() - before) < limit;
    });
    std::vector<uintptr_t> found;
    for (auto& part : perWorker) found.insert(found.end(), part.begin(), part.end());
    std::sort(found.begin(), found.end());
    found.erase(std::unique(found.begin(), found.end()), found.end());
    if (found.size() > limit) found.resize(limit);
    return found;
}

std::vector<uintptr_t> refineGameMakerReals(ProcessHandle& proc, const std::vector<uintptr_t>& addresses,
                                            double value, double tolerance) {
    std::vector<uintptr_t> kept;
    if (!std::isfinite(value)) return kept;
    if (tolerance < 0 || !std::isfinite(tolerance)) tolerance = 0;
    uint8_t bytes[kRValueBytes];
    for (uintptr_t address : addresses) {
        auto got = proc.read(address, bytes, sizeof bytes);
        if (got && *got == sizeof bytes && gameMakerRealMatches(bytes, value, tolerance)) kept.push_back(address);
    }
    return kept;
}

} // namespace ce
