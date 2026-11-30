#include "scanner/writable_walk.hpp"

#include "scanner/memory_scanner.hpp"

#include <algorithm>
#include <atomic>
#include <system_error>
#include <thread>
#include <vector>

namespace ce {

size_t writableWalkWorkers() {
    return static_cast<size_t>(std::max(1, defaultScanThreads(std::thread::hardware_concurrency())));
}

void walkWritableMemory(ProcessHandle& proc, size_t pieceBytes, size_t overlap,
                        const std::function<bool(size_t, uintptr_t, const uint8_t*, size_t)>& visit) {
    if (pieceBytes < 64) pieceBytes = 64;
    struct Piece { uintptr_t at; size_t size; };
    std::vector<Piece> pieces;
    for (const auto& region : proc.queryRegions()) {
        if (region.state != MemState::Committed || !(region.protection & MemProt::Read) ||
            !(region.protection & MemProt::Write) || (region.protection & MemProt::Exec) || isDeviceMapping(region))
            continue;
        // Anonymous memory: only its pages that exist (resident or swapped),
        // as the scanner does. A process reserves far more than it touches
        // (a sanitizer's shadow is terabytes), and reading the rest is reading
        // zeros.
        std::vector<std::pair<uintptr_t, uintptr_t>> spans;
        if (region.type == MemType::Private && region.size >= 256u * 1024 && region.size <= UINTPTR_MAX - region.base)
            spans = proc.residentRanges(region.base, region.size);
        else
            spans.emplace_back(region.base, region.base + region.size);
        for (const auto& [begin, end] : spans) {
            if (begin < region.base || end <= begin || end > region.base + region.size) continue;
            const uintptr_t start = (begin + 7) & ~uintptr_t(7);
            for (uintptr_t at = start; at < end; at += pieceBytes)
                pieces.push_back({at, static_cast<size_t>(std::min<uintptr_t>(pieceBytes + overlap, end - at))});
        }
    }
    std::atomic<size_t> next{0};
    std::atomic<bool> stop{false};
    auto worker = [&](size_t index) {
        lowerThreadPriorityForScan();   // the game first
        std::vector<uint8_t> buffer(pieceBytes + overlap);
        for (size_t piece = next++; piece < pieces.size() && !stop.load(std::memory_order_relaxed); piece = next++) {
            auto got = proc.read(pieces[piece].at, buffer.data(), pieces[piece].size);
            if (!got || !*got) continue;
            if (!visit(index, pieces[piece].at, buffer.data(), *got)) stop = true;
        }
    };
    const size_t threads = std::min(pieces.size(), writableWalkWorkers());
    if (threads <= 1) { worker(0); return; }
    std::vector<std::jthread> pool;
    for (size_t t = 0; t < threads; ++t) {
        try { pool.emplace_back(worker, t); }
        catch (const std::system_error&) { break; }   // fewer threads: the others take its pieces
    }
    if (pool.empty()) worker(0);
}

} // namespace ce
