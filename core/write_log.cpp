#include "core/write_log.hpp"

#include <algorithm>
#include <deque>
#include <mutex>

namespace ce::writelog {

namespace {
std::mutex g_mutex;
bool g_enabled = false;
size_t g_size = 250;   // CE's default
std::deque<WriteLogEntry> g_entries;
constexpr size_t kMaxBytes = 4096;   // a longer write keeps its first bytes
}  // namespace

bool enabled() { std::lock_guard lock(g_mutex); return g_enabled; }
void setEnabled(bool on) { std::lock_guard lock(g_mutex); g_enabled = on; }
size_t size() { std::lock_guard lock(g_mutex); return g_size; }
void setSize(size_t entries) {
    std::lock_guard lock(g_mutex);
    g_size = std::clamp<size_t>(entries, 1, 100000);
    while (g_entries.size() > g_size) g_entries.pop_front();
}

void record(uintptr_t address, std::vector<uint8_t> original, const void* data, size_t length) {
    std::lock_guard lock(g_mutex);
    if (!g_enabled) return;
    length = std::min(length, kMaxBytes);
    if (original.size() > length) original.resize(length);
    const auto* bytes = static_cast<const uint8_t*>(data);
    g_entries.push_back({address, std::move(original), std::vector<uint8_t>(bytes, bytes + length)});
    while (g_entries.size() > g_size) g_entries.pop_front();
}

std::vector<WriteLogEntry> entries() {
    std::lock_guard lock(g_mutex);
    return {g_entries.begin(), g_entries.end()};
}

void clear() { std::lock_guard lock(g_mutex); g_entries.clear(); }

}  // namespace ce::writelog
