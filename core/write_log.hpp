#pragma once
/// CE's write log: when it is on, every memory write Wolf CE's Lua makes is
/// kept with the bytes it replaced, newest last, up to `size` entries (Lua
/// getWriteLog). Shared by every Lua state, as CE keeps one log.

#include <cstddef>
#include <cstdint>
#include <vector>

namespace ce {

struct WriteLogEntry {
    uintptr_t address = 0;
    std::vector<uint8_t> original, written;
};

namespace writelog {
bool enabled();
void setEnabled(bool on);
size_t size();
void setSize(size_t entries);   // at least 1, at most 100000
/// Records a write about to happen (`original` read before it).
void record(uintptr_t address, std::vector<uint8_t> original, const void* data, size_t length);
std::vector<WriteLogEntry> entries();
void clear();
}  // namespace writelog

} // namespace ce
