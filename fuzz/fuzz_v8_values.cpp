// JavaScript small integers in game memory (core/v8_values): the first 8
// bytes are the value, the rest stands for a piece of the game's memory.
#include "core/v8_values.hpp"

#include <cstring>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8 || size > (size_t(1) << 20)) return 0;
    int64_t value = 0;
    std::memcpy(&value, data, 8);
    std::vector<ce::V8SmiPlace> found;
    const uintptr_t base = 0x10000;
    ce::findV8SmisIn(data + 8, size - 8, base, value, 4096, found);
    for (const auto& place : found) {
        const size_t slot = ce::v8SmiSlotBytes(place.layout);
        if (place.address < base || place.address + slot > base + (size - 8)) __builtin_trap();
        auto now = ce::decodeV8Smi(data + 8 + (place.address - base), place.layout);
        if (!now || *now != value) __builtin_trap();
    }
    return 0;
}
