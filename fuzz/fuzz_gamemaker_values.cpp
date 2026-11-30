// GameMaker numbers in game memory (core/gamemaker_values): the first 16
// bytes are the value and the tolerance, the rest stands for a piece of the
// game's memory, scanned at every 8-byte offset as RValues.
#include "core/gamemaker_values.hpp"

#include <cstring>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16 || size > (size_t(1) << 20)) return 0;
    double value = 0, tolerance = 0;
    std::memcpy(&value, data, 8);
    std::memcpy(&tolerance, data + 8, 8);
    std::vector<uintptr_t> found;
    ce::findGameMakerRealsIn(data + 16, size - 16, 0x10000, value, tolerance, 4096, found);
    for (uintptr_t at : found)
        if (at < 0x10000 || at + 16 > 0x10000 + (size - 16) || (at - 0x10000) % 8) __builtin_trap();
    return 0;
}
