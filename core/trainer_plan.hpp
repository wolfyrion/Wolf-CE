#pragma once
/// The plain types of what a trainer does, shared by cecore and the trainer
/// runner (runner/), which is built alone and with C++20, so this header uses
/// only the standard library.

#include <cstdint>
#include <string>
#include <vector>

namespace ce {

/// What a trainer does, as data (core/trainer_pack.hpp packs it for the
/// official runner). Addresses: a module's base plus offset (no module: a fixed
/// address), then a pointer path: read a pointer, add the next offset.
struct TrainerKey {
    int code = 0;   // Linux input key code (KEY_F1 is 59)
    bool ctrl = false, shift = false, alt = false;
};
struct TrainerFreeze {
    std::string module;
    uint64_t offset = 0;
    std::vector<int64_t> path;
    std::vector<uint8_t> bytes;   // the value as it is stored in the game's memory
    std::string compare;          // a directional freeze: "u8", "i16", "i32", "u32", "i64", "f32" or "f64"
    int direction = 0;            // 1: never lower than the value, -1: never higher, 0: always written
};
struct TrainerScan {
    std::string module;           // empty: every executable mapping
    std::vector<uint8_t> pattern, mask;
};
struct TrainerWrite {
    int scan = -1;                // >= 0: that scan's place plus offset
    std::string module;           // else, when set: the module's base plus offset; else a fixed address
    uint64_t offset = 0;
    std::vector<uint8_t> bytes;
};
struct TrainerPatch {
    std::vector<TrainerScan> scans;
    std::vector<TrainerWrite> writes;
};

} // namespace ce
