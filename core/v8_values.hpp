#pragma once
/// Whole numbers in a JavaScript game's memory (RPG Maker MV and MZ run on
/// NW.js, Chromium's V8): a property that holds a whole number, such as
/// $gameParty._gold, an actor's _hp or an item count, holds it as a "small
/// integer" (Smi) inside the slot itself, not as a plain int. Two layouts:
///
/// - Compressed (V8 with pointer compression): a 32-bit slot holding the
///   value shifted left by one (gold 1234 is the int32 2468).
/// - Full (64-bit slots, older builds): the value in the upper 32 bits and
///   zeros below (gold 1234 is the int32 1234 at the slot's address + 4).
///
/// A plain 4-byte scan misses the first and finds the second only by luck of
/// alignment; this search looks for both, and the next scans keep only the
/// places that still hold the new value in the same layout. Numbers with a
/// fraction live in a separate HeapNumber as a double: a Double scan finds those.
///
/// Read only; writeV8Smi changes one place.

#include "platform/process_api.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace ce {

enum class V8SmiLayout : uint8_t { Compressed, Full };

struct V8SmiPlace {
    uintptr_t address = 0;   // the slot
    V8SmiLayout layout = V8SmiLayout::Compressed;
    bool operator==(const V8SmiPlace&) const = default;
};

/// The slot's bytes for `value` (4 for Compressed, 8 for Full); nothing when
/// the value does not fit (Compressed: 31 bits, Full: 32 bits, signed).
std::optional<uint64_t> encodeV8Smi(int64_t value, V8SmiLayout layout);
/// The value in a slot's bytes, or nothing when they are not a Smi.
std::optional<int64_t> decodeV8Smi(const uint8_t* bytes, V8SmiLayout layout);
inline size_t v8SmiSlotBytes(V8SmiLayout layout) { return layout == V8SmiLayout::Compressed ? 4 : 8; }

/// The places in [base, base+size) of `bytes` (4-byte aligned from base
/// for Compressed, 8 for Full) that hold `value`; appended to `out`, at most
/// `limit` in all.
void findV8SmisIn(const uint8_t* bytes, size_t size, uintptr_t base, int64_t value, size_t limit,
                  std::vector<V8SmiPlace>& out);

/// Every place in the game's writable memory holding `value` in either
/// layout, sorted, at most `limit`. Empty for 0 (every zeroed word matches).
std::vector<V8SmiPlace> findV8Smis(ProcessHandle& proc, int64_t value, size_t limit = 200000);
/// Of `places`, those that now hold `value` in their own layout.
std::vector<V8SmiPlace> refineV8Smis(ProcessHandle& proc, const std::vector<V8SmiPlace>& places, int64_t value);
/// The value at a place now, or nothing when it is no longer a Smi.
std::optional<int64_t> readV8Smi(ProcessHandle& proc, const V8SmiPlace& place);
/// Writes `value` at a place in its layout; false when it does not fit or
/// the write fails.
bool writeV8Smi(ProcessHandle& proc, const V8SmiPlace& place, int64_t value);

} // namespace ce
