#pragma once
/// GameMaker values in a running game's memory, first step: the runner keeps
/// every variable (global or an instance's) as an RValue, 16 bytes: the
/// value (a double for numbers), a word of flags, then the kind (0 for a
/// number, "real"). Health, money and ammo are all doubles there. Searching
/// for the double alone finds every copy of the number in memory; requiring
/// the kind word too keeps only GameMaker variables, usually a few dozen
/// places instead of thousands. The same layout is used by 32 and 64-bit
/// runners, under Wine and Proton or native.
///
/// Read only; the addresses are of the double, so an address list entry of
/// type Double changes the variable.

#include "platform/process_api.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace ce {

/// RValue kinds (the low 24 bits of the kind word).
enum class GameMakerKind : uint32_t {
    Real = 0, String = 1, Array = 2, Pointer = 3, Undefined = 5, Object = 6, Int32 = 7, Int64 = 10, Bool = 13,
};

/// Whether `bytes` (16 of them) is a GameMaker number holding `value`, within
/// `tolerance` (0: the same double). A NaN or infinite double never is.
bool gameMakerRealMatches(const uint8_t* bytes, double value, double tolerance);

/// The addresses in [base, base+size) of `bytes` (8-byte aligned, counted
/// from `base`) of GameMaker numbers holding `value`. Appends to `out`, at
/// most `limit` in all.
void findGameMakerRealsIn(const uint8_t* bytes, size_t size, uintptr_t base, double value, double tolerance,
                          size_t limit, std::vector<uintptr_t>& out);

/// Every GameMaker number holding `value` in the game's writable memory,
/// read on several threads, sorted, at most `limit`. Empty for 0, which
/// any zeroed memory would match.
std::vector<uintptr_t> findGameMakerReals(ProcessHandle& proc, double value, double tolerance = 0.0,
                                          size_t limit = 100000);

/// Of `addresses`, the ones that still hold a GameMaker number equal to
/// `value` (the next scan after the value changed in the game).
std::vector<uintptr_t> refineGameMakerReals(ProcessHandle& proc, const std::vector<uintptr_t>& addresses,
                                            double value, double tolerance = 0.0);

} // namespace ce
