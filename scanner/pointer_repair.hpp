#pragma once
/// Pointer records after a game update: when a record's pointer path no longer
/// reads, the game's static base has usually moved while the structure offsets
/// inside stayed. This proposes paths with the record's own offsets from other
/// static slots of the same module near the old one, ranked so the likely
/// right one comes first. It only proposes: the table changes when the user
/// picks one.
///
/// Everything is resolved through PointerMap snapshots, without reading the
/// process: `current` is a map of the running (updated) game; `sessions` are
/// maps saved from earlier runs of the same version, each with the address the
/// value had then (savePointerMapWithTarget).

#include "scanner/pointer_scanner.hpp"

#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ce {

struct PointerRepairOptions {
    /// How far from the old base offset to look, in bytes, each way.
    uintptr_t window = uintptr_t(16) << 20;
    /// At most this many static slots are tried.
    size_t maxExamined = size_t(4) << 20;
    size_t maxCandidates = 25;
    /// Whether the address a candidate leads to holds a value that could be
    /// the record's (its type, a range, the value the user sees). Optional.
    std::function<bool(uintptr_t address)> plausible;
};

struct PointerRepairCandidate {
    PointerPath path;
    intptr_t baseShift = 0;      // new base offset minus the old one
    uintptr_t address = 0;       // where the path leads in `current`
    bool plausible = false;      // options.plausible said yes (false without one)
    size_t sessions = 0;         // saved sessions in which it led to that session's target
};

/// Candidate paths for `broken` (same module and offsets, another base offset),
/// most likely first: plausible ones, then those that held in more saved
/// sessions, then the smallest shift. Empty for a path without offsets (a
/// plain static address cannot be checked this way) or a module `current` lacks.
std::vector<PointerRepairCandidate>
findShiftedPointerPaths(const PointerMap& current, const PointerPath& broken,
                        const std::vector<std::pair<const PointerMap*, uintptr_t>>& sessions = {},
                        const PointerRepairOptions& options = {});

/// A pointer record's address as a path: "[[game.exe+1A0]+0x20]+8" (the form
/// PointerPath::toString and Cheat Engine write; a quoted module name, hex
/// with or without 0x, negative offsets). Nothing for an address that is not
/// a module-based pointer path (a plain address, a symbol, an expression).
std::optional<PointerPath> pointerPathFromExpression(const std::string& expression);

} // namespace ce
