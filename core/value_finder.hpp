#pragma once
/// Find a value the way people describe it: "my health is 100", then "now
/// it is 85", or "it went down", until a few places are left. The type need
/// not be known: the scans check every numeric type at once (integers of 2,
/// 4 and 8 bytes, float, double, and bytes for small values) and keep, per
/// place, only the types that matched every step. Each candidate is shown as
/// its most likely type: a 4-byte integer, then float, double, 8-byte, 2-byte
/// and byte.
///
/// Used by the agent tool hunt_value, so a guided
/// search needs neither Cheat Engine habits nor a language model. Only reads.
#include "core/types.hpp"
#include "platform/process_api.hpp"
#include "scanner/memory_scanner.hpp"

#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <vector>

namespace ce {

struct FoundValue {
    uintptr_t address = 0;
    ValueType type = ValueType::Int32;   // its most likely type
    std::string value;                   // read now, as the address list shows it
};

class ValueFinder {
public:
    explicit ValueFinder(ProcessHandle& process);
    ~ValueFinder();

    /// The value the user sees now ("100", "12.5"), or empty when unknown.
    /// Starts over. Returns the number of places.
    std::expected<size_t, std::string> start(const std::string& seen);
    /// The value now, after the user changed it in the game.
    std::expected<size_t, std::string> refine(const std::string& seenNow);
    /// How it changed when the number is not shown: Increased, Decreased,
    /// Unchanged or Changed.
    std::expected<size_t, std::string> refine(ScanCompare change);
    /// Back to the places before the last step. False when there is none.
    bool undo();

    bool started() const { return result_ != nullptr; }
    size_t count() const;
    int steps() const { return steps_; }
    /// The places, at most `limit`, with their values read now.
    std::vector<FoundValue> candidates(size_t limit = 20) const;
    /// One sentence for the user: what to do next.
    std::string nextStep() const;

private:
    std::expected<size_t, std::string> next(ScanConfig config);

    ProcessHandle& process_;
    MemoryScanner scanner_;
    std::unique_ptr<ScanResult> result_, previous_;
    int steps_ = 0;
};

/// The most likely type among the bits of ScanResult::allTypeCandidates.
ValueType likelyValueType(uint8_t candidateBits);

} // namespace ce
