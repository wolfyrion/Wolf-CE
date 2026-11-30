#pragma once
/// "Change the look in the game, Wolf CE spots what changed": for any game,
/// whatever its engine. The user picks another hair colour or outfit in the
/// game; a snapshot of writable memory before and after gives the places
/// that changed, and each is read the way a look value is usually kept: a
/// colour of three or four floats from 0 to 1, a slider float, a small
/// index (a hairstyle number) or a byte colour. Then the usual narrowing:
/// changed again, nothing changed (drops timers and animation), changed back
/// to the first look (keeps the places whose value is the first one again).
///
/// Only reads; writes come from the user editing a candidate (writeLookValue).

#include "analysis/appearance.hpp"

#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <vector>

namespace ce {

class ProcessHandle;
class Snapshot;

/// One place that changed with the look.
struct LookChange {
    LookField field;          // address, type and shape; name "float slider", "index", "colour"...
    std::string first;        // the value at the start
    int changes = 0;          // "changed" steps it changed in
};

class LookChangeFinder {
public:
    explicit LookChangeFinder(ProcessHandle& proc, uint64_t snapshotBudget = uint64_t(1) << 30);
    ~LookChangeFinder();

    /// The look as it is now: a snapshot of writable memory. Starts over.
    std::expected<void, std::string> start();
    /// The user changed the look. The first time: every place that changed
    /// since start() and reads as a look value; after that, keeps the places
    /// that changed again. Returns how many are left.
    std::expected<size_t, std::string> changed();
    /// Nothing about the look changed: drops the places that changed anyway.
    /// Before the first change, it learns what moves on its own (8-byte
    /// words, at most kMaxNoise) and leaves it out of the first diff.
    std::expected<size_t, std::string> unchanged();
    /// The look is back as it was at start(): keeps the places holding their
    /// first value again.
    std::expected<size_t, std::string> changedBack();

    bool started() const { return baseline_ != nullptr || !places_.empty(); }
    size_t count() const { return places_.size(); }
    int steps() const { return steps_; }
    /// The game uses more memory than the snapshot holds: the part past the
    /// budget was not compared, and the look may be in it.
    bool snapshotCut() const { return cut_; }
    /// The places, likeliest first (colours, then changed most often), with
    /// their values read now; at most `limit`.
    std::vector<LookChange> candidates(size_t limit = 100) const;
    /// One sentence for the user: what to do next.
    std::string nextStep() const;

    /// Most places kept after the first diff (the rest are dropped, lowest
    /// addresses kept). A place takes 40 bytes.
    static constexpr size_t kMaxPlaces = 4'000'000;
    static constexpr size_t kMaxNoise = 16'000'000;

private:
    struct Place {
        uintptr_t address = 0;
        uint8_t first[16] = {}, last[16] = {};
        ValueType type = ValueType::Float;
        LookShape shape = LookShape::Scalar;
        uint8_t size = 4;
        uint8_t changes = 0;
    };
    std::expected<size_t, std::string> refine(int mode);
    bool readPlace(const Place& place, uint8_t* bytes) const;

    ProcessHandle& proc_;
    uint64_t budget_;
    std::unique_ptr<Snapshot> baseline_;
    std::vector<Place> places_;
    std::vector<uintptr_t> noise_;   // sorted 8-byte words that changed on their own
    int steps_ = 0;
    bool cut_ = false;
};

/// The places a change from `before` to `after` (the bytes at `base`) makes
/// look like look values: colours of three or four floats from 0 to 1,
/// floats from -10 to 10, 4-byte integers from 0 to 255 that changed, and
/// single bytes otherwise, except in a pointer that changed (an 8-byte
/// word holding a user-space address before and after). For tests and the finder.
struct LookPlaceGuess { uintptr_t address = 0; ValueType type = ValueType::Float; LookShape shape = LookShape::Scalar; size_t size = 4; };
std::vector<LookPlaceGuess> guessLookPlaces(uintptr_t base, const uint8_t* before, const uint8_t* after, size_t size,
                                            const std::vector<size_t>& changedOffsets);

} // namespace ce
