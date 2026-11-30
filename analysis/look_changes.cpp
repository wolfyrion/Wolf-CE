#include "analysis/look_changes.hpp"

#include "platform/process_api.hpp"
#include "scanner/snapshot.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace ce {

namespace {

float floatAt(const uint8_t* bytes, size_t at) {
    float v;
    std::memcpy(&v, bytes + at, 4);
    return v;
}
uint32_t u32At(const uint8_t* bytes, size_t at) {
    uint32_t v;
    std::memcpy(&v, bytes + at, 4);
    return v;
}
bool unitFloat(float v) { return std::isfinite(v) && v >= 0.0f && v <= 1.0f && (v == 0.0f || v >= 1e-6f); }
bool sliderFloat(float v) {
    return std::isfinite(v) && v >= -10.0f && v <= 10.0f && (v == 0.0f || std::fabs(v) >= 1e-4f);
}

bool userPointer(const uint8_t* bytes, size_t at) {
    uint64_t v;
    std::memcpy(&v, bytes + at, 8);
    return v >= 0x10000 && v < 0x800000000000ull;
}

LookField fieldOf(uintptr_t address, ValueType type, LookShape shape) {
    LookField field;
    field.engine = "any";
    field.className = "changed memory";
    field.address = address;
    field.type = type;
    field.shape = shape;
    switch (shape) {
        case LookShape::Color: field.name = "colour (r, g, b, a)"; field.part = LookPart::Color; break;
        case LookShape::Vector: field.name = "colour (r, g, b) or vector"; field.part = LookPart::Color; break;
        default:
            field.name = type == ValueType::Float ? "slider (float)" : type == ValueType::Int32 ? "index (4 bytes)" : "byte";
            field.part = LookPart::Preset;
            break;
    }
    return field;
}

} // namespace

std::vector<LookPlaceGuess> guessLookPlaces(uintptr_t base, const uint8_t* before, const uint8_t* after, size_t size,
                                            const std::vector<size_t>& changedOffsets) {
    std::vector<LookPlaceGuess> out;
    size_t coveredUntil = 0;   // offsets below it belong to a guess already
    for (size_t offset : changedOffsets) {
        if (offset >= size || offset < coveredUntil) continue;
        const size_t aligned = offset & ~size_t(3);
        bool done = false;
        // A colour: three or four floats from 0 to 1 in a row, covering this byte.
        for (size_t back = 0; back <= 12 && !done; back += 4) {
            if (aligned < back) break;
            const size_t start = aligned - back;
            if (start < coveredUntil || start + 12 > size) continue;
            bool rgb = true;
            for (size_t i = 0; i < 3 && rgb; ++i)
                rgb = unitFloat(floatAt(before, start + i * 4)) && unitFloat(floatAt(after, start + i * 4));
            if (!rgb) continue;
            // Not three zeros that stayed (an unrelated byte in the fourth float).
            if (std::memcmp(before + start, after + start, 12) == 0 && back < 12) continue;
            const bool alpha = start + 16 <= size && unitFloat(floatAt(before, start + 12)) && unitFloat(floatAt(after, start + 12));
            if (!alpha && back == 12) continue;   // the byte is past r, g, b
            LookPlaceGuess guess{base + start, ValueType::Float, alpha ? LookShape::Color : LookShape::Vector, alpha ? 16u : 12u};
            out.push_back(guess);
            coveredUntil = start + guess.size;
            done = true;
        }
        if (done) continue;
        if (aligned + 4 <= size && aligned >= coveredUntil) {
            const float fb = floatAt(before, aligned), fa = floatAt(after, aligned);
            if (sliderFloat(fb) && sliderFloat(fa) && fb != fa) {
                out.push_back({base + aligned, ValueType::Float, LookShape::Scalar, 4});
                coveredUntil = aligned + 4;
                continue;
            }
            const uint32_t ib = u32At(before, aligned), ia = u32At(after, aligned);
            if (ib <= 255 && ia <= 255 && ib != ia) {
                out.push_back({base + aligned, ValueType::Int32, LookShape::Scalar, 4});
                coveredUntil = aligned + 4;
                continue;
            }
        }
        const size_t word = offset & ~size_t(7);
        if (word + 8 <= size && userPointer(before, word) && userPointer(after, word)) {
            coveredUntil = word + 8;   // a pointer that moved: not the look
            continue;
        }
        out.push_back({base + offset, ValueType::Byte, LookShape::Scalar, 1});
        coveredUntil = offset + 1;
    }
    return out;
}

LookChangeFinder::LookChangeFinder(ProcessHandle& proc, uint64_t snapshotBudget) : proc_(proc), budget_(snapshotBudget) {}
LookChangeFinder::~LookChangeFinder() = default;

std::expected<void, std::string> LookChangeFinder::start() {
    places_.clear();
    noise_.clear();
    steps_ = 0;
    // A game's look is in memory it has used: only resident pages, so huge
    // reservations (a sanitizer's shadow, a JIT's heap) do not use up the budget.
    baseline_ = std::make_unique<Snapshot>(Snapshot::captureResident(proc_, budget_));
    cut_ = baseline_->truncated();
    if (baseline_->regionCount() == 0) {
        baseline_.reset();
        return std::unexpected("no writable memory could be read in this process");
    }
    return {};
}

bool LookChangeFinder::readPlace(const Place& place, uint8_t* bytes) const {
    auto got = proc_.read(place.address, bytes, place.size);
    return got && *got == place.size;
}

std::expected<size_t, std::string> LookChangeFinder::changed() {
    if (!baseline_ && places_.empty()) return std::unexpected("start first, with the look as it is now");
    if (!baseline_) return refine(0);
    const Snapshot later = baseline_->recapture(proc_);
    const auto& before = baseline_->regions();
    std::vector<size_t> offsets;
    for (const auto& now : later.regions()) {
        if (places_.size() >= kMaxPlaces) break;
        auto it = std::find_if(before.begin(), before.end(), [&](const SnapshotRegion& r) {
            return now.base >= r.base && now.base < r.base + r.bytes.size();
        });
        if (it == before.end()) continue;
        const size_t shift = static_cast<size_t>(now.base - it->base);
        const size_t size = std::min(now.bytes.size(), it->bytes.size() - shift);
        const uint8_t* a = it->bytes.data() + shift;
        const uint8_t* b = now.bytes.data();
        offsets.clear();
        for (size_t i = 0; i < size;) {
            // Equal 64-byte blocks are skipped whole.
            if (i + 64 <= size && std::memcmp(a + i, b + i, 64) == 0) { i += 64; continue; }
            if (a[i] != b[i] && !std::binary_search(noise_.begin(), noise_.end(), (now.base + i) & ~uint64_t(7)))
                offsets.push_back(i);
            ++i;
        }
        if (offsets.empty()) continue;
        for (const auto& guess : guessLookPlaces(now.base, a, b, size, offsets)) {
            Place place;
            place.address = guess.address;
            place.type = guess.type;
            place.shape = guess.shape;
            const size_t at = static_cast<size_t>(guess.address - now.base);
            place.size = static_cast<uint8_t>(guess.size);
            std::memcpy(place.first, a + at, guess.size);
            std::memcpy(place.last, b + at, guess.size);
            place.changes = 1;
            places_.push_back(std::move(place));
            if (places_.size() >= kMaxPlaces) break;
        }
    }
    baseline_.reset();
    noise_.clear();
    noise_.shrink_to_fit();
    ++steps_;
    return places_.size();
}

std::expected<size_t, std::string> LookChangeFinder::unchanged() {
    if (baseline_) {
        // Nothing changed since start: what moved on its own (timers,
        // animation, the renderer) is noise, left out of the first diff;
        // the memory now is the new baseline.
        Snapshot now = baseline_->recapture(proc_);
        const auto& before = baseline_->regions();
        for (const auto& region : now.regions()) {
            auto it = std::find_if(before.begin(), before.end(), [&](const SnapshotRegion& r) {
                return region.base >= r.base && region.base < r.base + r.bytes.size();
            });
            if (it == before.end()) continue;
            const size_t shift = static_cast<size_t>(region.base - it->base);
            const size_t size = std::min(region.bytes.size(), it->bytes.size() - shift);
            for (size_t i = 0; i + 8 <= size && noise_.size() < kMaxNoise; i += 8)
                if (std::memcmp(it->bytes.data() + shift + i, region.bytes.data() + i, 8) != 0)
                    noise_.push_back(region.base + i);
        }
        std::sort(noise_.begin(), noise_.end());
        noise_.erase(std::unique(noise_.begin(), noise_.end()), noise_.end());
        baseline_ = std::make_unique<Snapshot>(std::move(now));
        ++steps_;
        return size_t(0);
    }
    if (places_.empty()) return std::unexpected("start first, with the look as it is now");
    return refine(1);
}

std::expected<size_t, std::string> LookChangeFinder::changedBack() {
    if (baseline_ || places_.empty()) return std::unexpected("change the look first (and tell Wolf CE it changed)");
    return refine(2);
}

std::expected<size_t, std::string> LookChangeFinder::refine(int mode) {
    std::vector<Place> kept;
    uint8_t now[16];
    for (auto& place : places_) {
        if (!readPlace(place, now)) continue;
        const bool same = std::memcmp(now, place.last, place.size) == 0;
        const bool keep = mode == 0 ? !same : mode == 1 ? same : std::memcmp(now, place.first, place.size) == 0;
        if (!keep) continue;
        if (mode == 0 && place.changes < 255) ++place.changes;
        std::memcpy(place.last, now, place.size);
        kept.push_back(place);
    }
    places_ = std::move(kept);
    ++steps_;
    return places_.size();
}

std::vector<LookChange> LookChangeFinder::candidates(size_t limit) const {
    std::vector<std::pair<int, size_t>> ranked;
    for (size_t i = 0; i < places_.size(); ++i) {
        const auto& p = places_[i];
        int score = p.shape == LookShape::Color ? 50 : p.shape == LookShape::Vector ? 40
                  : p.type == ValueType::Float ? 25 : p.type == ValueType::Int32 ? 20 : 5;
        score += p.changes * 10;
        ranked.emplace_back(score, i);
    }
    std::stable_sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    std::vector<LookChange> out;
    uint8_t now[16];
    for (const auto& [score, index] : ranked) {
        if (out.size() >= limit) break;
        const auto& place = places_[index];
        LookChange change;
        change.field = fieldOf(place.address, place.type, place.shape);
        change.field.score = score;
        change.changes = place.changes;
        if (auto first = formatLookBytes(change.field, place.first, place.size)) change.first = *first;
        if (readPlace(place, now)) {
            if (auto value = formatLookBytes(change.field, now, place.size)) change.field.value = *value;
        } else {
            change.field.value = "?";
        }
        out.push_back(std::move(change));
    }
    return out;
}

std::string LookChangeFinder::nextStep() const {
    // After a step that left nothing, started() is false too: say that
    // nothing is left, not how to begin.
    if (!started() && steps_ == 0) return "Open the game's character screen, then click Start.";
    if (baseline_)
        return "Wait a moment without touching anything and click Nothing Changed (it learns what moves on its own), "
               "then change one thing about the look in the game (another hair colour) and click Changed.";
    if (places_.empty() && cut_)
        return "Nothing is left. This game uses more memory than was compared (" + std::to_string(budget_ >> 20) +
               " MiB of it), so the look may be in the part left out.";
    if (places_.empty()) return "Nothing is left. Start again, and change only the look between the steps.";
    if (places_.size() > 50)
        return "Change the same thing again and click Changed, or wait without changing anything and click Nothing "
               "Changed, until a few places are left.";
    return "A few places are left: set the look back as it was and click Changed Back, or edit a value to see what it does.";
}

} // namespace ce
