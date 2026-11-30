#include "core/value_finder.hpp"

#include "core/value_io.hpp"

#include <cmath>
#include <cstdio>

namespace ce {

namespace {
ScanConfig baseConfig() {
    ScanConfig config;
    config.valueType = ValueType::All;
    config.alignment = 4;   // game values are aligned; 1-byte steps would find every byte of memory
    config.writableMatch = ProtMatch::Yes;
    return config;
}

std::string hex(uintptr_t address) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(address));
    return buffer;
}

const char* typeWord(ValueType type) {
    switch (type) {
        case ValueType::Float: return "a float";
        case ValueType::Double: return "a double";
        case ValueType::Int64: return "an 8-byte integer";
        case ValueType::Int16: return "a 2-byte integer";
        case ValueType::Byte: return "a byte";
        default: return "a 4-byte integer";
    }
}
} // namespace

ValueType likelyValueType(uint8_t bits) {
    // Bits 0..5: Byte, Int16, Int32, Int64, Float, Double (ScanResult).
    if (bits & (1u << 2)) return ValueType::Int32;
    if (bits & (1u << 4)) return ValueType::Float;
    if (bits & (1u << 5)) return ValueType::Double;
    if (bits & (1u << 3)) return ValueType::Int64;
    if (bits & (1u << 1)) return ValueType::Int16;
    if (bits & 1u) return ValueType::Byte;
    return ValueType::Int32;
}

ValueFinder::ValueFinder(ProcessHandle& process) : process_(process) {}
ValueFinder::~ValueFinder() = default;

size_t ValueFinder::count() const { return result_ ? result_->count() : 0; }

std::expected<size_t, std::string> ValueFinder::start(const std::string& seen) {
    ScanConfig config = baseConfig();
    if (seen.empty()) {
        config.compareType = ScanCompare::Unknown;
    } else {
        config.compareType = ScanCompare::Exact;
        if (!config.parseAllValues(seen)) return std::unexpected("\"" + seen + "\" is not a number");
        // A float the game rounds for display (99.6 shown as 100) still matches.
        if (seen.find('.') == std::string::npos) config.roundingType = 2;   // truncated
    }
    auto scanned = std::make_unique<ScanResult>(scanner_.firstScan(process_, config));
    if (scanned->hasWriteError()) return std::unexpected("the results could not be stored: " + scanned->writeErrorReason());
    previous_.reset();
    result_ = std::move(scanned);
    steps_ = 1;
    return result_->count();
}

std::expected<size_t, std::string> ValueFinder::next(ScanConfig config) {
    if (!result_) return std::unexpected(std::string("start with the value you see first"));
    auto narrowed = std::make_unique<ScanResult>(scanner_.nextScan(process_, config, *result_));
    if (narrowed->hasWriteError()) return std::unexpected("the results could not be stored: " + narrowed->writeErrorReason());
    previous_ = std::move(result_);
    result_ = std::move(narrowed);
    ++steps_;
    return result_->count();
}

std::expected<size_t, std::string> ValueFinder::refine(const std::string& seenNow) {
    ScanConfig config = baseConfig();
    config.compareType = ScanCompare::Exact;
    if (!config.parseAllValues(seenNow)) return std::unexpected("\"" + seenNow + "\" is not a number");
    if (seenNow.find('.') == std::string::npos) config.roundingType = 2;
    return next(config);
}

std::expected<size_t, std::string> ValueFinder::refine(ScanCompare change) {
    if (change != ScanCompare::Increased && change != ScanCompare::Decreased && change != ScanCompare::Unchanged &&
        change != ScanCompare::Changed)
        return std::unexpected(std::string("a change is increased, decreased, unchanged or changed"));
    ScanConfig config = baseConfig();
    config.compareType = change;
    return next(config);
}

bool ValueFinder::undo() {
    if (!previous_) return false;
    result_ = std::move(previous_);
    --steps_;
    return true;
}

std::vector<FoundValue> ValueFinder::candidates(size_t limit) const {
    std::vector<FoundValue> out;
    if (!result_) return out;
    const bool typed = result_->hasAllTypeCandidates();
    for (size_t i = 0; i < result_->count() && out.size() < limit; ++i) {
        FoundValue found;
        found.address = result_->address(i);
        found.type = typed ? likelyValueType(result_->allTypeCandidates(i)) : ValueType::Int32;
        auto value = readTypedValue(process_, found.address, found.type);
        found.value = value ? *value : "??";
        out.push_back(std::move(found));
    }
    return out;
}

std::string ValueFinder::nextStep() const {
    if (!result_) return "Type the value you see in the game (or leave it empty if the game shows none), then search.";
    const size_t n = result_->count();
    if (n == 0)
        return steps_ > 1 ? "Nothing is left. Undo the last step and check the value you typed; a game may show a "
                            "value rounded or scaled (a bar instead of a number): then start with an unknown value."
                          : "Nothing matched. Check the number; if the game shows a bar instead, start with an unknown value.";
    if (n == 1) {
        const auto found = candidates(1);
        return "Found it: " + std::string(typeWord(found.front().type)) + " at " + hex(found.front().address) +
               ". Add it to the table.";
    }
    if (n <= 12)
        return std::to_string(n) + " places left. Change the value once more in the game, or watch which one follows "
               "it and add that one.";
    return std::to_string(n) + " places hold it. Change it in the game (take a hit, spend some gold), then type the "
           "new value, or say whether it went up or down.";
}

} // namespace ce
