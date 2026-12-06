#include "core/pointer_table_repair.hpp"
#include "core/base_signatures.hpp"

#include "core/value_io.hpp"
#include "scanner/pointer_repair.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <sstream>

namespace ce {

namespace {
std::string hexText(uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%llX", static_cast<unsigned long long>(value));
    return buffer;
}

std::string shiftText(intptr_t shift) {
    return (shift < 0 ? "-0x" : "+0x") + hexText(static_cast<uint64_t>(shift < 0 ? -shift : shift));
}
} // namespace

std::optional<PointerPath> recordPointerPath(const CheatEntry& entry) {
    if (entry.offsets.empty() || entry.isGroup || !entry.autoAsmScript.empty()) return std::nullopt;
    auto trim = [](std::string text) {
        const auto first = text.find_first_not_of(" \t"), last = text.find_last_not_of(" \t");
        return first == std::string::npos ? std::string() : text.substr(first, last - first + 1);
    };
    const std::string text = trim(entry.addressString);
    const size_t plus = text.rfind('+');
    if (plus == std::string::npos || plus == 0 || plus + 1 >= text.size()) return std::nullopt;
    std::string module = trim(text.substr(0, plus)), number = trim(text.substr(plus + 1));
    if (module.size() >= 2 && module.front() == '"' && module.back() == '"') module = module.substr(1, module.size() - 2);
    if (module.empty() || module.find_first_of("[]\"()*") != std::string::npos) return std::nullopt;
    if (number.size() > 2 && number[0] == '0' && (number[1] == 'x' || number[1] == 'X')) number = number.substr(2);
    if (number.empty() || number.size() > 16 ||
        !std::all_of(number.begin(), number.end(), [](unsigned char c) { return std::isxdigit(c); }))
        return std::nullopt;
    PointerPath path;
    path.module = module;
    path.moduleBase = 0;
    path.baseOffset = static_cast<uintptr_t>(std::stoull(number, nullptr, 16));
    for (auto it = entry.offsets.rbegin(); it != entry.offsets.rend(); ++it) {   // CE lists the last one first
        if (*it < INT32_MIN || *it > INT32_MAX) return std::nullopt;
        path.offsets.push_back(static_cast<int32_t>(*it));
    }
    return path;
}

bool plausibleRecordValue(ProcessHandle& process, uintptr_t address, ValueType type) {
    uint8_t bytes[8] = {};
    auto read = process.read(address, bytes, sizeof(bytes));
    if (!read || *read < 4) return false;
    switch (type) {
        case ValueType::Float: {
            float v;
            std::memcpy(&v, bytes, 4);
            return std::isfinite(v) && (v == 0.0f || (std::fabs(v) > 1e-6f && std::fabs(v) < 1e7f));
        }
        case ValueType::Double: {
            if (*read < 8) return false;
            double v;
            std::memcpy(&v, bytes, 8);
            return std::isfinite(v) && (v == 0.0 || (std::fabs(v) > 1e-9 && std::fabs(v) < 1e12));
        }
        case ValueType::Int32: {
            int32_t v;
            std::memcpy(&v, bytes, 4);
            return v > -100000000 && v < 1000000000;
        }
        case ValueType::Int64: {
            if (*read < 8) return false;
            int64_t v;
            std::memcpy(&v, bytes, 8);
            return v > -(int64_t(1) << 40) && v < (int64_t(1) << 40);
        }
        case ValueType::String: return std::isprint(bytes[0]) != 0;
        case ValueType::UnicodeString: return std::isprint(bytes[0]) != 0 && bytes[1] == 0;
        default: return true;   // a byte, a short or a pointer: any value can be right
    }
}

PointerTableRepair repairPointerRecords(ProcessHandle& process, const CheatTable& table) {
    PointerTableRepair result;
    result.table = table;
    const auto modules = process.modules();
    struct Broken { size_t index; PointerPath path; std::vector<PointerRepairCandidate> candidates; };
    std::vector<Broken> broken;
    for (size_t i = 0; i < table.entries.size(); ++i) {
        auto path = recordPointerPath(table.entries[i]);
        if (!path) continue;
        ++result.checked;
        if (PointerScanner::dereference(process, modules, *path)) continue;   // still reads
        broken.push_back({i, *path, {}});
    }
    if (broken.empty()) return result;

    // The pointer map needs the game's pointer width and byte order; a
    // machine Wolf CE does not know leaves the records as they are.
    const size_t width = process.pointerWidth();
    if ((width != 4 && width != 8) || process.byteOrder() == ByteOrder::Unknown) {
        for (const auto& each : broken) {
            const CheatEntry& entry = table.entries[each.index];
            const std::string where = entry.description.empty() ? "record " + std::to_string(entry.id) : entry.description;
            result.notRepaired.push_back(where + ": the game's pointer size and byte order are not known, so its pointers cannot be searched");
        }
        return result;
    }

    // One map of the game's pointers for every record.
    PointerScanConfig config;
    const PointerMap map = buildPointerMap(process, config);
    std::map<std::pair<std::string, intptr_t>, std::set<size_t>> votes;   // (module, shift) -> records
    for (size_t b = 0; b < broken.size(); ++b) {
        const ValueType type = table.entries[broken[b].index].type;
        PointerRepairOptions options;
        options.plausible = [&process, type](uintptr_t address) { return plausibleRecordValue(process, address, type); };
        broken[b].candidates = findShiftedPointerPaths(map, broken[b].path, {}, options);
        for (const auto& candidate : broken[b].candidates)
            if (candidate.plausible) votes[{broken[b].path.module, candidate.baseShift}].insert(b);
    }

    for (size_t b = 0; b < broken.size(); ++b) {
        const CheatEntry& entry = table.entries[broken[b].index];
        const std::string where = entry.description.empty() ? "record " + std::to_string(entry.id) : entry.description;
        // The plausible candidate whose shift the most records share; then the smallest shift.
        const PointerRepairCandidate* best = nullptr;
        size_t bestVotes = 0;
        for (const auto& candidate : broken[b].candidates) {
            if (!candidate.plausible) continue;
            const size_t n = votes[{broken[b].path.module, candidate.baseShift}].size();
            const auto magnitude = [](intptr_t s) { return s < 0 ? -s : s; };
            if (!best || n > bestVotes || (n == bestVotes && magnitude(candidate.baseShift) < magnitude(best->baseShift))) {
                best = &candidate;
                bestVotes = n;
            }
        }
        // Several broken records and this one shares no shift: too uncertain.
        if (!best || (broken.size() > 1 && bestVotes < 2)) {
            result.notRepaired.push_back(where + " (" + broken[b].path.toString() + "): " +
                                         (best ? "no shift it fits is shared by another record; find it by hand"
                                               : "no nearby static slot leads to a plausible value"));
            continue;
        }
        PointerRecordRepair repair;
        repair.recordId = entry.id;
        repair.description = where;
        repair.before = broken[b].path;
        repair.after = best->path;
        repair.shift = best->baseShift;
        repair.agreeing = bestVotes;
        if (auto value = readTypedValue(process, best->address, entry.type)) repair.valueNow = *value;
        CheatEntry& changed = result.table.entries[broken[b].index];
        const bool quoted = !changed.addressString.empty() && changed.addressString.find('"') != std::string::npos;
        changed.addressString = (quoted ? "\"" + best->path.module + "\"" : best->path.module) + "+" + hexText(best->path.baseOffset);
        result.repaired.push_back(repair);
    }
    return result;
}

std::string pointerRepairReport(const PointerTableRepair& repair) {
    std::ostringstream out;
    if (repair.repaired.empty() && repair.notRepaired.empty()) {
        out << "Every pointer record reads (" << repair.checked << " checked).\n";
        return out.str();
    }
    out << repair.repaired.size() << " pointer record(s) repaired, " << repair.notRepaired.size()
        << " left as they were, of " << repair.checked << " checked.\n";
    for (const auto& r : repair.repaired) {
        out << "\n" << r.description << "\n  " << r.before.toString() << "\n  -> " << r.after.toString() << "  (base moved "
            << shiftText(r.shift) << ", as for " << r.agreeing << " record(s))";
        if (!r.valueNow.empty()) out << ", value now " << r.valueNow;
        out << "\n";
    }
    if (!repair.notRepaired.empty()) {
        out << "\nNot repaired:\n";
        for (const auto& s : repair.notRepaired) out << "  " << s << "\n";
    }
    return out.str();
}

void addPointerRepairs(ProcessHandle& process, TableRepair& repair) {
    // Bases the table remembered a signature for move with the game's code
    // first; the pointer records still broken after that are voted on below.
    addSignatureRepairs(process, repair);
    auto pointers = repairPointerRecords(process, repair.table);
    repair.table = std::move(pointers.table);
    for (const auto& r : pointers.repaired) {
        std::string after = r.after.toString() + "  (base moved " + shiftText(r.shift) + ", as for " +
                            std::to_string(r.agreeing) + " record(s)";
        if (!r.valueNow.empty()) after += ", value now " + r.valueNow;
        repair.changes.push_back({r.recordId, r.description, "pointer", r.description, r.before.toString(), after + ")"});
    }
    for (const auto& s : pointers.notRepaired) repair.needsHandFix.push_back(s);
}

} // namespace ce
