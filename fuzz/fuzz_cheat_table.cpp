// Cheat tables as Cheat Engine writes them (.CT XML), Wolf CE's older JSON
// tables and PINCE .pct sessions: all are untrusted input.
#include "core/ct_file.hpp"
#include "core/script_versions.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::string input = ce::fuzz::text(data, size);
    {
        ce::CheatTable table;
        (void)table.loadFromString(input);
        // The sections Wolf CE keeps beside Cheat Engine's own: scripts for
        // other game versions. What comes back is within the caps, and
        // writing it again gives the same.
        const auto versions = ce::tableScriptVersions(table);
        if (versions.size() > ce::kMaxVersionedRecords) __builtin_trap();
        for (const auto& record : versions)
            if (record.others.empty() || record.others.size() > ce::kMaxVersionsPerRecord || record.current.size() > 80) __builtin_trap();
        ce::setTableScriptVersions(table, versions);
        if (ce::tableScriptVersions(table).size() != versions.size()) __builtin_trap();
    }
    { ce::CheatTable table; (void)table.loadJsonFromString(input); }
    { ce::CheatTable table; (void)table.loadPinceFromString(input); }
    return 0;
}
