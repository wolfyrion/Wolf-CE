#pragma once
/// Every broken pointer record of a table at once, after a game update.
///
/// A record "[[game.exe+1A0]+20]+8" whose chain no longer reads usually broke
/// because the update moved the game's static data, while the structure
/// offsets inside stayed. For each such record, findShiftedPointerPaths
/// (scanner/pointer_repair) proposes the same offsets from nearby static
/// slots. One update moves a module's data by the same amount for many
/// globals, so the records vote: the shift that the most records can take
/// with a plausible value at the end wins, and each record takes it when it
/// can. A record no shift fits is listed for a fix by hand.
///
/// Only the running game is read. The result is a copy of the table with
/// every change listed; the original stays as it is.
#include "core/ct_file.hpp"
#include "core/table_repair.hpp"
#include "platform/process_api.hpp"
#include "scanner/pointer_scanner.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace ce {

struct PointerRecordRepair {
    int recordId = 0;
    std::string description;
    PointerPath before, after;
    intptr_t shift = 0;          // the new base offset minus the old one
    size_t agreeing = 0;         // records repaired with the same shift (this one included)
    std::string valueNow;        // the record's value through the new path
};

struct PointerTableRepair {
    CheatTable table;                          // the copy
    std::vector<PointerRecordRepair> repaired;
    std::vector<std::string> notRepaired;      // one sentence per broken record left as it was
    size_t checked = 0;                        // pointer records looked at
};

/// The broken pointer records of `table`, repaired against the game in
/// `process`. A chain that still reads is left as it is.
PointerTableRepair repairPointerRecords(ProcessHandle& process, const CheatTable& table);

/// A record's pointer path: its module base and its offsets in the order
/// they are applied (CE's <Offsets> lists the last one first). Nothing for a
/// record that is not a module-based pointer.
std::optional<PointerPath> recordPointerPath(const CheatEntry& entry);

/// Whether the bytes at `address` could be a value of `type`: finite floats
/// of a game-like size, integers of a game-like size, readable text.
bool plausibleRecordValue(ProcessHandle& process, uintptr_t address, ValueType type);

/// A report of the repair as plain text, for review before saving.
std::string pointerRepairReport(const PointerTableRepair& repair);

/// Repair a Copy...: the broken pointer records of `repair.table` repaired
/// too, each listed in repair.changes ("pointer") or repair.needsHandFix.
void addPointerRepairs(ProcessHandle& process, TableRepair& repair);

} // namespace ce
