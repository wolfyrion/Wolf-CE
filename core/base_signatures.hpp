#pragma once
/// Self-repairing tables: the table remembers, beside each "game.exe"+offset
/// base its records use, a byte pattern of the game's own instruction that
/// reads that base (core/update_proof finds it). The records keep their
/// plain addresses, so the table stays an ordinary Cheat Engine table.
///
/// After a game update moves the base, Repair a Copy... finds the
/// instruction again by its pattern, reads where it points now, and moves
/// every record on that base to the new offset. The signatures are kept in
/// the table file as a <WolfCEBaseSignatures> section, which Cheat Engine
/// ignores.
#include "core/ct_file.hpp"
#include "core/table_repair.hpp"
#include "platform/process_api.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace ce {

struct BaseSignature {
    std::string module;          // "game.exe"
    uintptr_t offset = 0;        // the base, from the module's start, when remembered
    std::string pattern;         // the instruction that reads it, as an AOB unique in the module
    int fieldOffset = 0;         // where its disp32 starts in the instruction
    int instructionSize = 0;
    bool ripRelative = true;     // x86-64: the field is relative to the next instruction; x86: absolute
    int64_t adjust = 0;          // the base minus the place the instruction reads
};

/// The signatures saved in `table` (an empty list when it has none).
std::vector<BaseSignature> tableBaseSignatures(const CheatTable& table);

/// `table` with its signatures replaced by `signatures` (none: the section goes).
void setTableBaseSignatures(CheatTable& table, const std::vector<BaseSignature>& signatures);

struct RememberBasesResult {
    CheatTable table;                    // the table with its signatures
    std::vector<BaseSignature> added;    // new or renewed
    std::vector<std::string> skipped;    // one sentence per base it could not anchor
};

/// Signatures for every base the records of `table` use, read from the game
/// in `process` (which should be the version the table works with). Earlier
/// signatures of other bases are kept.
RememberBasesResult rememberBaseSignatures(ProcessHandle& process, const CheatTable& table);

/// Where the base of `signature` is in the game now: the module's start
/// plus the new offset, or 0 when the pattern finds nothing or more than
/// one place (then `why` says which).
uintptr_t locateBaseSignature(ProcessHandle& process, const BaseSignature& signature, std::string* why = nullptr);

/// Repair a Copy...: every record on a remembered base the game moved is
/// moved with it (listed in repair.changes as "signature"), and the
/// signature takes the new offset. A pattern the game no longer has is
/// listed in repair.needsHandFix.
void addSignatureRepairs(ProcessHandle& process, TableRepair& repair);

/// A report of rememberBaseSignatures as plain text.
std::string rememberBasesReport(const RememberBasesResult& result);

} // namespace ce
