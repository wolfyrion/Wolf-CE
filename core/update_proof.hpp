#pragma once
/// Update-proof copies of tables: records whose base is a fixed place in a
/// module ("game.exe"+1A2B3C) stop working when an update moves that place.
/// For each such base this finds the game's own code that reads it, makes a
/// byte pattern of that instruction (unique in the module, relocatable bytes
/// wildcarded), and adds one Auto Assembler record whose Lua finds the
/// instruction by its pattern and registers a symbol at the place it reads.
/// The records then use the symbol, so after an update the table finds the
/// base again by itself, as long as that instruction's bytes stay the same.
///
/// Only the running game is read, and the original table is not changed:
/// the result is a copy, with every change listed for review.
#include "core/ct_file.hpp"
#include "platform/process_api.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ce {

/// "game.exe"+1A2B, game.exe+0x1A2B, game+10: a name and a hex offset, or
/// nothing for any other address (a plain number, a pointer expression). The
/// name may still be a symbol; only a module loaded in the game is used.
struct ModuleBase {
    std::string module;
    uintptr_t offset = 0;
};
std::optional<ModuleBase> parseModuleBase(const std::string& addressText);

struct UpdateProofAnchor {
    std::string module;          // "game.exe"
    uintptr_t offset = 0;        // the base, from the module's start
    std::string symbol;          // "wolf_game_1A2B", what the records use now
    std::string pattern;         // the instruction that reads the base, as an AOB
    uintptr_t instruction = 0;   // where that instruction is in this run
    uintptr_t instructionOffset = 0;   // and from the module's start
    int fieldOffset = 0;         // where its disp32 starts in it
    int instructionSize = 0;
    bool ripRelative = true;     // x86-64: the field is relative; x86: absolute
    int64_t adjust = 0;          // the base minus the place the instruction reads
    std::vector<int> recordIds;  // the records changed to use the symbol
};

struct UpdateProofResult {
    CheatTable table;                          // the copy; empty `anchors`: nothing changed
    std::vector<UpdateProofAnchor> anchors;
    int scriptRecordId = 0;                    // the added Auto Assembler record
    std::vector<std::string> skipped;          // one sentence per base it could not anchor
};

/// For each "module"+offset base the records of `table` use (scripts left
/// out), the game's instruction that reads it and a pattern unique in the
/// module that finds that instruction. A base it cannot anchor gets one
/// sentence in `skipped`.
std::vector<UpdateProofAnchor> findBaseAnchors(ProcessHandle& process, const CheatTable& table,
                                               std::vector<std::string>& skipped);

/// The update-proof copy of `table` for the game in `process`.
UpdateProofResult makeUpdateProof(ProcessHandle& process, const CheatTable& table);

/// The [ENABLE]/[DISABLE] script that finds and registers every anchor.
std::string updateProofScript(const std::vector<UpdateProofAnchor>& anchors);

/// A report of the result as plain text, for review before saving.
std::string updateProofReport(const UpdateProofResult& result);

} // namespace ce
