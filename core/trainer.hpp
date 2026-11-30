#pragma once
/// A standalone trainer program made from a cheat table: one C program,
/// compiled with gcc, that needs nothing else at run time. It finds the game
/// by its program name (and waits for it, also after a restart), and does what
/// a small program can do without Wolf CE's assembler and Lua:
/// - value records kept at their value: a plain address, module+offset, or a
///   pointer path (offsets, or "[[game.exe+1C]+8]+10"), resolved in the game
///   each time with the game's own pointer size;
/// - byte patches: an Auto Assembler script made only of aobscan or
///   aobscanmodule, labels and db or nop lines. The game's bytes are saved
///   before the patch and put back when the cheat goes off or the trainer ends.
/// Hotkeys work while the game has focus when the keyboard devices can be read
/// (/dev/input, the "input" group), and always in the trainer's terminal.
/// Anything else (scripts with instructions, Lua, symbols a script registers)
/// is left out; support() says which cheats and why. Text from the table only
/// reaches the C source as escaped strings or numbers the generator prints.
/// For a trainer that runs every kind of cheat, see core/trainer_export.hpp.

#include "core/ct_file.hpp"
#include "core/trainer_plan.hpp"
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ce {

struct TrainerProgramOptions {
    std::string title;                   // shown in the trainer; empty: the table's game name
    std::vector<std::string> programs;   // the game's programs; empty: from the cheats, else the game name
};

/// What a standalone trainer program does with one record.
struct TrainerCheatSupport {
    enum class Kind { Freeze, Patch, Unsupported };
    int recordId = 0;
    std::string name;
    Kind kind = Kind::Unsupported;
    std::string reason;   // for Unsupported: why, as a sentence ending in a full stop
};

struct TrainerCheatPlan {
    TrainerCheatSupport support;
    std::string hotkey;                 // as the table writes it ("Ctrl+F1")
    std::optional<TrainerKey> key;      // the same as a key code, when it has one
    std::optional<TrainerFreeze> freeze;
    std::optional<TrainerPatch> patch;
};

/// Every record that is not a group, in table order; Unsupported ones say why.
std::vector<TrainerCheatPlan> planTrainerCheats(const CheatTable& table);

/// The game's programs: `given`, else what the cheats name (a Windows .exe
/// first), else the table's game name.
std::vector<std::string> trainerPrograms(const CheatTable& table, const std::vector<std::string>& given);

class TrainerGenerator {
public:
    /// Every record that is not a group: what the program does with it.
    std::vector<TrainerCheatSupport> support(const CheatTable& table) const;

    /// The trainer's C source.
    std::string generateSource(const CheatTable& table, const TrainerProgramOptions& options = {}) const;

    /// Generate and compile a trainer binary.
    /// Returns empty string on success, error message on failure.
    std::string generateBinary(const CheatTable& table, const std::string& outputPath,
                               const TrainerProgramOptions& options = {}) const;
};

} // namespace ce
