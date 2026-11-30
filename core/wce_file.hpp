#pragma once
/// Wolf CE's own table format (.wce): one JSON file with the cheats as a tree,
/// readable names, the programs each cheat needs, and Wolf CE's own data
/// (favorites, the source page, presets). Everything Cheat Engine writes that
/// the CheatTable model keeps as raw text stays under "ce" keys, so a .CT
/// converts to .wce and back without losing anything. See docs/WCE_FORMAT.md.

#include "core/ct_file.hpp"

#include <string>
#include <vector>

namespace ce {

/// A named set of cheats to turn on (and values to set) together.
struct WcePreset {
    std::string name;
    std::vector<int> on;                                  // record ids
    std::vector<std::pair<int, std::string>> values;      // record id, value
};

/// The table checked against one version of a game (core/game_build.hpp).
struct WceGameCheck {
    std::string program, build, checked;   // the game's program, its build id, when
    int patterns = 0;                       // patterns checked
    std::vector<std::string> broken, wrongRestore;
    std::string version;                    // "version 2.7.2.0, built 2024-06-20" where the program says so
};

/// A table exported as a trainer (core/trainer_export.hpp): opened with
/// `wolfce --trainer`, it shows only its cheats and waits for its game.
struct WceTrainer {
    std::string title;                   // empty: not a trainer
    std::vector<std::string> programs;   // the game's program names, to attach to
    std::string author;                  // the name the signer gives
};

/// An Ed25519 signature over the table as Wolf CE writes it without the
/// signature (core/trainer_export.hpp checks it). Hex; empty: not signed.
struct WceSignature {
    std::string key, signature;
};

/// What a .wce holds besides the CheatTable model.
struct WceExtras {
    WceTrainer trainer;
    WceSignature signature;
    std::vector<WceGameCheck> checks;
    std::vector<int> favorites;
    std::string source;                // the table's source page (update checks)
    std::vector<WcePreset> presets;
};

constexpr int kWceVersion = 1;

/// The game programs a record needs: modules its scripts search
/// (aobscanmodule) or name (module+offset), and the module of its address.
/// Sorted, without repeats; lower case is kept as written.
std::vector<std::string> recordModules(const CheatEntry& entry);
/// Whether the record's script is an action, not a switch: its [ENABLE] part
/// turns the record off again by itself (`memrec.Active = false`, usually
/// from a timer, or by handing `memrec` to a helper function) and its
/// [DISABLE] part does nothing. "Echoes = 999,999,999"
/// runs once; shown as a switch it only seemed to refuse to stay on.
bool recordRunsOnce(const CheatEntry& entry);
/// Whether the script's [DISABLE] part is empty (blank lines and comments).
bool recordHasNothingToUndo(const CheatEntry& entry);

/// The table as .wce text (pretty-printed JSON). False when a record holds
/// data that cannot be written (a value type a record cannot have).
bool writeWce(const CheatTable& table, const WceExtras& extras, std::string& out, std::string* error = nullptr);
bool saveWce(const std::string& path, const CheatTable& table, const WceExtras& extras, std::string* error = nullptr);

/// Read .wce text. Nothing is changed on failure; `error` says why.
bool readWce(const std::string& text, CheatTable& table, WceExtras& extras, std::string* error = nullptr);
bool loadWce(const std::string& path, CheatTable& table, WceExtras& extras, std::string* error = nullptr);

/// Whether the text is a .wce document (its "format" is "wolfce-table").
bool looksLikeWce(const std::string& head);

} // namespace ce
