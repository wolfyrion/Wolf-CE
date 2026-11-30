#pragma once
/// A trainer made from a table: the cheats someone picked, in one .wce file.
/// Opened in Wolf CE (`wolfce --trainer`, or a double-click on the file), it
/// shows only those cheats with their hotkeys and attaches to the game when
/// it starts, so every kind of cheat works (scripts, pointers, freezes), and
/// scripts still ask before they run. A trainer is data for Wolf CE, never a
/// program to run; it can be signed (Ed25519) so whoever opens it sees who
/// made it and whether it changed since. Program trainers, for people without
/// Wolf CE, are core/trainer_pack.hpp.

#include "core/ct_file.hpp"
#include "core/signing.hpp"
#include "core/wce_file.hpp"

#include <string>
#include <vector>

namespace ce {

struct TrainerOptions {
    std::string title;                   // "Remnant"
    std::vector<int> cheats;             // the record ids picked (with everything under them)
    std::vector<std::string> programs;   // the game's programs; empty: the ones the cheats need
    std::string author;                  // the name a signature gives
};

struct TrainerPackage {
    CheatTable table;        // the picked cheats, their groups, the table's Lua and symbols
    WceExtras extras;        // trainer title, programs and author, the game version results
    std::string baseName;    // a safe file name from the title: "Remnant"
};

TrainerPackage makeTrainer(const CheatTable& table, const WceExtras& extras, const TrainerOptions& options);

/// Save the trainer as one .wce, signed when `key` is given.
bool saveTrainer(const std::string& path, const TrainerPackage& package, const sign::SecretKey* key,
                 std::string* error = nullptr);

/// Sign a table: the signature covers it as writeWce() writes it without one.
bool signWce(const CheatTable& table, WceExtras& extras, const sign::SecretKey& key, std::string* error = nullptr);

struct WceSignatureCheck {
    bool isSigned = false, valid = false;
    std::string fingerprint, author;
};
/// Whether a loaded .wce is signed, and whether it is unchanged since.
WceSignatureCheck checkWceSignature(const CheatTable& table, const WceExtras& extras);

/// A name for files: letters, digits, spaces and - _ . ( ) kept, others
/// become _, no leading dots; "Trainer" when nothing is left.
std::string safeFileName(const std::string& name);

} // namespace ce
