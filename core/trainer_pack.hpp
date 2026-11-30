#pragma once
/// Program trainers built from the official runner (core/trainer_data.hpp):
/// packing one from a table, and checking one before it is run.

#include "core/ct_file.hpp"
#include "core/signing.hpp"
#include "core/trainer.hpp"
#include "core/trainer_data.hpp"

#include <optional>
#include <string>
#include <vector>

namespace ce {

struct TrainerPackOptions {
    std::string title, author;
    std::vector<std::string> programs;   // empty: from the cheats (trainerPrograms)
    std::vector<int> cheats;             // record ids; empty: every cheat a program can do
    std::string made, wolfce;            // date and Wolf CE version written into the data
};

/// The cheats a runner can do, as data; `leftOut` gets the others with why.
TrainerData makeTrainerData(const CheatTable& table, const TrainerPackOptions& options,
                            std::vector<TrainerCheatSupport>* leftOut = nullptr);

/// The runner, the data and the footer in one executable file, signed when
/// `key` is given.
bool packTrainerProgram(const std::string& runnerPath, const TrainerData& data, const sign::SecretKey* key,
                        const std::string& outPath, std::string* error = nullptr);

struct TrainerCheck {
    bool isTrainer = false;        // a footer and data in the runner's format
    std::string problem;           // why it is not one, or what is wrong
    TrainerData data;
    bool isSigned = false, signatureValid = false;
    std::string fingerprint;       // the signing key's
    std::string runnerSha256;
    enum class Runner { Same, Different, NoneHere } runner = Runner::NoneHere;
};

/// Read a trainer without running it. `localRunner` is this Wolf CE's runner,
/// to compare the program part with (empty: none here).
TrainerCheck checkTrainerProgram(const std::string& path, const std::string& localRunner);

/// The check as plain sentences, the verdict first.
std::string trainerCheckReport(const TrainerCheck& check);

/// Whether the check found a genuine runner and an unchanged signed trainer.
bool trainerLooksGenuine(const TrainerCheck& check);

/// This Wolf CE's runner: wolfce-trainer-runner next to its programs (or in
/// ../libexec). Empty when there is none.
std::string findTrainerRunner(const std::string& programDir);

} // namespace ce
