#pragma once
/// The data part of a program trainer: the official runner (one fixed
/// program, the same for everyone) followed by this data and a footer. The
/// runner only interprets the data (keep a value, patch bytes); nothing in it
/// is code. The footer carries the author's key and an Ed25519 signature over
/// the runner's SHA-256 and the data, so Wolf CE can say who made a trainer,
/// that it is unchanged, and whether its program part is Wolf CE's runner.
///
/// File: [runner][data: JSON, "format": "wolfce-trainer"][footer: 128 bytes]
/// Footer: "WOLFCE-TRAINER", 0, 1 (16 bytes), runner size and data size
/// (little-endian 64-bit), public key (32), signature (64). Unsigned: zeros.
/// Signed message: "wolfce-trainer-signature 1\n", the runner's SHA-256, the data.
///
/// Used by cecore (core/trainer_pack.hpp) and by the runner itself, so it
/// depends only on the JSON reader and the plan types (C++20, no cecore).

#include "core/trainer_plan.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ce {

struct TrainerDataCheat {
    std::string name, hotkey;
    std::optional<TrainerKey> key;
    std::optional<TrainerFreeze> freeze;
    std::optional<TrainerPatch> patch;
};

struct TrainerData {
    std::string title, author, made, wolfce;   // wolfce: the version that made it
    std::vector<std::string> programs;
    std::vector<TrainerDataCheat> cheats;
};

constexpr size_t kTrainerFooterSize = 128;
constexpr size_t kTrainerMaxData = size_t(4) << 20;
constexpr char kTrainerMagic[16] = {'W', 'O', 'L', 'F', 'C', 'E', '-', 'T', 'R', 'A', 'I', 'N', 'E', 'R', 0, 1};
inline const char* kTrainerSignaturePrefix = "wolfce-trainer-signature 1\n";

struct TrainerFooter {
    uint64_t runnerSize = 0, dataSize = 0;
    std::array<uint8_t, 32> publicKey{};
    std::array<uint8_t, 64> signature{};
    bool isSigned() const;
};

std::array<uint8_t, kTrainerFooterSize> encodeFooter(const TrainerFooter& footer);
/// False when the bytes are not a footer (wrong magic).
bool decodeFooter(const uint8_t* bytes, TrainerFooter& footer);

std::string writeTrainerData(const TrainerData& data);
/// Untrusted input: sizes are capped (64 cheats, 16 scans and 64 writes per
/// patch, 4 KiB written per cheat, pointer paths of 32). Nothing is changed on failure.
bool readTrainerData(const std::string& text, TrainerData& data, std::string& error);

/// The message a signature covers.
std::vector<uint8_t> trainerSignedMessage(const std::array<uint8_t, 32>& runnerSha256, const std::string& data);

/// One sentence per cheat saying what it does: "Keeps 'Health' (F1) at
/// e7 03 00 00 at Game.exe+1A0, then the pointer path 8, 30."
std::vector<std::string> describeTrainerCheats(const TrainerData& data);

/// What the runner found about the signature, and the line it shows for it.
/// A signature this system cannot check counts as no signature: the runner
/// says "Not signed", never "Signed" with a warning.
enum class TrainerSignature { None, Valid, Invalid, CannotCheck };
std::string trainerSignatureLine(TrainerSignature state, const std::string& fingerprint, const std::string& author);

} // namespace ce
