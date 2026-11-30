// Program trainers built from the official runner: see trainer_pack.hpp.
#include "core/trainer_pack.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <cstdio>
#include <iterator>
#include <sys/stat.h>

namespace ce {
namespace {

bool readFile(const std::string& path, std::string& out, size_t limit) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    const auto size = f.tellg();
    if (size < 0 || static_cast<uint64_t>(size) > limit) return false;
    f.seekg(0);
    out.resize(static_cast<size_t>(size));
    f.read(out.data(), size);
    return static_cast<bool>(f);
}

} // namespace

TrainerData makeTrainerData(const CheatTable& table, const TrainerPackOptions& options, std::vector<TrainerCheatSupport>* leftOut) {
    TrainerData d;
    d.title = options.title.empty() ? (table.gameName.empty() ? std::string("Trainer") : table.gameName) : options.title;
    d.author = options.author;
    d.made = options.made;
    d.wolfce = options.wolfce;
    d.programs = trainerPrograms(table, options.programs);
    for (auto& plan : planTrainerCheats(table)) {
        const bool picked = options.cheats.empty() ||
                            std::find(options.cheats.begin(), options.cheats.end(), plan.support.recordId) != options.cheats.end();
        if (!picked) continue;
        if (plan.support.kind == TrainerCheatSupport::Kind::Unsupported || d.cheats.size() >= 64) {
            if (leftOut) {
                if (d.cheats.size() >= 64) plan.support.reason = "a trainer holds at most 64 cheats.";
                leftOut->push_back(plan.support);
            }
            continue;
        }
        d.cheats.push_back({plan.support.name, plan.hotkey, plan.key, plan.freeze, plan.patch});
    }
    return d;
}

bool packTrainerProgram(const std::string& runnerPath, const TrainerData& data, const sign::SecretKey* key,
                        const std::string& outPath, std::string* error) {
    auto fail = [&](const std::string& why) {
        if (error) *error = why;
        return false;
    };
    std::string runner;
    if (!readFile(runnerPath, runner, size_t(64) << 20) || runner.size() < 64) return fail("cannot read the trainer runner " + runnerPath);
    const std::string text = writeTrainerData(data);
    if (text.size() > kTrainerMaxData) return fail("the trainer's data is too large");
    TrainerFooter footer;
    footer.runnerSize = runner.size();
    footer.dataSize = text.size();
    if (key) {
        auto digest = sign::sha256(reinterpret_cast<const uint8_t*>(runner.data()), runner.size());
        auto pub = sign::publicKeyOf(*key);
        auto sig = digest && pub ? sign::sign(*key, trainerSignedMessage(*digest, text)) : std::nullopt;
        if (!sig) return fail(sign::available() ? "the trainer could not be signed" : "this Wolf CE cannot sign (built without OpenSSL)");
        footer.publicKey = *pub;
        footer.signature = *sig;
    }
    const auto tail = encodeFooter(footer);
    // Written beside the target, then moved over it: never half a trainer.
    const std::string temporary = outPath + ".part";
    {
        std::ofstream f(temporary, std::ios::binary | std::ios::trunc);
        f.write(runner.data(), static_cast<std::streamsize>(runner.size()));
        f.write(text.data(), static_cast<std::streamsize>(text.size()));
        f.write(reinterpret_cast<const char*>(tail.data()), static_cast<std::streamsize>(tail.size()));
        f.close();
        if (!f) { std::remove(temporary.c_str()); return fail("cannot write " + outPath); }
    }
    ::chmod(temporary.c_str(), 0755);
    std::error_code ec;
    std::filesystem::rename(temporary, outPath, ec);
    if (ec) { std::remove(temporary.c_str()); return fail("cannot write " + outPath + ": " + ec.message()); }
    return true;
}

TrainerCheck checkTrainerProgram(const std::string& path, const std::string& localRunner) {
    TrainerCheck c;
    std::string file;
    if (!readFile(path, file, size_t(80) << 20)) { c.problem = "The file cannot be read, or it is too large to be a trainer."; return c; }
    TrainerFooter footer;
    if (file.size() < kTrainerFooterSize ||
        !decodeFooter(reinterpret_cast<const uint8_t*>(file.data() + file.size() - kTrainerFooterSize), footer)) {
        c.problem = "It has no Wolf CE trainer data: it is not a Wolf CE trainer.";
        return c;
    }
    // Compared with what is left, never summed: a crafted size near 2^64 must not wrap around.
    if (footer.runnerSize == 0 || footer.dataSize == 0 || footer.dataSize > kTrainerMaxData ||
        footer.dataSize > file.size() - kTrainerFooterSize ||
        footer.runnerSize != file.size() - kTrainerFooterSize - footer.dataSize) {
        c.problem = "Its parts do not add up: it is damaged or was changed.";
        return c;
    }
    const std::string text = file.substr(footer.runnerSize, footer.dataSize);
    std::string error;
    if (!readTrainerData(text, c.data, error)) { c.problem = "Its trainer data is not valid (" + error + ")."; return c; }
    c.isTrainer = true;
    auto digest = sign::sha256(reinterpret_cast<const uint8_t*>(file.data()), footer.runnerSize);
    if (digest) c.runnerSha256 = sign::toHex(*digest);
    // The program part against this Wolf CE's runner.
    std::string mine;
    if (!localRunner.empty() && readFile(localRunner, mine, size_t(64) << 20))
        c.runner = mine.size() == footer.runnerSize && std::equal(mine.begin(), mine.end(), file.begin()) ? TrainerCheck::Runner::Same
                                                                                                            : TrainerCheck::Runner::Different;
    c.isSigned = footer.isSigned();
    if (c.isSigned) {
        c.fingerprint = sign::fingerprint(footer.publicKey);
        c.signatureValid = digest && sign::verify(footer.publicKey, trainerSignedMessage(*digest, text), footer.signature);
    }
    return c;
}

bool trainerLooksGenuine(const TrainerCheck& c) {
    return c.isTrainer && c.runner == TrainerCheck::Runner::Same && c.isSigned && c.signatureValid;
}

std::string trainerCheckReport(const TrainerCheck& c) {
    if (!c.isTrainer) return c.problem + "\nDo not run it as a Wolf CE trainer.\n";
    std::string out;
    if (c.isSigned && !c.signatureValid)
        out += "CHANGED AFTER SIGNING: its cheats or its program part are not what was signed. Do not run it.\n";
    else if (c.runner == TrainerCheck::Runner::Different)
        out += "ITS PROGRAM PART IS NOT THIS WOLF CE'S RUNNER. It may come from another Wolf CE version (" +
               (c.data.wolfce.empty() ? std::string("unknown") : c.data.wolfce) +
               "), or someone changed it. Do not run it unless its runner checksum matches the one published for that version.\n";
    else if (!c.isSigned)
        out += "Not signed: anyone could have made or changed it. Run it only if you made it yourself or trust where it came from.\n";
    else if (c.runner == TrainerCheck::Runner::Same)
        out += "Genuine Wolf CE runner, signed and unchanged. Run it if you trust the signer.\n";
    else
        out += "Signed and unchanged, but there is no runner here to compare its program part with.\n";
    out += "\nTitle: " + c.data.title + "\n";
    if (c.isSigned)
        out += "Signed by key " + c.fingerprint + (c.data.author.empty() ? "" : ", which calls itself '" + c.data.author + "'") +
               (c.signatureValid ? "" : " (signature does not match)") + "\n";
    out += "Made with Wolf CE " + (c.data.wolfce.empty() ? std::string("(version not given)") : c.data.wolfce) +
           (c.data.made.empty() ? "" : " on " + c.data.made) + "\n";
    out += "Runner checksum (SHA-256): " + c.runnerSha256 + "\n";
    std::string programs;
    for (size_t i = 0; i < c.data.programs.size(); ++i) programs += (i ? ", " : "") + c.data.programs[i];
    out += "It changes the memory of: " + (programs.empty() ? std::string("(no program named)") : programs) + "\n";
    out += "\nWhat it does:\n";
    for (const auto& line : describeTrainerCheats(c.data)) out += "  " + line + "\n";
    return out;
}

std::string findTrainerRunner(const std::string& programDir) {
    namespace fs = std::filesystem;
    std::error_code ec;
    for (const auto& candidate : {fs::path(programDir) / "wolfce-trainer-runner", fs::path(programDir) / ".." / "libexec" / "wolfce-trainer-runner"})
        if (fs::is_regular_file(candidate, ec)) return fs::weakly_canonical(candidate, ec).string();
    return {};
}

} // namespace ce
