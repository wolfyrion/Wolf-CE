// A trainer made from a table: see trainer_export.hpp.
#include "core/trainer_export.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <cstring>
#include <optional>

namespace ce {

std::string safeFileName(const std::string& name) {
    std::string out;
    for (unsigned char c : name) {
        if (std::isalnum(c) || c == ' ' || c == '-' || c == '_' || c == '.' || c == '(' || c == ')') out += static_cast<char>(c);
        else if (c >= 0x80) out += static_cast<char>(c);   // UTF-8 letters
        else out += '_';
    }
    while (!out.empty() && (out.front() == '.' || out.front() == ' ')) out.erase(out.begin());
    while (!out.empty() && out.back() == ' ') out.pop_back();
    if (out.size() > 80) out.resize(80);
    return out.empty() ? std::string("Trainer") : out;
}

TrainerPackage makeTrainer(const CheatTable& table, const WceExtras& extras, const TrainerOptions& options) {
    TrainerPackage p;
    std::map<int, const CheatEntry*> byId;
    std::map<int, std::vector<int>> children;
    for (const auto& e : table.entries) {
        byId[e.id] = &e;
        if (e.parentId >= 0) children[e.parentId].push_back(e.id);
    }
    // The picked records, everything under them, and the groups above them.
    std::set<int> keep;
    std::vector<int> todo(options.cheats.begin(), options.cheats.end());
    while (!todo.empty()) {
        const int id = todo.back();
        todo.pop_back();
        if (!byId.count(id) || !keep.insert(id).second) continue;
        for (int child : children[id]) todo.push_back(child);
    }
    for (int id : std::vector<int>(keep.begin(), keep.end()))
        for (int up = byId[id]->parentId; up >= 0 && byId.count(up); up = byId[up]->parentId)   // stops at a loop too
            if (!keep.insert(up).second) break;

    p.table.gameName = table.gameName;
    p.table.gameVersion = table.gameVersion;
    p.table.author = table.author;
    p.table.comment = table.comment;
    p.table.luaScript = table.luaScript;           // scripts may call its functions
    p.table.structures = table.structures;
    p.table.rawSectionsXml = table.rawSectionsXml; // symbols and embedded files the scripts use
    p.table.rawFormsXml = table.rawFormsXml;
    std::set<std::string> needs;
    for (const auto& e : table.entries) {
        if (!keep.count(e.id)) continue;
        CheatEntry copy = e;
        copy.active = false;   // the trainer starts with everything off
        copy.childIds.erase(std::remove_if(copy.childIds.begin(), copy.childIds.end(), [&](int c) { return !keep.count(c); }),
                            copy.childIds.end());
        for (const auto& m : recordModules(copy)) needs.insert(m);
        p.table.entries.push_back(std::move(copy));
    }

    p.extras.source = extras.source;
    p.extras.checks = extras.checks;
    for (const auto& preset : extras.presets) {
        const bool all = std::all_of(preset.on.begin(), preset.on.end(), [&](int id) { return keep.count(id) > 0; });
        if (all && !preset.on.empty()) p.extras.presets.push_back(preset);
    }
    p.extras.trainer.title = options.title.empty() ? (table.gameName.empty() ? std::string("Trainer") : table.gameName) : options.title;
    p.extras.trainer.programs = options.programs;
    if (p.extras.trainer.programs.empty()) p.extras.trainer.programs.assign(needs.begin(), needs.end());
    if (p.extras.trainer.programs.size() > 16) p.extras.trainer.programs.resize(16);

    p.extras.trainer.author = options.author;
    p.baseName = safeFileName(p.extras.trainer.title);
    return p;
}

namespace {
const char* kWcePrefix = "wolfce-wce-signature 1\n";

std::optional<std::vector<uint8_t>> signedText(const CheatTable& table, WceExtras extras) {
    extras.signature = {};
    std::string text;
    if (!writeWce(table, extras, text)) return std::nullopt;
    std::vector<uint8_t> m(kWcePrefix, kWcePrefix + std::strlen(kWcePrefix));
    m.insert(m.end(), text.begin(), text.end());
    return m;
}
} // namespace

bool signWce(const CheatTable& table, WceExtras& extras, const sign::SecretKey& key, std::string* error) {
    auto fail = [&](const std::string& why) {
        if (error) *error = why;
        return false;
    };
    if (!sign::available()) return fail("this Wolf CE cannot sign (built without OpenSSL)");
    auto pub = sign::publicKeyOf(key);
    auto message = signedText(table, extras);
    auto sig = pub && message ? sign::sign(key, *message) : std::nullopt;
    if (!sig) return fail("the table could not be signed");
    extras.signature.key = sign::toHex(*pub);
    extras.signature.signature = sign::toHex(*sig);
    return true;
}

WceSignatureCheck checkWceSignature(const CheatTable& table, const WceExtras& extras) {
    WceSignatureCheck c;
    if (extras.signature.key.empty()) return c;
    c.isSigned = true;
    c.author = extras.trainer.author;
    auto pub = sign::fromHex<32>(extras.signature.key);
    auto sig = sign::fromHex<64>(extras.signature.signature);
    if (!pub || !sig) return c;
    c.fingerprint = sign::fingerprint(*pub);
    auto message = signedText(table, extras);
    c.valid = message && sign::verify(*pub, *message, *sig);
    return c;
}

bool saveTrainer(const std::string& path, const TrainerPackage& package, const sign::SecretKey* key, std::string* error) {
    WceExtras extras = package.extras;
    extras.signature = {};
    if (key && !signWce(package.table, extras, *key, error)) return false;
    return saveWce(path, package.table, extras, error);
}

} // namespace ce
