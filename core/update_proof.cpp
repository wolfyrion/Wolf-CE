#include "core/update_proof.hpp"

#include "analysis/code_analysis.hpp"
#include "analysis/signature.hpp"
#include "arch/disassembler.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <sstream>

namespace ce {

namespace {
constexpr size_t kMaxReferences = 24;   // instructions tried per base
constexpr int64_t kMaxBack = 0x100;     // a base read as a field: the struct's start at most this far back

std::string lower(std::string text) {
    for (auto& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}

std::string hexText(uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%llX", static_cast<unsigned long long>(value));
    return buffer;
}

const ModuleInfo* findModule(const std::vector<ModuleInfo>& modules, const std::string& name) {
    const std::string want = lower(name);
    for (const auto& module : modules) {
        const std::string file = std::filesystem::path(module.path.empty() ? module.name : module.path).filename().string();
        if (lower(module.name) == want || lower(file) == want) return &module;
    }
    return nullptr;
}

// "wolf_game_1A2B": letters, digits and _ only, so AA and Lua both take it.
std::string symbolFor(const std::string& module, uintptr_t offset) {
    std::string stem = std::filesystem::path(module).stem().string();
    std::string clean;
    for (char c : stem) clean += std::isalnum(static_cast<unsigned char>(c)) ? c : '_';
    if (clean.empty()) clean = "module";
    return "wolf_" + clean + "_" + hexText(offset);
}
} // namespace

std::optional<ModuleBase> parseModuleBase(const std::string& addressText) {
    auto trim = [](std::string text) {
        const auto first = text.find_first_not_of(" \t"), last = text.find_last_not_of(" \t");
        return first == std::string::npos ? std::string() : text.substr(first, last - first + 1);
    };
    const std::string text = trim(addressText);
    const size_t plus = text.rfind('+');
    if (plus == std::string::npos || plus == 0 || plus + 1 >= text.size()) return std::nullopt;
    std::string module = trim(text.substr(0, plus)), number = trim(text.substr(plus + 1));
    if (module.size() >= 2 && module.front() == '"' && module.back() == '"') module = module.substr(1, module.size() - 2);
    // A module or a symbol name: no brackets, quotes or arithmetic. Which one
    // it is shows only in the game (makeUpdateProof takes loaded modules).
    if (module.empty() || module.find_first_of("[]\"()*") != std::string::npos) return std::nullopt;
    if (number.size() > 2 && (number[1] == 'x' || number[1] == 'X') && number[0] == '0') number = number.substr(2);
    if (number.empty() || number.size() > 16 || !std::all_of(number.begin(), number.end(), [](unsigned char c) { return std::isxdigit(c); }))
        return std::nullopt;
    return ModuleBase{module, static_cast<uintptr_t>(std::stoull(number, nullptr, 16))};
}

std::vector<UpdateProofAnchor> findBaseAnchors(ProcessHandle& process, const CheatTable& table,
                                               std::vector<std::string>& skipped) {
    std::vector<UpdateProofAnchor> anchors;
    const auto modules = process.modules();

    // The bases, each once, with the records that use them.
    std::map<std::pair<std::string, uintptr_t>, std::vector<int>> bases;
    for (const auto& entry : table.entries) {
        if (!entry.autoAsmScript.empty()) continue;   // scripts are Repair a Copy's job
        if (auto base = parseModuleBase(entry.addressString)) bases[{lower(base->module), base->offset}].push_back(entry.id);
    }
    if (bases.empty()) return anchors;

    // Each module's code is analysed once; its references indexed by target.
    std::map<std::string, std::multimap<uintptr_t, uintptr_t>> referencesByModule;   // target -> instruction
    auto referencesOf = [&](const ModuleInfo& module) -> const std::multimap<uintptr_t, uintptr_t>& {
        auto [it, inserted] = referencesByModule.try_emplace(lower(module.name));
        if (inserted) {
            CodeAnalyzer analyzer(analyzerArchFor(process, module.base));
            for (const auto& ref : analyzer.dissectModule(process, module))
                if (ref.type == RefType::RipRelative) it->second.emplace(ref.target, ref.address);
        }
        return it->second;
    };

    for (const auto& [key, recordIds] : bases) {
        const auto& [moduleName, offset] = key;
        const ModuleInfo* module = findModule(modules, moduleName);
        const std::string where = moduleName + "+" + hexText(offset);
        if (!module) {
            // "player+10" is a registered symbol, not a module: left alone.
            if (moduleName.find('.') != std::string::npos) skipped.push_back(where + ": the module is not loaded in the game");
            continue;
        }
        if (offset >= module->size) { skipped.push_back(where + ": past the end of the module"); continue; }
        const uintptr_t slot = module->base + offset;
        // A machine with no disassembler (unknown, or one Wolf CE does not
        // decode) is skipped like any other that is not x86.
        const auto machineArch = disassemblerArchFor(process, slot);
        const Arch arch = machineArch ? *machineArch : Arch::X86_64;
        if (!machineArch || (arch != Arch::X86_64 && arch != Arch::X86_32)) {
            skipped.push_back(where + ": only x86 code is read for anchors");
            continue;
        }
        const auto& references = referencesOf(*module);
        // The instructions that read the base itself, else the start of a
        // struct it is a field of (the closest first).
        std::vector<std::pair<uintptr_t, int64_t>> candidates;   // instruction, adjust
        for (int64_t back = 0; back <= kMaxBack && candidates.size() < kMaxReferences; back += 8) {
            if (static_cast<uintptr_t>(back) > slot - module->base) break;
            auto [first, last] = references.equal_range(slot - static_cast<uintptr_t>(back));
            for (auto it = first; it != last && candidates.size() < kMaxReferences; ++it) candidates.push_back({it->second, back});
            if (!candidates.empty() && back == 0) break;   // the base itself is read: use only those
        }
        if (candidates.empty()) {
            skipped.push_back(where + ": no instruction of the module reads it, so no pattern can find it");
            continue;
        }
        std::optional<UpdateProofAnchor> best;
        Disassembler disassembler(arch);
        for (const auto& [instruction, adjust] : candidates) {
            auto signature = makeSignature(process, instruction, 48);
            if (signature.pattern.empty() || !signature.unique) continue;
            uint8_t bytes[16] = {};
            auto read = process.read(instruction, bytes, sizeof(bytes));
            if (!read || !*read) continue;
            auto decoded = disassembler.disassemble(instruction, {bytes, *read}, 1);
            if (decoded.empty() || decoded.front().dispSize != 4) continue;
            const auto& in = decoded.front();
            UpdateProofAnchor anchor;
            anchor.module = module->name;
            anchor.offset = offset;
            anchor.symbol = symbolFor(module->name, offset);
            anchor.pattern = signature.pattern;
            anchor.instruction = instruction;
            anchor.instructionOffset = instruction - module->base;
            anchor.fieldOffset = in.dispOffset;
            anchor.instructionSize = in.size;
            anchor.ripRelative = arch == Arch::X86_64;
            anchor.adjust = adjust;
            anchor.recordIds = recordIds;
            // Prefer the base itself, then the shortest pattern.
            if (!best || adjust < best->adjust || (adjust == best->adjust && signature.pattern.size() < best->pattern.size()))
                best = anchor;
        }
        if (!best) {
            skipped.push_back(where + ": the code that reads it has no pattern unique in the module");
            continue;
        }
        anchors.push_back(*best);
    }
    return anchors;
}

UpdateProofResult makeUpdateProof(ProcessHandle& process, const CheatTable& table) {
    UpdateProofResult result;
    result.table = table;
    result.anchors = findBaseAnchors(process, table, result.skipped);
    if (result.anchors.empty()) return result;

    // The records use the symbols; the script that registers them goes first.
    int nextId = 0;
    for (const auto& entry : result.table.entries) nextId = std::max(nextId, entry.id);
    CheatEntry script;
    script.id = ++nextId;
    script.description = "Find the bases (update-proof): enable this first";
    script.autoAsmScript = updateProofScript(result.anchors);
    for (const auto& anchor : result.anchors)
        for (auto& entry : result.table.entries)
            if (std::find(anchor.recordIds.begin(), anchor.recordIds.end(), entry.id) != anchor.recordIds.end())
                entry.addressString = anchor.symbol;
    result.table.entries.insert(result.table.entries.begin(), script);
    result.scriptRecordId = script.id;
    return result;
}

std::string updateProofScript(const std::vector<UpdateProofAnchor>& anchors) {
    std::ostringstream out;
    out << "[ENABLE]\n{$lua}\nif syntaxcheck then return end\n"
           "-- Made by Wolf CE: each base is found again from the game's code that reads it,\n"
           "-- so the records keep working after an update moves it.\n"
           "local missing = {}\n";
    for (const auto& a : anchors) {
        out << "do -- " << a.module << "+" << hexText(a.offset) << "\n"
            << "  local code = AOBScanModuleUnique(\"" << a.module << "\", \"" << a.pattern << "\")\n"
            << "  if code then\n";
        if (a.ripRelative)
            out << "    registerSymbol(\"" << a.symbol << "\", code + 0x" << hexText(a.instructionSize) << " + readInteger(code + 0x"
                << hexText(a.fieldOffset) << ", true)" << (a.adjust ? " + 0x" + hexText(a.adjust) : "") << ")\n";
        else
            out << "    registerSymbol(\"" << a.symbol << "\", readInteger(code + 0x" << hexText(a.fieldOffset) << ")"
                << (a.adjust ? " + 0x" + hexText(a.adjust) : "") << ")\n";
        out << "  else\n    missing[#missing + 1] = \"" << a.symbol << "\"\n  end\nend\n";
    }
    out << "if #missing > 0 then error(\"the game's code changed for: \" .. table.concat(missing, \", \")) end\n"
           "{$asm}\n[DISABLE]\n{$lua}\nif syntaxcheck then return end\n";
    for (const auto& a : anchors) out << "unregisterSymbol(\"" << a.symbol << "\")\n";
    out << "{$asm}\n";
    return out.str();
}

std::string updateProofReport(const UpdateProofResult& result) {
    std::ostringstream out;
    if (result.anchors.empty() && result.skipped.empty()) {
        out << "No record has a fixed module base (\"game.exe\"+offset), so there is nothing to make update-proof.\n";
        return out.str();
    }
    out << result.anchors.size() << " base(s) made update-proof";
    size_t records = 0;
    for (const auto& a : result.anchors) records += a.recordIds.size();
    out << ", used by " << records << " record(s).\n";
    if (!result.anchors.empty())
        out << "Enable \"Find the bases (update-proof)\" (the first record) before the others.\n";
    for (const auto& a : result.anchors) {
        out << "\n" << a.module << "+" << hexText(a.offset) << " -> " << a.symbol << "\n"
            << "  found by the instruction at " << a.module << "+" << hexText(a.instructionOffset)
            << ", pattern " << a.pattern << "\n";
        if (a.adjust) out << "  (it reads the struct 0x" << hexText(a.adjust) << " bytes before the base)\n";
    }
    if (!result.skipped.empty()) {
        out << "\nNot changed:\n";
        for (const auto& s : result.skipped) out << "  " << s << "\n";
    }
    return out.str();
}

} // namespace ce
