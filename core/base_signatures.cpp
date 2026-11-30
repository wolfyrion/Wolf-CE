#include "core/base_signatures.hpp"

#include "core/update_proof.hpp"
#include "scanner/memory_scanner.hpp"
#include "third_party/tinyxml2/tinyxml2.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <map>
#include <sstream>

namespace ce {

namespace {

constexpr const char* kSection = "WolfCEBaseSignatures";
constexpr size_t kMaxSignatures = 4096;   // a table file is untrusted

std::string lower(std::string text) {
    for (auto& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}

std::string hexText(uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%llX", static_cast<unsigned long long>(value));
    return buffer;
}

std::string signedHex(int64_t value) {
    return value < 0 ? "-" + hexText(static_cast<uint64_t>(-value)) : hexText(static_cast<uint64_t>(value));
}

bool parseHex(const char* text, uint64_t& out) {
    if (!text || !*text) return false;
    std::string s = text;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s = s.substr(2);
    if (s.empty() || s.size() > 16 || !std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isxdigit(c); }))
        return false;
    out = std::stoull(s, nullptr, 16);
    return true;
}

bool parseSignedHex(const char* text, int64_t& out) {
    if (!text) return false;
    const bool negative = *text == '-';
    uint64_t magnitude = 0;
    if (!parseHex(negative ? text + 1 : text, magnitude) || magnitude > static_cast<uint64_t>(INT64_MAX)) return false;
    out = negative ? -static_cast<int64_t>(magnitude) : static_cast<int64_t>(magnitude);
    return true;
}

// An AOB as Cheat Engine writes them: hex bytes and wildcards, nothing else.
bool plausiblePattern(const std::string& pattern) {
    if (pattern.empty() || pattern.size() > 512) return false;
    return std::all_of(pattern.begin(), pattern.end(), [](unsigned char c) { return std::isxdigit(c) || c == ' ' || c == '?' || c == '*'; });
}

const ModuleInfo* findModule(const std::vector<ModuleInfo>& modules, const std::string& name) {
    const std::string wanted = lower(name);
    for (const auto& module : modules)
        if (lower(module.name) == wanted) return &module;
    return nullptr;
}

// The other sections of rawSectionsXml, without ours.
std::string withoutSection(const std::string& raw) {
    std::string out = raw;
    const std::string open = std::string("<") + kSection, close = std::string("</") + kSection + ">";
    for (size_t at = out.find(open); at != std::string::npos; at = out.find(open, at)) {
        size_t end = out.find(close, at);
        size_t endAll = end == std::string::npos ? out.find("/>", at) : end + close.size();
        if (endAll == std::string::npos) break;
        if (end == std::string::npos) endAll += 2;
        // The line it was on goes too.
        size_t lineStart = at;
        while (lineStart > 0 && (out[lineStart - 1] == ' ' || out[lineStart - 1] == '\t')) --lineStart;
        if (endAll < out.size() && out[endAll] == '\n') ++endAll;
        out.erase(lineStart, endAll - lineStart);
        at = lineStart;
    }
    return out;
}

} // namespace

std::vector<BaseSignature> tableBaseSignatures(const CheatTable& table) {
    std::vector<BaseSignature> out;
    if (table.rawSectionsXml.find(kSection) == std::string::npos) return out;
    tinyxml2::XMLDocument doc;
    const std::string wrapped = "<sections>" + table.rawSectionsXml + "</sections>";
    if (doc.Parse(wrapped.c_str(), wrapped.size()) != tinyxml2::XML_SUCCESS) return out;
    for (auto* section = doc.RootElement()->FirstChildElement(kSection); section; section = section->NextSiblingElement(kSection))
        for (auto* e = section->FirstChildElement("BaseSignature"); e && out.size() < kMaxSignatures;
             e = e->NextSiblingElement("BaseSignature")) {
            BaseSignature s;
            uint64_t offset = 0;
            const char* module = e->Attribute("Module");
            const char* pattern = e->Attribute("Pattern");
            if (!module || !*module || !pattern || !parseHex(e->Attribute("Offset"), offset)) continue;
            s.module = module;
            s.offset = static_cast<uintptr_t>(offset);
            s.pattern = pattern;
            s.fieldOffset = e->IntAttribute("Field", -1);
            s.instructionSize = e->IntAttribute("Size", 0);
            s.ripRelative = e->BoolAttribute("Relative", true);
            if (!parseSignedHex(e->Attribute("Adjust") ? e->Attribute("Adjust") : "0", s.adjust)) continue;
            if (!plausiblePattern(s.pattern) || s.fieldOffset < 0 || s.instructionSize <= 0 || s.instructionSize > 15 ||
                s.fieldOffset + 4 > s.instructionSize || s.adjust < 0 || s.adjust > 0x100000)
                continue;
            out.push_back(std::move(s));
        }
    return out;
}

void setTableBaseSignatures(CheatTable& table, const std::vector<BaseSignature>& signatures) {
    std::string raw = withoutSection(table.rawSectionsXml);
    if (!signatures.empty()) {
        tinyxml2::XMLDocument doc;
        auto* section = doc.NewElement(kSection);
        doc.InsertEndChild(section);
        for (const auto& s : signatures) {
            auto* e = section->InsertNewChildElement("BaseSignature");
            e->SetAttribute("Module", s.module.c_str());
            e->SetAttribute("Offset", hexText(s.offset).c_str());
            e->SetAttribute("Pattern", s.pattern.c_str());
            e->SetAttribute("Field", s.fieldOffset);
            e->SetAttribute("Size", s.instructionSize);
            e->SetAttribute("Relative", s.ripRelative);
            e->SetAttribute("Adjust", signedHex(s.adjust).c_str());
        }
        tinyxml2::XMLPrinter printer;
        doc.Print(&printer);
        if (!raw.empty() && raw.back() != '\n') raw += "\n";
        raw += "  " + std::string(printer.CStr());
        if (raw.back() != '\n') raw += "\n";
    }
    table.rawSectionsXml = raw;
}

RememberBasesResult rememberBaseSignatures(ProcessHandle& process, const CheatTable& table) {
    RememberBasesResult result;
    result.table = table;
    auto signatures = tableBaseSignatures(table);
    for (const auto& anchor : findBaseAnchors(process, table, result.skipped)) {
        BaseSignature s;
        s.module = anchor.module;
        s.offset = anchor.offset;
        s.pattern = anchor.pattern;
        s.fieldOffset = anchor.fieldOffset;
        s.instructionSize = anchor.instructionSize;
        s.ripRelative = anchor.ripRelative;
        s.adjust = anchor.adjust;
        signatures.erase(std::remove_if(signatures.begin(), signatures.end(), [&](const BaseSignature& old) {
                             return lower(old.module) == lower(s.module) && old.offset == s.offset;
                         }),
                         signatures.end());
        signatures.push_back(s);
        result.added.push_back(std::move(s));
    }
    setTableBaseSignatures(result.table, signatures);
    return result;
}

uintptr_t locateBaseSignature(ProcessHandle& process, const BaseSignature& signature, std::string* why) {
    auto fail = [&](const std::string& text) { if (why) *why = text; return uintptr_t(0); };
    const auto modules = process.modules();
    const ModuleInfo* module = findModule(modules, signature.module);
    if (!module) return fail("the module " + signature.module + " is not loaded in the game");
    ScanConfig config;
    config.valueType = ValueType::ByteArray;
    if (!config.parseAOB(signature.pattern)) return fail("its saved pattern is not a byte pattern");
    config.alignment = 1;
    config.startAddress = module->base;
    config.stopAddress = module->base + module->size;
    MemoryScanner scanner;
    auto found = scanner.firstScan(process, config);
    if (found.count() == 0) return fail("the game no longer has the code that read it");
    if (found.count() > 1) return fail("the code that read it is now in more than one place");
    const uintptr_t instruction = found.address(0);
    int32_t field = 0;
    auto read = process.read(instruction + static_cast<uintptr_t>(signature.fieldOffset), &field, sizeof field);
    if (!read || *read != sizeof field) return fail("the code that read it cannot be read");
    uintptr_t place = signature.ripRelative
                          ? instruction + static_cast<uintptr_t>(signature.instructionSize) + static_cast<uintptr_t>(static_cast<intptr_t>(field))
                          : static_cast<uintptr_t>(static_cast<uint32_t>(field));
    place += static_cast<uintptr_t>(signature.adjust);
    if (place < module->base || place >= module->base + module->size) return fail("the code that read it points outside " + module->name);
    return place;
}

void addSignatureRepairs(ProcessHandle& process, TableRepair& repair) {
    auto signatures = tableBaseSignatures(repair.table);
    if (signatures.empty()) return;
    const auto modules = process.modules();
    bool changed = false;
    for (auto& s : signatures) {
        const std::string where = s.module + "+" + hexText(s.offset);
        // The records on this base.
        std::vector<CheatEntry*> records;
        for (auto& entry : repair.table.entries) {
            if (!entry.autoAsmScript.empty()) continue;
            auto base = parseModuleBase(entry.addressString);
            if (base && lower(base->module) == lower(s.module) && base->offset == s.offset) records.push_back(&entry);
        }
        if (records.empty()) continue;
        std::string why;
        const uintptr_t place = locateBaseSignature(process, s, &why);
        if (!place) {
            repair.needsHandFix.push_back(where + " (" + std::to_string(records.size()) + " record(s)): " + why);
            continue;
        }
        const ModuleInfo* module = findModule(modules, s.module);
        const uintptr_t offset = place - module->base;
        if (offset == s.offset) continue;   // the base did not move
        for (auto* entry : records) {
            const std::string before = entry->addressString;
            const bool quoted = before.find('"') != std::string::npos;
            entry->addressString = (quoted ? "\"" + module->name + "\"" : module->name) + "+" + hexText(offset);
            repair.changes.push_back({entry->id, entry->description, "signature", where, before, entry->addressString});
        }
        s.offset = offset;
        changed = true;
    }
    if (changed) setTableBaseSignatures(repair.table, signatures);
}

std::string rememberBasesReport(const RememberBasesResult& result) {
    std::ostringstream out;
    if (result.added.empty() && result.skipped.empty()) return "No record of this table has a \"module\"+offset base.\n";
    out << result.added.size() << " base(s) remembered: after an update, Repair a Copy... finds them again from the game's code.\n";
    for (const auto& s : result.added)
        out << "  " << s.module << "+" << hexText(s.offset) << ": " << s.pattern << "\n";
    if (!result.skipped.empty()) {
        out << "\nNot remembered:\n";
        for (const auto& s : result.skipped) out << "  " << s << "\n";
    }
    return out.str();
}

} // namespace ce
