#include "core/script_versions.hpp"

#include "core/game_build.hpp"

#include <tinyxml2.h>

#include <algorithm>
#include <map>

namespace ce {

namespace {
constexpr const char* kSection = "WolfCEScriptVersions";
constexpr size_t kMaxLabel = 80;

// A label as shown: printable, one line, at most kMaxLabel characters.
std::string cleanLabel(const char* text) {
    std::string out;
    for (const char* c = text ? text : ""; *c && out.size() < kMaxLabel; ++c)
        if (static_cast<unsigned char>(*c) >= 0x20 && *c != 0x7f) out.push_back(*c);
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

// The other sections of rawSectionsXml, without ours.
std::string withoutSection(const std::string& raw) {
    std::string out = raw;
    const std::string open = std::string("<") + kSection, close = std::string("</") + kSection + ">";
    for (size_t at = out.find(open); at != std::string::npos; at = out.find(open, at)) {
        const size_t end = out.find(close, at);
        size_t endAll = end == std::string::npos ? out.find("/>", at) : end + close.size();
        if (endAll == std::string::npos) break;
        if (end == std::string::npos) endAll += 2;
        size_t lineStart = at;
        while (lineStart > 0 && (out[lineStart - 1] == ' ' || out[lineStart - 1] == '\t')) --lineStart;
        if (endAll < out.size() && out[endAll] == '\n') ++endAll;
        out.erase(lineStart, endAll - lineStart);
        at = lineStart;
    }
    return out;
}

const CheatEntry* scriptRecord(const CheatTable& table, int id) {
    for (const auto& entry : table.entries)
        if (entry.id == id) return entry.autoAsmScript.empty() ? nullptr : &entry;
    return nullptr;
}

// Whether `script` is made for the game that runs: at least one pattern,
// every one finds its code (none of another game, none unreadable), and
// what its [DISABLE] writes back is what the game has there. A repair
// often leaves a pattern that fits both versions and changes only those
// bytes, so the pattern alone does not tell the versions apart.
bool scriptFits(ProcessHandle& process, const CheatEntry& record, const std::string& script) {
    CheatTable one;
    CheatEntry entry = record;
    entry.autoAsmScript = script;
    entry.active = false;
    one.entries.push_back(std::move(entry));
    const auto checks = checkTableInGame(process, one);
    if (checks.empty()) return false;
    for (const auto& check : checks)
        if (check.otherGame || check.unreadable || check.matches <= 0 || check.restoreDiffers) return false;
    return true;
}
} // namespace

std::vector<RecordScriptVersions> tableScriptVersions(const CheatTable& table) {
    std::vector<RecordScriptVersions> out;
    if (table.rawSectionsXml.find(kSection) == std::string::npos) return out;
    tinyxml2::XMLDocument doc;
    const std::string wrapped = "<sections>" + table.rawSectionsXml + "</sections>";
    if (doc.Parse(wrapped.c_str(), wrapped.size()) != tinyxml2::XML_SUCCESS) return out;
    for (auto* section = doc.RootElement()->FirstChildElement(kSection); section; section = section->NextSiblingElement(kSection))
        for (auto* r = section->FirstChildElement("Record"); r && out.size() < kMaxVersionedRecords; r = r->NextSiblingElement("Record")) {
            RecordScriptVersions record;
            record.recordId = r->IntAttribute("ID", -1);
            if (record.recordId < 0 || !scriptRecord(table, record.recordId)) continue;
            if (std::any_of(out.begin(), out.end(), [&](const RecordScriptVersions& seen) { return seen.recordId == record.recordId; })) continue;
            record.current = cleanLabel(r->Attribute("Current"));
            for (auto* v = r->FirstChildElement("Version"); v && record.others.size() < kMaxVersionsPerRecord; v = v->NextSiblingElement("Version")) {
                const char* script = v->GetText();
                if (!script || !*script) continue;
                ScriptVersion version;
                version.label = cleanLabel(v->Attribute("Label"));
                version.script = script;
                if (version.script.size() > kMaxVersionScriptBytes) continue;
                record.others.push_back(std::move(version));
            }
            if (!record.others.empty()) out.push_back(std::move(record));
        }
    return out;
}

void setTableScriptVersions(CheatTable& table, const std::vector<RecordScriptVersions>& versions) {
    std::string raw = withoutSection(table.rawSectionsXml);
    tinyxml2::XMLDocument doc;
    auto* section = doc.NewElement(kSection);
    doc.InsertEndChild(section);
    size_t records = 0;
    for (const auto& record : versions) {
        if (record.others.empty() || records >= kMaxVersionedRecords) continue;
        auto* r = section->InsertNewChildElement("Record");
        r->SetAttribute("ID", record.recordId);
        if (!record.current.empty()) r->SetAttribute("Current", cleanLabel(record.current.c_str()).c_str());
        size_t kept = 0;
        for (const auto& version : record.others) {
            if (version.script.empty() || version.script.size() > kMaxVersionScriptBytes || kept >= kMaxVersionsPerRecord) continue;
            auto* v = r->InsertNewChildElement("Version");
            if (!version.label.empty()) v->SetAttribute("Label", cleanLabel(version.label.c_str()).c_str());
            v->SetText(version.script.c_str());
            ++kept;
        }
        if (kept) ++records; else section->DeleteChild(r);
    }
    if (records) {
        tinyxml2::XMLPrinter printer;
        doc.Print(&printer);
        if (!raw.empty() && raw.back() != '\n') raw += "\n";
        raw += "  " + std::string(printer.CStr());
        if (raw.back() != '\n') raw += "\n";
    }
    table.rawSectionsXml = raw;
}

size_t keepScriptVersions(CheatTable& table, const CheatTable& other, const std::string& otherLabel, const std::string& currentLabel) {
    auto versions = tableScriptVersions(table);
    size_t gained = 0;
    for (const auto& entry : table.entries) {
        if (entry.autoAsmScript.empty()) continue;
        // The same record of the other table: by ID when that is a script
        // with the same description, else the one script with that description.
        const CheatEntry* match = nullptr;
        for (const auto& candidate : other.entries)
            if (candidate.id == entry.id && !candidate.autoAsmScript.empty() && candidate.description == entry.description) { match = &candidate; break; }
        if (!match) {
            size_t named = 0;
            for (const auto& candidate : other.entries)
                if (!candidate.autoAsmScript.empty() && candidate.description == entry.description) { match = &candidate; ++named; }
            if (named != 1) match = nullptr;
        }
        if (!match || match->autoAsmScript == entry.autoAsmScript || match->autoAsmScript.size() > kMaxVersionScriptBytes) continue;
        auto record = std::find_if(versions.begin(), versions.end(), [&](const RecordScriptVersions& r) { return r.recordId == entry.id; });
        if (record == versions.end()) {
            if (versions.size() >= kMaxVersionedRecords) continue;
            versions.push_back({entry.id, currentLabel, {}});
            record = versions.end() - 1;
        }
        if (record->current.empty()) record->current = currentLabel;
        if (std::any_of(record->others.begin(), record->others.end(), [&](const ScriptVersion& v) { return v.script == match->autoAsmScript; })) continue;
        if (record->others.size() >= kMaxVersionsPerRecord) continue;
        record->others.push_back({otherLabel, match->autoAsmScript});
        ++gained;
    }
    setTableScriptVersions(table, versions);
    return gained;
}

std::vector<ScriptVersionSwitch> chooseScriptVersions(ProcessHandle& process, CheatTable& table) {
    std::vector<ScriptVersionSwitch> switched;
    auto versions = tableScriptVersions(table);
    for (auto& record : versions) {
        auto entry = std::find_if(table.entries.begin(), table.entries.end(), [&](const CheatEntry& e) { return e.id == record.recordId; });
        if (entry == table.entries.end() || entry->active) continue;   // a cheat that is on keeps the script that put it on
        if (scriptFits(process, *entry, entry->autoAsmScript)) continue;
        for (auto& version : record.others) {
            if (!scriptFits(process, *entry, version.script)) continue;
            ScriptVersionSwitch change{entry->id, entry->description, record.current, version.label};
            std::swap(entry->autoAsmScript, version.script);
            std::swap(record.current, version.label);
            switched.push_back(std::move(change));
            break;
        }
    }
    if (!switched.empty()) setTableScriptVersions(table, versions);
    return switched;
}

std::string scriptVersionsReport(const CheatTable& table) {
    const auto versions = tableScriptVersions(table);
    if (versions.empty()) return "This table keeps one script per cheat (no other game versions).\n";
    auto shown = [](const std::string& label) { return label.empty() ? std::string("(no label)") : label; };
    std::string out;
    for (const auto& record : versions) {
        const CheatEntry* entry = scriptRecord(table, record.recordId);
        out += (entry ? entry->description : "record " + std::to_string(record.recordId)) + "\n";
        out += "  now: " + shown(record.current) + "\n";
        for (const auto& version : record.others) out += "  also: " + shown(version.label) + "\n";
    }
    out += std::to_string(versions.size()) + " cheat(s) with scripts for more than one game version.\n";
    return out;
}

} // namespace ce
