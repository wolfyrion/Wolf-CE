// A repaired copy of a table after a game update: see table_repair.hpp.
#include "core/table_repair.hpp"

#include "core/script_safety.hpp"
#include "core/text_util.hpp"

#include <algorithm>
#include <set>

namespace ce {
namespace {

using text::lower;
using text::trim;

// [begin, end) of each line of `s`, without its line break.
std::vector<std::pair<size_t, size_t>> lineSpans(const std::string& s) {
    std::vector<std::pair<size_t, size_t>> out;
    for (size_t p = 0; p <= s.size();) {
        size_t e = s.find('\n', p);
        if (e == std::string::npos) e = s.size();
        size_t end = e;
        if (end > p && s[end - 1] == '\r') --end;
        out.emplace_back(p, end);
        if (e == s.size()) break;
        p = e + 1;
    }
    return out;
}

CheatEntry* findEntry(CheatTable& table, int id) {
    auto it = std::find_if(table.entries.begin(), table.entries.end(), [&](const CheatEntry& e) { return e.id == id; });
    return it == table.entries.end() ? nullptr : &*it;
}

std::string positions(const std::vector<int>& changed) {
    std::string out;
    for (size_t i = 0; i < changed.size() && i < 8; ++i) out += (i ? ", " : "") + std::to_string(changed[i] + 1);
    if (changed.size() > 8) out += ", ...";
    return out;
}

} // namespace

std::optional<std::string> replaceScriptPattern(const std::string& script, const std::string& symbol,
                                                const std::string& pattern) {
    const std::string blank = text::blankAaComments(script);
    const std::string low = lower(blank);
    std::vector<std::pair<size_t, size_t>> spans;   // where the pattern text is
    for (size_t at = low.find("aobscan"); at != std::string::npos; at = low.find("aobscan", at + 7)) {
        if (at > 0 && (std::isalnum(static_cast<unsigned char>(low[at - 1])) || low[at - 1] == '_')) continue;
        const size_t open = low.find('(', at);
        const size_t close = open == std::string::npos ? open : low.find(')', open);
        if (close == std::string::npos) break;
        const std::string kind = trim(low.substr(at, open - at));
        if (kind != "aobscan" && kind != "aobscanmodule" && kind != "aobscanregion") continue;
        const size_t firstComma = low.find(',', open);
        const size_t lastComma = low.rfind(',', close);
        if (firstComma == std::string::npos || firstComma > close || lastComma <= open) continue;
        std::string name = trim(blank.substr(open + 1, firstComma - open - 1));
        if (name.size() >= 2 && (name.front() == '"' || name.front() == '\'') && name.back() == name.front())
            name = name.substr(1, name.size() - 2);
        if (lower(name) != lower(symbol)) continue;
        size_t b = lastComma + 1, e = close;
        while (b < e && std::isspace(static_cast<unsigned char>(blank[b]))) ++b;
        while (e > b && std::isspace(static_cast<unsigned char>(blank[e - 1]))) --e;
        if (e - b >= 2 && (blank[b] == '"' || blank[b] == '\'') && blank[e - 1] == blank[b]) { ++b; --e; }
        if (e <= b) continue;
        spans.emplace_back(b, e);
    }
    if (spans.empty()) return std::nullopt;
    std::string out = script;
    for (auto it = spans.rbegin(); it != spans.rend(); ++it) out.replace(it->first, it->second - it->first, pattern);
    return out;
}

std::optional<std::string> replaceDisableBytes(const std::string& script, const std::string& place,
                                               const std::string& hexBytes) {
    const std::string blank = text::blankAaComments(script);
    const std::string label = lower(trim(place)) + ":";
    bool inDisable = false;
    const auto lines = lineSpans(blank);
    for (size_t i = 0; i < lines.size(); ++i) {
        const std::string t = lower(trim(blank.substr(lines[i].first, lines[i].second - lines[i].first)));
        if (t == "[disable]") { inDisable = true; continue; }
        if (t == "[enable]") { inDisable = false; continue; }
        if (!inDisable || t != label) continue;
        // The db lines that follow, up to the first other line.
        size_t first = std::string::npos, last = 0;
        for (size_t k = i + 1; k < lines.size(); ++k) {
            const std::string d = lower(trim(blank.substr(lines[k].first, lines[k].second - lines[k].first)));
            if (d.rfind("db ", 0) != 0) break;
            if (first == std::string::npos) first = k;
            last = k;
        }
        if (first == std::string::npos) return std::nullopt;
        size_t indentEnd = lines[first].first;
        while (indentEnd < lines[first].second && (script[indentEnd] == ' ' || script[indentEnd] == '\t')) ++indentEnd;
        const std::string replacement = script.substr(lines[first].first, indentEnd - lines[first].first) + "db " + hexBytes;
        std::string out = script;
        out.replace(lines[first].first, lines[last].second - lines[first].first, replacement);
        return out;
    }
    return std::nullopt;
}

TableRepair repairTable(const CheatTable& table, const std::vector<BuildPatternCheck>& checks) {
    TableRepair r;
    r.table = table;
    std::set<std::pair<int, std::string>> moved;   // record, aobscan name: the pattern was replaced
    for (const auto& c : checks) {
        if (c.otherGame || c.unreadable || c.matches != 0) continue;
        CheatEntry* e = findEntry(r.table, c.recordId);
        if (!e) continue;
        const std::string who = "'" + c.cheat + "'";
        if (c.suggested.empty()) {
            r.needsHandFix.push_back(who + ": the code that '" + c.symbol + "' looks for is not in this version of the "
                                     "game, and no place is close enough to it.");
            continue;
        }
        // The bytes the cheat overwrites, from the [DISABLE] bytes written back at this place.
        std::vector<std::pair<uintptr_t, uintptr_t>> hook;
        for (const auto& restore : disableRestores(e->autoAsmScript))
            if (auto off = placeOffset(restore.place, c.symbol)) hook.emplace_back(*off, *off + restore.bytes.size());
        bool touches = hook.empty();
        for (int k : c.changedBytes)
            for (const auto& [from, to] : hook)
                if (static_cast<uintptr_t>(k) >= from && static_cast<uintptr_t>(k) < to) touches = true;
        if (touches) {
            r.needsHandFix.push_back(
                who + ": the code that '" + c.symbol + "' looks for changed (byte " + positions(c.changedBytes) + " of " +
                std::to_string(c.patternBytes) + ")" +
                (hook.empty() ? ", and the script does not say which bytes it overwrites"
                              : ", inside the bytes the cheat overwrites, so its copy of the game's instructions is out of date") +
                ". The closest place's pattern is " + c.suggested + ".");
            continue;
        }
        auto fixed = replaceScriptPattern(e->autoAsmScript, c.symbol, c.suggested);
        if (!fixed) continue;
        e->autoAsmScript = *fixed;
        moved.insert({c.recordId, lower(c.symbol)});
        r.changes.push_back({c.recordId, c.cheat, "pattern", c.symbol, c.pattern, c.suggested});
    }
    for (const auto& c : checks) {
        if (!c.restoreDiffers || c.restorePlace.empty()) continue;
        if (c.matches != 1 && !moved.count({c.recordId, lower(c.symbol)})) continue;   // its place is not found
        CheatEntry* e = findEntry(r.table, c.recordId);
        if (!e) continue;
        auto fixed = replaceDisableBytes(e->autoAsmScript, c.restorePlace, c.gameBytes);
        if (!fixed) {
            r.needsHandFix.push_back("'" + c.cheat + "': switching it off writes " + c.restoreWritten + " at '" + c.restorePlace +
                                     "', but the game's own bytes there are " + c.gameBytes + ".");
            continue;
        }
        e->autoAsmScript = *fixed;
        r.changes.push_back({c.recordId, c.cheat, "restore", c.restorePlace, c.restoreWritten, c.gameBytes});
    }
    return r;
}

std::string repairReport(const TableRepair& repair) {
    std::string out;
    if (repair.changes.empty() && repair.needsHandFix.empty())
        return "Nothing to repair: every cheat finds its code and every pointer record reads.\n";
    for (const auto& c : repair.changes) {
        if (c.what == "pattern")
            out += "'" + c.cheat + "': '" + c.place + "' now looks for\n    " + c.after + "\n  instead of\n    " + c.before + "\n";
        else if (c.what == "signature")
            out += "'" + c.cheat + "': its base moved with the game's code; the address is now\n    " + c.after +
                   "\n  instead of\n    " + c.before + "\n";
        else if (c.what == "pointer")
            out += "'" + c.cheat + "': its pointer path is now\n    " + c.after + "\n  instead of\n    " + c.before + "\n";
        else
            out += "'" + c.cheat + "': switching it off now writes back the game's bytes at '" + c.place + "'\n    " + c.after +
                   "\n  instead of\n    " + c.before + "\n";
    }
    if (!repair.needsHandFix.empty()) {
        if (!out.empty()) out += "\n";
        out += "Not repaired (these need a fix by hand):\n";
        for (const auto& s : repair.needsHandFix) out += "  " + s + "\n";
    }
    return out;
}

size_t repairedBrokenCheats(const TableRepair& repair, const std::vector<std::string>& broken) {
    size_t count = 0;
    for (const auto& name : broken) {
        const bool changed = std::any_of(repair.changes.begin(), repair.changes.end(), [&](const TableRepairChange& c) {
            return c.what == "pattern" && c.cheat == name; });
        // A hand-fix sentence starts with the cheat's name in quotes.
        const bool byHand = std::any_of(repair.needsHandFix.begin(), repair.needsHandFix.end(), [&](const std::string& line) {
            return line.rfind("'" + name + "'", 0) == 0; });
        if (changed && !byHand) ++count;
    }
    return count;
}

} // namespace ce
