// A copy of a table to give to other people: see table_share.hpp.
#include "core/table_share.hpp"

#include "core/text_util.hpp"

#include <algorithm>
#include <cctype>

namespace ce {
namespace {

// Replace every `from` in `s` with `to`; returns how many.
int replaceAll(std::string& s, const std::string& from, const std::string& to) {
    if (from.empty()) return 0;
    int n = 0;
    for (size_t at = s.find(from); at != std::string::npos; at = s.find(from, at + to.size())) {
        s.replace(at, from.size(), to);
        ++n;
    }
    return n;
}

bool isWordChar(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; }

// The line (from 1) of the first mention of `what` in `text`: the home folder
// anywhere, the login name as a whole word, ignoring case. 0 when there is none.
int mentionLine(const std::string& text, const ShareOptions& o) {
    size_t at = o.home.empty() ? std::string::npos : text.find(o.home);
    if (at == std::string::npos && o.user.size() >= 3) {
        const std::string low = text::lower(text), name = text::lower(o.user);
        for (size_t p = low.find(name); p != std::string::npos; p = low.find(name, p + 1)) {
            const bool left = p == 0 || !isWordChar(low[p - 1]);
            const bool right = p + name.size() >= low.size() || !isWordChar(low[p + name.size()]);
            if (left && right) { at = p; break; }
        }
    }
    if (at == std::string::npos) return 0;
    return 1 + static_cast<int>(std::count(text.begin(), text.begin() + static_cast<std::ptrdiff_t>(at), '\n'));
}

} // namespace

SharedTable shareableTable(const CheatTable& table, const WceExtras& extras, const ShareOptions& options) {
    SharedTable out;
    out.table = table;
    out.extras = extras;
    // Everything starts off for whoever opens it.
    int wasOn = 0;
    for (auto& e : out.table.entries)
        if (e.active) { e.active = false; ++wasOn; }
    if (wasOn) out.changed.push_back(std::to_string(wasOn) + " cheat(s) that are on now start off.");
    if (!out.extras.favorites.empty()) {
        out.changed.push_back("Your " + std::to_string(out.extras.favorites.size()) + " favorite(s) are left out.");
        out.extras.favorites.clear();
    }
    // The home folder in plain text (notes, names, comments) becomes "~".
    if (!options.home.empty() && options.home != "/") {
        int notes = 0;
        notes += replaceAll(out.table.comment, options.home, "~");
        for (auto& e : out.table.entries) notes += replaceAll(e.description, options.home, "~");
        for (auto& c : out.table.disassemblerComments) {
            notes += replaceAll(c.comment, options.home, "~");
            notes += replaceAll(c.label, options.home, "~");
        }
        if (notes) out.changed.push_back("Your home folder is written as ~ in " + std::to_string(notes) + " place(s) of the notes and names.");
    }
    // Scripts are code: only say where they name the sharer.
    auto check = [&](const std::string& text, const std::string& where) {
        if (out.warnings.size() >= 20) return;
        if (const int line = mentionLine(text, options))
            out.warnings.push_back(where + " names your home folder or login name (line " + std::to_string(line) + ").");
    };
    check(out.table.luaScript, "The table's Lua script");
    for (const auto& e : out.table.entries) {
        check(e.autoAsmScript, "The script of '" + e.description + "'");
        check(e.luaScript, "The Lua of '" + e.description + "'");
        check(e.addressString, "The address of '" + e.description + "'");
    }
    check(out.table.rawSectionsXml, "The table's embedded files and symbols");
    check(out.table.rawFormsXml, "The table's forms");
    if (!options.user.empty() && options.user.size() >= 3 && text::lower(out.table.author) == text::lower(options.user))
        out.warnings.push_back("The table's author is your login name.");
    return out;
}

std::string shareSummary(const CheatTable& table, const WceExtras& extras, const std::string& title) {
    int cheats = 0;
    for (const auto& e : table.entries)
        if (!e.isGroup) ++cheats;
    std::string out = (title.empty() ? (table.gameName.empty() ? std::string("Cheat table") : table.gameName) : title) +
                      ": " + std::to_string(cheats) + " cheat(s)";
    if (!table.gameVersion.empty()) out += " for version " + table.gameVersion;
    out += ".\n";
    for (const auto& c : extras.checks) {
        out += "Checked against " + c.program + (c.version.empty() ? "" : " (" + c.version + ")") +
               (c.checked.empty() ? "" : " on " + c.checked) + ": ";
        if (c.broken.empty()) {
            out += "all " + std::to_string(c.patterns) + " code pattern(s) found";
        } else {
            out += std::to_string(c.broken.size()) + " cheat(s) need an update (";
            for (size_t i = 0; i < c.broken.size() && i < 5; ++i) out += (i ? ", " : "") + c.broken[i];
            out += c.broken.size() > 5 ? ", ...)" : ")";
        }
        if (!c.wrongRestore.empty()) out += "; " + std::to_string(c.wrongRestore.size()) + " leave the game's code changed when switched off";
        out += ".\n";
    }
    out += "Opens in Wolf CE (.wce), and in Cheat Engine when saved as .CT.\n";
    return out;
}

} // namespace ce
